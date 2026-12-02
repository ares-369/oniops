"""Event-driven investigation planner (phase 4).

A thin orchestration layer above the existing ReAct worker (``run_agent``):

1. Decompose a scope-locked goal into concrete investigation *intents*.
2. Persist them as 'intent' nodes in the exploration graph (the durable intent
   queue / todolist), linked from the goal with 'spawns' edges.
3. Dispatch the next open intent to a worker. The worker records traces and may
   validate findings and prove the goal.
4. *Wake* after each worker: the graph has changed, so re-assess from the new
   evidence and queue any further intents it warrants.
5. Complete when the goal is PROVEN by an independently verified finding, when
   the intent queue drains, or when the intent budget is spent.

This is the single-process, synchronous realisation of an event-driven loop:
the planner wakes on each worker completion (a graph change) rather than on a
message bus. Completion is evidence-first - the planner trusts a VERIFIED
finding in the ledger, never the model's unproven claim that it is done.
"""
from __future__ import annotations

from pathlib import Path

from .agent import _extract_json, _verified_findings, run_agent
from .exploration import ExplorationStore
from .findings import FindingsLedger
from .jobs import current_job_id
from .ratelimit import NoiseGovernor


def _parse_intents(items) -> list[tuple[str, int]]:
    """Accept intents as plain strings or {intent, gain} objects; return
    (text, gain 1-5) pairs. Unscored intents default to gain 3."""
    out: list[tuple[str, int]] = []
    for x in (items or []):
        if x is None:
            continue
        if isinstance(x, dict):
            text = str(x.get("intent") or x.get("title") or "").strip()[:200]
            try:
                gain = max(1, min(5, int(x.get("gain", 3))))
            except (TypeError, ValueError):
                gain = 3
        else:
            text, gain = str(x).strip()[:200], 3
        if text:
            out.append((text, gain))
    return out


def _decompose(bound, objective: str, target: str, scope, prior: str = "") -> list[tuple[str, int]]:
    msgs = [
        {"role": "system", "content": (
            "You are OniOps' planner for a scope-locked, authorized assessment. "
            f"Authorized scope: {', '.join(scope.cidrs)}. Decompose the goal into "
            "2-5 concrete, independent investigation intents, each a short "
            "imperative, with an expected information-gain score from 1 (low) to "
            "5 (high) - how much running it would reduce uncertainty. Order them "
            "most informative first. Reply with ONLY JSON: "
            '{"intents": [{"intent": "...", "gain": 4}, ...]}.')},
        {"role": "user", "content": (
            f"Goal: {objective}\nPrimary target: {target or '(none)'}" +
            (f"\nPrior investigation memory (reuse what worked; do NOT re-prove "
             f"solved items or repeat disproven ones): {prior}" if prior else ""))},
    ]
    res = bound.chat(msgs, temperature=0.2, max_tokens=400)
    data = _extract_json(res.text or "") or {}
    return _parse_intents(data.get("intents"))


def _reassess(bound, objective: str, target: str, db_path, results: list[dict]) -> list[str]:
    summ = ""
    try:
        rows = FindingsLedger(db_path).list_findings(target_ip="", limit=10)
        summ = "; ".join(f"{f.get('title')}({f.get('status')})" for f in rows) or "(none yet)"
    except Exception:
        summ = "(unavailable)"
    msgs = [
        {"role": "system", "content": (
            "You are OniOps' planner reacting to new evidence. Based on the "
            "findings and the investigations already done, propose any FURTHER "
            "investigation intents that the evidence now warrants (short "
            "imperatives with a 1-5 information-gain score), or none. Reply with "
            'ONLY JSON: {"new_intents": [{"intent": "...", "gain": 3}, ...]}.')},
        {"role": "user", "content": (
            f"Goal: {objective}\nTarget: {target or '(none)'}\n"
            f"Findings so far: {summ}\n"
            f"Investigations done: {[r['intent'] for r in results]}")},
    ]
    res = bound.chat(msgs, temperature=0.2, max_tokens=400)
    data = _extract_json(res.text or "") or {}
    return _parse_intents(data.get("new_intents"))


def _apply_steering(steering, expl, assessment: str, goal_node: int, target: str, emit) -> None:
    """Apply operator input sent to a running plan: notes become top-priority intents,
    priority overrides reorder the queue, and a negative priority skips an intent."""
    for note in steering.drain_notes():
        nid = expl.add_node("intent", f"Operator: {note}"[:300], assessment=assessment,
                            target_ip=target or "", status="open", priority=10.0)
        expl.add_edge(goal_node, nid, "spawns")
        emit("PLAN_STEER", "busy", f"Operator note queued as next intent: {note[:80]}")
    for intent_id, prio in steering.snapshot().get("priority_overrides", {}).items():
        try:
            iid = int(intent_id)
        except ValueError:
            continue
        if prio < 0:
            expl.set_node_status(iid, "skipped")
        else:
            expl.set_node_priority(iid, float(prio))
    steering.clear_priorities()


def run_plan(objective: str, target: str, *, llm, scope, runner,
             db_path: str | Path, emit=None, max_intents: int = 6,
             max_worker_steps: int = 6, ctl=None, auth_header: str = "",
             challenge: bool = True, steering=None) -> dict:
    """Plan and drive a goal to an evidence-backed conclusion. Requires a
    db_path (the exploration graph is the intent queue). Returns a structured
    result including goal_status and the exploration graph."""
    if not db_path:
        raise ValueError("run_plan requires a db_path for the exploration/intent store")
    emit = emit or (lambda *a, **k: None)
    expl = ExplorationStore(db_path)
    assessment = current_job_id() or (objective[:60] if objective else "plan")
    goal_node = expl.add_node("goal", objective or "assessment",
                              assessment=assessment, target_ip=target or "")
    bound = llm.for_role("planner")

    emit("PLAN_START", "busy", f"Planning: {objective[:80]}")
    prior = ""
    try:
        pf = FindingsLedger(db_path).list_findings(target_ip=target or "")
        verified = [f.get("title") for f in pf
                    if str(f.get("status", "")).upper() in ("VERIFIED", "FIXED")][:8]
        ph = expl.prior_hypotheses(target or "", exclude_assessment=assessment)
        disproven = [h.get("title") for h in ph if h.get("status") == "disproven"][:6]
        parts = []
        if verified:
            parts.append("already verified here: " + "; ".join(verified))
        if disproven:
            parts.append("previously disproven (skip): " + "; ".join(disproven))
        prior = " | ".join(parts)
    except Exception:
        prior = ""
    if prior:
        emit("PLAN_MEMORY", "busy", "Reusing prior investigation memory for this target")
    for intent, gain in _decompose(bound, objective, target, scope, prior)[:max_intents]:
        nid = expl.add_node("intent", intent, assessment=assessment,
                            target_ip=target or "", status="open", priority=gain)
        expl.add_edge(goal_node, nid, "spawns")

    results: list[dict] = []
    verified: list[dict] = []
    proven = False
    paused = False
    intents_run = 0
    governor = NoiseGovernor()
    from .engagement_engine import ModelScorecard
    scorecard = ModelScorecard(min_samples=3)
    providers = list((getattr(llm, "configured_providers", lambda: [])()) or [])
    providers_used: list[str] = []

    while intents_run < max_intents:
        if ctl is not None and not ctl.checkpoint():
            emit("PLAN_STOP", "ok", "Stopped by operator")
            break
        if steering is not None:
            _apply_steering(steering, expl, assessment, goal_node, target, emit)
        nxt = expl.next_open_intent(assessment)
        if not nxt:
            break
        pname = ""
        bnd = None
        if len(providers) > 1:
            pname = providers[intents_run % len(providers)]
            try:
                bnd = llm.for_provider(pname, "planner")
            except Exception:
                bnd, pname = None, ""
        emit("PLAN_INTENT", "busy",
             f"[{intents_run + 1}] {nxt['title'][:80]}" + (f" via {pname}" if pname else ""))
        wres = run_agent(nxt["title"], target, llm=llm, scope=scope, runner=runner,
                         emit=emit, max_steps=max_worker_steps, db_path=db_path,
                         worker="planner-worker", ctl=ctl, governor=governor, bound=bnd,
                         auth_header=auth_header)
        if wres.get("goal_status") == "error" and bnd is not None:
            emit("PLAN_FAILOVER", "warn", f"Provider {pname} failed; retrying on default")
            wres = run_agent(nxt["title"], target, llm=llm, scope=scope, runner=runner,
                             emit=emit, max_steps=max_worker_steps, db_path=db_path,
                             worker="planner-worker", ctl=ctl, governor=governor,
                             auth_header=auth_header)
            pname = f"{pname}(failover)" if pname else ""
        if pname:
            providers_used.append(pname)
        expl.set_node_status(nxt["id"], "done")
        intents_run += 1
        results.append({"intent": nxt["title"], "provider": pname,
                        "goal_status": wres.get("goal_status"),
                        "final": (wres.get("final") or "")[:300]})

        if wres.get("goal_status") == "paused":
            paused = True
            emit("PLAN_PAUSE", "warn", "Planner stopped: target noise governor paused")
            break

        if challenge and wres.get("goal_status") != "proven" and (wres.get("final") or "").strip():
            from .counter import counter_review
            verdict = counter_review(nxt["title"], "investigation",
                                     wres.get("final") or "", llm=llm)
            try:
                hyp = expl.add_node("hypothesis", str(nxt["title"])[:200],
                                    assessment=assessment, target_ip=target or "",
                                    status=verdict["status"],
                                    detail="counter-investigator: " + "; ".join(verdict["reasons"]))
                expl.add_edge(nxt["id"], hyp, "yields")
            except Exception:
                pass
            results[-1]["hypothesis"] = verdict["status"]
            if verdict["status"] in ("supported", "disproven"):
                scorecard.record(pname.replace("(failover)", "") or "default",
                                 accurate=verdict["status"] == "supported")
            results[-1]["counter_reasons"] = verdict["reasons"]
            emit("PLAN_CHALLENGE", "busy",
                 f"Counter-investigator: {verdict['stance']} on '{str(nxt['title'])[:50]}'")

        verified = _verified_findings(db_path, target, scope)
        if verified:
            proven = True
            emit("PLAN_PROVEN", "ok", f"Goal proven ({len(verified)} verified finding(s))")
            break

        if intents_run < max_intents:
            queued = len(expl.open_intents(assessment))
            for intent, gain in _reassess(bound, objective, target, db_path, results):
                if intents_run + queued >= max_intents:
                    break
                nid = expl.add_node("intent", intent, assessment=assessment,
                                    target_ip=target or "", status="open", priority=gain)
                expl.add_edge(goal_node, nid, "spawns")
                queued += 1

    if proven:
        for vf in verified:
            fn = expl.add_node("finding", str(vf.get("title") or "finding"),
                               assessment=assessment, target_ip=target or "",
                               finding_id=vf.get("id"))
            expl.add_edge(goal_node, fn, "proves")
        goal_status = "proven"
    elif paused:
        goal_status = "paused"
    elif intents_run >= max_intents and expl.next_open_intent(assessment):
        goal_status = "exhausted"
    else:
        goal_status = "reported"

    graph = expl.get_graph(assessment)
    try:
        from .reasoning import detect_contradictions
        hyps = [n for n in graph["nodes"] if n["kind"] == "hypothesis"]
        contradictions = detect_contradictions(
            FindingsLedger(db_path).list_findings(target_ip=target or ""), hyps)
    except Exception:
        contradictions = []
    if contradictions:
        emit("PLAN_CONTRADICTION", "warn",
             f"{len(contradictions)} evidence contradiction(s) flagged for review")

    emit("PLAN_DONE", "ok", f"Plan finished: {goal_status} after {intents_run} intent(s)")
    return {
        "objective": objective,
        "target": target,
        "goal_status": goal_status,
        "intents_run": intents_run,
        "intents": results,
        "verified_findings": verified,
        "providers_used": providers_used,
        "model_scorecard": scorecard.all_providers(),
        "contradictions": contradictions,
        "exploration": graph,
    }
