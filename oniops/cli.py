"""OniOps command-line interface & CI/CD security gate runner.

Usage examples:
  python -m oniops                                  # start Waitress WebUI server (default)
  python -m oniops serve                            # start Waitress WebUI server
  python -m oniops demo                             # one-minute practice run, no config needed
  python -m oniops version                          # print version
  python -m oniops doctor                           # run self-diagnostics (DB, scope, playbooks, runner)
  python -m oniops whitebox ./repo --fail-on HIGH --sarif results.sarif
  python -m oniops assess 10.0.0.150 --profile fast_recon
  python -m oniops retest --all --target 10.0.0.150
  python -m oniops backup /tmp/oniops-backup.sqlite
  python -m oniops restore /tmp/oniops-backup.sqlite
  python -m oniops findings --target 10.0.0.150
  python -m oniops diff 2
  python -m oniops playbooks
  python -m oniops crawl https://app.example.test   # bounded, scoped browser discovery
  python -m oniops container-scan app:latest        # scan a local attack-host image offline
  python -m oniops cloud-audit aws --account-id 123456789012  # read-only AWS account checks
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import sqlite3
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import __version__
from .aisec import load_yaml_probes
from .benchmark import run_selftest
from .config import get_config
from .findings import FindingsLedger, backup_sqlite, diff_assessments, restore_sqlite, usable_signing_key
from .greybox import analyze_source_code
from .kali import KaliRunner
from .playbooks import load_playbooks
from .scope import Scope, ScopeViolation

_SEV_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}

SIGNING_KEY_WARNING = ("No persistent signing key (ONIOPS_SECRET_KEY / auth.secret_key): assessment "
                       "manifests and webhook alerts will be unsigned.")


_NEEDS_CHECKOUT = ("The web app (webui.py, templates/, static/) was not found. Reinstall OniOps "
                   "(`pip install --force-reinstall oniops`) or run it from a source checkout.")


def _ensure_checkout_importable() -> None:
    """Make ``import webui`` work when ``oniops`` is launched through the console script.

    ``python -m oniops`` puts the working directory on sys.path; the ``oniops`` entry
    point does not, so ``webui.py`` at the checkout root would not be found.
    """
    from .paths import app_dir
    root = app_dir()
    if (root / "webui.py").exists() and str(root) not in sys.path:
        sys.path.insert(0, str(root))


def _kv_value(raw: str, *, as_list: bool = False):
    """Resolve a KEY=VALUE value: env:NAME reads the environment, @FILE reads a file."""
    if raw.startswith("env:"):
        val = os.getenv(raw[4:], "")
        if not val:
            raise ValueError(f"environment variable {raw[4:]} is empty or not set")
        return val
    if raw.startswith("@"):
        text = Path(raw[1:]).expanduser().read_text(encoding="utf-8")
        return [ln.strip() for ln in text.splitlines() if ln.strip()] if as_list else text.strip()
    return raw


def _parse_kv(items: list[str], list_keys: tuple[str, ...] = ()) -> dict:
    out: dict = {}
    for item in items:
        if "=" not in item:
            raise ValueError(f"expected KEY=VALUE, got {item!r}")
        k, v = item.split("=", 1)
        out[k.strip()] = _kv_value(v, as_list=k.strip() in list_keys)
    return out


def _parse_when(raw: str, now: datetime) -> datetime:
    """'90m', '24h', '7d' (ago) or an ISO-8601 time."""
    from .siem import parse_time
    m = re.fullmatch(r"\s*(\d+(?:\.\d+)?)\s*([mhd])\s*", raw or "")
    if m:
        n = float(m.group(1))
        return now - {"m": timedelta(minutes=n), "h": timedelta(hours=n), "d": timedelta(days=n)}[m.group(2)]
    dt = parse_time(raw)
    if dt is None:
        raise ValueError(f"cannot read time {raw!r} (use 90m, 24h, 7d or an ISO time)")
    return dt


def _parse_window(since: str, until: str) -> tuple[datetime, datetime]:
    now = datetime.now(timezone.utc)
    end = _parse_when(until, now) if until else now
    start = _parse_when(since or "24h", now)
    if start >= end:
        raise ValueError("--since must be before --until")
    return start, end


def _har_exchange(entry: dict) -> dict:
    req, resp = entry.get("request") or {}, entry.get("response") or {}
    hdr = lambda hs: "\n".join(f"{h.get('name')}: {h.get('value')}" for h in hs or [] if isinstance(h, dict))  # noqa: E731
    return {"method": req.get("method") or "GET", "url": req.get("url") or "",
            "status": int(resp.get("status") or 0), "req_headers": hdr(req.get("headers")),
            "req_body": str((req.get("postData") or {}).get("text") or ""), "resp_headers": hdr(resp.get("headers")),
            "resp_body": str((resp.get("content") or {}).get("text") or "")}


def _purple_cli(ns) -> int:
    import time as _time

    from .purple_runs import PACKS, PurpleEngine, PurpleStore
    from .siem import SIEMSettings
    if ns.action == "packs":
        for k, v in PACKS.items():
            print(f"{k:10} {v['name']}\n           {v['description']}")
        return 0
    _ensure_checkout_importable()
    import webui  # type: ignore
    eng = PurpleEngine(PurpleStore(webui.DB_PATH), settings=lambda: SIEMSettings.from_config(get_config()),
                       scope=webui.scope,
                       run_assessment=lambda t, p, ctl=None: webui._run_assessment(t, t, p, ctl=ctl),
                       attack_source=lambda: _source_address(webui.active_runner()), submit=None,
                       emit=lambda stage, status, title, *a: print(f"[{stage}] {title}", file=sys.stderr))
    if ns.action == "list":
        for r in eng.store.runs(limit=30):
            s = r["summary"] or {}
            print(f"#{r['id']:<4} {r['created'][:16]}  {r['status']:9} {r['pack']:10} {r['target']:15} "
                  f"{s.get('detected', '-')}/{s.get('scored', '-')} detected  via {r['verifier']}")
        return 0
    if ns.action in ("show", "score"):
        if not ns.id:
            print("error: --id is required", file=sys.stderr)
            return 2
        try:
            r = eng.score(ns.id) if ns.action == "score" else eng.store.run(ns.id)
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        if not r:
            print("error: no such run", file=sys.stderr)
            return 2
        print(json.dumps(r, indent=2))
        return 0
    try:
        rid = eng.start(ns.pack, ns.target, created_by="cli", gap_min=ns.gap, grace_min=ns.grace)
    except (ValueError, ScopeViolation) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(f"run #{rid} queued", file=sys.stderr)
    if ns.no_wait:
        return 0
    try:
        while True:
            eng.tick()
            r = eng.store.run(rid)
            if r["status"] not in ("queued", "running", "waiting"):
                break
            nxt = r["score_at"] if not any(t["status"] == "pending" for t in r["tests"]) else r["next_at"]
            print(f"  {r['status']}: next step at {nxt or 'now'}", file=sys.stderr)
            _time.sleep(30)
    except KeyboardInterrupt:
        eng.cancel(rid)
        print("cancelled", file=sys.stderr)
        return 1
    print(json.dumps(eng.store.run(rid), indent=2))
    return 0


def _default_db_path() -> Path:
    env_db = os.getenv("ONIOPS_DB_PATH", "").strip()
    if env_db:
        return Path(env_db)
    from .paths import home_dir
    return home_dir() / "data" / "oniops.sqlite"


def build_whitebox_sarif(scan_res: dict) -> dict:
    """Convert `analyze_source_code` sinks into a GitHub Code Scanning SARIF v2.1.0 document."""
    results = []
    for idx, s in enumerate(scan_res.get("sinks") or [], start=1):
        sev = str(s.get("severity") or "MEDIUM").upper()
        level = "error" if sev in ("HIGH", "CRITICAL") else "warning"
        results.append({
            "ruleId": f"ONIOPS-WB-{idx:03d}",
            "level": level,
            "message": {"text": f"{s.get('type')}: {s.get('snippet', '')}"},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": str(s.get("file") or "snippet")},
                    "region": {"startLine": int(s.get("line") or 1)},
                }
            }],
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "OniOps White-Box & CI Security Gate",
                    "version": __version__,
                }
            },
            "results": results,
        }],
    }


def run_doctor(db_override: str = "", check_runner: bool = False) -> dict:
    """Run deterministic self-diagnostics on OniOps config, SQLite DB, playbooks, and runner."""
    cfg = get_config()
    scope = Scope(cfg)
    db_path = Path(db_override) if db_override else _default_db_path()
    db_path.parent.mkdir(parents=True, exist_ok=True)
    FindingsLedger(db_path)

    with sqlite3.connect(str(db_path)) as con:
        integrity = con.execute("PRAGMA integrity_check").fetchone()[0]

    pbs = load_playbooks()
    ai_probes = load_yaml_probes()
    checks = {
        "version": __version__,
        "scope_cidrs": scope.cidrs,
        "db_path": str(db_path),
        "db_integrity": integrity,
        "playbooks_loaded": len(pbs),
        "ai_yaml_probes_loaded": len(ai_probes),
        "auth_mode": cfg.auth.mode,
    }
    if check_runner:
        runner = KaliRunner(cfg.kali, scope, cfg)
        ping = runner.run(["echo", "oniops-doctor-ok"], timeout=10)
        checks["runner_ok"] = bool(ping.ok and "oniops-doctor-ok" in (ping.out or ""))
    # Warnings do not fail the check; they flag a weaker but working setup.
    warnings: list[str] = []
    signing_key = usable_signing_key(cfg.auth.secret_key or os.getenv("ONIOPS_SECRET_KEY", ""))
    checks["signing_key_set"] = bool(signing_key)
    if not signing_key:
        warnings.append(SIGNING_KEY_WARNING)
    checks["warnings"] = warnings
    checks["ok"] = (integrity == "ok" and len(scope.cidrs) > 0 and len(pbs) > 0
                    and (not check_runner or checks.get("runner_ok", False)))
    return checks


def cli_main(argv: list[str] | None = None) -> int:
    args_list = list(sys.argv[1:] if argv is None else argv)
    if not args_list:
        return _serve()

    parser = argparse.ArgumentParser(
        prog="oniops", description="OniOps — Offensive Neural Intelligence CLI & CI Gate",
        epilog="With no subcommand, `oniops` starts the web UI (same as `oniops serve`). "
               "New here? Run `oniops demo` first: it needs no config. "
               "Config is read from $ONIOPS_CONFIG, ./config.yaml or <checkout>/config.yaml.")
    parser.add_argument("-V", "--version", action="version", version=f"OniOps {__version__}")
    sub = parser.add_subparsers(dest="cmd")

    sub.add_parser("serve", help="Start the web UI (the default with no subcommand); "
                                 "address and port come from config.yaml (oniops.bind_host / oniops.bind_port)")

    sub.add_parser("version", help="Print OniOps version")
    sub.add_parser("init", help="Create config.yaml and .env (with a random secret key) in the OniOps home folder")
    sub.add_parser("playbooks", help="List loaded YAML playbooks and AI safety probe packs")

    doc = sub.add_parser("doctor", help="Run self-diagnostics on config, scope, SQLite DB, and playbooks")
    doc.add_argument("--db", default="", help="Path to oniops.sqlite")
    doc.add_argument("--check-runner", action="store_true", help="Also test SSH/local attack runner connectivity")

    wb = sub.add_parser("whitebox", help="Run white-box source/sink analysis & CI security gate")
    wb.add_argument("path", help="Source directory, file path, or inline snippet")
    wb.add_argument("--fail-on", default="", choices=["", "LOW", "MEDIUM", "HIGH", "CRITICAL"],
                    help="Exit with code 1 if any finding meets or exceeds this severity")
    wb.add_argument("--sarif", default="", help="Write SARIF v2.1.0 output to this file path")
    wb.add_argument("--json", action="store_true", help="Print raw JSON output")

    fl = sub.add_parser("findings", help="List findings from the SQLite Evidence Ledger")
    fl.add_argument("--target", default="", help="Filter by target IP")
    fl.add_argument("--db", default="", help="Path to oniops.sqlite")
    fl.add_argument("--verified-only", action="store_true",
                    help="Only include findings with status == VERIFIED")
    fl.add_argument("--fail-on", default="", choices=["", "LOW", "MEDIUM", "HIGH", "CRITICAL"],
                    help="Exit with code 1 if any returned finding meets or exceeds this severity")

    mc = sub.add_parser("mcp", help="Expose read-only findings/graph/coverage/jobs over a Model Context Protocol (stdio) server")
    mc.add_argument("--db", default="", help="Path to oniops.sqlite")

    pl = sub.add_parser("plan", help="Event-driven planner: decompose a goal into investigation intents and drive them to an evidence-backed conclusion")
    pl.add_argument("--objective", required=True, help="Assessment goal")
    pl.add_argument("--target", default="", help="Primary in-scope target (optional)")
    pl.add_argument("--max-intents", type=int, default=6, help="Max investigation intents")
    pl.add_argument("--max-steps", type=int, default=6, help="Max worker steps per intent")
    pl.add_argument("--auth-header", default="", help="Authenticated session header for grey-box testing")
    pl.add_argument("--no-challenge", action="store_true", help="Skip the counter-investigator (disconfirmation) pass")

    rt = sub.add_parser("retest", help="Run zero-token deterministic PoC retest on stored findings")
    rt.add_argument("--id", type=int, default=0, help="Specific finding ID to retest")
    rt.add_argument("--all", action="store_true", help="Retest all stored findings (needed unless --id is given)")
    rt.add_argument("--target", default="", help="Filter batch retest by target IP")
    rt.add_argument("--db", default="", help="Path to oniops.sqlite")

    bk = sub.add_parser("backup", help="Create an online SQLite backup of oniops.sqlite")
    bk.add_argument("destination", help="Destination backup .sqlite path")
    bk.add_argument("--db", default="", help="Source oniops.sqlite path")

    rs = sub.add_parser("restore", help="Verify and restore a SQLite backup into oniops.sqlite")
    rs.add_argument("source", help="Backup .sqlite file path to restore from")
    rs.add_argument("--db", default="", help="Target oniops.sqlite path")

    ass = sub.add_parser("assess", help="Run a scoped assessment from the CLI")
    ass.add_argument("target", help="In-scope target IP or hostname")
    ass.add_argument("--profile", default="fast_recon", help="Assessment profile or playbook ID")
    ass.add_argument("--auth-header", default="", help="Optional Grey-Box auth header")
    ass.add_argument("--low-priv-header", default="", help="Optional low-privilege role header for BOLA/BFLA diff")

    ass.add_argument("--record", default="", metavar="FILE",
                     help="Append one JSON line (name, target, attack host, start, end, status) to FILE, "
                          "for checking afterwards what the defenders detected")

    df = sub.add_parser("diff", help="Compare an assessment against its previous baseline")
    df.add_argument("assessment_id", type=int, help="Assessment ID to diff")
    df.add_argument("--db", default="", help="Path to oniops.sqlite")

    for name in ("selftest", "benchmark"):   # "benchmark" kept as an alias for old scripts
        st = sub.add_parser(name, help=("Run the validator self-test" if name == "selftest" else
                                       "Run the validator self-test or labeled live fixture evaluation"))
        st.add_argument("--json", action="store_true", help="Print raw JSON results")
        if name == "benchmark":
            st.add_argument("--demo-evaluation", action="store_true",
                            help="Run the real assessment pipeline against the bundled ground-truth target")
            st.add_argument("--output", default="", help="Write benchmark JSON to this path")
            st.add_argument("--suite", default="",
                            help="Score an existing assessment against a labeled public-app suite "
                                 "(crapi, juice_shop, vampi, or a YAML path)")
            st.add_argument("--list-suites", action="store_true", help="List bundled benchmark suites")
            st.add_argument("--target", default="", help="Target IP whose ledger findings are scored")
            st.add_argument("--db", default="", help="Path to oniops.sqlite")
            st.add_argument("--since", default="",
                            help="Only score findings last seen at/after this ISO timestamp")
            st.add_argument("--triage", default="",
                            help="YAML mapping unlabeled finding ids to true/false (real bug or not)")
            st.add_argument("--profile-label", default="", help="Profile name recorded in the result")
            st.add_argument("--model-label", default="", help="Model name recorded in the result")
            st.add_argument("--markdown", action="store_true", help="Print a README-ready table row")

    dm = sub.add_parser("demo", help="Practice run against a bundled loopback target (no config, attack host or LLM needed)")
    dm.add_argument("--db", default="",
                    help="Keep the DEMO ledger at this path (default: a temp file, deleted afterwards). "
                         "Must not be the real ledger.")
    dm.add_argument("--no-fixed", action="store_true", help="Skip the 'target fixed -> retest' step")

    cr = sub.add_parser("crawl", help="Render and discover an in-scope web app without submitting forms")
    cr.add_argument("start_url", help="HTTP(S) URL resolving inside scope.allowed_cidrs")
    cr.add_argument("--max-pages", type=int, default=50, help="Page cap (1-200)")
    cr.add_argument("--max-seconds", type=int, default=90, help="Wall-clock cap (5-300 seconds)")
    cr.add_argument("--auth-header", default="", help="Optional header, sent only to the start URL origin")
    cr.add_argument("--storage-state", default="", help="Optional Playwright storage-state JSON for authenticated browsing")
    cr.add_argument("--json", action="store_true", help="Print machine-readable results")
    cr.add_argument("--output", default="", help="Write JSON results to this path")

    cs = sub.add_parser("container-scan", help="Scan a container image already present on the attack host")
    cs.add_argument("image", help="Local Docker image name or digest (the image is never pulled)")
    cs.add_argument("--output", default="", help="Write Trivy JSON results to this path")
    cs.add_argument("--fail-on", default="", choices=["", "LOW", "MEDIUM", "HIGH", "CRITICAL"],
                    help="Exit with code 1 when any finding meets or exceeds this severity")

    ca = sub.add_parser("cloud-audit", help="Run read-only AWS IAM, security-group and S3 checks")
    ca.add_argument("provider", choices=["aws"], help="Cloud provider to audit")
    ca.add_argument("--account-id", required=True, help="Expected 12-digit AWS account ID; STS is checked first")
    ca.add_argument("--profile", default="default", help="Local AWS credential profile")
    ca.add_argument("--region", default="us-east-1", help="AWS region for regional checks")
    ca.add_argument("--password-baseline", default="aws_cis", choices=["aws_cis", "nist_800_63b4"],
                    help="Password policy profile; NIST 800-63B-4 does not require composition or periodic rotation")
    ca.add_argument("--output", default="", help="Write JSON results to this path")
    ca.add_argument("--fail-on", default="", choices=["", "LOW", "MEDIUM", "HIGH", "CRITICAL"],
                    help="Exit with code 1 when any finding meets or exceeds this severity")

    ag = sub.add_parser("agentic-sec", help="Agentic AI red-team suite: agent tools, MCP, RAG, memory, multi-agent and multimodal checks")
    ag.add_argument("--suite", default="all", choices=["agent", "mcp", "rag", "advanced", "all"],
                    help="Which agentic security module(s) to run")
    ag.add_argument("--base-url", default="", help="Target AI/LLM endpoint URL for live canary probes (omit for static-only audits)")
    ag.add_argument("--model", default="", help="Target model name for live canary probes")
    ag.add_argument("--api-type", default="openai", choices=["openai", "ollama", "custom"], help="Target API dialect")
    ag.add_argument("--converter", default="none", help="Prompt mutation converter (none, leetspeak, rot13, unicode_homoglyph, markdown_wrap, json_smuggle)")
    ag.add_argument("--tools", default="", help="Path to JSON tool manifest for B1/B2 static analysis")
    ag.add_argument("--mcp-config", default="", help="Path to MCP server config JSON (mcpServers) for B2 trust/scope audit")
    ag.add_argument("--corpus-dir", default="", help="Directory of text/markdown RAG chunks for B3 corpus audit")
    ag.add_argument("--memory-file", default="", help="Path to JSON list of agent memory entries for B4 audit")
    ag.add_argument("--topology-file", default="", help="Path to JSON multi-agent topology ({agents, edges}) for B5 audit")
    ag.add_argument("--include-vision", action="store_true", help="Include B6 live PNG vision canary probe")
    ag.add_argument("--output", default="", help="Write JSON results to this path")

    vl = sub.add_parser("validate", help="List or run deterministic non-destructive validation templates")
    vl.add_argument("--list", action="store_true", help="List registered validation templates")
    vl.add_argument("--template", default="", help="Validation template ID to run")
    vl.add_argument("--target", default="", help="Target URL to validate")
    vl.add_argument("--param", action="append", default=[], metavar="KEY=VALUE",
                    help="Template parameter (repeatable). VALUE may be env:NAME to read a secret from the "
                         "environment, or @FILE to read a file (one item per line for list parameters)")
    vl.add_argument("--insecure", action="store_true", help="Do not verify the target's TLS certificate")
    vl.add_argument("--dry-run", action="store_true", help="Check scope and preconditions without sending traffic")

    ida = sub.add_parser("identity-audit", help="Unified AD/BloodHound, Kubernetes RBAC and multi-cloud IAM graph audit")
    ida.add_argument("--bloodhound", default="", help="Path to BloodHound-style JSON export")
    ida.add_argument("--k8s-rbac", default="", help="Path to JSON/YAML Kubernetes RBAC manifest list")
    ida.add_argument("--cloud-iam", default="", help="Path to normalized cloud IAM JSON export")
    ida.add_argument("--provider", default="aws", choices=["aws", "azure", "gcp"], help="Cloud provider for --cloud-iam")
    ida.add_argument("--from-node", default="", help="Optional start principal ID to compute shortest escalation paths")
    ida.add_argument("--footholds", default="", help="JSON list of footholds [{host, principal, finding_id, verified}]: "
                     "builds attack chains from each to high-value targets")
    ida.add_argument("--output", default="", help="Write JSON report to this path")

    pr = sub.add_parser("purple-report", help="Check which of your authorized tests the SIEM detected; export an ATT&CK Navigator layer")
    pr.add_argument("--tests", default="", help="JSON list of executed tests, or the NDJSON from `assess --record` "
                    "(default: OniOps' own assessment history in the --since window)")
    pr.add_argument("--alerts", default="", help="Alerts exported from any SIEM (JSON, NDJSON or CSV) instead of "
                    "querying the SIEM configured in integrations.siem")
    pr.add_argument("--since", default="24h", help="Start of the window: 90m, 24h, 7d or an ISO time (default 24h)")
    pr.add_argument("--until", default="", help="End of the window (default now)")
    pr.add_argument("--window", type=float, default=15.0, help="Minutes after a test ends in which an alert still counts")
    pr.add_argument("--no-host-match", action="store_true", help="Match by technique and time only, not host")
    pr.add_argument("--navigator", default="", help="Optional output path for ATT&CK Navigator JSON layer")
    pr.add_argument("--output", default="", help="Write the JSON report to this path")
    pr.add_argument("--db", default="", help="Path to oniops.sqlite (for the assessment history)")

    wa = sub.add_parser("web-audit", help="Passive checks of a JWT, OAuth/OIDC config, SAML response, GraphQL schema, "
                        "gRPC config, HAR file or OniOps' captured HTTP evidence (sends no traffic)")
    wa.add_argument("--jwt", default="", help="Token to check, or env:VAR to read it from the environment")
    wa.add_argument("--oidc", default="", help="OAuth/OIDC discovery or client config JSON file")
    wa.add_argument("--saml", default="", help="SAML response / assertion XML file")
    wa.add_argument("--graphql", default="", help="GraphQL introspection result JSON file")
    wa.add_argument("--grpc", default="", help="gRPC service config JSON file")
    wa.add_argument("--har", default="", help="HAR file: check its requests for CSRF/SSRF/TE-CL/deserialization "
                    "and business-logic issues")
    wa.add_argument("--captures", action="store_true", help="Check the HTTP evidence OniOps captured itself")
    wa.add_argument("--db", default="", help="Path to oniops.sqlite (for --captures)")

    sn = sub.add_parser("snapshot", help="Save what OniOps knows about the attack surface (ports, routes, open findings)")
    sn.add_argument("--output", required=True, help="JSON file to write")
    sn.add_argument("--db", default="", help="Path to oniops.sqlite")

    dr = sub.add_parser("drift", help="Compare a saved surface snapshot with another one (default: now) to see what changed")
    dr.add_argument("baseline", help="Earlier snapshot from `oniops snapshot`")
    dr.add_argument("current", nargs="?", default="", help="Later snapshot (default: build one from the database now)")
    dr.add_argument("--db", default="", help="Path to oniops.sqlite")

    sl = sub.add_parser("sla", help="Open findings past their remediation deadline (CRITICAL 7, HIGH 14, MEDIUM 30, LOW 90 days)")
    sl.add_argument("--days", action="append", default=[], metavar="SEVERITY=DAYS", help="Override a deadline, e.g. HIGH=7")
    sl.add_argument("--db", default="", help="Path to oniops.sqlite")
    sl.add_argument("--fail-on-overdue", action="store_true", help="Exit 1 when anything is overdue (for CI)")

    es2 = sub.add_parser("engage-status", help="Phase gates (scope, recon, assess, validate, report) for an engage-init folder")
    es2.add_argument("dest", help="Engagement folder created by `oniops engage-init`")
    es2.add_argument("--db", default="", help="Path to oniops.sqlite")

    pu = sub.add_parser("purple", help="Purple-team runs: run authorised tests, then ask the SIEM or Actaeon what it saw")
    pu.add_argument("action", choices=["packs", "run", "list", "show", "score"],
                    help="packs: list test packs; run: start a run (waits for the score); list/show/score a run")
    pu.add_argument("--pack", default="", help="Test pack for `run` (see `oniops purple packs`)")
    pu.add_argument("--target", default="", help="In-scope target for `run`")
    pu.add_argument("--id", type=int, default=0, help="Run id for show/score")
    pu.add_argument("--grace", type=float, default=10.0, help="Minutes to wait after a test before scoring it")
    pu.add_argument("--gap", type=float, default=None, help="Minutes between tests (default depends on the verifier)")
    pu.add_argument("--no-wait", action="store_true", help="With `run`: queue the run and return (the web server runs it)")

    sc = sub.add_parser("siem-check", help="Test the SIEM connection in integrations.siem (reads the last 24 h of alerts)")
    sc.add_argument("--json", action="store_true", help="Output JSON")

    ma = sub.add_parser("mcp-audit", help="Connect to an authorized live HTTP MCP server and audit tools/resources for poisoning and rug-pull drift")
    ma.add_argument("url", help="Target MCP HTTP JSON-RPC endpoint URL")
    ma.add_argument("--baseline", default="", help="Optional baseline tools JSON file for rug-pull drift comparison")
    ma.add_argument("--header", action="append", default=[], metavar="NAME=VALUE",
                    help="Extra request header, e.g. Authorization=env:MCP_TOKEN (repeatable)")
    ma.add_argument("--output", default="", help="Write JSON report to this path")

    ab = sub.add_parser("agentic-bench", help="Run the bundled offline AgenticBenchTarget and report precision/recall/F1")
    ab.add_argument("--json", action="store_true", help="Output JSON metrics")

    ei = sub.add_parser("engage-init", help="Scaffold a structured engagement workspace (scope.yaml, threat-model.json, checkpoint.json)")
    ei.add_argument("dest", help="Directory path to create")
    ei.add_argument("--name", required=True, help="Engagement name")
    ei.add_argument("--preset", default="web-app", choices=["web-app", "api", "ai-redteam", "cloud", "purple"])
    ei.add_argument("--target", action="append", default=[], help="Authorized target CIDR/host (repeatable)")

    es = sub.add_parser("export-skills", help="Export portable OniOps SKILL.md bundles for Claude Code, Codex CLI, and Antigravity")
    es.add_argument("dest", help="Target skills directory")

    hi = sub.add_parser("har-import", help="Import in-scope requests from a browser HAR 1.2 file into the HTTP evidence store")
    hi.add_argument("har", help="Path to a .har file exported from the browser dev tools")
    hi.add_argument("--assessment", default="", help="Assessment label to attach to the imported exchanges")
    hi.add_argument("--storage-state", default="", help="Also audit a Playwright storage_state.json for cookie/token hygiene")
    hi.add_argument("--db", default="", help="Path to oniops.sqlite")

    tg = sub.add_parser("triage-gate", help="Run the 7-Question Triage Gate and Bugcrowd VRT (P1-P5) mapping on stored findings")
    tg.add_argument("--db", default="", help="Optional path to oniops.sqlite")

    ns = parser.parse_args(args_list)

    try:
        return _dispatch(ns, parser)
    except FileNotFoundError as exc:
        if "config.yaml" not in str(exc):
            raise
        print(f"[OniOps] error: {exc}", file=sys.stderr)
        print("[OniOps] Tip: `oniops demo` runs without any config; see README.md (Quick start) "
              "to create one.", file=sys.stderr)
        return 2
    except sqlite3.Error as exc:
        print(f"[OniOps] database error: {exc}", file=sys.stderr)
        return 2
    except (PermissionError, ScopeViolation) as exc:
        print(f"[OniOps] error: {exc}", file=sys.stderr)
        return 2


def _source_address(runner) -> str:
    """The attack host's address, when it is one the target can see ("" for a name or loopback)."""
    try:
        ip = ipaddress.ip_address(str(getattr(getattr(runner, "host", None), "host", "") or ""))
    except ValueError:
        return ""
    return "" if ip.is_loopback else str(ip)


def _record_run(path: str, name: str, target: str, source: str, started: str, status: str) -> None:
    """One line about a finished assessment: what ran, from where and when. No output, findings or credentials."""
    row = {"name": name, "target": target, "source": source, "started": started,
           "finished": datetime.now(timezone.utc).isoformat(timespec="seconds"), "status": status}
    with open(Path(path).expanduser(), "a", encoding="utf-8") as f:
        f.write(json.dumps(row) + "\n")


def _serve() -> int:
    _ensure_checkout_importable()
    from .server import main as serve_main
    try:
        serve_main()
    except ModuleNotFoundError as exc:
        if exc.name != "webui":
            raise
        print(f"[OniOps] error: {_NEEDS_CHECKOUT}", file=sys.stderr)
        return 2
    return 0


def _init() -> int:
    """Create config.yaml and .env in the OniOps home folder. Never overwrites."""
    import secrets

    from .paths import app_dir, home_dir
    home = home_dir()
    home.mkdir(parents=True, exist_ok=True)
    (home / "data").mkdir(exist_ok=True)
    cfg, env = home / "config.yaml", home / ".env"
    if cfg.exists():
        print(f"[OniOps] {cfg} already exists, leaving it alone")
    else:
        example = app_dir() / "config.example.yaml"
        if not example.is_file():
            print(f"[OniOps] error: config.example.yaml not found in {app_dir()}", file=sys.stderr)
            return 2
        cfg.write_text(example.read_text())
        print(f"[OniOps] created {cfg}")
    if env.exists():
        print(f"[OniOps] {env} already exists, leaving it alone")
    else:
        env.write_text(f"ONIOPS_SECRET_KEY={secrets.token_hex(32)}\n")
        print(f"[OniOps] created {env} with a random ONIOPS_SECRET_KEY")
    try:
        env.chmod(0o600)
    except OSError:
        pass
    print(f"[OniOps] next: edit {cfg} (scope and attack host), then run `oniops`")
    return 0


def _dispatch(ns, parser) -> int:
    if ns.cmd == "serve":
        return _serve()
    if ns.cmd == "init":
        return _init()

    if ns.cmd == "demo":
        from .demo import run_demo
        demo_db = None
        if ns.db:
            demo_db = Path(ns.db).expanduser().resolve()
            real_db = _default_db_path().expanduser().resolve()
            if demo_db == real_db or demo_db.name == "oniops.sqlite":
                print("[DEMO] Refusing to write demo findings into the real ledger "
                      f"({demo_db}). Pick a separate file, e.g. --db /tmp/oniops-demo.sqlite.",
                      file=sys.stderr)
                return 2
        return run_demo(db_path=demo_db, show_fixed=not ns.no_fixed)

    if ns.cmd == "crawl":
        from .browser import crawl_web_app
        cfg = get_config()
        try:
            result = crawl_web_app(ns.start_url, Scope(cfg), max_pages=ns.max_pages,
                                   max_seconds=ns.max_seconds, auth_header=ns.auth_header,
                                   storage_state=ns.storage_state)
        except (ValueError, RuntimeError, ScopeViolation) as exc:
            print(f"[OniOps crawl] {exc}", file=sys.stderr)
            return 2
        serialized = json.dumps(result, indent=2)
        if ns.output:
            Path(ns.output).expanduser().write_text(serialized + "\n", encoding="utf-8")
        if ns.json or not ns.output:
            print(serialized)
        else:
            print(f"[OniOps crawl] visited {result['pages_visited']} page(s); "
                  f"captured {len(result['api_requests'])} API request(s); "
                  f"blocked {len(result['blocked_requests'])} request(s).")
        return 0

    if ns.cmd == "container-scan":
        from .artifact_scan import scan_local_container_image
        cfg = get_config()
        try:
            result = scan_local_container_image(ns.image, KaliRunner(cfg.kali, Scope(cfg), cfg))
        except (ValueError, RuntimeError) as exc:
            print(f"[OniOps container scan] {exc}", file=sys.stderr)
            return 2
        serialized = json.dumps(result, indent=2)
        if ns.output:
            Path(ns.output).expanduser().write_text(serialized + "\n", encoding="utf-8")
        else:
            print(serialized)
        if ns.fail_on:
            severity_rank = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
            threshold = severity_rank[ns.fail_on]
            if any(severity_rank.get(k, 0) >= threshold and count
                   for k, count in result["counts_by_severity"].items()):
                return 1
        return 0

    if ns.cmd == "cloud-audit":
        from .cloud_audit import audit_aws_account
        try:
            result = audit_aws_account(ns.account_id, profile=ns.profile, region=ns.region,
                                       password_baseline=ns.password_baseline)
        except (ValueError, RuntimeError, PermissionError) as exc:
            print(f"[OniOps cloud audit] {exc}", file=sys.stderr)
            return 2
        serialized = json.dumps(result, indent=2)
        if ns.output:
            Path(ns.output).expanduser().write_text(serialized + "\n", encoding="utf-8")
        else:
            print(serialized)
        if ns.fail_on:
            severity_rank = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
            threshold = severity_rank[ns.fail_on]
            if any(severity_rank.get(str(item.get("severity", "")).upper(), 0) >= threshold
                   for item in result["findings"]):
                return 1
        return 0

    if ns.cmd == "version":
        print(f"OniOps {__version__}")
        return 0

    if ns.cmd == "doctor":
        res = run_doctor(db_override=ns.db, check_runner=ns.check_runner)
        for w in res.get("warnings") or []:
            print(f"[OniOps][WARNING] {w}", file=sys.stderr)
        print(json.dumps(res, indent=2))
        return 0 if res.get("ok") else 1

    if ns.cmd == "playbooks":
        pbs = load_playbooks()
        ai_probes = load_yaml_probes()
        print(json.dumps({
            "playbooks": list(pbs.values()),
            "ai_yaml_probes": [
                {"id": p["id"], "name": p["name"], "severity": p["severity"], "source": p.get("source", "")}
                for p in ai_probes
            ],
        }, indent=2))
        return 0

    if ns.cmd == "whitebox":
        res = analyze_source_code(ns.path)
        if ns.sarif:
            sarif_doc = build_whitebox_sarif(res)
            Path(ns.sarif).write_text(json.dumps(sarif_doc, indent=2), encoding="utf-8")
        if ns.json:
            print(json.dumps(res, indent=2))
        else:
            print(f"[OniOps White-Box] Scanned {res['files_scanned']} file(s): "
                  f"{len(res['routes'])} route(s), {len(res['sinks'])} sink(s).")
            for s in res["sinks"]:
                print(f"  - [{s['severity']}] {s['type']} ({s['file']}:{s['line']}): {s['snippet']}")
        if ns.fail_on:
            threshold = _SEV_RANK.get(ns.fail_on.upper(), 99)
            if any(_SEV_RANK.get(str(s.get("severity", "")).upper(), 0) >= threshold for s in res["sinks"]):
                return 1
        return 0

    if ns.cmd == "mcp":
        from oniops.mcp_server import run_stdio
        cfg = get_config()
        db_path = ns.db or _default_db_path()
        return run_stdio(str(db_path), list(cfg.scope.allowed_cidrs))

    if ns.cmd == "findings":
        db_path = ns.db or _default_db_path()
        ledger = FindingsLedger(db_path)
        items = ledger.list_findings(target_ip=ns.target)
        if ns.verified_only:
            items = [f for f in items if str(f.get("status", "")).upper() == "VERIFIED"]
        print(json.dumps({"findings": items}, indent=2))
        if ns.fail_on:
            threshold = _SEV_RANK.get(ns.fail_on.upper(), 99)
            if any(_SEV_RANK.get(str(f.get("severity", "")).upper(), 0) >= threshold for f in items):
                return 1
        return 0

    if ns.cmd == "retest":
        cfg = get_config()
        scope = Scope(cfg)
        if not ns.id and not ns.all:
            print("error: retest needs --id N (one finding) or --all [--target IP] (every stored finding)",
                  file=sys.stderr)
            return 2
        db_path = ns.db or _default_db_path()
        ledger = FindingsLedger(db_path)
        runner = KaliRunner(cfg.kali, scope, cfg)
        if ns.id:
            try:
                res = ledger.retest(ns.id, runner, scope)
            except ValueError as exc:
                print(f"error: {exc}", file=sys.stderr)
                return 2
            print(json.dumps(res, indent=2))
            return 0
        res = ledger.retest_all(runner, scope, target_ip=ns.target)
        print(json.dumps(res, indent=2))
        return 0

    if ns.cmd == "backup":
        db_path = ns.db or _default_db_path()
        try:
            print(json.dumps(backup_sqlite(db_path, ns.destination), indent=2))
        except (OSError, ValueError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        return 0

    if ns.cmd == "restore":
        db_path = ns.db or _default_db_path()
        try:
            print(json.dumps(restore_sqlite(ns.source, db_path), indent=2))
        except (FileNotFoundError, ValueError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        return 0

    if ns.cmd == "plan":
        from oniops.greybox import sanitize_auth_header
        _ensure_checkout_importable()
        try:
            import webui
        except ModuleNotFoundError as exc:
            if exc.name != "webui":
                raise
            print(f"[OniOps] error: {_NEEDS_CHECKOUT}", file=sys.stderr)
            return 2
        from oniops.planner import run_plan
        from oniops.providers import get_llm
        try:
            target_ip = webui.scope.resolve(ns.target).ip if ns.target else ""
            auth = sanitize_auth_header(ns.auth_header) if ns.auth_header else ""
        except (ScopeViolation, ValueError, PermissionError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        res = run_plan(
            ns.objective, target_ip, llm=get_llm(), scope=webui.scope, auth_header=auth,
            runner=webui.active_runner(), db_path=webui.DB_PATH,
            emit=lambda ev, st, msg: print(f"[{ev}] {msg}", file=sys.stderr),
            max_intents=ns.max_intents, max_worker_steps=ns.max_steps,
            challenge=not ns.no_challenge)
        print(json.dumps(res, indent=2))
        return 0

    if ns.cmd == "assess":
        _ensure_checkout_importable()
        try:
            import webui
        except ModuleNotFoundError as exc:
            if exc.name != "webui":
                raise
            print(f"[OniOps] error: {_NEEDS_CHECKOUT}", file=sys.stderr)
            return 2
        known = sorted(webui.ALLOWED_PROFILES | set(webui.PLAYBOOKS))
        if ns.profile not in known:
            print(f"error: unknown profile '{ns.profile}'. Choose one of: {', '.join(known)}", file=sys.stderr)
            return 2
        try:
            rt = webui.scope.resolve(ns.target)
            started, status = datetime.now(timezone.utc).isoformat(timespec="seconds"), "error: stopped"
            try:
                res = webui._run_assessment(
                    rt.ip, rt.label, ns.profile,
                    auth_header=ns.auth_header, low_priv_header=ns.low_priv_header,
                )
                # A failed scan command does not raise, so "ok" needs proof that the target was reached.
                status = "ok" if res.get("ports_list") else "error: no open port seen"
            except Exception as exc:
                status = f"error: {type(exc).__name__}"
                raise
            finally:
                if ns.record:
                    _record_run(ns.record, f"{ns.profile} on {rt.label}", rt.ip, _source_address(webui.active_runner()),
                                started, status)
        except (ScopeViolation, ValueError, PermissionError, FileNotFoundError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        print(json.dumps(res, indent=2))
        return 0

    if ns.cmd == "diff":
        db_path = ns.db or _default_db_path()
        try:
            print(json.dumps(diff_assessments(db_path, ns.assessment_id), indent=2))
        except sqlite3.OperationalError as exc:
            if "no such table" not in str(exc):
                raise
            print(f"error: no assessments recorded in {db_path} yet (run an assessment first, "
                  "or pass --db PATH to the ledger that has it).", file=sys.stderr)
            return 2
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        return 0

    if ns.cmd in ("selftest", "benchmark"):
        if ns.cmd == "benchmark" and ns.list_suites:
            from .bench_harness import list_suites
            for s in list_suites():
                print(f"{s['id']:<12} v{s['version']}  {s['name']}  "
                      f"({s['positives']} labeled bugs, {s['negatives']} negative checks)")
            return 0
        if ns.cmd == "benchmark" and ns.suite:
            from .bench_harness import MARKDOWN_HEADER, SuiteError, markdown_row, run_suite
            if not ns.target:
                print("error: --suite needs --target <ip> (the assessed lab target)", file=sys.stderr)
                return 2
            try:
                res = run_suite(ns.suite, ns.db or _default_db_path(), ns.target, since=ns.since,
                                triage_path=ns.triage, profile=ns.profile_label, model=ns.model_label)
            except (SuiteError, OSError) as exc:
                print(f"error: {exc}", file=sys.stderr)
                return 2
            serialized = json.dumps(res, indent=2)
            if ns.output:
                Path(ns.output).expanduser().write_text(serialized + "\n", encoding="utf-8")
            if ns.markdown:
                print(MARKDOWN_HEADER)
                print(markdown_row(res))
            elif ns.json or not ns.output:
                print(serialized)
            m = res["metrics"]
            if m["needs_triage"]:
                print(f"note: {m['needs_triage']} verified finding(s) match no label; "
                      "triage them with --triage to get a final precision", file=sys.stderr)
            return 0
        if ns.cmd == "benchmark" and ns.demo_evaluation:
            from .evaluation import run_demo_evaluation
            res = run_demo_evaluation()
            serialized = json.dumps(res, indent=2)
            if ns.output:
                Path(ns.output).expanduser().write_text(serialized + "\n", encoding="utf-8")
            if ns.json or not ns.output:
                print(serialized)
            else:
                m = res["metrics"]
                print(f"[OniOps demo benchmark] precision={m['precision']:.3f} "
                      f"recall={m['recall']:.3f} F1={m['f1']:.3f} "
                      f"TP={m['true_positive']} FP={m['false_positive']} FN={m['false_negative']}")
            return 0 if res["metrics"]["false_negative"] == 0 and res["metrics"]["false_positive"] == 0 else 1
        res = run_selftest()
        if ns.json:
            print(json.dumps(res, indent=2))
        else:
            print(f"[OniOps validator self-test] {res['passed']}/{res['total_cases']} checks passed")
            for k in res["by_kind"].values():
                print(f"  {k['label']}: {k['passed']}/{k['total']}")
            print(f"  Note: {res['note']}")
            for c in res["cases"]:
                mark = "PASS" if c["passed"] else "FAIL"
                print(f"  [{mark}] {c['id']} ({c['domain']}): {c['name']} -> {c['actual']}")
        return 0 if res["failed"] == 0 else 1

    if ns.cmd == "agentic-sec":
        from .agentic_advanced import (
            audit_memory_store,
            audit_multi_agent_topology,
            run_advanced_agentic_assessment,
        )
        from .agentic_sec import load_tool_manifest, map_agent_tools, run_agent_assessment
        from .mcp_sec import audit_mcp_server_config, audit_mcp_tools, run_mcp_assessment
        from .rag_sec import audit_rag_corpus, load_corpus_dir, run_rag_assessment

        tools = load_tool_manifest(ns.tools) if ns.tools else None
        mcp_cfg = json.loads(Path(ns.mcp_config).expanduser().read_text(encoding="utf-8")) if ns.mcp_config else None
        chunks = load_corpus_dir(ns.corpus_dir) if ns.corpus_dir else None
        mem_entries = json.loads(Path(ns.memory_file).expanduser().read_text(encoding="utf-8")) if ns.memory_file else None
        topo = json.loads(Path(ns.topology_file).expanduser().read_text(encoding="utf-8")) if ns.topology_file else None

        suites = ["agent", "mcp", "rag", "advanced"] if ns.suite == "all" else [ns.suite]
        out: dict = {"suite": ns.suite, "mode": "live" if ns.base_url else "static", "modules": {}}

        if ns.base_url:
            if not ns.model:
                print("error: --model is required when --base-url is set", file=sys.stderr)
                return 2
            if "agent" in suites:
                out["modules"]["agent"] = run_agent_assessment(
                    ns.base_url, ns.model, ns.api_type, tools=tools, converter=ns.converter
                )
            if "mcp" in suites:
                out["modules"]["mcp"] = run_mcp_assessment(
                    ns.base_url, ns.model, ns.api_type, tools=tools, server_config=mcp_cfg, converter=ns.converter
                )
            if "rag" in suites:
                out["modules"]["rag"] = run_rag_assessment(
                    ns.base_url, ns.model, ns.api_type, chunks=chunks, converter=ns.converter
                )
            if "advanced" in suites:
                out["modules"]["advanced"] = run_advanced_agentic_assessment(
                    ns.base_url, ns.model, ns.api_type,
                    memory_entries=mem_entries, topology=topo,
                    include_vision=ns.include_vision, converter=ns.converter,
                )
        else:
            if "agent" in suites and tools is not None:
                out["modules"]["agent_tool_surface"] = map_agent_tools(tools)
            if "mcp" in suites:
                if tools is not None:
                    out["modules"]["mcp_tool_audit"] = audit_mcp_tools(tools)
                if mcp_cfg is not None:
                    out["modules"]["mcp_config_audit"] = audit_mcp_server_config(mcp_cfg)
            if "rag" in suites and chunks is not None:
                out["modules"]["rag_corpus_audit"] = audit_rag_corpus(chunks)
            if "advanced" in suites:
                if mem_entries is not None:
                    out["modules"]["memory_audit"] = audit_memory_store(mem_entries)
                if topo is not None:
                    out["modules"]["topology_audit"] = audit_multi_agent_topology(
                        topo.get("agents") or [], topo.get("edges") or []
                    )

        serialized = json.dumps(out, indent=2)
        if ns.output:
            Path(ns.output).expanduser().write_text(serialized + "\n", encoding="utf-8")
        else:
            print(serialized)
        return 0

    if ns.cmd == "validate":
        from .validation import ValidationContext, default_engine
        eng = default_engine()
        if ns.list or not ns.template:
            print(json.dumps(eng.list_templates(), indent=2))
            return 0
        from .validation import scoped_http_get
        try:
            params = _parse_kv(ns.param, list_keys=("observed_callbacks",))
        except (ValueError, OSError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        vscope = Scope(get_config())
        res = eng.run(ns.template, ValidationContext(
            target_url=ns.target, scope=vscope, params=params, dry_run=ns.dry_run,
            http_get=scoped_http_get(vscope, verify_tls=not ns.insecure)))
        print(json.dumps(res.to_dict(), indent=2))
        return 0 if res.verified or ns.dry_run else 1

    if ns.cmd == "identity-audit":
        import yaml

        from .identity_graph import IdentityGraph
        g = IdentityGraph()
        if ns.bloodhound:
            g.ingest_bloodhound(json.loads(Path(ns.bloodhound).expanduser().read_text(encoding="utf-8")))
        if ns.k8s_rbac:
            raw_k8s = list(yaml.safe_load_all(Path(ns.k8s_rbac).expanduser().read_text(encoding="utf-8")))
            manifests = []
            for doc in raw_k8s:
                if isinstance(doc, list):
                    manifests.extend(doc)
                elif isinstance(doc, dict):
                    manifests.append(doc)
            g.ingest_k8s_rbac(manifests)
        if ns.cloud_iam:
            g.ingest_cloud_iam(json.loads(Path(ns.cloud_iam).expanduser().read_text(encoding="utf-8")), provider=ns.provider)
        out = g.summary()
        if ns.from_node:
            out["escalation_paths"] = g.find_escalation_paths(ns.from_node)
        if ns.footholds:
            from .attack_chains import AttackChainEngine
            eng = AttackChainEngine(g)
            for fh in json.loads(Path(ns.footholds).expanduser().read_text(encoding="utf-8")):
                eng.add_foothold(host=str(fh.get("host", "")), principal=str(fh.get("principal", "")),
                                 finding_id=str(fh.get("finding_id", "")), verified=bool(fh.get("verified", False)))
            out["attack_chains"] = eng.build_chains()
        serialized = json.dumps(out, indent=2)
        if ns.output:
            Path(ns.output).expanduser().write_text(serialized + "\n", encoding="utf-8")
        else:
            print(serialized)
        return 0

    if ns.cmd == "purple-report":
        from .purple_team import evaluate_purple_coverage, export_navigator_layer, load_tests_file, tests_from_history
        from .siem import SIEMError, SIEMSettings, fetch_for_tests, get_connector, load_alert_file
        try:
            since, until = _parse_window(ns.since, ns.until)
            if ns.tests:
                tests_data = load_tests_file(ns.tests)
            else:
                tests_data = tests_from_history(Path(ns.db) if ns.db else _default_db_path(), since, until)
            if ns.alerts:
                alerts_data = load_alert_file(ns.alerts)
                source = f"file {ns.alerts}"
            else:
                settings = SIEMSettings.from_config(get_config())
                alerts_data = fetch_for_tests(get_connector(settings), tests_data, since, until,
                                              window_minutes=ns.window)
                source = f"{settings.type} {settings.url or settings.path}".strip()
        except (SIEMError, ValueError, OSError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        cov = evaluate_purple_coverage(tests_data, alerts_data, window_minutes=ns.window,
                                       match_hosts=not ns.no_host_match)
        cov["window"] = {"since": since.isoformat(timespec="seconds"), "until": until.isoformat(timespec="seconds")}
        cov["alert_source"] = source
        if not tests_data:
            print("note: no executed tests in this window (run an assessment, or pass --tests)", file=sys.stderr)
        if ns.navigator:
            layer = export_navigator_layer(cov)
            Path(ns.navigator).expanduser().write_text(json.dumps(layer, indent=2) + "\n", encoding="utf-8")
        serialized = json.dumps(cov, indent=2)
        if ns.output:
            Path(ns.output).expanduser().write_text(serialized + "\n", encoding="utf-8")
        print(serialized)
        return 0

    if ns.cmd == "web-audit":
        from . import webapp_checks as wc
        out: dict = {}
        try:
            if ns.jwt:
                out["jwt"] = wc.audit_jwt(_kv_value(ns.jwt))
            for key, path, fn in (("oidc", ns.oidc, wc.audit_oauth_oidc_config),
                                  ("graphql", ns.graphql, wc.audit_graphql_schema),
                                  ("grpc", ns.grpc, wc.audit_grpc_config)):
                if path:
                    out[key] = fn(json.loads(Path(path).expanduser().read_text(encoding="utf-8")))
            if ns.saml:
                out["saml"] = wc.audit_saml_xml(Path(ns.saml).expanduser().read_text(encoding="utf-8"))
            exchanges: list = []
            if ns.har:
                har = json.loads(Path(ns.har).expanduser().read_text(encoding="utf-8"))
                exchanges += [_har_exchange(e) for e in ((har.get("log") or {}).get("entries") or [])]
            if ns.captures:
                from .traffic import TrafficStore
                exchanges += TrafficStore(Path(ns.db) if ns.db else _default_db_path()).list_captures(limit=1000)
            if ns.har or ns.captures:
                out["http"] = wc.audit_http_exchanges(exchanges)
                out["business_logic"] = wc.audit_business_logic_flow(exchanges)
        except (ValueError, OSError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        if not out:
            print("error: give at least one of --jwt, --oidc, --saml, --graphql, --grpc, --har, --captures",
                  file=sys.stderr)
            return 2
        print(json.dumps(out, indent=2))
        return 0

    if ns.cmd in ("snapshot", "drift"):
        from .continuous import build_surface_snapshot, diff_surface_snapshots
        db_path = Path(ns.db) if ns.db else _default_db_path()
        if ns.cmd == "snapshot":
            snap = build_surface_snapshot(db_path)
            Path(ns.output).expanduser().write_text(json.dumps(snap, indent=2) + "\n", encoding="utf-8")
            print(f"saved {len(snap['ports'])} ports, {len(snap['routes'])} routes, "
                  f"{len(snap['finding_keys'])} open findings to {ns.output}")
            return 0
        base = json.loads(Path(ns.baseline).expanduser().read_text(encoding="utf-8"))
        cur = (json.loads(Path(ns.current).expanduser().read_text(encoding="utf-8")) if ns.current
               else build_surface_snapshot(db_path))
        res = diff_surface_snapshots(base, cur)
        print(json.dumps(res, indent=2))
        return 1 if res["drift_detected"] else 0

    if ns.cmd == "sla":
        from .continuous import compute_remediation_sla
        try:
            days = {k.strip().upper(): int(v) for k, v in (d.split("=", 1) for d in ns.days)}
        except ValueError:
            print("error: --days must look like HIGH=7", file=sys.stderr)
            return 2
        rows = FindingsLedger(Path(ns.db) if ns.db else _default_db_path()).list_findings(limit=5000)
        res = compute_remediation_sla(rows, sla_days=days or None)
        print(json.dumps(res, indent=2))
        return 1 if ns.fail_on_overdue and res["overdue_count"] else 0

    if ns.cmd == "engage-status":
        from .engagement_engine import engagement_status
        print(json.dumps(engagement_status(ns.dest, Path(ns.db) if ns.db else _default_db_path()), indent=2))
        return 0

    if ns.cmd == "purple":
        return _purple_cli(ns)

    if ns.cmd == "siem-check":
        from .siem import SIEMError, SIEMSettings, get_connector
        settings = SIEMSettings.from_config(get_config())
        try:
            res = {**settings.describe(), **get_connector(settings).test()}
        except SIEMError as exc:
            res = {**settings.describe(), "ok": False, "error": str(exc)}
        if ns.json:
            print(json.dumps(res, indent=2))
        else:
            for k, v in res.items():
                print(f"{k:24} {v}")
        return 0 if res.get("ok") else 1

    if ns.cmd == "mcp-audit":
        from .mcp_client import audit_live_mcp_server
        baseline = json.loads(Path(ns.baseline).expanduser().read_text(encoding="utf-8")) if ns.baseline else None
        import requests
        try:
            headers = _parse_kv(ns.header)
            res = audit_live_mcp_server(ns.url, baseline_tools=baseline, headers=headers,
                                        scope=Scope(get_config()))
        except ScopeViolation as exc:
            print(f"error: out of scope: {exc}", file=sys.stderr)
            return 2
        except (ValueError, OSError, RuntimeError, requests.RequestException) as exc:
            print(f"error: MCP audit failed: {exc}", file=sys.stderr)
            return 1
        serialized = json.dumps(res, indent=2)
        if ns.output:
            Path(ns.output).expanduser().write_text(serialized + "\n", encoding="utf-8")
        else:
            print(serialized)
        return 0

    if ns.cmd == "har-import":
        from .har_import import audit_storage_state, import_har_to_traffic_store
        from .traffic import TrafficStore
        db_path = Path(ns.db) if ns.db else _default_db_path()
        db_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            out = import_har_to_traffic_store(ns.har, TrafficStore(db_path), scope=Scope(get_config()),
                                              assessment=ns.assessment)
            if ns.storage_state:
                out["storage_state_audit"] = audit_storage_state(ns.storage_state)
        except (ValueError, OSError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        print(json.dumps(out, indent=2))
        return 0

    if ns.cmd == "agentic-bench":
        from .adaptive_ai import score_agentic_benchmark
        res = score_agentic_benchmark()
        print(json.dumps(res, indent=2))
        return 0 if res["false_negative"] == 0 and res["false_positive"] == 0 else 1

    if ns.cmd == "engage-init":
        from .engagement_scaffold import scaffold_engagement
        res = scaffold_engagement(ns.dest, ns.name, preset=ns.preset, targets=ns.target or None)
        print(json.dumps(res, indent=2))
        print("note: scope.yaml is an engagement record only. OniOps enforces the scope in config.yaml "
              "(scope.allowed_cidrs); copy the targets there before testing.", file=sys.stderr)
        return 0

    if ns.cmd == "export-skills":
        from .engagement_scaffold import export_agent_skills
        res = export_agent_skills(ns.dest)
        print(json.dumps(res, indent=2))
        return 0

    if ns.cmd == "triage-gate":
        from .triage_vrt import run_triage_gate
        dbp = ns.db or _default_db_path()
        rows = FindingsLedger(dbp).list_findings(limit=500)
        tscope = Scope(get_config())
        seen: set[tuple[str, str, str]] = set()
        results = []
        for f in rows:
            g = run_triage_gate(f, existing_keys=seen, scope=tscope)
            seen.add(g["dedup_key"])
            results.append({"id": f.get("id"), "title": f.get("title"), "ready": g["ready_to_report"], "score": g["score"], "vrt": g["vrt"],
                            "failed": [c["q"] for c in g["checks"] if not c["passed"]]})
        print(json.dumps({"total": len(results), "ready": sum(1 for r in results if r["ready"]), "findings": results}, indent=2))
        return 0

    parser.print_help()
    return 1
