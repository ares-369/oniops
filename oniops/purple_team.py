"""Purple-team detection coverage: match the tests OniOps ran with the alerts a SIEM raised.

A test is detected when an alert has the same ATT&CK technique (a sub-technique
and its parent count as the same, e.g. T1110 and T1110.001), was raised inside
the test's time window (start - skew .. end + window), and, when both sides name
a host, concerns the test's target or source. Tests or alerts without times or
hosts fall back to technique-only matching, as in earlier versions.
"""

from __future__ import annotations

import json
import re
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .siem import parse_time

_TECH_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b", re.I)

# What each tool OniOps runs looks like in ATT&CK (as seen from the defender's side).
_TOOL_TECHNIQUES: list[tuple[re.Pattern[str], list[str]]] = [
    (re.compile(r"\bnmap\b.*--script[= ][^ ]*smb", re.I), ["T1046", "T1135"]),
    (re.compile(r"\b(nmap|masscan|naabu|rustscan)\b", re.I), ["T1046"]),
    (re.compile(r"\b(enum4linux(-ng)?|smbclient|smbmap|rpcclient)\b", re.I), ["T1135", "T1087.002"]),
    (re.compile(r"\b(ldapsearch|windapsearch|kerbrute)\b", re.I), ["T1087.002"]),
    (re.compile(r"\b(hydra|medusa|ncrack|patator)\b", re.I), ["T1110"]),
    (re.compile(r"\b(nuclei|nikto|wapiti|zap|whatweb|katana|httpx)\b", re.I), ["T1595.002"]),
    (re.compile(r"\b(ffuf|gobuster|feroxbuster|dirb|dirsearch|wfuzz)\b", re.I), ["T1595.003"]),
    (re.compile(r"\bsqlmap\b", re.I), ["T1190"]),
    (re.compile(r"\b(ssh-audit|sslscan|testssl(\.sh)?|sslyze)\b", re.I), ["T1046"]),
]


def techniques_for_command(cmd: str) -> list[str]:
    """ATT&CK techniques a defender would see for one command line OniOps ran."""
    out: list[str] = []
    for pat, techs in _TOOL_TECHNIQUES:
        if pat.search(cmd or ""):
            out.extend(techs)
    return list(dict.fromkeys(out))


def _techs(v: Any) -> list[str]:
    if isinstance(v, (list, tuple, set)):
        items = [str(x) for x in v]
    else:
        items = [str(v or "")]
    out: list[str] = []
    for it in items:
        out.extend(m.upper() for m in _TECH_RE.findall(it))
    return list(dict.fromkeys(out))


def _tech_match(a: str, b: str) -> bool:
    return a == b or a.split(".")[0] == b or b.split(".")[0] == a


def _hosts(*vals: Any) -> set[str]:
    out: set[str] = set()
    for v in vals:
        for x in (v if isinstance(v, (list, tuple, set)) else [v]):
            s = str(x or "").strip().lower()
            if s:
                out.add(s.split(":")[0] if s.count(":") == 1 else s)
    return out


def evaluate_purple_coverage(
    executed_tests: list[dict[str, Any]],
    observed_alerts: list[dict[str, Any]],
    *,
    window_minutes: float = 15.0,
    skew_minutes: float = 2.0,
    match_hosts: bool = True,
) -> dict[str, Any]:
    """Correlate authorized test executions with observed SIEM alerts."""
    alerts = []
    for a in observed_alerts or []:
        techs = _techs(a.get("techniques") or a.get("technique") or a.get("mitre_id") or a.get("mitre"))
        if techs:
            alerts.append((a, techs, parse_time(a.get("timestamp") or a.get("time")),
                           _hosts(a.get("host"), a.get("host_ip"), a.get("dst_ip"), a.get("src_ip"),
                                  a.get("agent"))))

    rows: list[dict[str, Any]] = []
    detected = 0
    rule_gaps: list[str] = []
    for t in executed_tests or []:
        ttechs = _techs(t.get("techniques") or t.get("technique"))
        name = str(t.get("name") or ", ".join(ttechs) or "unnamed")
        start = parse_time(t.get("start") or t.get("started"))
        end = parse_time(t.get("end") or t.get("finished")) or start
        thosts = _hosts(t.get("target"), t.get("targets"), t.get("source"))
        lo = start - timedelta(minutes=skew_minutes) if start else None
        hi = end + timedelta(minutes=window_minutes) if end else None
        matched = []
        for a, atechs, ats, ahosts in alerts:
            if not any(_tech_match(x, y) for x in ttechs for y in atechs):
                continue
            if lo and ats and not (lo <= ats <= hi):
                continue
            if match_hosts and thosts and ahosts and not (thosts & ahosts):
                continue
            matched.append((a, ats))
        is_det = bool(matched)
        detected += int(is_det)
        if not is_det:
            rule_gaps.extend(ttechs)
        first = min((ats for _, ats in matched if ats), default=None)
        rows.append({
            "test_id": t.get("id") or name,
            "name": name,
            "technique": ttechs[0] if ttechs else "",
            "techniques": ttechs,
            "target": t.get("target") or "",
            "start": start.isoformat(timespec="seconds") if start else "",
            "detected": is_det,
            "alert_count": len(matched),
            "rules_fired": sorted({str(a.get("rule_id") or a.get("rule") or "") for a, _ in matched
                                   if a.get("rule_id") or a.get("rule")}),
            "rule_names": sorted({str(a.get("rule_name") or "") for a, _ in matched if a.get("rule_name")})[:5],
            "first_alert_after_s": round((first - start).total_seconds(), 1) if first and start else None,
        })

    total = len(rows)
    delays = [r["first_alert_after_s"] for r in rows if r["first_alert_after_s"] is not None]
    return {
        "total_tests": total,
        "detected": detected,
        "missed": total - detected,
        "detection_rate_pct": round((detected / total) * 100.0, 1) if total else 0.0,
        "rule_gaps": sorted(set(rule_gaps)),
        "median_time_to_alert_s": sorted(delays)[len(delays) // 2] if delays else None,
        "alerts_considered": len(alerts),
        "results": rows,
    }


def tests_from_history(db_path: str | Path, since: datetime, until: datetime | None = None,
                       *, assumed_duration_min: float = 20.0) -> list[dict[str, Any]]:
    """Build the executed-test list from OniOps' own assessment history.

    One test per (assessment, technique). The assessments table stores when a
    run finished, so the start is taken as ``assumed_duration_min`` earlier.
    """
    until = until or datetime.now(timezone.utc)
    tests: list[dict[str, Any]] = []
    try:
        with sqlite3.connect(str(db_path)) as con:
            rows = con.execute("SELECT id, timestamp, target_ip, profile, commands_run FROM assessments "
                               "ORDER BY id").fetchall()
    except sqlite3.Error:
        return []
    for aid, ts, target, profile, cmds_json in rows:
        end = parse_time(ts)
        if not end or end < since or end > until:
            continue
        try:
            cmds = json.loads(cmds_json or "[]")
        except ValueError:
            cmds = []
        techs: list[str] = []
        for c in cmds:
            techs.extend(techniques_for_command(str(c)))
        for tech in dict.fromkeys(techs):
            tests.append({"id": f"A{aid}-{tech}", "name": f"{profile} on {target} ({tech})", "technique": tech,
                          "target": target, "start": (end - timedelta(minutes=assumed_duration_min)).isoformat(),
                          "end": end.isoformat()})
    return tests


def load_tests_file(path: str | Path) -> list[dict[str, Any]]:
    """Tests as a JSON list, or the NDJSON written by ``oniops assess --record``."""
    text = Path(path).expanduser().read_text(encoding="utf-8").strip()
    if text.startswith("["):
        return list(json.loads(text))
    out = []
    for line in text.splitlines():
        if line.strip():
            row = json.loads(line)
            if not (row.get("technique") or row.get("techniques")):
                row["techniques"] = row.get("techniques") or techniques_for_command(" ".join(row.get("commands") or []))
            out.append(row)
    return out


def export_navigator_layer(
    coverage: dict[str, Any],
    *,
    name: str = "OniOps Purple-Team Coverage",
) -> dict[str, Any]:
    """Export an ATT&CK Navigator v4.5 layer: detected techniques green, missed red."""
    by_tech: dict[str, dict[str, Any]] = {}
    for row in coverage.get("results") or []:
        for tid in row.get("techniques") or [row.get("technique")]:
            tid = str(tid or "").strip().upper()
            if not tid.startswith("T"):
                continue
            cur = by_tech.setdefault(tid, {"det": False, "names": []})
            cur["det"] = cur["det"] or bool(row.get("detected"))
            cur["names"].append(str(row.get("name", "")))
    techniques = [{
        "techniqueID": tid,
        "color": "#2e7d32" if v["det"] else "#c62828",
        "score": 100 if v["det"] else 0,
        "comment": f"{'DETECTED' if v['det'] else 'MISSED'} ({'; '.join(v['names'])[:200]})",
        "enabled": True,
    } for tid, v in sorted(by_tech.items())]
    return {
        "name": name,
        "versions": {"attack": "15", "navigator": "4.9.1", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": f"Detection rate: {coverage.get('detection_rate_pct', 0)}% "
                       f"({coverage.get('detected', 0)}/{coverage.get('total_tests', 0)})",
        "techniques": techniques,
    }
