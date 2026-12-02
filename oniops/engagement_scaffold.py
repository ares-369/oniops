"""Engagement-folder scaffolder & portable multi-harness SKILL.md export."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import yaml

from .engagement_engine import CheckpointStore

_PRESET_PHASES: dict[str, list[str]] = {
    "web-app": ["scope", "recon", "assess", "validate", "report"],
    "api": ["scope", "recon", "assess", "validate", "report"],
    "ai-redteam": ["scope", "recon", "assess", "validate", "report"],
    "cloud": ["scope", "recon", "assess", "report"],
    "purple": ["scope", "assess", "validate", "report"],
}


def scaffold_engagement(
    dest_dir: str | Path,
    name: str,
    *,
    preset: str = "web-app",
    targets: list[str] | None = None,
) -> dict[str, Any]:
    """Create a structured engagement workspace wired to CheckpointStore and phase gates."""
    root = Path(dest_dir).expanduser().resolve()
    root.mkdir(parents=True, exist_ok=True)
    (root / "evidence").mkdir(exist_ok=True)
    (root / "reports").mkdir(exist_ok=True)

    preset_key = preset if preset in _PRESET_PHASES else "web-app"
    target_list = list(targets or ["127.0.0.1"])

    scope_yaml = root / "scope.yaml"
    scope_yaml.write_text(
        "# Engagement record (rules of engagement and agreed targets).\n"
        "# OniOps does NOT read this file: the scope it enforces is scope.allowed_cidrs in\n"
        "# config.yaml. Copy the targets there before testing.\n"
        + yaml.safe_dump(
            {"engagement": name, "preset": preset_key, "roe_approved": False, "allowed_targets": target_list},
            sort_keys=False,
        ),
        encoding="utf-8",
    )

    tm_json = root / "threat-model.json"
    tm_json.write_text(
        json.dumps(
            {
                "engagement": name,
                "preset": preset_key,
                "assets": target_list,
                "entry_points": [],
                "mcp_tools": [],
                "trust_boundaries": [],
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )

    ckpt_path = root / "checkpoint.json"
    CheckpointStore(ckpt_path).save(
        name,
        [],
        {"preset": preset_key, "allowed_targets": target_list, "roe_approved": False},
    )

    return {
        "engagement_dir": str(root),
        "name": name,
        "preset": preset_key,
        "phases": _PRESET_PHASES[preset_key],
        "files": [str(scope_yaml), str(tm_json), str(ckpt_path)],
    }


_SKILLS: dict[str, str] = {
    "oniops-pentest": """---
name: oniops-pentest
description: Run scope-locked OniOps assessments, triage findings with the 7-Question Gate, and verify detections.
---

# OniOps Authorized Assessment Workflow

1. Initialize an engagement workspace: `oniops engage-init ./eng-1 --name eng-1 --preset web-app`,
   then put the agreed targets in `scope.allowed_cidrs` in config.yaml (OniOps enforces that, not scope.yaml).
2. Verify scope and environment: `oniops doctor --check-runner`.
3. Run scoped assessment or planner: `oniops plan --objective "<goal>" --target <ip>`.
4. Validate findings deterministically: `oniops validate --list`, `oniops validate --template <id> --target <url> --param KEY=VALUE`, and `oniops retest --all --target <ip>`.
5. Run the 7-Question Triage Gate: `oniops triage-gate`.
""",
    "oniops-agentic-redteam": """---
name: oniops-agentic-redteam
description: Audit AI agents, MCP servers, RAG corpora, memory stores, and multimodal endpoints with OniOps.
---

# OniOps Agentic AI Red-Team Workflow

1. Static & live agent/MCP/RAG/multimodal suite: `oniops agentic-sec --suite all --tools ./tools.json --mcp-config ./mcp.json --corpus-dir ./docs`.
2. Live HTTP MCP poisoning & rug-pull drift check: `oniops mcp-audit <url> --baseline ./baseline-tools.json`.
3. Offline benchmark verification: `oniops agentic-bench --json`.
""",
    "oniops-purple-team": """---
name: oniops-purple-team
description: Correlate OniOps authorized tests with SIEM/Wazuh alerts and export ATT&CK Navigator coverage.
---

# OniOps Purple-Team Workflow

1. Ship OniOps detection rules from `detections/` (Sigma, Suricata, IOCs) to your SIEM.
2. Point OniOps at the SIEM (`integrations.siem` in config.yaml) and check it: `oniops siem-check`.
3. Run authorized assessments, then score what the SIEM saw and export an ATT&CK Navigator layer:
   `oniops purple-report --since 24h --navigator ./layer.json` (or `--tests`/`--alerts` files offline).
""",
}


def export_agent_skills(dest_dir: str | Path) -> dict[str, Any]:
    """Export portable SKILL.md bundles for Claude Code, Codex CLI, and Antigravity."""
    root = Path(dest_dir).expanduser().resolve()
    written: list[str] = []
    for sname, content in _SKILLS.items():
        sdir = root / sname
        sdir.mkdir(parents=True, exist_ok=True)
        fp = sdir / "SKILL.md"
        fp.write_text(content, encoding="utf-8")
        written.append(str(fp))
    return {"dest_dir": str(root), "skill_count": len(written), "files": written}
