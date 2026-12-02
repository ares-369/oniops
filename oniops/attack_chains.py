"""Multi-host attack-chain engine & lockout-safe credential guard (Milestone 0.9.0 — D4/D6).

Tracks scoped footholds and redacted credential references across hosts, enforces
account-lockout safety margins before authorized credential checks, and correlates
verified findings + identity-graph hops into deterministic attack chains.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Any

from .identity_graph import IdentityGraph


def check_lockout_safe(
    *,
    lockout_threshold: int,
    attempts_planned: int,
    prior_failures: int = 0,
    safety_margin: int = 2,
) -> tuple[bool, str]:
    """Ensure planned authorized credential checks stay safely below account lockout."""
    if lockout_threshold <= 0:
        return True, "No account lockout threshold configured."
    remaining = lockout_threshold - prior_failures - safety_margin
    if attempts_planned <= 0:
        return True, "Zero attempts planned."
    if attempts_planned > max(0, remaining):
        return (
            False,
            f"Refused: {attempts_planned} attempt(s) would violate lockout safety margin "
            f"(threshold={lockout_threshold}, prior={prior_failures}, margin={safety_margin}).",
        )
    return True, f"Safe: {attempts_planned} attempt(s) within lockout budget ({remaining} allowed)."


@dataclass
class CredentialContext:
    """Redacted credential/session reference (never stores plaintext secrets in reports)."""

    principal: str
    kind: str  # token | ssh_key | api_key | session | kerberos_ticket
    source_host: str
    secret_fingerprint: str
    scope_hosts: list[str] = field(default_factory=list)

    @classmethod
    def from_secret(cls, *, principal: str, kind: str, source_host: str, raw_secret: str, scope_hosts: list[str] | None = None) -> CredentialContext:
        fp = hashlib.sha256(raw_secret.encode("utf-8", "replace")).hexdigest()[:16]
        return cls(
            principal=principal,
            kind=kind,
            source_host=source_host,
            secret_fingerprint=fp,
            scope_hosts=list(scope_hosts or []),
        )


class AttackChainEngine:
    """Correlates verified footholds, redacted credential contexts, and identity paths."""

    def __init__(self, identity_graph: IdentityGraph | None = None) -> None:
        self.graph = identity_graph or IdentityGraph()
        self.footholds: list[dict[str, Any]] = []
        self.credentials: list[CredentialContext] = []

    def add_foothold(self, *, host: str, principal: str, finding_id: str, verified: bool = True) -> None:
        self.footholds.append({
            "host": host,
            "principal": principal,
            "finding_id": finding_id,
            "verified": bool(verified),
        })

    def add_credential(self, cred: CredentialContext) -> None:
        self.credentials.append(cred)

    def build_chains(self) -> list[dict[str, Any]]:
        """Build multi-hop attack chains starting from each foothold."""
        chains: list[dict[str, Any]] = []
        for fh in self.footholds:
            principal = fh["principal"]
            paths = self.graph.find_escalation_paths(principal)
            for p in paths:
                chains.append({
                    "foothold_host": fh["host"],
                    "foothold_principal": principal,
                    "foothold_finding_id": fh["finding_id"],
                    "verified_foothold": fh["verified"],
                    "target": p["target"],
                    "target_provider": p["target_provider"],
                    "hop_count": p["hop_count"],
                    "hops": p["hops"],
                    "status": "VERIFIED_CHAIN" if fh["verified"] else "HYPOTHETICAL_CHAIN",
                })
        return chains
