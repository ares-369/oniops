"""Interactive operator steering and live approval gate."""

from __future__ import annotations

import threading
from dataclasses import dataclass, field
from typing import Any


@dataclass
class PendingApproval:
    action_id: str
    description: str
    risk: str
    target: str = ""
    decision: str = "pending"  # pending | approved | denied
    operator: str = ""
    note: str = ""


@dataclass
class SteeringState:
    paused: bool = False
    priority_overrides: dict[str, float] = field(default_factory=dict)
    operator_notes: list[str] = field(default_factory=list)
    approvals: dict[str, PendingApproval] = field(default_factory=dict)


class SteeringController:
    """Thread-safe operator steering queue for pausing, reprioritizing, and approving actions."""

    def __init__(self, ledger=None) -> None:
        self._lock = threading.Lock()
        self._state = SteeringState()
        self._ledger = ledger

    def pause(self) -> None:
        with self._lock:
            self._state.paused = True

    def resume(self) -> None:
        with self._lock:
            self._state.paused = False

    def is_paused(self) -> bool:
        with self._lock:
            return self._state.paused

    def set_intent_priority(self, intent_id: str, priority: float) -> None:
        with self._lock:
            self._state.priority_overrides[str(intent_id)] = float(priority)

    def get_priority(self, intent_id: str, default: float = 0.0) -> float:
        with self._lock:
            return self._state.priority_overrides.get(str(intent_id), default)

    def clear_priorities(self) -> None:
        with self._lock:
            self._state.priority_overrides.clear()

    def add_note(self, note: str) -> None:
        text = str(note or "").strip()
        if text:
            with self._lock:
                self._state.operator_notes.append(text)

    def drain_notes(self) -> list[str]:
        with self._lock:
            notes = list(self._state.operator_notes)
            self._state.operator_notes.clear()
            return notes

    def request_approval(self, action_id: str, description: str, *, risk: str = "high", target: str = "") -> PendingApproval:
        item = PendingApproval(action_id=action_id, description=description, risk=risk, target=target)
        with self._lock:
            self._state.approvals[action_id] = item
        return item

    def decide_approval(self, action_id: str, decision: str, *, operator: str = "operator", note: str = "") -> PendingApproval:
        norm = decision.lower().strip()
        if norm not in ("approved", "denied"):
            raise ValueError(f"decision must be 'approved' or 'denied', got {decision!r}")
        with self._lock:
            item = self._state.approvals.get(action_id)
            if item is None:
                raise KeyError(f"Unknown approval action_id: {action_id}")
            item.decision = norm
            item.operator = operator
            item.note = note
        if self._ledger is not None and hasattr(self._ledger, "record"):
            self._ledger.record(
                action=item.description,
                target=item.target,
                decision=norm,
                actor=operator,
                reason=note or f"operator {norm}",
            )
        return item

    def is_approved(self, action_id: str) -> bool:
        with self._lock:
            item = self._state.approvals.get(action_id)
            return bool(item and item.decision == "approved")

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "paused": self._state.paused,
                "priority_overrides": dict(self._state.priority_overrides),
                "pending_notes": len(self._state.operator_notes),
                "approvals": {
                    k: {"description": v.description, "risk": v.risk, "decision": v.decision, "operator": v.operator}
                    for k, v in self._state.approvals.items()
                },
            }
