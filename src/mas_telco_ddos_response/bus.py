"""Permissioned, stage-aware, replay-safe incident message bus."""

from __future__ import annotations

from dataclasses import asdict
from typing import Any

from mas_telco_ddos_response.models import IncidentMessage, Stage

ORDER: tuple[Stage, ...] = (
    "intake",
    "analyze",
    "corroborate",
    "plan",
    "challenge",
    "revise",
    "gate",
    "approval",
    "simulate",
    "close",
)
PERMISSIONS: dict[str, set[str]] = {
    "IncidentCommander": {"scenario", "incident_decision", "approval_request"},
    "TelemetryAgent": {"telemetry_finding"},
    "DetectionAgent": {"detection_finding", "rebuttal"},
    "ThreatIntelAgent": {"threat_finding", "rebuttal"},
    "CustomerImpactAgent": {"impact_finding", "challenge"},
    "MitigationPlanner": {"mitigation_proposal", "rebuttal"},
    "PolicySafetyAgent": {"policy_finding", "challenge", "policy_decision"},
    "HumanSOCLead": {"approval_decision"},
}


class MessageBus:
    def __init__(self, trace_id: str, case_id: str) -> None:
        self.trace_id = trace_id
        self.case_id = case_id
        self.stage: Stage = "intake"
        self.tick = 0
        self.accepted: list[IncidentMessage] = []
        self.rejected: list[dict[str, Any]] = []
        self.events: list[dict[str, Any]] = []
        self._keys: set[str] = set()

    def advance(self, stage: Stage) -> None:
        if ORDER.index(stage) < ORDER.index(self.stage):
            raise ValueError("stage cannot move backward")
        self.stage = stage
        self.tick += 1
        self.events.append({"event": "stage", "stage": stage, "tick": self.tick})

    def publish(self, message: IncidentMessage) -> bool:
        reason = self._validate(message)
        if reason:
            self.rejected.append({"message": asdict(message), "reason": reason, "tick": self.tick})
            self.events.append(
                {"event": "rejected", "message_id": message.message_id, "reason": reason}
            )
            return False
        self._keys.add(message.idempotency_key)
        self.accepted.append(message)
        self.events.append(
            {"event": "accepted", "message_id": message.message_id, "stage": message.stage}
        )
        return True

    def _validate(self, message: IncidentMessage) -> str | None:
        if message.trace_id != self.trace_id or message.case_id != self.case_id:
            return "scope_mismatch"
        if message.idempotency_key in self._keys:
            return "duplicate"
        if message.deadline_tick < self.tick:
            return "expired"
        if message.stage != self.stage:
            return "invalid_stage"
        if message.message_type not in PERMISSIONS.get(message.sender, set()):
            return "unauthorized"
        if message.recipient not in {"blackboard", "IncidentCommander", "HumanSOCLead"}:
            return "unsupported_recipient"
        return None
