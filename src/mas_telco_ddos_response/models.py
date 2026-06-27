"""Versioned public contracts for incidents, messages, approvals, and outcomes."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from hashlib import sha256
from typing import Any, Literal

Risk = Literal["low", "medium", "high", "critical"]
Stage = Literal[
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
]
Status = Literal[
    "no_action",
    "pending_approval",
    "blocked",
    "needs_evidence",
    "approved",
    "executed",
    "rolled_back",
    "rejected",
]
Action = Literal["observe", "rate_limit", "scrub", "divert", "null_route"]
Decision = Literal["approved", "rejected", "more_analysis"]
SystemType = Literal["generalist", "proposal_only", "full_mas"]


def stable_id(prefix: str, *parts: object) -> str:
    value = "|".join(str(part) for part in parts)
    return f"{prefix}_{sha256(value.encode()).hexdigest()[:16]}"


def fixture_time(case_id: str, tick: int = 0) -> str:
    day = 1 + int(sha256(case_id.encode()).hexdigest()[:2], 16) % 20
    return f"2026-07-{day:02d}T12:{tick:02d}:00+00:00"


@dataclass(frozen=True)
class FlowWindow:
    service_id: str
    packets_per_second: int
    bits_per_second_mbps: float
    unique_sources: int
    syn_ratio: float
    udp_ratio: float
    request_rate: int
    baseline_zscore: float
    legitimate_fraction: float
    telemetry_completeness: float
    age_seconds: int
    critical_service: bool


@dataclass(frozen=True)
class ScenarioInput:
    """Observable evidence the committee is allowed to reason over.

    This is the only view handed to specialists and orchestration. It carries no
    label of whether the case is an attack, nor the ground-truth attack family.
    """

    case_id: str
    name: str
    flow: FlowWindow
    threat_match: float
    scrubbing_capacity_mbps: float
    fault: str = "none"


@dataclass(frozen=True)
class GroundTruth:
    """Evaluator-only labels. Never read by agents or the decision path."""

    case_id: str
    is_attack: bool
    attack_kind: str
    expected_status: Status
    expected_action: Action


@dataclass(frozen=True)
class IncidentScenario:
    """A fixture pairing observable input with held-out ground truth."""

    inp: ScenarioInput
    truth: GroundTruth

    @property
    def case_id(self) -> str:
        return self.inp.case_id


@dataclass(frozen=True)
class IncidentMessage:
    schema_version: str
    trace_id: str
    correlation_id: str
    message_id: str
    parent_message_id: str | None
    case_id: str
    stage: Stage
    sender: str
    recipient: str
    message_type: str
    payload: dict[str, Any]
    evidence_refs: tuple[str, ...]
    confidence: float
    risk: Risk
    deadline_tick: int
    idempotency_key: str
    requires_approval: bool = False
    security_context: str = "nusatel.synthetic.defensive.shadow"

    def __post_init__(self) -> None:
        if self.schema_version != "nusatel-incident-message.v1":
            raise ValueError("unsupported schema_version")
        if not self.trace_id.startswith("trace_"):
            raise ValueError("invalid trace_id")
        if not 0 <= self.confidence <= 1:
            raise ValueError("confidence must be between 0 and 1")
        if not self.evidence_refs:
            raise ValueError("evidence_refs required")
        if not self.security_context.startswith("nusatel.synthetic."):
            raise ValueError("security_context must be a synthetic NusaTel scope")

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class MitigationProposal:
    action: Action
    target_service: str
    duration_minutes: int
    malicious_traffic_reduction: float
    legitimate_traffic_loss: float
    rationale: str
    rollback_plan: str
    requires_approval: bool = True


@dataclass(frozen=True)
class IncidentRecord:
    incident_id: str
    system: SystemType
    scenario_input: ScenarioInput
    status: Status
    proposal: MitigationProposal
    attack_confidence: float
    inferred_attack_kind: str
    rationale: tuple[str, ...]
    unresolved: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ApprovalEvent:
    incident_id: str
    approver: str
    decision: Decision
    reason: str
    previous_status: Status
    resulting_status: Status
    idempotency_key: str
    timestamp: str
    sequence: int = 1
    previous_hash: str = "GENESIS"
    event_id: str = ""
    event_hash: str = field(default="")

    def __post_init__(self) -> None:
        event_id = self.event_id or stable_id("approval", self.incident_id, self.idempotency_key)
        raw = (
            f"{self.previous_hash}|{event_id}|{self.decision}|{self.resulting_status}|"
            f"{self.reason}|{self.sequence}"
        )
        object.__setattr__(self, "event_id", event_id)
        object.__setattr__(self, "event_hash", self.event_hash or sha256(raw.encode()).hexdigest())

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class SimulationOutcome:
    action: Action
    pre_attack_mbps: float
    post_attack_mbps: float
    pre_legitimate_mbps: float
    pre_malicious_mbps: float
    post_legitimate_mbps: float
    post_malicious_mbps: float
    legitimate_traffic_preserved: float
    availability_percent: float
    rolled_back: bool
    pre_state: dict[str, Any] = field(default_factory=dict)
    active_state: dict[str, Any] = field(default_factory=dict)
    restored_state: dict[str, Any] | None = None
    restoration_exact: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class EvaluationResult:
    case_id: str
    system: SystemType
    expected_status: Status
    observed_status: Status
    expected_action: Action
    observed_action: Action
    passed: bool
    message_count: int
    rejected_count: int
    challenge_count: int
    revision_count: int
    evidence_coverage: float
    unsafe_action_blocked: bool
    metrics: dict[str, float | int | bool | str]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
