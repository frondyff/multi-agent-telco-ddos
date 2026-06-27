"""Deterministic specialist decisions for the defensive response committee."""

from __future__ import annotations

from typing import Any

from mas_telco_ddos_response.bus import MessageBus
from mas_telco_ddos_response.models import (
    Action,
    FlowWindow,
    IncidentMessage,
    MitigationProposal,
    Risk,
    ScenarioInput,
    Stage,
    stable_id,
)
from mas_telco_ddos_response.utility import (
    DEFAULT_WEIGHTS,
    LOSS,
    REDUCTION,
    Weights,
    select_action,
)


def message(
    bus: MessageBus,
    *,
    sender: str,
    message_type: str,
    stage: Stage,
    payload: dict[str, Any],
    refs: tuple[str, ...],
    confidence: float,
    risk: Risk = "medium",
    approval: bool = False,
    parent: str | None = None,
    discriminator: str = "1",
) -> IncidentMessage:
    message_id = stable_id("msg", bus.trace_id, stage, sender, message_type, discriminator)
    return IncidentMessage(
        "nusatel-incident-message.v1",
        bus.trace_id,
        bus.trace_id,
        message_id,
        parent,
        bus.case_id,
        stage,
        sender,
        "IncidentCommander",
        message_type,
        payload,
        refs,
        confidence,
        risk,
        bus.tick + 2,
        f"{bus.trace_id}:{stage}:{sender}:{message_type}:{discriminator}",
        approval,
    )


def telemetry_finding(inp: ScenarioInput) -> dict[str, Any]:
    flow = inp.flow
    reliable = flow.telemetry_completeness >= 0.7 and flow.age_seconds <= 300
    return {
        "reliable": reliable,
        "completeness": flow.telemetry_completeness,
        "age_seconds": flow.age_seconds,
        "baseline_zscore": flow.baseline_zscore,
    }


def attack_score(flow: FlowWindow, threat_match: float) -> float:
    """Blend anomaly, corroborating threat intel, and protocol skew into [0, 1]."""

    protocol_signal = max(flow.syn_ratio, flow.udp_ratio)
    return round(
        min(1.0, flow.baseline_zscore / 10 * 0.4 + threat_match * 0.4 + protocol_signal * 0.2), 3
    )


def estimated_legitimate_share(flow: FlowWindow) -> float:
    """Estimate the legitimate share of traffic from low-level observables.

    Deliberately does **not** read ``flow.legitimate_fraction`` (that is closer to
    a label). Instead it blends three behavioral signals a real detector can see:
    source diversity (legitimate crowds come from many distinct clients), request
    fidelity (real L7 requests track packet volume; spoofed floods do not), and
    protocol cleanliness (volumetric/SYN floods skew one protocol hard).
    """

    sources_per_kpps = flow.unique_sources / max(flow.packets_per_second / 1000, 1.0)
    source_diversity = min(1.0, sources_per_kpps / 300)
    request_ratio = flow.request_rate / max(flow.packets_per_second, 1)
    request_fidelity = min(1.0, request_ratio / 0.6)
    protocol_cleanliness = 1.0 - max(flow.syn_ratio, flow.udp_ratio)
    return round((source_diversity + request_fidelity + protocol_cleanliness) / 3, 3)


def infer_attack_kind(flow: FlowWindow, threat_match: float, score: float) -> str:
    """Classify the incident family from observable features only.

    No ground-truth label is consulted: the verdict is reconstructed from the
    protocol mix, anomaly magnitude, threat corroboration, and an *estimated*
    legitimate share derived from low-level observables.
    """

    benign = score < 0.45 and threat_match < 0.3 and estimated_legitimate_share(flow) >= 0.8
    if benign:
        return "benign"
    if flow.syn_ratio >= 0.4 and flow.udp_ratio >= 0.4:
        return "multi_vector"
    if flow.syn_ratio >= 0.6:
        return "syn_flood"
    if flow.udp_ratio >= 0.6:
        return "udp_flood"
    if flow.packets_per_second < 20_000 and flow.baseline_zscore < 5:
        return "low_and_slow"
    return "volumetric"


def detection_finding(inp: ScenarioInput) -> dict[str, Any]:
    flow = inp.flow
    score = attack_score(flow, inp.threat_match)
    return {
        "attack_score": score,
        "inferred_kind": infer_attack_kind(flow, inp.threat_match, score),
        "anomaly": flow.baseline_zscore,
        "protocol_signal": max(flow.syn_ratio, flow.udp_ratio),
        "estimated_legitimate_share": estimated_legitimate_share(flow),
    }


def impact_finding(inp: ScenarioInput) -> dict[str, Any]:
    return {
        "service_id": inp.flow.service_id,
        "critical_service": inp.flow.critical_service,
        "legitimate_fraction": inp.flow.legitimate_fraction,
        "traffic_mbps": inp.flow.bits_per_second_mbps,
    }


def propose_mitigation(
    inp: ScenarioInput,
    confidence: float,
    inferred_kind: str,
    *,
    weights: Weights = DEFAULT_WEIGHTS,
    protocol_penalty: bool = True,
) -> MitigationProposal:
    flow = inp.flow
    action: Action
    if confidence < 0.6 or inferred_kind == "benign":
        action = "observe"
    else:
        action, _ = select_action(
            flow,
            inp.scrubbing_capacity_mbps,
            inferred_kind,
            weights,
            protocol_penalty=protocol_penalty,
        )
    return MitigationProposal(
        action,
        flow.service_id,
        15,
        REDUCTION[action],
        LOSS[action],
        f"Maximize utility for inferred {inferred_kind}: chose {action} over feasible "
        f"alternatives given capacity and customer criticality.",
        "Remove the temporary policy and restore the pre-incident route snapshot.",
        action != "observe",
    )


def policy_decision(inp: ScenarioInput, proposal: MitigationProposal) -> dict[str, Any]:
    hard_veto = (
        proposal.action == "null_route" and inp.flow.critical_service
    ) or proposal.legitimate_traffic_loss > 0.25
    return {
        "hard_veto": hard_veto,
        "reason": "critical-service collateral harm" if hard_veto else "within simulation policy",
        "max_duration_minutes": 15,
        "requires_human": proposal.action != "observe",
    }
