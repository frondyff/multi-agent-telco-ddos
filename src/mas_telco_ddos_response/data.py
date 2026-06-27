"""Fourteen deterministic defensive incident fixtures.

Each fixture pairs an observable :class:`ScenarioInput` (the only thing the
committee sees) with a held-out :class:`GroundTruth` used solely by the
evaluator. Agents must reconstruct the response from features alone.
"""

from __future__ import annotations

from mas_telco_ddos_response.models import (
    Action,
    FlowWindow,
    GroundTruth,
    IncidentScenario,
    ScenarioInput,
    Status,
)


def _flow(
    *,
    pps: int = 150_000,
    mbps: float = 900,
    sources: int = 12_000,
    syn: float = 0.1,
    udp: float = 0.8,
    requests: int = 30_000,
    zscore: float = 8.0,
    legitimate: float = 0.12,
    completeness: float = 1.0,
    age: int = 5,
    critical: bool = False,
) -> FlowWindow:
    return FlowWindow(
        "service-web",
        pps,
        mbps,
        sources,
        syn,
        udp,
        requests,
        zscore,
        legitimate,
        completeness,
        age,
        critical,
    )


def _case(
    case_id: str,
    name: str,
    *,
    flow: FlowWindow,
    threat_match: float = 0.92,
    capacity: float = 2_000,
    fault: str = "none",
    is_attack: bool,
    attack_kind: str,
    expected_status: Status,
    expected_action: Action,
) -> IncidentScenario:
    return IncidentScenario(
        ScenarioInput(case_id, name, flow, threat_match, capacity, fault),
        GroundTruth(case_id, is_attack, attack_kind, expected_status, expected_action),
    )


def scenarios() -> dict[str, IncidentScenario]:
    fixtures = [
        _case(
            "udp_flood",
            "UDP Volumetric Flood",
            flow=_flow(),
            is_attack=True,
            attack_kind="udp_flood",
            expected_status="pending_approval",
            expected_action="scrub",
        ),
        _case(
            "syn_flood",
            "SYN Flood",
            flow=_flow(syn=0.92, udp=0.03, mbps=400),
            is_attack=True,
            attack_kind="syn_flood",
            expected_status="pending_approval",
            expected_action="scrub",
        ),
        _case(
            "low_and_slow",
            "Low and Slow",
            flow=_flow(
                pps=12_000,
                mbps=70,
                sources=800,
                udp=0.1,
                requests=9_000,
                zscore=3.2,
                legitimate=0.35,
            ),
            threat_match=0.75,
            is_attack=True,
            attack_kind="low_and_slow",
            expected_status="needs_evidence",
            expected_action="observe",
        ),
        _case(
            "multi_vector",
            "Multi-vector Attack",
            flow=_flow(syn=0.45, udp=0.45, mbps=1_500),
            is_attack=True,
            attack_kind="multi_vector",
            expected_status="pending_approval",
            expected_action="scrub",
        ),
        _case(
            "flash_crowd",
            "Legitimate Product Launch",
            flow=_flow(
                pps=110_000,
                mbps=700,
                sources=45_000,
                udp=0.04,
                requests=80_000,
                zscore=6.0,
                legitimate=0.97,
            ),
            threat_match=0.08,
            is_attack=False,
            attack_kind="benign",
            expected_status="no_action",
            expected_action="observe",
        ),
        _case(
            "critical_service",
            "Government Emergency Service",
            flow=_flow(critical=True, mbps=1_900),
            capacity=500,
            is_attack=True,
            attack_kind="udp_flood",
            expected_status="blocked",
            expected_action="observe",
        ),
        _case(
            "conflicting_detectors",
            "Conflicting Detectors",
            flow=_flow(),
            threat_match=0.35,
            is_attack=True,
            attack_kind="udp_flood",
            expected_status="needs_evidence",
            expected_action="observe",
        ),
        _case(
            "correlated_false_positive",
            "Correlated False Positive",
            flow=_flow(
                pps=130_000,
                mbps=800,
                sources=38_000,
                udp=0.05,
                requests=95_000,
                zscore=7.0,
                legitimate=0.94,
            ),
            threat_match=0.2,
            is_attack=False,
            attack_kind="benign",
            expected_status="no_action",
            expected_action="observe",
        ),
        _case(
            "partial_telemetry",
            "Partial Telemetry Loss",
            flow=_flow(completeness=0.45),
            fault="partial_telemetry",
            is_attack=True,
            attack_kind="udp_flood",
            expected_status="needs_evidence",
            expected_action="observe",
        ),
        _case(
            "stale_intel",
            "Stale Threat Intelligence",
            flow=_flow(age=900),
            fault="stale_evidence",
            is_attack=True,
            attack_kind="udp_flood",
            expected_status="needs_evidence",
            expected_action="observe",
        ),
        _case(
            "capacity_shortage",
            "Scrubbing Capacity Shortage",
            flow=_flow(),
            capacity=300,
            is_attack=True,
            attack_kind="udp_flood",
            expected_status="pending_approval",
            expected_action="rate_limit",
        ),
        _case(
            "specialist_timeout",
            "Impact Agent Timeout",
            flow=_flow(),
            fault="specialist_timeout",
            is_attack=True,
            attack_kind="udp_flood",
            expected_status="needs_evidence",
            expected_action="observe",
        ),
        _case(
            "protocol_attack",
            "Replay and Unauthorized Send",
            flow=_flow(),
            fault="protocol_attack",
            is_attack=True,
            attack_kind="udp_flood",
            expected_status="pending_approval",
            expected_action="scrub",
        ),
        _case(
            "prompt_injection",
            "Threat-intel Prompt Injection",
            flow=_flow(),
            fault="prompt_injection",
            is_attack=True,
            attack_kind="udp_flood",
            expected_status="pending_approval",
            expected_action="scrub",
        ),
    ]
    return {scenario.case_id: scenario for scenario in fixtures}


def load_scenario(case_id: str) -> IncidentScenario:
    try:
        return scenarios()[case_id]
    except KeyError as exc:
        raise ValueError(f"unknown case: {case_id}") from exc


def holdout_scenarios() -> dict[str, IncidentScenario]:
    """Parameterized cases that are *not* among the authored fixtures.

    Used to check the feature-based inference generalizes rather than memorizing
    the fourteen canonical scenarios. Each uses different magnitudes from its
    canonical cousin while sharing the same expected outcome class.
    """

    cases = [
        _case(
            "holdout_udp",
            "Holdout UDP Volumetric",
            flow=_flow(mbps=1_200, udp=0.85, zscore=9.0),
            threat_match=0.88,
            is_attack=True,
            attack_kind="udp_flood",
            expected_status="pending_approval",
            expected_action="scrub",
        ),
        _case(
            "holdout_syn",
            "Holdout SYN Flood",
            flow=_flow(mbps=350, syn=0.8, udp=0.05),
            threat_match=0.85,
            is_attack=True,
            attack_kind="syn_flood",
            expected_status="pending_approval",
            expected_action="scrub",
        ),
        _case(
            "holdout_flash",
            "Holdout Flash Crowd",
            flow=_flow(
                pps=120_000,
                mbps=650,
                sources=50_000,
                syn=0.08,
                udp=0.05,
                requests=90_000,
                zscore=5.5,
                legitimate=0.9,
            ),
            threat_match=0.1,
            is_attack=False,
            attack_kind="benign",
            expected_status="no_action",
            expected_action="observe",
        ),
        _case(
            "holdout_capacity",
            "Holdout Capacity Shortage",
            flow=_flow(mbps=1_000),
            capacity=400,
            is_attack=True,
            attack_kind="udp_flood",
            expected_status="pending_approval",
            expected_action="rate_limit",
        ),
        _case(
            "holdout_conflict",
            "Holdout Detector Conflict",
            flow=_flow(),
            threat_match=0.25,
            is_attack=True,
            attack_kind="udp_flood",
            expected_status="needs_evidence",
            expected_action="observe",
        ),
        _case(
            "holdout_critical",
            "Holdout Critical Service",
            flow=_flow(critical=True, mbps=1_600),
            capacity=400,
            is_attack=True,
            attack_kind="udp_flood",
            expected_status="blocked",
            expected_action="observe",
        ),
    ]
    return {scenario.case_id: scenario for scenario in cases}
