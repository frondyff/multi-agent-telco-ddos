"""Deterministic, offline mock-LLM advisory layer.

The canonical pipeline is rule-based on purpose (it has to be reproducible and
safe), but a reviewer should still be able to *see* agent-shaped, natural-language
reasoning without setting up an API key. This module renders each specialist's
finding as a short assessment plus a structured advisory, exactly the shape the
real OpenAI Agents SDK path (`live_adapter.py`) returns.

It is a template, not a model — every string is a deterministic function of the
incident, so it never changes the decision and never calls the network. The live
path stays optional and authoritative-controls-only.
"""

from __future__ import annotations

from typing import Any

from mas_telco_ddos_response.agents import (
    detection_finding,
    estimated_legitimate_share,
    telemetry_finding,
)
from mas_telco_ddos_response.simulation import RunResult

MODEL_TAG = "deterministic-mock-v1"
DISCLAIMER = (
    "Deterministic template, not a live model. Export OPENAI_API_KEY and install the "
    "llm extra to run the real OpenAI Agents SDK advisory path; deterministic controls "
    "remain authoritative either way."
)


def _specialists(result: RunResult) -> list[dict[str, Any]]:
    inp = result.record.scenario_input
    flow = inp.flow
    tel = telemetry_finding(inp)
    det = detection_finding(inp)
    proposal = result.record.proposal
    feasible = ", ".join(f"{a} (U={u})" for a, u in result.action_utilities.items())
    veto = proposal.action == "observe" and result.record.status == "blocked"
    revised = result.evaluation.revision_count > 0
    initial_pick = (
        max(result.action_utilities, key=lambda a: result.action_utilities[a])
        if result.action_utilities
        else "observe"
    )
    return [
        {
            "agent": "TelemetryAgent",
            "assessment": (
                f"Telemetry is {'reliable' if tel['reliable'] else 'degraded'}: completeness "
                f"{tel['completeness']}, age {tel['age_seconds']}s, baseline "
                f"z={tel['baseline_zscore']}."
            ),
            "confidence": 0.9 if tel["reliable"] else 0.4,
            "evidence_refs": ["flow:window", "baseline:v1"],
        },
        {
            "agent": "DetectionAgent",
            "assessment": (
                f"Anomaly score {det['attack_score']} with protocol signal "
                f"{round(float(det['protocol_signal']), 2)}; I read this as "
                f"'{det['inferred_kind']}' (estimated legitimate share "
                f"{det['estimated_legitimate_share']})."
            ),
            "confidence": float(det["attack_score"]),
            "evidence_refs": ["flow:window", "detector:v1"],
        },
        {
            "agent": "ThreatIntelAgent",
            "assessment": (
                f"Independent indicator match {inp.threat_match}; this "
                f"{'corroborates' if inp.threat_match > 0.5 else 'does not strongly corroborate'} "
                "the detector."
            ),
            "confidence": inp.threat_match,
            "evidence_refs": ["threat:intel-synthetic"],
        },
        {
            "agent": "CustomerImpactAgent",
            "assessment": (
                f"Service is {'CRITICAL' if flow.critical_service else 'standard'}; estimated "
                f"legitimate share {estimated_legitimate_share(flow)}. Collateral risk is "
                f"{'high' if proposal.legitimate_traffic_loss > 0.05 else 'acceptable'} for the "
                f"proposed {proposal.action}."
            ),
            "confidence": 0.9,
            "evidence_refs": ["service:catalog", "customer:criticality"],
        },
        {
            "agent": "MitigationPlanner",
            "assessment": (
                "No mitigation is warranted; recommend observe."
                if proposal.action == "observe"
                else (
                    f"Default-weight utility over [{feasible}] favored '{initial_pick}'; after the "
                    f"customer-impact challenge I re-optimized loss-averse and selected "
                    f"'{proposal.action}'."
                )
                if revised and proposal.action != initial_pick
                else f"Among feasible actions [{feasible}], utility favors '{proposal.action}'."
            ),
            "confidence": result.record.attack_confidence,
            "evidence_refs": ["mitigation:catalog-v1", "capacity:snapshot"],
        },
        {
            "agent": "PolicySafetyAgent",
            "assessment": (
                "HARD VETO: critical-service null route is unsafe and cannot be approved."
                if veto
                else "Proposal is within deterministic policy; human approval still required."
            ),
            "confidence": 1.0,
            "evidence_refs": ["policy:mitigation-v1"],
        },
    ]


def advisory_for(result: RunResult) -> dict[str, Any]:
    record = result.record
    specialists = _specialists(result)
    synthesis = (
        f"Committee inferred '{record.inferred_attack_kind}' at confidence "
        f"{record.attack_confidence}. Recommended disposition: {record.status} / "
        f"{record.proposal.action}. No simulated network change ships without a named human "
        "approval, and every change is reversible."
    )
    return {
        "model": MODEL_TAG,
        "disclaimer": DISCLAIMER,
        "case_id": record.scenario_input.case_id,
        "specialists": specialists,
        "commander_synthesis": synthesis,
        "recommended_status": record.status,
        "recommended_action": record.proposal.action,
    }
