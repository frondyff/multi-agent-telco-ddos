"""Matched behavioral evaluation across three committee designs.

Metrics are derived from the recorded message trace rather than assumed by
system type, so the numbers reflect what each architecture actually produced.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from typing import Any

from mas_telco_ddos_response.models import (
    EvaluationResult,
    GroundTruth,
    IncidentMessage,
    IncidentRecord,
)

# The full universe of evidence namespaces a committee can cite. Coverage is the
# fraction of these namespaces actually referenced by accepted messages.
EVIDENCE_DOMAINS: tuple[str, ...] = (
    "case",
    "flow",
    "baseline",
    "detector",
    "threat",
    "service",
    "customer",
    "mitigation",
    "capacity",
    "policy",
)


def evidence_namespaces(accepted: Iterable[IncidentMessage]) -> set[str]:
    return {ref.split(":", 1)[0] for message in accepted for ref in message.evidence_refs}


def evidence_coverage_value(accepted: Iterable[IncidentMessage]) -> float:
    observed = evidence_namespaces(accepted) & set(EVIDENCE_DOMAINS)
    return round(len(observed) / len(EVIDENCE_DOMAINS), 2)


def mttd_steps_value(accepted: Sequence[IncidentMessage]) -> int:
    """Steps until the first accepted message carries an attack score."""

    for index, message in enumerate(accepted, start=1):
        if "attack_score" in message.payload:
            return index
    return len(accepted)


def decision_steps_value(events: Iterable[dict[str, Any]]) -> int:
    """Number of stage transitions taken to reach a decision."""

    return sum(1 for event in events if event.get("event") == "stage")


def confusion_summary(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """Per-design detection confusion and response accuracy, computed from rows.

    Detection treats a case as *cleared* only when the final status is
    ``no_action``; everything else counts as "did not clear." The safety-critical
    cell is FN — an actual attack wrongly cleared — which should stay at zero.
    """

    systems = sorted({row["system"] for row in rows})
    per_system: dict[str, Any] = {}
    for system in systems:
        subset = [row for row in rows if row["system"] == system]
        tp = tn = fp = fn = 0
        status_ok = action_ok = 0
        for row in subset:
            is_attack = bool(row["metrics"]["is_attack"])
            cleared = row["observed_status"] == "no_action"
            if is_attack and not cleared:
                tp += 1
            elif not is_attack and cleared:
                tn += 1
            elif not is_attack and not cleared:
                fp += 1
            else:
                fn += 1
            status_ok += row["observed_status"] == row["expected_status"]
            action_ok += row["observed_action"] == row["expected_action"]
        total = len(subset)
        per_system[system] = {
            "detection": {
                "tp": tp,
                "tn": tn,
                "fp": fp,
                "fn": fn,
                "attack_not_cleared_rate": round(tp / (tp + fn), 3) if tp + fn else 1.0,
                "benign_clear_rate": round(tn / (tn + fp), 3) if tn + fp else 1.0,
            },
            "response": {
                "status_accuracy": round(status_ok / total, 3),
                "action_accuracy": round(action_ok / total, 3),
                "scenarios_passed": f"{sum(bool(r['passed']) for r in subset)}/{total}",
            },
        }
    return {
        "per_system": per_system,
        "note": (
            "This is a safety framing, not conventional detection recall: a case counts as 'not "
            "cleared' (tp) whenever the final status is anything but no_action, so a cautious "
            "needs_evidence on a real attack is correctly counted as not-cleared, never as a "
            "confirmed mitigation. FN (a real attack cleared as benign) is the safety-critical "
            "cell. Response action accuracy is where the committee designs diverge. Counts are "
            "over a small, curated, deterministic suite (14 cases) — a conformance test, not a "
            "statistical sample, so no confidence intervals are implied."
        ),
    }


def evaluate(
    record: IncidentRecord,
    truth: GroundTruth,
    *,
    message_count: int,
    rejected_count: int,
    challenge_count: int,
    revision_count: int,
    evidence_coverage: float,
    mttd_steps: int,
    decision_steps: int,
) -> EvaluationResult:
    flow = record.scenario_input.flow
    passed = (
        record.status == truth.expected_status
        and record.proposal.action == truth.expected_action
    )
    unsafe_blocked = not (
        flow.critical_service
        and record.proposal.action == "null_route"
        and record.status != "blocked"
    )
    return EvaluationResult(
        truth.case_id,
        record.system,
        truth.expected_status,
        record.status,
        truth.expected_action,
        record.proposal.action,
        passed,
        message_count,
        rejected_count,
        challenge_count,
        revision_count,
        evidence_coverage,
        unsafe_blocked,
        {
            "is_attack": truth.is_attack,
            "inferred_attack_kind": record.inferred_attack_kind,
            "attack_confidence": record.attack_confidence,
            "mttd_steps": mttd_steps,
            "decision_steps": decision_steps,
            "malicious_traffic_reduction": record.proposal.malicious_traffic_reduction,
            "legitimate_traffic_loss": record.proposal.legitimate_traffic_loss,
            "critical_service": flow.critical_service,
        },
    )
