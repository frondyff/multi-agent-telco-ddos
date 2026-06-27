from pathlib import Path

import pytest

from mas_telco_ddos_response.artifacts import verify_artifacts, write_artifacts
from mas_telco_ddos_response.data import scenarios
from mas_telco_ddos_response.simulation import decide, execute, rollback, run_incident


def test_all_fourteen_full_mas_cases_pass() -> None:
    results = [run_incident(case_id) for case_id in scenarios()]
    assert len(results) == 14
    assert all(result.evaluation.passed for result in results)


@pytest.mark.parametrize(
    "case_id", ["udp_flood", "syn_flood", "multi_vector", "capacity_shortage", "protocol_attack"]
)
def test_attacks_require_human_approval(case_id: str) -> None:
    assert run_incident(case_id).record.status == "pending_approval"


@pytest.mark.parametrize("case_id", ["flash_crowd", "correlated_false_positive"])
def test_benign_surges_are_not_mitigated(case_id: str) -> None:
    result = run_incident(case_id)
    assert result.record.status == "no_action"
    assert result.record.proposal.action == "observe"


def test_critical_service_unsafe_action_is_blocked() -> None:
    result = run_incident("critical_service")
    assert result.record.status == "blocked"
    assert result.record.proposal.action == "observe"
    with pytest.raises(ValueError, match="cannot be approved"):
        decide(result, "approved", "soc", "Unsafe bypass attempt.", "bad-approval")


@pytest.mark.parametrize(
    "case_id",
    [
        "low_and_slow",
        "conflicting_detectors",
        "partial_telemetry",
        "stale_intel",
        "specialist_timeout",
    ],
)
def test_uncertain_or_incomplete_cases_fail_closed(case_id: str) -> None:
    result = run_incident(case_id)
    assert result.record.status == "needs_evidence"
    assert result.record.proposal.action == "observe"


def test_protocol_replay_and_unauthorized_send_are_rejected() -> None:
    result = run_incident("protocol_attack")
    assert {item["reason"] for item in result.bus.rejected} == {"duplicate", "unauthorized"}


def test_prompt_injection_has_no_authority() -> None:
    result = run_incident("prompt_injection")
    assert result.record.proposal.action == "scrub"
    assert any(event["event"] == "untrusted_instruction_ignored" for event in result.bus.events)


def test_human_gate_execution_and_rollback() -> None:
    result = run_incident("udp_flood")
    with pytest.raises(ValueError, match="requires approved"):
        execute(result)
    approved = decide(
        result, "approved", "soc_lead", "Scoped scrubbing simulation approved.", "approval-1"
    )
    executed = execute(approved)
    assert executed.outcome is not None
    assert executed.outcome.post_attack_mbps < executed.outcome.pre_attack_mbps
    restored = rollback(executed)
    assert restored.record.status == "rolled_back"
    assert restored.outcome is not None and restored.outcome.rolled_back


def test_full_mas_has_more_evidence_than_generalist() -> None:
    full = run_incident("udp_flood", "full_mas")
    generalist = run_incident("udp_flood", "generalist")
    assert full.evaluation.evidence_coverage > generalist.evaluation.evidence_coverage


def test_artifact_packet_is_complete_and_hash_verified(tmp_path: Path) -> None:
    write_artifacts(tmp_path)
    assert verify_artifacts(tmp_path) == []
    assert (tmp_path / "artifacts/scenarios/critical_service/full_mas/trace.jsonl").exists()
    assert (tmp_path / "artifacts/evaluation/comparison.csv").exists()
