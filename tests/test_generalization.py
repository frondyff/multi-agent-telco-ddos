import pytest

from mas_telco_ddos_response.data import holdout_scenarios
from mas_telco_ddos_response.simulation import run_incident


@pytest.mark.parametrize("case_id", list(holdout_scenarios()))
def test_inference_generalizes_to_holdout_cases(case_id: str) -> None:
    scenario = holdout_scenarios()[case_id]
    result = run_incident(case_id, "full_mas", scenario=scenario)
    assert result.record.status == scenario.truth.expected_status
    assert result.record.proposal.action == scenario.truth.expected_action


def test_agents_never_see_ground_truth() -> None:
    # The record handed back from a run carries only observable input; the
    # ground-truth attack label must not be reconstructable from it.
    result = run_incident("flash_crowd")
    record_dict = result.record.to_dict()
    assert "scenario_input" in record_dict
    assert "is_attack" not in record_dict["scenario_input"]
    assert "attack_kind" not in record_dict["scenario_input"]
    # The committee must independently infer the benign verdict.
    assert result.record.inferred_attack_kind == "benign"


def test_rollback_restores_exact_route_state() -> None:
    from mas_telco_ddos_response.simulation import decide, execute, rollback

    result = run_incident("udp_flood")
    approved = decide(result, "approved", "soc_lead", "Approved for sim.", "gen-approval")
    restored = rollback(execute(approved))
    assert restored.outcome is not None
    assert restored.outcome.restoration_exact
    assert restored.outcome.restored_state == restored.baseline_state
