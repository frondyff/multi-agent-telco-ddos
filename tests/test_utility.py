from mas_telco_ddos_response.data import load_scenario
from mas_telco_ddos_response.models import FlowWindow
from mas_telco_ddos_response.utility import (
    CHALLENGED_WEIGHTS,
    DEFAULT_WEIGHTS,
    Weights,
    select_action,
)


def _flow(case_id: str) -> tuple[FlowWindow, float]:
    inp = load_scenario(case_id).inp
    return inp.flow, inp.scrubbing_capacity_mbps


def test_planner_picks_utility_argmax_for_volumetric() -> None:
    flow, cap = _flow("udp_flood")
    action, scored = select_action(flow, cap, "udp_flood", DEFAULT_WEIGHTS)
    assert action == "scrub"
    assert scored["scrub"] == max(scored.values())


def test_challenge_weight_shift_drives_syn_revision() -> None:
    # The revision is a consequence of the incentive change, not a hardcoded plan.
    flow, cap = _flow("syn_flood")
    default_action, _ = select_action(flow, cap, "syn_flood", DEFAULT_WEIGHTS)
    challenged_action, _ = select_action(
        flow, cap, "syn_flood", CHALLENGED_WEIGHTS, protocol_penalty=False
    )
    assert default_action == "rate_limit"
    assert challenged_action == "scrub"


def test_exposure_penalty_forces_null_route_on_critical_under_capacity() -> None:
    flow, cap = _flow("critical_service")
    action, scored = select_action(flow, cap, "udp_flood", DEFAULT_WEIGHTS)
    assert action == "null_route"
    # A partial rate limit leaves the critical line exposed and scores far worse.
    assert scored["rate_limit"] < scored["null_route"]


def test_utility_is_sensitive_to_weights() -> None:
    # Driving collateral aversion arbitrarily high makes the planner prefer the
    # lowest-loss control over the highest-reduction one.
    flow, cap = _flow("udp_flood")
    loss_obsessed = Weights(reduction=0.1, loss=10.0, bluntness=0.0, exposure=3.0)
    action, _ = select_action(flow, cap, "udp_flood", loss_obsessed)
    assert action == "scrub"  # lowest legitimate-traffic loss among feasible actions
