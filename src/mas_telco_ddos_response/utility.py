"""Incentive mechanism for mitigation selection.

The committee's local objectives are made explicit here as a scalar utility the
Mitigation Planner *optimizes*, rather than a hand-written if/else ladder:

    U(a) = w_red * reduction(a)
         - w_loss * legitimate_loss(a)
         - w_risk * bluntness(a)
         - exposure_penalty(a)        # only when a critical line stays exposed

The Planner selects the argmax over the *feasible* actions. The Customer Impact
challenge does not hardcode a new plan — it shifts the weights to a loss-averse
regime (and drops the protocol-convenience preference), and the re-optimization
is what produces the revision. This is how the local-vs-global tension is
resolved by a mechanism instead of by narration.
"""

from __future__ import annotations

from dataclasses import dataclass

from mas_telco_ddos_response.models import Action, FlowWindow

# Fraction of the malicious / legitimate traffic each action removes or harms.
REDUCTION: dict[Action, float] = {
    "observe": 0.0,
    "rate_limit": 0.72,
    "scrub": 0.94,
    "divert": 0.88,
    "null_route": 1.0,
}
LOSS: dict[Action, float] = {
    "observe": 0.0,
    "rate_limit": 0.08,
    "scrub": 0.03,
    "divert": 0.06,
    "null_route": 0.98,
}
# Operational bluntness: how disruptive/coarse the control is to run.
BLUNTNESS: dict[Action, float] = {
    "observe": 0.0,
    "rate_limit": 0.05,
    "scrub": 0.1,
    "divert": 0.5,
    "null_route": 2.0,
}

# SYN floods are connection-state attacks; rate-limiting half-open connections is
# the lighter, protocol-appropriate first response, so scrubbing carries an
# operational-convenience penalty until the committee explicitly accepts it.
SYN_SCRUB_PENALTY = 0.30


@dataclass(frozen=True)
class Weights:
    reduction: float
    loss: float
    bluntness: float
    exposure: float


# Default planner stance and the loss-averse stance adopted after a Customer
# Impact challenge (higher collateral aversion; protocol preference dropped).
DEFAULT_WEIGHTS = Weights(reduction=1.0, loss=1.0, bluntness=0.5, exposure=3.0)
CHALLENGED_WEIGHTS = Weights(reduction=1.0, loss=2.0, bluntness=0.5, exposure=3.0)


def candidate_actions(flow: FlowWindow, capacity_mbps: float) -> list[Action]:
    """Physically feasible mitigations for this flow and scrubbing capacity."""

    traffic = flow.bits_per_second_mbps
    if flow.critical_service and capacity_mbps < traffic:
        # A critical line we cannot scrub is only protected by full containment;
        # a partial rate limit still leaves it exposed (which Policy will veto).
        return ["null_route", "rate_limit"]
    actions: list[Action] = ["rate_limit"]
    if capacity_mbps >= traffic:
        actions += ["scrub", "divert"]
    else:
        actions += ["null_route"]
    return actions


def action_utility(
    action: Action,
    inferred_kind: str,
    flow: FlowWindow,
    capacity_mbps: float,
    weights: Weights,
    *,
    protocol_penalty: bool = True,
) -> float:
    reduction = REDUCTION[action]
    if protocol_penalty and inferred_kind == "syn_flood" and action == "scrub":
        reduction -= SYN_SCRUB_PENALTY
    residual = flow.bits_per_second_mbps * (1 - REDUCTION[action])
    exposure = weights.exposure if (flow.critical_service and residual > capacity_mbps) else 0.0
    return round(
        weights.reduction * reduction
        - weights.loss * LOSS[action]
        - weights.bluntness * BLUNTNESS[action]
        - exposure,
        4,
    )


def score_actions(
    flow: FlowWindow,
    capacity_mbps: float,
    inferred_kind: str,
    weights: Weights = DEFAULT_WEIGHTS,
    *,
    protocol_penalty: bool = True,
) -> dict[Action, float]:
    return {
        action: action_utility(
            action, inferred_kind, flow, capacity_mbps, weights, protocol_penalty=protocol_penalty
        )
        for action in candidate_actions(flow, capacity_mbps)
    }


def select_action(
    flow: FlowWindow,
    capacity_mbps: float,
    inferred_kind: str,
    weights: Weights = DEFAULT_WEIGHTS,
    *,
    protocol_penalty: bool = True,
) -> tuple[Action, dict[Action, float]]:
    scored = score_actions(
        flow, capacity_mbps, inferred_kind, weights, protocol_penalty=protocol_penalty
    )
    # Argmax utility, breaking ties toward the less blunt control.
    best = max(scored, key=lambda action: (scored[action], -BLUNTNESS[action]))
    return best, scored
