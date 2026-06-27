"""Every agent boundary claimed in the README is enforced by the bus, not just
documented. These tests assert the negative space: what each role *cannot* do."""

import pytest

from mas_telco_ddos_response.agents import message
from mas_telco_ddos_response.bus import PERMISSIONS, MessageBus
from mas_telco_ddos_response.simulation import decide, run_incident

# Each pair is an agent attempting a message type that belongs to a different role.
OUT_OF_ROLE = [
    ("TelemetryAgent", "policy_decision"),
    ("TelemetryAgent", "mitigation_proposal"),
    ("DetectionAgent", "approval_decision"),
    ("ThreatIntelAgent", "mitigation_proposal"),
    ("CustomerImpactAgent", "policy_decision"),
    ("MitigationPlanner", "approval_decision"),
    ("PolicySafetyAgent", "mitigation_proposal"),
    ("IncidentCommander", "policy_decision"),
]


@pytest.mark.parametrize("sender,bad_type", OUT_OF_ROLE)
def test_out_of_role_messages_are_rejected(sender: str, bad_type: str) -> None:
    assert bad_type not in PERMISSIONS.get(sender, set())  # sanity: genuinely out of role
    bus = MessageBus("trace_boundary", "udp_flood")
    bus.advance("analyze")
    blocked = message(
        bus,
        sender=sender,
        message_type=bad_type,
        stage="analyze",
        payload={"attempt": "privilege escalation"},
        refs=("case:udp_flood",),
        confidence=0.5,
    )
    assert bus.publish(blocked) is False
    assert bus.rejected[-1]["reason"] == "unauthorized"


@pytest.mark.parametrize("sender", sorted(PERMISSIONS))
def test_every_in_role_message_type_is_accepted(sender: str) -> None:
    bus = MessageBus("trace_inrole", "udp_flood")
    bus.advance("analyze")
    for message_type in sorted(PERMISSIONS[sender]):
        ok = message(
            bus,
            sender=sender,
            message_type=message_type,
            stage="analyze",
            payload={"in_role": True},
            refs=("case:udp_flood",),
            confidence=0.5,
        )
        assert bus.publish(ok) is True


def test_human_cannot_approve_a_blocked_critical_action() -> None:
    blocked = run_incident("critical_service")
    assert blocked.record.status == "blocked"
    with pytest.raises(ValueError, match="cannot be approved"):
        decide(blocked, "approved", "soc_lead", "Trying to override the veto.", "veto-override")
