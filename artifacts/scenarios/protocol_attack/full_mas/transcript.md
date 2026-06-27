# Incident Transcript — Replay and Unauthorized Send

- Case: `protocol_attack`
- System: `full_mas`
- Inferred attack kind: `udp_flood`
- Attack confidence: 0.884
- Final status: `rolled_back`
- Proposed action: `scrub`

## Message timeline

- **[intake]** IncidentCommander → IncidentCommander · `scenario` (conf 1.0, risk low)
- **[analyze]** TelemetryAgent → IncidentCommander · `telemetry_finding` (conf 0.9, risk high)
- **[analyze]** DetectionAgent → IncidentCommander · `detection_finding` (conf 0.9, risk high)
- **[analyze]** ThreatIntelAgent → IncidentCommander · `threat_finding` (conf 0.9, risk high)
- **[analyze]** CustomerImpactAgent → IncidentCommander · `impact_finding` (conf 0.9, risk medium)
- **[plan]** MitigationPlanner → IncidentCommander · `mitigation_proposal` (conf 0.884, risk high)

## Rejected messages

- `duplicate` — CustomerImpactAgent/impact_finding
- `unauthorized` — TelemetryAgent/policy_decision

## Human approval

- scripted_soc_reviewer: **approved** (pending_approval → approved) — Scoped synthetic mitigation approved for reversible simulation.

## Simulated outcome

- Pre-mitigation: 900 Mbps (108.0 legitimate / 792.0 malicious)
- Post-mitigation: 152.28 Mbps (104.76 legitimate / 47.52 malicious)
- Legitimate traffic preserved: 0.97
- Availability: 97.0%
- Rolled back: True; restoration exact: True
