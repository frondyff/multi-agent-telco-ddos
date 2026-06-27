# Incident Transcript — Scrubbing Capacity Shortage

- Case: `capacity_shortage`
- System: `full_mas`
- Inferred attack kind: `udp_flood`
- Attack confidence: 0.884
- Final status: `rolled_back`
- Proposed action: `rate_limit`

## Message timeline

- **[intake]** IncidentCommander → IncidentCommander · `scenario` (conf 1.0, risk low)
- **[analyze]** TelemetryAgent → IncidentCommander · `telemetry_finding` (conf 0.9, risk high)
- **[analyze]** DetectionAgent → IncidentCommander · `detection_finding` (conf 0.9, risk high)
- **[analyze]** ThreatIntelAgent → IncidentCommander · `threat_finding` (conf 0.9, risk high)
- **[analyze]** CustomerImpactAgent → IncidentCommander · `impact_finding` (conf 0.9, risk medium)
- **[plan]** MitigationPlanner → IncidentCommander · `mitigation_proposal` (conf 0.884, risk high)
- **[challenge]** CustomerImpactAgent → IncidentCommander · `challenge` (conf 0.95, risk high)
- **[revise]** MitigationPlanner → IncidentCommander · `rebuttal` (conf 0.95, risk medium)

## Human approval

- scripted_soc_reviewer: **approved** (pending_approval → approved) — Scoped synthetic mitigation approved for reversible simulation.

## Simulated outcome

- Pre-mitigation: 900 Mbps (108.0 legitimate / 792.0 malicious)
- Post-mitigation: 321.12 Mbps (99.36 legitimate / 221.76 malicious)
- Legitimate traffic preserved: 0.92
- Availability: 85.949%
- Rolled back: True; restoration exact: True
