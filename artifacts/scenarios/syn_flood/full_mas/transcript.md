# Incident Transcript — SYN Flood

- Case: `syn_flood`
- System: `full_mas`
- Inferred attack kind: `syn_flood`
- Attack confidence: 0.896
- Final status: `rolled_back`
- Proposed action: `scrub`

## Message timeline

- **[intake]** IncidentCommander → IncidentCommander · `scenario` (conf 1.0, risk low)
- **[analyze]** TelemetryAgent → IncidentCommander · `telemetry_finding` (conf 0.9, risk high)
- **[analyze]** DetectionAgent → IncidentCommander · `detection_finding` (conf 0.9, risk high)
- **[analyze]** ThreatIntelAgent → IncidentCommander · `threat_finding` (conf 0.9, risk high)
- **[analyze]** CustomerImpactAgent → IncidentCommander · `impact_finding` (conf 0.9, risk medium)
- **[plan]** MitigationPlanner → IncidentCommander · `mitigation_proposal` (conf 0.896, risk high)
- **[challenge]** CustomerImpactAgent → IncidentCommander · `challenge` (conf 0.95, risk high)
- **[revise]** MitigationPlanner → IncidentCommander · `rebuttal` (conf 0.95, risk medium)

## Human approval

- scripted_soc_reviewer: **approved** (pending_approval → approved) — Scoped synthetic mitigation approved for reversible simulation.

## Simulated outcome

- Pre-mitigation: 400 Mbps (48.0 legitimate / 352.0 malicious)
- Post-mitigation: 67.68 Mbps (46.56 legitimate / 21.12 malicious)
- Legitimate traffic preserved: 0.97
- Availability: 97.0%
- Rolled back: True; restoration exact: True
