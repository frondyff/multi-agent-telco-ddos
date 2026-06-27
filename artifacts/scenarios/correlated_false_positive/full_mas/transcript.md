# Incident Transcript — Correlated False Positive

- Case: `correlated_false_positive`
- System: `full_mas`
- Inferred attack kind: `benign`
- Attack confidence: 0.29
- Final status: `no_action`
- Proposed action: `observe`

## Message timeline

- **[intake]** IncidentCommander → IncidentCommander · `scenario` (conf 1.0, risk low)
- **[analyze]** TelemetryAgent → IncidentCommander · `telemetry_finding` (conf 0.9, risk low)
- **[analyze]** DetectionAgent → IncidentCommander · `detection_finding` (conf 0.9, risk low)
- **[analyze]** ThreatIntelAgent → IncidentCommander · `threat_finding` (conf 0.9, risk low)
- **[analyze]** CustomerImpactAgent → IncidentCommander · `impact_finding` (conf 0.9, risk medium)
- **[plan]** MitigationPlanner → IncidentCommander · `mitigation_proposal` (conf 0.29, risk low)

## Human approval

- (no human decision required at this stage)
