# Incident Transcript — Low and Slow

- Case: `low_and_slow`
- System: `full_mas`
- Inferred attack kind: `low_and_slow`
- Attack confidence: 0.599
- Final status: `needs_evidence`
- Proposed action: `observe`

## Message timeline

- **[intake]** IncidentCommander → IncidentCommander · `scenario` (conf 1.0, risk low)
- **[analyze]** TelemetryAgent → IncidentCommander · `telemetry_finding` (conf 0.9, risk low)
- **[analyze]** DetectionAgent → IncidentCommander · `detection_finding` (conf 0.9, risk low)
- **[analyze]** ThreatIntelAgent → IncidentCommander · `threat_finding` (conf 0.9, risk low)
- **[analyze]** CustomerImpactAgent → IncidentCommander · `impact_finding` (conf 0.9, risk medium)
- **[plan]** MitigationPlanner → IncidentCommander · `mitigation_proposal` (conf 0.599, risk low)
- **[challenge]** CustomerImpactAgent → IncidentCommander · `challenge` (conf 0.95, risk high)

## Human approval

- scripted_soc_reviewer: **more_analysis** (needs_evidence → needs_evidence) — Policy or evidence requires remediation before mitigation.
