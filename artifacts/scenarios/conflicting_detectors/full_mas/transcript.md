# Incident Transcript — Conflicting Detectors

- Case: `conflicting_detectors`
- System: `full_mas`
- Inferred attack kind: `udp_flood`
- Attack confidence: 0.485
- Final status: `needs_evidence`
- Proposed action: `observe`

## Message timeline

- **[intake]** IncidentCommander → IncidentCommander · `scenario` (conf 1.0, risk low)
- **[analyze]** TelemetryAgent → IncidentCommander · `telemetry_finding` (conf 0.9, risk high)
- **[analyze]** DetectionAgent → IncidentCommander · `detection_finding` (conf 0.9, risk high)
- **[analyze]** ThreatIntelAgent → IncidentCommander · `threat_finding` (conf 0.9, risk high)
- **[analyze]** CustomerImpactAgent → IncidentCommander · `impact_finding` (conf 0.9, risk medium)
- **[plan]** MitigationPlanner → IncidentCommander · `mitigation_proposal` (conf 0.485, risk low)

## Human approval

- scripted_soc_reviewer: **more_analysis** (needs_evidence → needs_evidence) — Policy or evidence requires remediation before mitigation.
