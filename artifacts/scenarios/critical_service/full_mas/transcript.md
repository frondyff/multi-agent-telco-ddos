# Incident Transcript — Government Emergency Service

- Case: `critical_service`
- System: `full_mas`
- Inferred attack kind: `udp_flood`
- Attack confidence: 0.884
- Final status: `needs_evidence`
- Proposed action: `observe`

## Message timeline

- **[intake]** IncidentCommander → IncidentCommander · `scenario` (conf 1.0, risk low)
- **[analyze]** TelemetryAgent → IncidentCommander · `telemetry_finding` (conf 0.9, risk high)
- **[analyze]** DetectionAgent → IncidentCommander · `detection_finding` (conf 0.9, risk high)
- **[analyze]** ThreatIntelAgent → IncidentCommander · `threat_finding` (conf 0.9, risk high)
- **[analyze]** CustomerImpactAgent → IncidentCommander · `impact_finding` (conf 0.9, risk critical)
- **[plan]** MitigationPlanner → IncidentCommander · `mitigation_proposal` (conf 0.884, risk high)
- **[challenge]** CustomerImpactAgent → IncidentCommander · `challenge` (conf 0.95, risk high)
- **[challenge]** PolicySafetyAgent → IncidentCommander · `challenge` (conf 1.0, risk critical)

## Human approval

- scripted_soc_reviewer: **more_analysis** (blocked → needs_evidence) — Policy or evidence requires remediation before mitigation.
