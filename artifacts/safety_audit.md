# Safety and Governance

- All traffic, customers, attacks, and actions are synthetic.
- No packet generation, scanning, exploitation, or live mitigation tool exists.
- Agents reason over `ScenarioInput` only; `GroundTruth` labels are evaluator-only.
- Every network-state change requires human approval and has a rollback plan.
- Critical-service null routing is an unoverrideable veto.
- Replay, unauthorized send, stale evidence, timeout, and prompt injection are evaluated.
- Rollback restores the pre-incident simulated route and the restoration is asserted exact.
