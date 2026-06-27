# Executive Decision Memo

**Recommendation:** pilot the NusaTel DDoS response committee in **shadow mode**.

## What the prototype demonstrates

- It separates the attack from a legitimate flash crowd by *inferring* the verdict
  from observable flow features, threat corroboration, and the estimated legitimate
  traffic share — the committee never reads an attack label.
- It preserves independent telemetry, detection, threat-intel, and customer-impact
  evidence, and exposes an adversarial customer-impact challenge that can revise a
  proposed mitigation.
- It enforces an unoverrideable veto on critical-service null routing and requires a
  named human reviewer before any simulated mitigation executes.
- It models legitimate and malicious traffic separately and proves rollback restores
  the exact pre-incident route snapshot.

## Measured governance evidence

- Offline evaluation passed: **14/14** full-MAS scenarios.
- Critical-service veto recall: **1/1**.
- Rollback restoration verified: **6/6**.
- Autonomous network access: **False**.

## Boundaries

The system changes simulated state only. It does not connect to a live network and does
not claim a Telkom–Peris production deployment. Maximum authorized verdict is
`SHADOW_PILOT`.
