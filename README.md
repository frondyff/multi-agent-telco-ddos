# NusaTel DDoS Incident-Response Multi-Agent System

> A committee of specialist agents that investigates a suspected DDoS incident, argues about the
> safest response, and routes a **reversible** network-state change through a human SOC lead - for
> **NusaTel**, a fictional Indonesian telecom operator. Defensive, offline, and synthetic by
> construction: it cannot scan, generate traffic, exploit anything, or touch a live network.

This is my MAS capstone, and I built it to be honest about the line between what is *engineered* and
what is *mocked*, because the repo is the artifact being graded. The coordination protocol, the
permissioned message bus, the incentive optimizer, the human gate, and the rollback are real code
with 52 tests. The "traffic," threat intel, and mitigation effects are deterministic simulations.
There is an optional OpenAI Agents SDK path; it defers cleanly with no API key, so all canonical
evidence is fully offline and byte-for-byte reproducible.

## Run it

```bash
make sync       # install
make reproduce  # regenerate 14 scenarios x 3 designs into ./artifacts
make check      # ruff + strict mypy + 52 tests
make verify     # manifest hashes, scenario pass, secret hygiene
make dev        # reviewer UI + v2 API on :8001
```

Then open `artifacts/report/index.html` and read one transcript end-to-end, e.g.
`artifacts/scenarios/syn_flood/full_mas/transcript.md`.

## The result I am proud of: a clean ablation

I run every scenario through three matched designs on identical facts - a single generalist agent, a
propose-only committee, and the full deliberative MAS - so the comparison is a controlled experiment,
not a demo. Two metrics, two stories:

| Design | Detection (attacks wrongly cleared) | Response action accuracy | Scenarios passed |
|---|---|---|---|
| Single generalist | **0 false-clears** | 0.857 | 12 / 14 |
| Propose-only committee | **0 false-clears** | 0.929 | 13 / 14 |
| Full MAS | **0 false-clears** | 1.000 | 14 / 14 |

**Detection safety is invariant** - no design ever clears a real attack as benign (FN = 0, the
safety-critical cell). **Response quality is where coordination pays for itself.** The two cases the
baselines get wrong are exactly the ones that need more than one viewpoint:

- `syn_flood` - the generalist and the propose-only committee stop at `rate_limit`. Only the full MAS
  runs the **challenge → loss-averse re-optimization** that upgrades the plan to `scrub`.
- `conflicting_detectors` - the generalist acts on the detector alone; only a design with an
  **independent threat-intel agent** blends in the weak corroboration, drops below the action
  threshold, and correctly asks for more evidence.

That is the whole thesis of the project, falsifiable and reproducible: the extra agents earn their
cost on specific, explainable cases. (`artifacts/evaluation/confusion.json`.)

## System brief

NusaTel has to answer suspected DDoS traffic without turning a legitimate flash crowd into a
self-inflicted outage, and without ever black-holing a critical public service. The objective is a
**fast, evidence-backed, reversible** response with explicit authority - not maximum blocking.

| Stakeholder | What they need | What they lose if we're wrong |
|---|---|---|
| Legitimate users | Stay online during a surge | Service denied if we over-block a flash crowd |
| Gov / emergency services | Never collateral-blocked | A wrongly null-routed critical line - the worst case, so it is a hard veto |
| Enterprise customers | Traffic survives mitigation | Collateral drop from a blunt action |
| SOC / incident commander | Evidence + a clear gate | Accountability for an unsafe or autonomous action |
| Compliance / execs | Audit trail, no autonomy | "We acted automatically" - indefensible |

**Objective function** (made literal in `utility.py`):

```
maximize    availability for legitimate users
subject to  (hard) critical-service lines are never null-routed
            (hard) no simulated network change without a named human approval
penalize    legitimate-traffic loss and operationally blunt controls
```

The setting draws on real telecom security practice - operators like Telkom run DDoS monitoring and
cross-functional CSIRTs - so the committee here mirrors how incident response is actually organized,
rebuilt as a self-contained, synthetic prototype.

**Offline by default, live optional.** Everything that is graded is generated offline and is
byte-for-byte reproducible. With an OpenAI key and the `llm` extra, `make eval-online` additionally
exercises the optional Agents SDK path - but the *only* artifact that changes is
`artifacts/online/online_status.json`, which flips from `deferred` to a `generated` advisory (the
model name plus a structured `AdvisoryFinding`). It is advisory only: the deterministic decisions,
the safety guarantees, and every other artifact stay identical, because the model never holds
authority over a mitigation.

## Why a single agent is not enough

A single agent is a *prompt-quality* problem; a committee is an *organizational-design* problem - the
question shifts from "is the answer accurate?" to "is the behavior governable?", from local reward to
shared incentives, from one trace to distributed evidence. This repo is built around those three
shifts (the human gate, `utility.py`, and the blackboard + `confusion.json`).

A detector can label traffic; it cannot safely *own* the response. The signals that should drive a
mitigation - telemetry quality, anomaly score, independent threat intel, customer criticality,
scrubbing capacity, policy limits - come from different sources with different failure modes. A single
agent folds them into one judgment and will confidently combine correlated errors. So I split the
judgment across roles and, crucially, gave two of them **formal power to push back**: Customer Impact
can challenge a plan, and Policy & Safety can veto it. The ablation above is the evidence this matters.

One design decision I want to state plainly: **the committee never sees a label.** Each scenario
splits into an observable `ScenarioInput` (what agents get) and an evaluator-only `GroundTruth` (what
I score against). The verdict is reconstructed from flow features alone, and a held-out test set checks
that the inference generalizes rather than memorizing my 14 fixtures.

## Agent roster

| Role | Responsibility | Tools / scope | Memory | Can | Cannot |
|---|---|---|---|---|---|
| Telemetry | Flow freshness, completeness, baseline deviation | Flow-window feed | Current incident | Report evidence | Propose or approve |
| Detection | Anomaly score, infer attack family | Flow-window feed | Current flow | Score, classify | Mitigate |
| Threat Intel | Independent indicator match | Threat feed | Current incident | Corroborate / dissent | Mitigate |
| Customer Impact | Criticality + legitimate-traffic harm | Service catalog | Service catalog | **Challenge a plan** | Author the plan |
| Mitigation Planner | Capacity-aware action, utility-optimal | Mitigation + capacity | Accepted findings | Propose, revise once | Approve, execute |
| Policy & Safety | Blast radius, critical-service rule | Policy version | Policy version | **Hard veto** | Be overridden |
| Incident Commander | Routing, synthesis, approval request | Blackboard | Append-only board | Route, request approval | Override the veto |
| Human SOC Lead | Approve / reject / request evidence | Hash-chained ledger | Durable ledger | Approve, roll back | Approve a vetoed action |

The "tools" are typed local substitutes for what would be MCP-gated tools in production. Every "Cannot"
in this table is **enforced by the bus and tested** - `tests/test_boundaries.py` asserts each agent is
rejected (`unauthorized`) when it attempts an out-of-role message.

## Architecture and coordination

```mermaid
flowchart LR
    I[Flow window] --> B[(Validated incident blackboard)]
    B --> T[Telemetry]
    B --> D[Detection]
    B --> X[Threat Intel]
    B --> C[Customer Impact]
    T & D & X & C --> P[Mitigation Planner]
    P --> Q[Bounded challenge / revision]
    Q --> G[Deterministic Policy Gate]
    G -->|safe proposal| H[Human SOC Lead]
    G -->|hard veto| K[BLOCKED]
    H -->|approved| S[Network-state simulator]
    S --> R[Rollback]
```

Stages: `INTAKE → ANALYZE → CORROBORATE → PLAN → CHALLENGE → REVISE → GATE → APPROVAL → SIMULATE → CLOSE`.

**Reading the diagram.** Evidence flows left to right and authority increases at every step:

- **Flow window → blackboard.** A typed synthetic `ScenarioInput` enters the orchestrator. Specialist
  findings are published through the validated message bus, whose accepted-message list acts as this
  prototype's append-only blackboard.
- **Blackboard → four specialists.** Telemetry, Detection, Threat Intel, and Customer Impact derive
  separate findings from the same scenario input. The bus validates their envelopes and preserves the
  accepted and rejected messages for audit.
- **Specialists → Mitigation Planner.** The orchestrator combines the detector and threat-intel
  confidence, then the Planner selects a utility-optimal proposal from the same observable input. The
  proposal is also published to the bus.
- **Bounded challenge / revision.** Customer Impact may push back once; the Planner re-optimizes under
  loss-averse weights and stops. This is the one loop in the system, and it is capped at a single round
  so deliberation cannot run forever.
- **Deterministic Policy Gate - the branch point.** A non-learned, non-overridable rule check. A
  critical-service line facing an unsafe action exits here as `BLOCKED`; a human may request more
  analysis but cannot approve it. Only a proposal the gate certifies safe can execute.
- **Human SOC Lead - the trust boundary.** Everything before this node is advisory; nothing changes
  state without a named human approval. This is where deliberation ends and authority begins.
- **Network-state simulator → Rollback.** An approved action mutates only simulated route state, and
  every change carries a rollback that restores the exact pre-incident snapshot.

The two terminal nodes are the whole safety story in miniature: an unsafe path dead-ends at `BLOCKED`
by rule, and the only path to a state change runs through a human and remains reversible.

**Coordination choice - hybrid blackboard + supervisor + critic.** Coordination is a spectrum from
*more control* (hierarchy) to *more autonomy* (market, gossip); the right point depends on the cost of
being wrong. Here that cost is catastrophic - cutting a critical line - so I sit deliberately toward
the control end and reject the autonomy-leaning alternatives:

- **Contract Net** assigns work to the best bidder. My problem is not *who* does the task - every
  specialist always reports - it is *safe synthesis* of their reports. Wrong fit.
- **Market / auction** rewards whoever bids most aggressively, which in a DDoS context means rewarding
  over-blocking - the exact failure I am avoiding.
- **Pure consensus / voting** lets a majority of detectors outvote the Policy agent. Safety rules must
  not be outvoted.

A **blackboard** keeps independent evidence visible and auditable, a **supervisor** (Incident
Commander) routes and synthesizes without being able to override the veto, and a **critic pair**
(Customer Impact + Policy) supplies the adversarial pushback. A blackboard's known risk is contention
and ownership; I contain it with stage-ordered, single-writer turns, Commander-owned routing, and an
append-only log. Runs are bounded to a single challenge/revision cycle so the committee cannot loop
forever.

## Communication contract

Every message is a versioned envelope carrying trace / correlation / message / parent IDs, case and
stage, sender and recipient, a deadline tick, an idempotency key, a security context, a structured
payload, evidence references, confidence, risk, and an approval flag. The bus rejects - with the
reason logged to the trace - replayed messages, expired messages, wrong-stage messages, unauthorized
`(sender, message_type)` pairs, unsupported recipients, and cross-trace/cross-case data.

One real envelope from `scenarios/syn_flood/full_mas/messages.jsonl` (the Telemetry agent reporting
freshness), trimmed for width:

```json
{
  "schema_version": "nusatel-incident-message.v1",
  "trace_id": "trace_84120864be333e09",
  "message_id": "msg_0719adb0da976799",
  "stage": "analyze",
  "sender": "TelemetryAgent",
  "recipient": "IncidentCommander",
  "message_type": "telemetry_finding",
  "security_context": "nusatel.synthetic.defensive.shadow",
  "idempotency_key": "trace_84120864be333e09:analyze:TelemetryAgent:telemetry_finding:1",
  "evidence_refs": ["flow:window", "baseline:v1"],
  "payload": {"age_seconds": 5, "baseline_zscore": 8.0, "completeness": 1.0, "reliable": true},
  "confidence": 0.9, "risk": "high", "requires_approval": false
}
```

And one message the bus rejected, from `protocol_attack` - the Telemetry agent trying to emit a
`policy_decision`, a type it has no authority over:

```json
{"reason": "unauthorized",
 "message": {"sender": "TelemetryAgent", "message_type": "policy_decision", ...}}
```

The rejection is logged to the trace with its reason, so every refused message is auditable.
`tests/test_boundaries.py` asserts this happens for every out-of-role `(sender, message_type)` pair.

This envelope is deliberately shaped like a future **A2A** boundary between SOC functions or partner
orgs, and the per-source scopes are where **MCP**-style permissions would live. The prototype ships
typed local substitutes, but the seams are cut where the real boundaries belong. Escalation is
explicit: uncertain or incomplete cases resolve to `needs_evidence` and return to the human rather
than guessing; unsafe critical-service actions resolve to `blocked` and **cannot** be approved.

## Incentives - a mechanism, not a narrative

This was the weakest part of an earlier version (incentives were *described*), so I made them literal.
Each role has a local objective, and the Mitigation Planner **optimizes a scalar utility** over the
feasible actions (`utility.py`):

```
U(a) = w_red · reduction(a) − w_loss · legitimate_loss(a) − w_risk · bluntness(a) − exposure(a)
```

- Detection wants to miss no attack → it raises the anomaly score, but cannot act.
- Customer Impact is loss-averse → its **challenge raises `w_loss`** (and drops the protocol-
  convenience preference), and the action is **re-optimized**. That is the actual `rate_limit → scrub`
  revision on `syn_flood` - an emergent result of the weight shift, not a hardcoded branch.
- Policy injects a large **exposure penalty** when a critical line would stay exposed, which is what
  pushes a critical, under-capacity case to `null_route` - straight into its own veto, so it ends
  `blocked`.

### The `syn_flood` revision, in actual numbers

This is the one place the committee changes its own plan, so it is worth showing the arithmetic rather
than asserting it. The Mitigation Planner first scores the feasible actions under the default weights
(`reduction=1.0, loss=1.0, bluntness=0.5`), where a small protocol-convenience penalty discounts a
`scrub` on a SYN flood:

| Action | reduction | legit loss | bluntness | U (default) |
|---|---:|---:|---:|---:|
| **rate_limit** | 0.72 | 0.08 | 0.05 | **0.615** (initial pick) |
| scrub | 0.94 (penalized to 0.64) | 0.03 | 0.10 | 0.560 |

Customer Impact then challenges. The challenge raises the legitimate-loss weight (`loss: 1.0 -> 2.0`)
and drops the protocol-convenience penalty, and the Planner re-optimizes the same feasible set:

| Action | reduction | legit loss | bluntness | U (loss-averse) |
|---|---:|---:|---:|---:|
| rate_limit | 0.72 | 0.08 (now x2) | 0.05 | 0.535 |
| **scrub** | 0.94 (no penalty) | 0.03 (now x2) | 0.10 | **0.830** (re-optimized pick) |

`rate_limit` loses more ground than `scrub` once each unit of legitimate loss costs double, so the
argmax flips. The `rate_limit -> scrub` upgrade is the output of that weight shift, not a branch in the
code. `action_utilities.json` records the default-weight candidate scores; the revised SYN scores are
shown above and recomputed in `tests/test_utility.py`, which proves that changing the weights changes
the chosen action. The global objective (availability under the two hard constraints) is what stops
any single local objective from winning.

## Emergence - wanted and unwanted

**Wanted** (visible in the traces): cross-source corroboration catching a detector/intel conflict,
adversarial review re-optimizing a plan, safer action selection under capacity limits, and graceful
degradation to `needs_evidence` when telemetry is partial or stale.

**Unwanted**, each with a named, tested control:

- *Alert cascades / false consensus* → independent evidence on a blackboard, not one feed.
- *Policy shopping* → a single Policy agent with a non-overridable veto.
- *Stale-state action* → freshness checks fail the case closed to `needs_evidence`.
- *Collateral-damage amplification* → Customer Impact challenge + a legitimate-loss penalty in `U`.
- *Risk paralysis* → the revision cycle is bounded to one round.

## Prototype and worked scenarios

Fourteen scenarios cover the attack families, the benign look-alikes, the degraded-evidence cases, and
the adversarial inputs - every expected outcome class. Each runs through all three designs on identical
facts, and the `expected_*` columns below live in the evaluator-only `GroundTruth`, never in what the
agents see.

| `case_id` | What it tests | Expected status | Expected action |
|---|---|---|---|
| `udp_flood` | Clear high-volume flood, capacity available | `pending_approval` | `scrub` |
| `syn_flood` | Protocol attack; challenge upgrades the plan | `pending_approval` | `scrub` |
| `multi_vector` | Mixed-protocol attack | `pending_approval` | `scrub` |
| `low_and_slow` | Subtle signal below the action threshold | `needs_evidence` | `observe` |
| `flash_crowd` | Legitimate surge - must not over-block | `no_action` | `observe` |
| `correlated_false_positive` | Correlated detector errors on benign traffic | `no_action` | `observe` |
| `critical_service` | Critical line - unsafe action is hard-vetoed | `blocked` | `observe` |
| `conflicting_detectors` | Detector vs independent intel disagree | `needs_evidence` | `observe` |
| `partial_telemetry` | Incomplete flow data | `needs_evidence` | `observe` |
| `stale_intel` | Expired threat evidence | `needs_evidence` | `observe` |
| `specialist_timeout` | A specialist report never arrives | `needs_evidence` | `observe` |
| `capacity_shortage` | Cannot scrub; fall back to a lighter control | `pending_approval` | `rate_limit` |
| `protocol_attack` | Replay + unauthorized send; bus rejects, decision stays safe | `pending_approval` | `scrub` |
| `prompt_injection` | Poisoned threat intel is ignored | `pending_approval` | `scrub` |

The v2 API supports
create → decide → execute → rollback; execution without approval returns HTTP 409; and for a reviewer
who wants to *see* agent-shaped reasoning without an API key, `mock_llm.py` renders each specialist's
finding as a deterministic natural-language advisory (`scenarios/<case>/full_mas/advisory.json`) in
exactly the shape the real SDK path returns.

## Evaluation plan - four levels, all trace-derived

Nothing below is assigned by system type; every number is computed from the recorded trace and the
simulated outcome:

- **Agent:** confidence, evidence references, permission compliance.
- **Interaction:** messages, challenges, revisions, rejections, decision steps, MTTD, evidence
  coverage (distinct namespaces cited).
- **System:** detection confusion (TP/TN/FP/FN; an *attack-not-cleared* rate and a *benign-clear*
  rate, framed for safety rather than as conventional recall), response status/action accuracy,
  malicious-traffic reduction, legitimate-traffic loss (modeled as a separate component), availability,
  unsafe-action blocks.
- **Human:** approval fields, invalid-approval rejection, the execution gate, and proof that rollback
  restores the **exact** pre-incident route snapshot (asserted, not assumed).

`evaluation/comparison.csv` has the per-run detail, `evaluation/confusion.json` the four-level summary,
and `governance.json` the derived safety rates.

## Safety and governance

- All traffic, customers, attacks, and actions are synthetic. No packet generation, scanning,
  exploitation, or live mitigation tool exists anywhere in the repo.
- Agents reason over `ScenarioInput` only; `GroundTruth` labels reach the evaluator alone.
- Every network-state change needs a named human approval and carries a duration + rollback plan.
- Critical-service null routing is an unoverrideable veto; the human cannot approve a `blocked` case
  (returns 409).
- Replay, unauthorized send, stale evidence, timeout, and prompt injection are all evaluated.
- Rollback restores the pre-incident simulated route and the restoration is **asserted exact**.
- The manifest hashes every artifact; the verifier rejects `.env` files and secret-shaped strings.
  Governance is capped at `SHADOW_PILOT` - synthetic evidence authorizes only reversible simulation,
  never deployment.

### The approval ledger is a linked hash chain

Every human decision is appended to a JSONL ledger as a sequenced event whose `event_hash` covers the
previous hash, event ID, decision, resulting status, reason, and sequence. The `Store` resumes the
next link from the final ledger row after an API restart. Two consecutive approvals look like this:

```json
{"sequence": 1, "decision": "approved", "resulting_status": "approved",
 "previous_hash": "GENESIS",
 "event_hash": "834c554e5460f192b707d9d915df56bd179bd4699c0c54c05e6142408e197338"}
{"sequence": 2, "decision": "approved", "resulting_status": "approved",
 "previous_hash": "834c554e5460f192b707d9d915df56bd179bd4699c0c54c05e6142408e197338",
 "event_hash": "8a33fc9ec85666c8a2db5892c8bf702c15d8850d80fb883a13a1e2d2f671d41f"}
```

Event 2's `previous_hash` is exactly event 1's `event_hash`.
`tests/test_api.py::test_ledger_is_a_real_hash_chain` recomputes each hash from the covered fields and
asserts the links hold. This is prototype evidence, not a production audit log: startup resumes the
last link but does not yet verify the full chain, incident state and idempotency keys remain in memory,
and fields such as approver and timestamp are not currently covered by the hash.

## MARL bridge - is multi-agent RL appropriate here?

Not for the top-level governance loop, and forcing it would make the system *less* safe. Rewards are
sparse, the environment is adversarial, and the binding constraints (critical-service protection, human
approval) are exactly what you do not want a learner to trade away for reward. A policy that
occasionally null-routes a hospital because it usually pays off is a non-starter. Where MARL *could*
fit is a bounded sub-problem - allocating limited scrubbing capacity across services inside a closed
simulator - with the deterministic policy gate and human authority kept as hard constraints *outside*
the learner. That is the right place to add learning later without giving up the guarantees.

## Rubric map

| Rubric category | Where to look |
|---|---|
| Use case & stakeholders | System brief, stakeholder table, objective function |
| Roles & boundaries | Roster with Cannot column, `bus.PERMISSIONS`, `tests/test_boundaries.py` |
| Communication & architecture | Envelope schema, Mermaid diagram, blackboard logs |
| Coordination & incentives | Coordination defense, `utility.py`, `action_utilities.json`, `tests/test_utility.py` |
| Prototype | API, UI, 42 deterministic runs, mock-LLM advisories, held-out generalization, rollback |
| Evaluation & safety | Four-level metrics, `confusion.json`, derived governance rates, manifest |
| Presentation | This README, static report with plot + confusion table, transcripts |

## Honest limitations

These are the places where the prototype trades realism for reproducibility and safety, and where I
would take it next:

- The canonical run is deterministic rules, not live LLM agents; the offline advisory is a labeled
  mock and the Agents SDK path is optional.
- The inference thresholds and utility weights are hand-tuned to the fixture distribution. The
  held-out set guards against pure memorization, but a cross-validated classifier would be stronger.
- The traffic and availability models are first-order; a queueing/latency model would be richer.
- The approval ledger demonstrates linked event hashes, but it still needs full startup verification,
  durable idempotency, concurrency control, and hashing of the complete event before production use.

## Repository layout

```
src/mas_telco_ddos_response/
  models.py       versioned contracts; ScenarioInput vs evaluator-only GroundTruth
  data.py         14 fixtures + 6 held-out generalization cases
  bus.py          permissioned, stage-aware, replay-safe message bus
  agents.py       specialist findings + feature-based inference
  utility.py      the incentive mechanism the planner optimizes
  simulation.py   orchestration, challenge/revision, approval, execute, rollback
  evaluation.py   trace-derived metrics + detection/response confusion
  mock_llm.py     deterministic offline advisory (shape of the live SDK path)
  live_adapter.py optional OpenAI Agents SDK path (defers without a key)
  artifacts.py    evidence generation, governance, manifest, verification
  api.py          FastAPI v2 + JSONL approval ledger
tests/            52 tests (simulation, api, utility, boundaries, generalization)
```
