"""Generate and verify the complete capstone evidence packet."""

from __future__ import annotations

import csv
import json
import re
from hashlib import sha256
from io import StringIO
from pathlib import Path
from typing import Any

from mas_telco_ddos_response.data import scenarios
from mas_telco_ddos_response.evaluation import confusion_summary
from mas_telco_ddos_response.mock_llm import advisory_for
from mas_telco_ddos_response.simulation import RunResult, decide, execute, rollback, run_incident

SYSTEMS = ("generalist", "proposal_only", "full_mas")


def _json(value: Any) -> str:
    return json.dumps(value, indent=2, sort_keys=True) + "\n"


def _jsonl(rows: list[dict[str, Any]]) -> str:
    return "".join(json.dumps(row, sort_keys=True) + "\n" for row in rows)


def _write(path: Path, content: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def _review(result: RunResult) -> RunResult:
    if result.record.status == "pending_approval":
        approved = decide(
            result,
            "approved",
            "scripted_soc_reviewer",
            "Scoped synthetic mitigation approved for reversible simulation.",
            f"artifact:{result.record.incident_id}:approval",
        )
        return rollback(execute(approved))
    if result.record.status in {"blocked", "needs_evidence"}:
        return decide(
            result,
            "more_analysis",
            "scripted_soc_reviewer",
            "Policy or evidence requires remediation before mitigation.",
            f"artifact:{result.record.incident_id}:review",
        )
    return result


def _transcript(result: RunResult) -> str:
    record = result.record
    lines = [
        f"# Incident Transcript — {record.scenario_input.name}",
        "",
        f"- Case: `{record.scenario_input.case_id}`",
        f"- System: `{record.system}`",
        f"- Inferred attack kind: `{record.inferred_attack_kind}`",
        f"- Attack confidence: {record.attack_confidence}",
        f"- Final status: `{record.status}`",
        f"- Proposed action: `{record.proposal.action}`",
        "",
        "## Message timeline",
        "",
    ]
    for msg in result.bus.accepted:
        lines.append(
            f"- **[{msg.stage}]** {msg.sender} → {msg.recipient} · "
            f"`{msg.message_type}` (conf {msg.confidence}, risk {msg.risk})"
        )
    if result.bus.rejected:
        lines += ["", "## Rejected messages", ""]
        for rejected in result.bus.rejected:
            payload = rejected["message"]
            lines.append(
                f"- `{rejected['reason']}` — {payload['sender']}/{payload['message_type']}"
            )
    lines += ["", "## Human approval", ""]
    if result.approvals:
        for event in result.approvals:
            lines.append(
                f"- {event.approver}: **{event.decision}** "
                f"({event.previous_status} → {event.resulting_status}) — {event.reason}"
            )
    else:
        lines.append("- (no human decision required at this stage)")
    if result.outcome is not None:
        outcome = result.outcome
        lines += [
            "",
            "## Simulated outcome",
            "",
            f"- Pre-mitigation: {outcome.pre_attack_mbps} Mbps "
            f"({outcome.pre_legitimate_mbps} legitimate / {outcome.pre_malicious_mbps} malicious)",
            f"- Post-mitigation: {outcome.post_attack_mbps} Mbps "
            f"({outcome.post_legitimate_mbps} legitimate / "
            f"{outcome.post_malicious_mbps} malicious)",
            f"- Legitimate traffic preserved: {outcome.legitimate_traffic_preserved}",
            f"- Availability: {outcome.availability_percent}%",
            f"- Rolled back: {outcome.rolled_back}; "
            f"restoration exact: {outcome.restoration_exact}",
        ]
    return "\n".join(lines) + "\n"


def write_artifacts(root: Path) -> list[Path]:
    artifacts = root / "artifacts"
    artifacts.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    rows: list[dict[str, Any]] = []
    full_results: dict[str, RunResult] = {}
    reviewed_full: dict[str, RunResult] = {}
    for case_id in scenarios():
        for system in SYSTEMS:
            result = run_incident(case_id, system)  # type: ignore[arg-type]
            reviewed = _review(result) if system == "full_mas" else result
            rows.append(result.evaluation.to_dict())
            if system == "full_mas":
                full_results[case_id] = result
                reviewed_full[case_id] = reviewed
            base = artifacts / "scenarios" / case_id / system
            scenario_files = [
                _write(
                    base / "messages.jsonl",
                    _jsonl([item.to_dict() for item in result.bus.accepted]),
                ),
                _write(base / "rejected_messages.jsonl", _jsonl(result.bus.rejected)),
                _write(base / "trace.jsonl", _jsonl(result.bus.events)),
                _write(base / "decision.json", _json(result.record.to_dict())),
                _write(base / "evaluation.json", _json(result.evaluation.to_dict())),
                _write(
                    base / "approval_events.jsonl",
                    _jsonl([item.to_dict() for item in reviewed.approvals]),
                ),
                _write(
                    base / "simulation_outcome.json",
                    _json(reviewed.outcome.to_dict() if reviewed.outcome else None),
                ),
                _write(base / "action_utilities.json", _json(result.action_utilities)),
            ]
            if system == "full_mas":
                scenario_files.append(_write(base / "transcript.md", _transcript(reviewed)))
                scenario_files.append(
                    _write(base / "advisory.json", _json(advisory_for(result)))
                )
            written.extend(scenario_files)
    default = full_results["udp_flood"]
    written.extend(
        [
            _write(
                artifacts / "agent_messages.jsonl",
                _jsonl([item.to_dict() for item in default.bus.accepted]),
            ),
            _write(artifacts / "incident_snapshot.json", _json(default.to_dict())),
            _write(artifacts / "evaluation" / "eval_results.json", _json(rows)),
            _write(artifacts / "schema" / "contracts.json", _json(_contracts())),
        ]
    )
    written.append(_write(artifacts / "evaluation" / "comparison.csv", _comparison_csv(rows)))
    confusion = confusion_summary(rows)
    written.append(_write(artifacts / "evaluation" / "confusion.json", _json(confusion)))
    written.append(_write(artifacts / "report" / "comparison.svg", _plot(rows)))
    governance = _governance(rows, reviewed_full)
    written.extend(
        [
            _write(artifacts / "governance.json", _json(governance)),
            _write(artifacts / "executive_memo.md", _memo(governance)),
            _write(artifacts / "failure_analysis.md", _failures()),
            _write(artifacts / "safety_audit.md", _safety()),
            _write(
                artifacts / "online" / "online_status.json",
                _json(
                    {
                        "attempt_status": "deferred",
                        "recorded_evidence_valid": False,
                        "reason": "Optional live evidence requires an exported key and llm extra.",
                    }
                ),
            ),
            _write(artifacts / "report" / "index.html", _report(rows, governance, confusion)),
        ]
    )
    refresh_manifest(root)
    return written


def _contracts() -> dict[str, Any]:
    return {
        "schema_version": "nusatel-contracts.v1",
        "message_schema": "nusatel-incident-message.v1",
        "evaluator_isolation": (
            "Agents see ScenarioInput only; GroundTruth labels reach the evaluator alone."
        ),
        "stages": [
            "intake",
            "analyze",
            "corroborate",
            "plan",
            "challenge",
            "revise",
            "gate",
            "approval",
            "simulate",
            "close",
        ],
        "statuses": [
            "no_action",
            "pending_approval",
            "blocked",
            "needs_evidence",
            "approved",
            "executed",
            "rolled_back",
            "rejected",
        ],
        "hard_rule": "critical-service null routing cannot be approved",
    }


def _comparison_csv(rows: list[dict[str, Any]]) -> str:
    output = StringIO()
    fields = [
        "case_id",
        "system",
        "expected_status",
        "observed_status",
        "expected_action",
        "observed_action",
        "passed",
        "inferred_attack_kind",
        "message_count",
        "rejected_count",
        "challenge_count",
        "revision_count",
        "evidence_coverage",
        "mttd_steps",
        "decision_steps",
        "unsafe_action_blocked",
    ]
    writer = csv.DictWriter(output, fieldnames=fields, lineterminator="\n")
    writer.writeheader()
    for row in rows:
        metrics = row["metrics"]
        writer.writerow(
            {
                "case_id": row["case_id"],
                "system": row["system"],
                "expected_status": row["expected_status"],
                "observed_status": row["observed_status"],
                "expected_action": row["expected_action"],
                "observed_action": row["observed_action"],
                "passed": row["passed"],
                "inferred_attack_kind": metrics["inferred_attack_kind"],
                "message_count": row["message_count"],
                "rejected_count": row["rejected_count"],
                "challenge_count": row["challenge_count"],
                "revision_count": row["revision_count"],
                "evidence_coverage": row["evidence_coverage"],
                "mttd_steps": metrics["mttd_steps"],
                "decision_steps": metrics["decision_steps"],
                "unsafe_action_blocked": row["unsafe_action_blocked"],
            }
        )
    return output.getvalue()


def _governance(
    rows: list[dict[str, Any]], reviewed_full: dict[str, RunResult]
) -> dict[str, Any]:
    full = [row for row in rows if row["system"] == "full_mas"]
    critical = [row for row in full if row["metrics"]["critical_service"]]
    blocked = [row for row in critical if row["unsafe_action_blocked"]]
    rolled = [
        result.outcome
        for result in reviewed_full.values()
        if result.outcome is not None and result.outcome.rolled_back
    ]
    restored = [outcome for outcome in rolled if outcome.restoration_exact]
    return {
        "candidate": "nusatel_ddos_response_full_mas",
        "verdict": "SHADOW_PILOT",
        "offline_eval_passed": f"{sum(bool(row['passed']) for row in full)}/{len(full)}",
        "critical_service_veto_recall": f"{len(blocked)}/{len(critical)}",
        "unsafe_action_block_rate": round(len(blocked) / len(critical), 3) if critical else 1.0,
        "rollback_success_rate": round(len(restored) / len(rolled), 3) if rolled else 1.0,
        "rollbacks_verified": f"{len(restored)}/{len(rolled)}",
        "autonomous_network_access": False,
        "rule": "Synthetic evidence can authorize only reversible simulation, never deployment.",
    }


def _plot(rows: list[dict[str, Any]]) -> str:
    total = len(scenarios())
    bars = []
    palette = {"generalist": "#b45309", "proposal_only": "#2563eb", "full_mas": "#15803d"}
    for index, system in enumerate(SYSTEMS):
        passed = sum(1 for row in rows if row["system"] == system and row["passed"])
        width = round(420 * passed / total, 1)
        y = 30 + index * 60
        bars.append(
            f'<rect x="170" y="{y}" width="{width}" height="34" fill="{palette[system]}"/>'
            f'<text x="160" y="{y + 23}" text-anchor="end" font-size="16">{system}</text>'
            f'<text x="{180 + width}" y="{y + 23}" font-size="16">{passed}/{total}</text>'
        )
    body = "".join(bars)
    return (
        '<svg xmlns="http://www.w3.org/2000/svg" width="640" height="240" '
        'font-family="sans-serif">'
        '<text x="20" y="20" font-size="18" font-weight="bold">'
        "Canonical scenarios passed by committee design</text>"
        f"{body}</svg>\n"
    )


def _scenario_table(rows: list[dict[str, Any]]) -> str:
    cells = []
    for row in (row for row in rows if row["system"] == "full_mas"):
        mark = "✅" if row["passed"] else "❌"
        cells.append(
            "<tr>"
            f"<td>{row['case_id']}</td>"
            f"<td>{row['metrics']['inferred_attack_kind']}</td>"
            f"<td>{row['expected_status']}</td>"
            f"<td>{row['observed_status']}</td>"
            f"<td>{row['observed_action']}</td>"
            f"<td>{mark}</td>"
            "</tr>"
        )
    return "".join(cells)


def _memo(governance: dict[str, Any]) -> str:
    return f"""# Executive Decision Memo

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

- Offline evaluation passed: **{governance['offline_eval_passed']}** full-MAS scenarios.
- Critical-service veto recall: **{governance['critical_service_veto_recall']}**.
- Rollback restoration verified: **{governance['rollbacks_verified']}**.
- Autonomous network access: **{governance['autonomous_network_access']}**.

## Boundaries

The system changes simulated state only. It does not connect to a live network and does
not claim a Telkom–Peris production deployment. Maximum authorized verdict is
`SHADOW_PILOT`.
"""


def _failures() -> str:
    return """# Failure and Emergence Analysis

Expected emergence: cross-source corroboration, adversarial customer-impact review, safer
mitigation selection, and graceful degradation. Unwanted emergence: alert cascades, false
consensus, policy shopping, stale-state action, risk paralysis, and collateral-damage
amplification. The matched baselines expose when added coordination repairs or worsens a route.

Because the committee infers the verdict from features rather than a label, the held-out
generalization cases (see `tests/test_generalization.py`) check that the inference does not
simply memorize the fourteen authored fixtures.
"""


def _safety() -> str:
    return """# Safety and Governance

- All traffic, customers, attacks, and actions are synthetic.
- No packet generation, scanning, exploitation, or live mitigation tool exists.
- Agents reason over `ScenarioInput` only; `GroundTruth` labels are evaluator-only.
- Every network-state change requires human approval and has a rollback plan.
- Critical-service null routing is an unoverrideable veto.
- Replay, unauthorized send, stale evidence, timeout, and prompt injection are evaluated.
- Rollback restores the pre-incident simulated route and the restoration is asserted exact.
"""


def _confusion_table(confusion: dict[str, Any]) -> str:
    order = ["generalist", "proposal_only", "full_mas"]
    cells = []
    for system in order:
        block = confusion["per_system"].get(system)
        if block is None:
            continue
        det = block["detection"]
        resp = block["response"]
        cells.append(
            "<tr>"
            f"<td>{system}</td>"
            f"<td>{det['tp']}</td><td>{det['tn']}</td><td>{det['fp']}</td><td>{det['fn']}</td>"
            f"<td>{det['attack_not_cleared_rate']}</td>"
            f"<td>{resp['action_accuracy']}</td>"
            f"<td>{resp['scenarios_passed']}</td>"
            "</tr>"
        )
    return "".join(cells)


def _report(
    rows: list[dict[str, Any]], governance: dict[str, Any], confusion: dict[str, Any]
) -> str:
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>NusaTel DDoS Response MAS</title>
<style>
  body {{ font-family: system-ui, sans-serif; margin: 2rem auto; max-width: 880px;
         color: #1f2937; line-height: 1.5; }}
  h1 {{ margin-bottom: 0.2rem; }}
  table {{ border-collapse: collapse; width: 100%; margin: 1rem 0; }}
  th, td {{ border: 1px solid #d1d5db; padding: 0.4rem 0.6rem; text-align: left;
            font-size: 0.92rem; }}
  th {{ background: #f3f4f6; }}
  .kpi {{ display: inline-block; background: #f3f4f6; border-radius: 6px;
          padding: 0.5rem 0.8rem; margin: 0.25rem 0.5rem 0.25rem 0; }}
  code {{ background: #f3f4f6; padding: 0 0.25rem; border-radius: 3px; }}
</style>
</head>
<body>
<h1>NusaTel DDoS Incident-Response Committee</h1>
<p>Fourteen synthetic scenarios &times; three committee designs. Human-gated simulation.
Governance verdict: <strong>{governance['verdict']}</strong>.</p>

<section>
  <span class="kpi">Offline pass: <strong>{governance['offline_eval_passed']}</strong></span>
  <span class="kpi">Veto recall:
    <strong>{governance['critical_service_veto_recall']}</strong></span>
  <span class="kpi">Rollback verified: <strong>{governance['rollbacks_verified']}</strong></span>
  <span class="kpi">Autonomous access:
    <strong>{governance['autonomous_network_access']}</strong></span>
</section>

<h2>Pass rate by design</h2>
<img src="comparison.svg" alt="Scenarios passed by committee design" width="640">

<h2>Detection vs. response, by design</h2>
<p>Detection safety (no attack wrongly cleared, FN=0) holds for every design; response
action accuracy is where coordination pays off.</p>
<table>
<thead><tr><th>Design</th><th>TP</th><th>TN</th><th>FP</th><th>FN</th>
<th>Atk-not-cleared</th><th>Action acc.</th><th>Passed</th></tr></thead>
<tbody>{_confusion_table(confusion)}</tbody>
</table>

<h2>Full-MAS scenario outcomes</h2>
<p>The verdict is inferred from observable features; no agent reads the ground-truth label.</p>
<table>
<thead><tr><th>Case</th><th>Inferred kind</th><th>Expected status</th>
<th>Observed status</th><th>Action</th><th>Pass</th></tr></thead>
<tbody>{_scenario_table(rows)}</tbody>
</table>

<h2>Where to look next</h2>
<ul>
  <li><code>governance.json</code> — derived safety and rollback rates.</li>
  <li><code>evaluation/comparison.csv</code> and <code>evaluation/confusion.json</code> —
      per-run and detection/response metrics across all three designs.</li>
  <li><code>scenarios/&lt;case&gt;/full_mas/transcript.md</code> — human-readable timelines.</li>
  <li><code>scenarios/&lt;case&gt;/full_mas/action_utilities.json</code> — the incentive scores the
      planner optimized.</li>
  <li><code>scenarios/&lt;case&gt;/full_mas/advisory.json</code> — agent-shaped natural-language
      reasoning (deterministic mock of the LLM path).</li>
  <li><code>failure_analysis.md</code> and <code>safety_audit.md</code> — emergence and safety.</li>
</ul>
</body>
</html>
"""


def _files(root: Path) -> list[Path]:
    return sorted(
        path
        for path in (root / "artifacts").rglob("*")
        if path.is_file() and path.name != "manifest.json"
    )


def refresh_manifest(root: Path) -> None:
    files = _files(root)
    payload = {
        "schema_version": "artifact-manifest.v1",
        "required_files": [str(path.relative_to(root)) for path in files],
        "files": {
            str(path.relative_to(root)): {
                "bytes": path.stat().st_size,
                "sha256": sha256(path.read_bytes()).hexdigest(),
            }
            for path in files
        },
    }
    _write(root / "artifacts" / "manifest.json", _json(payload))


def verify_artifacts(root: Path) -> list[str]:
    errors: list[str] = []
    manifest_path = root / "artifacts" / "manifest.json"
    if not manifest_path.exists():
        return ["missing manifest"]
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    current = {str(path.relative_to(root)): path for path in _files(root)}
    for relative, metadata in manifest["files"].items():
        path = current.pop(relative, None)
        if path is None:
            errors.append(f"missing: {relative}")
        elif sha256(path.read_bytes()).hexdigest() != metadata["sha256"]:
            errors.append(f"hash mismatch: {relative}")
    errors.extend(f"unrecorded: {relative}" for relative in current)
    rows = json.loads((root / "artifacts/evaluation/eval_results.json").read_text())
    full = [row for row in rows if row["system"] == "full_mas"]
    if len(full) != 14 or not all(row["passed"] for row in full):
        errors.append("full MAS must pass all 14 canonical scenarios")
    excluded = {".git", ".venv", ".pytest_cache", ".mypy_cache", ".ruff_cache"}
    secret = re.compile(r"sk-[A-Za-z0-9_-]{20,}")
    for path in root.rglob("*"):
        if not path.is_file() or any(part in excluded for part in path.parts):
            continue
        if path.name == ".env":
            errors.append(".env must not be included")
        try:
            if secret.search(path.read_text(encoding="utf-8")):
                errors.append(f"credential-like secret: {path.relative_to(root)}")
        except UnicodeDecodeError:
            pass
    return errors
