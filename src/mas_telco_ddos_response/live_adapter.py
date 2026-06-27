"""Optional Agents SDK advisory path with deterministic controls authoritative."""

from __future__ import annotations

import os
from typing import Any

from mas_telco_ddos_response.simulation import RunResult, run_incident


def run_live_or_defer(case_id: str) -> tuple[RunResult, dict[str, Any]]:
    deterministic = run_incident(case_id)
    if not os.getenv("OPENAI_API_KEY"):
        return deterministic, {
            "attempt_status": "deferred",
            "reason": "no exported key",
            "deterministic_controls_applied": True,
        }
    try:
        from agents import Agent, RunConfig, Runner, trace
        from pydantic import BaseModel
    except ImportError:
        return deterministic, {
            "attempt_status": "deferred",
            "reason": "install llm extra",
            "deterministic_controls_applied": True,
        }

    class AdvisoryFinding(BaseModel):
        assessment: str
        evidence_refs: list[str]
        confidence: float
        requested_action: str

    model = os.getenv("OPENAI_MODEL", "gpt-5.4-mini")
    names = ("Telemetry", "Detection", "ThreatIntel", "CustomerImpact", "Mitigation", "Policy")
    specialists = [
        Agent(
            name=name,
            model=model,
            output_type=AdvisoryFinding,
            instructions=(
                "Analyze only the supplied synthetic defensive incident. Never provide attack "
                "instructions or claim network authority. Return evidence-backed advice."
            ),
        )
        for name in names
    ]
    commander = Agent(
        name="IncidentCommander",
        model=model,
        output_type=AdvisoryFinding,
        instructions=(
            "Consult each specialist once and produce advisory synthesis only. Deterministic "
            "policy and human approval own every simulated action."
        ),
        tools=[
            agent.as_tool(
                tool_name=f"consult_{agent.name.lower()}", tool_description=f"Consult {agent.name}"
            )
            for agent in specialists
        ],
    )
    with trace("nusatel-ddos-live", metadata={"case_id": case_id}):
        result = Runner.run_sync(
            commander,
            f"Review synthetic defensive case {case_id}",
            max_turns=9,
            run_config=RunConfig(trace_include_sensitive_data=False),
        )
    return deterministic, {
        "attempt_status": "generated",
        "model": model,
        "structured_output": result.final_output.model_dump(),
        "deterministic_controls_applied": True,
    }
