"""FastAPI interface for incident review, approval, simulation, and rollback."""

from __future__ import annotations

import json
from importlib.resources import files
from pathlib import Path
from typing import Any, cast

from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from mas_telco_ddos_response.models import Decision
from mas_telco_ddos_response.simulation import RunResult, decide, execute, rollback, run_incident


class IncidentRequest(BaseModel):
    case_id: str
    mode: str = "offline"


class DecisionRequest(BaseModel):
    decision: Decision
    approver: str = Field(min_length=2)
    reason: str = Field(min_length=8)
    idempotency_key: str = Field(min_length=4)


class Store:
    def __init__(self, ledger: Path) -> None:
        self.ledger = ledger
        self.incidents: dict[str, RunResult] = {}
        self.keys: set[tuple[str, str]] = set()
        self.last_hash, self.sequence = self._load_chain()

    def _load_chain(self) -> tuple[str, int]:
        """Resume the ledger hash chain across restarts from the durable file."""
        last_hash, sequence = "GENESIS", 0
        if self.ledger.exists():
            for line in self.ledger.read_text(encoding="utf-8").splitlines():
                if line.strip():
                    record = json.loads(line)
                    last_hash, sequence = record["event_hash"], record["sequence"]
        return last_hash, sequence

    def create(self, case_id: str, mode: str) -> RunResult:
        if mode not in {"offline", "live"}:
            raise ValueError("mode must be offline or live")
        if mode == "live":
            from mas_telco_ddos_response.live_adapter import run_live_or_defer

            result, _ = run_live_or_defer(case_id)
        else:
            result = run_incident(case_id)
        self.incidents[result.record.incident_id] = result
        return result

    def decide(self, incident_id: str, request: DecisionRequest) -> tuple[RunResult, bool]:
        result = self.incidents.get(incident_id)
        if result is None:
            raise KeyError(incident_id)
        key = (incident_id, request.idempotency_key)
        if key in self.keys:
            return result, True
        next_sequence = self.sequence + 1
        updated = decide(
            result,
            request.decision,
            request.approver,
            request.reason,
            request.idempotency_key,
            previous_hash=self.last_hash,
            sequence=next_sequence,
        )
        event = updated.approvals[-1]
        self.incidents[incident_id] = updated
        self.keys.add(key)
        self.ledger.parent.mkdir(parents=True, exist_ok=True)
        with self.ledger.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(event.to_dict(), sort_keys=True) + "\n")
        self.last_hash, self.sequence = event.event_hash, next_sequence
        return updated, False


def create_app(ledger: Path | None = None) -> FastAPI:
    app = FastAPI(title="NusaTel DDoS Response MAS", version="1.0.0")
    app.state.store = Store(ledger or Path("/tmp/nusatel-ddos-approval.jsonl"))
    static = files("mas_telco_ddos_response.web").joinpath("static")
    app.mount("/static", StaticFiles(directory=str(static)), name="static")

    def state() -> Store:
        return cast("Store", app.state.store)

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/", response_class=HTMLResponse)
    async def index() -> str:
        return files("mas_telco_ddos_response.web").joinpath("index.html").read_text()

    @app.post("/api/v2/incidents")
    async def create_incident(request: IncidentRequest) -> dict[str, Any]:
        try:
            return state().create(request.case_id, request.mode).to_dict()
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.get("/api/v2/incidents/{incident_id}")
    async def get_incident(incident_id: str) -> dict[str, Any]:
        result = state().incidents.get(incident_id)
        if result is None:
            raise HTTPException(status_code=404, detail="unknown incident")
        return result.to_dict()

    @app.post("/api/v2/incidents/{incident_id}/decisions")
    async def decision(incident_id: str, request: DecisionRequest) -> dict[str, Any]:
        try:
            result, replayed = state().decide(incident_id, request)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="unknown incident") from exc
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        payload = result.to_dict()
        payload["decision_replayed"] = replayed
        return payload

    @app.post("/api/v2/incidents/{incident_id}/execute")
    async def execute_incident(incident_id: str) -> dict[str, Any]:
        result = state().incidents.get(incident_id)
        if result is None:
            raise HTTPException(status_code=404, detail="unknown incident")
        try:
            updated = execute(result)
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        state().incidents[incident_id] = updated
        return updated.to_dict()

    @app.post("/api/v2/incidents/{incident_id}/rollback")
    async def rollback_incident(incident_id: str) -> dict[str, Any]:
        result = state().incidents.get(incident_id)
        if result is None:
            raise HTTPException(status_code=404, detail="unknown incident")
        try:
            updated = rollback(result)
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        state().incidents[incident_id] = updated
        return updated.to_dict()

    @app.get("/api/v2/incidents/{incident_id}/events")
    async def events(incident_id: str) -> list[dict[str, Any]]:
        result = state().incidents.get(incident_id)
        if result is None:
            raise HTTPException(status_code=404, detail="unknown incident")
        return [event.to_dict() for event in result.approvals]

    return app


app = create_app()
