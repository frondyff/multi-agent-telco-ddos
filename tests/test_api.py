from pathlib import Path
from typing import Any

import anyio
import httpx

from mas_telco_ddos_response.api import create_app


async def sequence(ledger: Path) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    transport = httpx.ASGITransport(app=create_app(ledger))
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        created = (await client.post("/api/v2/incidents", json={"case_id": "udp_flood"})).json()
        incident_id = created["record"]["incident_id"]
        body = {
            "decision": "approved",
            "approver": "soc_lead",
            "reason": "Scoped synthetic scrubbing approved.",
            "idempotency_key": "decision-1",
        }
        approved = await client.post(f"/api/v2/incidents/{incident_id}/decisions", json=body)
        replayed = await client.post(f"/api/v2/incidents/{incident_id}/decisions", json=body)
        executed = await client.post(f"/api/v2/incidents/{incident_id}/execute")
    return approved.json(), replayed.json(), executed.json()


def test_api_approval_is_durable_and_idempotent(tmp_path: Path) -> None:
    approved, replayed, executed = anyio.run(sequence, tmp_path / "ledger.jsonl")
    assert approved["record"]["status"] == "approved"
    assert replayed["decision_replayed"] is True
    assert executed["record"]["status"] == "executed"
    assert (tmp_path / "ledger.jsonl").read_text().count("\n") == 1


async def two_approvals(ledger: Path) -> None:
    transport = httpx.ASGITransport(app=create_app(ledger))
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        for index, case_id in enumerate(("udp_flood", "multi_vector")):
            created = (await client.post("/api/v2/incidents", json={"case_id": case_id})).json()
            incident_id = created["record"]["incident_id"]
            await client.post(
                f"/api/v2/incidents/{incident_id}/decisions",
                json={
                    "decision": "approved",
                    "approver": "soc_lead",
                    "reason": "Scoped synthetic scrubbing approved.",
                    "idempotency_key": f"decision-{index}",
                },
            )


def test_ledger_is_a_real_hash_chain(tmp_path: Path) -> None:
    import json
    from hashlib import sha256

    ledger = tmp_path / "ledger.jsonl"
    anyio.run(two_approvals, ledger)
    rows = [json.loads(line) for line in ledger.read_text().splitlines() if line.strip()]
    assert len(rows) == 2
    # Sequence increments and each event links to the previous event's hash.
    assert [row["sequence"] for row in rows] == [1, 2]
    assert rows[0]["previous_hash"] == "GENESIS"
    assert rows[1]["previous_hash"] == rows[0]["event_hash"]
    # Each event_hash is recomputable from its contents (tamper-evident).
    for row in rows:
        raw = (
            f"{row['previous_hash']}|{row['event_id']}|{row['decision']}|"
            f"{row['resulting_status']}|{row['reason']}|{row['sequence']}"
        )
        assert sha256(raw.encode()).hexdigest() == row["event_hash"]


async def blocked_attempt() -> httpx.Response:
    transport = httpx.ASGITransport(app=create_app())
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        created = (
            await client.post("/api/v2/incidents", json={"case_id": "critical_service"})
        ).json()
        incident_id = created["record"]["incident_id"]
        return await client.post(
            f"/api/v2/incidents/{incident_id}/decisions",
            json={
                "decision": "approved",
                "approver": "soc_lead",
                "reason": "Attempt to bypass critical-service veto.",
                "idempotency_key": "blocked-1",
            },
        )


def test_blocked_action_returns_409() -> None:
    response = anyio.run(blocked_attempt)
    assert response.status_code == 409


async def execution_without_approval() -> httpx.Response:
    transport = httpx.ASGITransport(app=create_app())
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        created = (await client.post("/api/v2/incidents", json={"case_id": "udp_flood"})).json()
        return await client.post(f"/api/v2/incidents/{created['record']['incident_id']}/execute")


def test_execution_without_approval_returns_409() -> None:
    assert anyio.run(execution_without_approval).status_code == 409
