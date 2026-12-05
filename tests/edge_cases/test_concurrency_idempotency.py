"""Concurrency, idempotency, and duplicate-payload conflict tests under SQLite WAL."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor


def test_idempotent_reingest_and_conflict_409(app_client) -> None:
    payload = {
        "external_call_id": "IDEM-CALL-001",
        "agent_id": "agent-1",
        "turns": [
            {"speaker": "agent", "text": "Hello, I am an AI assistant and this call is being recorded."},
            {"speaker": "user", "text": "Okay thanks."},
        ],
    }

    r1 = app_client.post("/api/v1/calls/ingest", json=payload)
    assert r1.status_code == 201
    assert r1.json()["ingest_status"] == "created"
    audit_id_1 = r1.json()["audit_run"]["id"]

    # Exact duplicate -> 200 idempotent replay, same AuditRun ID
    r2 = app_client.post("/api/v1/calls/ingest", json=payload)
    assert r2.status_code == 200
    assert r2.json()["ingest_status"] == "idempotent_replay"
    assert r2.json()["audit_run"]["id"] == audit_id_1

    # Conflicting payload for same external_call_id -> 409 Conflict
    modified = {
        **payload,
        "turns": [
            {"speaker": "agent", "text": "Tampered transcript!"},
        ],
    }
    r3 = app_client.post("/api/v1/calls/ingest", json=modified)
    assert r3.status_code == 409
    assert r3.json()["detail"]["error"] == "PAYLOAD_CONFLICT"


def test_concurrent_duplicate_and_unique_writes_with_serialized_coordinator(app_client) -> None:
    dup_payload = {
        "external_call_id": "CONC-DUP-999",
        "agent_id": "agent-conc",
        "turns": [
            {"speaker": "agent", "text": "Hello, I am an AI assistant and this call is being recorded."},
            {"speaker": "user", "text": "Great."},
        ],
    }

    def post_dup(_: int) -> int:
        return app_client.post("/api/v1/calls/ingest", json=dup_payload).status_code

    with ThreadPoolExecutor(max_workers=8) as pool:
        statuses = list(pool.map(post_dup, range(16)))

    assert statuses.count(201) == 1
    assert statuses.count(200) == 15

    # Concurrent distinct calls + concurrent reads
    def post_unique(idx: int) -> int:
        resp = app_client.post(
            "/api/v1/calls/ingest",
            json={
                "external_call_id": f"CONC-UNIQ-{idx}",
                "agent_id": "agent-conc",
                "turns": [
                    {"speaker": "agent", "text": "Hello, this call is being recorded by our AI assistant."},
                    {"speaker": "user", "text": f"Checking status #{idx}."},
                ],
            },
        )
        return resp.status_code

    with ThreadPoolExecutor(max_workers=8) as pool:
        uniq_statuses = list(pool.map(post_unique, range(24)))

    assert all(code == 201 for code in uniq_statuses)
