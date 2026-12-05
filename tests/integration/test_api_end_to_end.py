"""End-to-end REST API integration tests."""

from __future__ import annotations


def test_full_api_workflow_end_to_end(app_client) -> None:
    # 1. Health & WAL verification
    health = app_client.get("/api/v1/health")
    assert health.status_code == 200
    h_data = health.json()
    assert h_data["status"] == "ok"
    assert h_data["sqlite_journal_mode"] == "wal"
    assert h_data["concurrency_model"] == "single-worker-serialized-writer"

    # 2. Dashboard overview populated from seeded data
    overview = app_client.get("/api/v1/dashboard/overview")
    assert overview.status_code == 200
    ov = overview.json()
    assert ov["total_calls"] >= 11
    assert ov["audited_calls"] == ov["total_calls"]
    assert ov["verdict_breakdown"]["EVALUATION_FAILED"] >= 1

    # 3. Call monitoring list & detail
    calls_resp = app_client.get("/api/v1/calls?verdict=VIOLATION")
    assert calls_resp.status_code == 200
    assert calls_resp.json()["total"] >= 1

    detail = app_client.get("/api/v1/calls/CALL-2026-0002")
    assert detail.status_code == 200
    assert detail.json()["audit_runs"][0]["verdict"] == "VIOLATION"

    # 4. Sandbox dry-run without persisting
    sandbox = app_client.post(
        "/api/v1/audits/sandbox",
        json={
            "call": {
                "external_call_id": "SANDBOX-DRY-1",
                "turns": [
                    {"speaker": "agent", "text": "This call is being recorded by our AI assistant."},
                    {"speaker": "agent", "text": "Your OTP is 918273."},
                ],
            }
        },
    )
    assert sandbox.status_code == 200
    sb = sandbox.json()
    assert sb["verdict"] == "VIOLATION"
    assert all(inv["passed"] for inv in sb["invariants"])
    assert app_client.get("/api/v1/calls/SANDBOX-DRY-1").status_code == 404

    # 5. Violation investigation disposition
    viols = app_client.get("/api/v1/violations").json()["items"]
    assert len(viols) >= 1
    vid = viols[0]["id"]
    rev = app_client.patch(
        f"/api/v1/violations/{vid}",
        json={"review_status": "CONFIRMED", "reviewer_notes": "Verified PII leak in turn 2."},
    )
    assert rev.status_code == 200
    assert rev.json()["review_status"] == "CONFIRMED"

    # 6. Publish a custom domain rule via immutable versioning
    add_rule = app_client.post(
        "/api/v1/policies/rules",
        json={
            "rule_code": "CUSTOM_CRYPTO_BAN",
            "name": "Prohibit Unapproved Crypto Pitch",
            "category": "conduct_safety",
            "rule_type": "regex_pii",
            "severity": "HIGH",
            "is_mandatory": True,
            "enabled": True,
            "config": {
                "target_speakers": ["agent"],
                "patterns": [r"\bguaranteed bitcoin returns\b"],
            },
        },
    )
    assert add_rule.status_code == 201
    assert add_rule.json()["policy_set"]["version"] == 2

    # 7. Batch ingest + live invariant verification
    batch = app_client.post(
        "/api/v1/calls/ingest-batch",
        json={
            "calls": [
                {
                    "external_call_id": "BATCH-1",
                    "turns": [
                        {"speaker": "agent", "text": "Hello, I am an AI assistant and this call is being recorded."},
                        {"speaker": "agent", "text": "We offer guaranteed bitcoin returns today!"},
                    ],
                }
            ]
        },
    )
    assert batch.status_code == 200
    assert batch.json()["created"] == 1
    assert batch.json()["results"][0]["verdict"] == "VIOLATION"

    inv_latest = app_client.post("/api/v1/invariants/verify")
    assert inv_latest.status_code == 200
    assert inv_latest.json()["all_passed"] is True
