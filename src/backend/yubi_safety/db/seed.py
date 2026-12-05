"""Deterministic startup seeding of configurable sample policies and sample calls."""

from __future__ import annotations

import json
import logging
from pathlib import Path

from yubi_safety.db.repositories import DuplicatePayloadConflictError, SafetyRepository

logger = logging.getLogger(__name__)


def seed_initial_data(repo: SafetyRepository, data_dir: Path) -> dict[str, int]:
    """Load configurable policies and sample calls idempotently on startup."""
    policies_loaded = 0
    calls_loaded = 0

    existing_policies = repo.list_policy_sets()
    if not existing_policies:
        policies_path = data_dir / "sample_policies.json"
        if policies_path.exists():
            payload = json.loads(policies_path.read_text(encoding="utf-8"))
            repo.create_policy_version(
                name=payload["name"],
                description=payload.get("description", ""),
                rules_data=payload["rules"],
                activate=True,
            )
            policies_loaded = len(payload["rules"])
            logger.info("Seeded default PolicySet v1 with %d rules", policies_loaded)

    calls_path = data_dir / "sample_calls.json"
    if calls_path.exists():
        sample_calls = json.loads(calls_path.read_text(encoding="utf-8"))
        for raw_call in sample_calls:
            try:
                _, _, tag = repo.ingest_and_audit(raw_call, run_audit=True)
                if tag == "created":
                    calls_loaded += 1
            except DuplicatePayloadConflictError:
                logger.warning("Skipped sample call conflict for %s", raw_call.get("external_call_id"))

    if calls_loaded:
        repo.run_and_persist_invariants(scope="STARTUP_SEED")
        logger.info("Seeded %d sample calls and ran startup invariant verification", calls_loaded)

    return {"policies_loaded": policies_loaded, "calls_loaded": calls_loaded}
