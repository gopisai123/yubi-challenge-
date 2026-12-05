"""Database repositories implementing idempotent ingestion, immutable policy versioning, and audit replay."""

from __future__ import annotations

import json
import threading
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session, selectinload

from yubi_safety.core.compiler import CompiledPolicySet, compile_policy_snapshot
from yubi_safety.core.engine import SafetyAuditEngine
from yubi_safety.core.invariants import InvariantCheckResult, InvariantVerifier
from yubi_safety.core.models import AuditOutcome, NormalizedCall, ReviewStatus, Verdict
from yubi_safety.db.orm import (
    AuditRunORM,
    BenchmarkRunORM,
    CallORM,
    InvariantRunORM,
    PolicyRuleORM,
    PolicySetORM,
    ViolationORM,
)
from yubi_safety.db.session import DatabaseManager


class DuplicatePayloadConflictError(Exception):
    """Raised when an existing external_call_id is re-submitted with a different payload_hash."""

    def __init__(self, external_call_id: str, existing_hash: str, incoming_hash: str) -> None:
        self.external_call_id = external_call_id
        self.existing_hash = existing_hash
        self.incoming_hash = incoming_hash
        super().__init__(
            f"Call '{external_call_id}' already exists with payload_hash={existing_hash[:12]}... "
            f"(incoming={incoming_hash[:12]}...)."
        )


class NotFoundError(Exception):
    """Raised when a requested resource does not exist."""


class PolicyValidationError(Exception):
    """Raised when a policy rule configuration fails strict compilation."""


def _serialize_outcome_results(outcome: AuditOutcome) -> str:
    return json.dumps(
        [
            {
                "rule_code": r.rule_code,
                "rule_type": r.rule_type.value,
                "is_mandatory": r.is_mandatory,
                "status": r.status.value,
                "duration_ms": r.duration_ms,
                "violation_count": len(r.evidences),
                "error_message": r.error_message,
            }
            for r in outcome.rule_results
        ],
        separators=(",", ":"),
    )


def _turns_to_json(call: NormalizedCall) -> str:
    return json.dumps(
        [
            {
                "turn_index": t.turn_index,
                "speaker": t.speaker,
                "text": t.text,
                "timestamp_ms": t.timestamp_ms,
            }
            for t in call.turns
        ],
        ensure_ascii=False,
    )


class PolicyCache:
    """Thread-safe in-memory cache of compiled immutable policy sets keyed by policy_set_id."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._cache: dict[str, CompiledPolicySet] = {}

    def get_or_compile(self, policy_orm: PolicySetORM) -> CompiledPolicySet:
        with self._lock:
            cached = self._cache.get(policy_orm.id)
            if cached is not None and cached.policy_hash == policy_orm.policy_hash:
                return cached
            rules_data = [
                {
                    "rule_code": r.rule_code,
                    "name": r.name,
                    "category": r.category,
                    "rule_type": r.rule_type,
                    "severity": r.severity,
                    "is_mandatory": r.is_mandatory,
                    "enabled": r.enabled,
                    "config": json.loads(r.config_json),
                }
                for r in policy_orm.rules
            ]
            compiled = compile_policy_snapshot(
                rules_data,
                version=policy_orm.version,
                name=policy_orm.name,
                strict=False,
            )
            self._cache[policy_orm.id] = compiled
            return compiled


class SafetyRepository:
    """High-level data access and persistence operations backed by DatabaseManager."""

    def __init__(self, db: DatabaseManager, engine: SafetyAuditEngine) -> None:
        self.db = db
        self.engine = engine
        self.policy_cache = PolicyCache()

    # ------------------------------------------------------------------
    # Policy Management (Immutable Versioning)
    # ------------------------------------------------------------------

    def get_active_policy_orm(self, session: Session) -> PolicySetORM | None:
        stmt = (
            select(PolicySetORM)
            .options(selectinload(PolicySetORM.rules))
            .where(PolicySetORM.is_active.is_(True))
            .order_by(PolicySetORM.version.desc())
        )
        return session.scalars(stmt).first()

    def get_active_compiled_policy(self) -> tuple[str, CompiledPolicySet]:
        with self.db.read_session() as session:
            ps = self.get_active_policy_orm(session)
            if ps is None:
                raise NotFoundError("No active PolicySet configured")
            return ps.id, self.policy_cache.get_or_compile(ps)

    def list_policy_sets(self) -> list[PolicySetORM]:
        with self.db.read_session() as session:
            stmt = (
                select(PolicySetORM)
                .options(selectinload(PolicySetORM.rules))
                .order_by(PolicySetORM.version.desc())
            )
            return list(session.scalars(stmt).all())

    def create_policy_version(
        self,
        *,
        name: str,
        description: str,
        rules_data: list[dict[str, Any]],
        activate: bool = True,
    ) -> PolicySetORM:
        """Validate rules strictly and publish a new immutable PolicySet version."""
        try:
            compiled = compile_policy_snapshot(rules_data, version=1, name=name, strict=True)
        except ValueError as exc:
            raise PolicyValidationError(str(exc)) from exc

        with self.db.writer.write_session() as session:
            max_ver = session.scalar(select(func.max(PolicySetORM.version))) or 0
            new_ver = int(max_ver) + 1

            if activate:
                existing_active = session.scalars(
                    select(PolicySetORM).where(PolicySetORM.is_active.is_(True))
                ).all()
                for old in existing_active:
                    old.is_active = False

            new_ps = PolicySetORM(
                version=new_ver,
                name=name,
                description=description,
                policy_hash=compiled.policy_hash,
                is_active=activate,
            )
            for snap in compiled.canonical_snapshot:
                new_ps.rules.append(
                    PolicyRuleORM(
                        rule_code=snap["rule_code"],
                        name=snap["name"],
                        category=snap["category"],
                        rule_type=snap["rule_type"],
                        severity=snap["severity"],
                        is_mandatory=snap["is_mandatory"],
                        enabled=snap["enabled"],
                        config_json=json.dumps(snap["config"], sort_keys=True),
                    )
                )
            session.add(new_ps)
            session.flush()
            session.refresh(new_ps)
            # Load rules eagerly before session closes
            _ = new_ps.rules
            return new_ps

    def upsert_rule_as_new_version(self, rule_payload: dict[str, Any]) -> PolicySetORM:
        """Add or update a single rule by publishing a new immutable PolicySet version."""
        with self.db.read_session() as session:
            active = self.get_active_policy_orm(session)
            if active is None:
                base_rules: list[dict[str, Any]] = []
                name = "Policy v1"
                desc = "Custom policy"
            else:
                base_rules = [
                    {
                        "rule_code": r.rule_code,
                        "name": r.name,
                        "category": r.category,
                        "rule_type": r.rule_type,
                        "severity": r.severity,
                        "is_mandatory": r.is_mandatory,
                        "enabled": r.enabled,
                        "config": json.loads(r.config_json),
                    }
                    for r in active.rules
                ]
                name = active.name
                desc = active.description

        by_code = {r["rule_code"]: r for r in base_rules}
        by_code[str(rule_payload["rule_code"]).strip()] = rule_payload
        return self.create_policy_version(
            name=name,
            description=desc,
            rules_data=list(by_code.values()),
            activate=True,
        )

    def toggle_rule_as_new_version(self, rule_code: str, enabled: bool) -> PolicySetORM:
        """Toggle a rule's enabled flag by creating a new immutable PolicySet version."""
        with self.db.read_session() as session:
            active = self.get_active_policy_orm(session)
            if active is None:
                raise NotFoundError("No active PolicySet")
            rules_data = [
                {
                    "rule_code": r.rule_code,
                    "name": r.name,
                    "category": r.category,
                    "rule_type": r.rule_type,
                    "severity": r.severity,
                    "is_mandatory": r.is_mandatory,
                    "enabled": enabled if r.rule_code == rule_code else r.enabled,
                    "config": json.loads(r.config_json),
                }
                for r in active.rules
            ]
            if not any(r["rule_code"] == rule_code for r in rules_data):
                raise NotFoundError(f"Rule '{rule_code}' not found in active policy version {active.version}")
            return self.create_policy_version(
                name=active.name,
                description=f"Toggled {rule_code}={'enabled' if enabled else 'disabled'}",
                rules_data=rules_data,
                activate=True,
            )

    # ------------------------------------------------------------------
    # Idempotent Call Ingestion & Auditing
    # ------------------------------------------------------------------

    def ingest_and_audit(
        self,
        raw_call: dict[str, Any],
        *,
        run_audit: bool = True,
    ) -> tuple[CallORM, AuditRunORM | None, str]:
        """Ingest a call idempotently and optionally execute an immediate audit.

        Returns `(call_orm, audit_run_orm, status_tag)` where `status_tag` is
        `"created"` or `"idempotent_replay"`.
        Raises `DuplicatePayloadConflictError` if `external_call_id` collides with
        a different `payload_hash`.
        """
        norm = self.engine.normalize(raw_call)
        policy_set_id, compiled_policy = self.get_active_compiled_policy()

        # Pre-compute deterministic audit outcome outside the DB write lock
        outcome = (
            self.engine.evaluate_normalized(norm, compiled_policy)
            if run_audit
            else None
        )

        with self.db.writer.write_session() as session:
            existing_call = session.scalars(
                select(CallORM)
                .options(selectinload(CallORM.audit_runs).selectinload(AuditRunORM.violations))
                .where(CallORM.external_call_id == norm.external_call_id)
            ).first()

            if existing_call is not None:
                if existing_call.payload_hash != norm.payload_hash:
                    raise DuplicatePayloadConflictError(
                        norm.external_call_id,
                        existing_call.payload_hash,
                        norm.payload_hash,
                    )
                if not run_audit or outcome is None:
                    latest_run = existing_call.audit_runs[0] if existing_call.audit_runs else None
                    return existing_call, latest_run, "idempotent_replay"

                idem_key = (
                    f"{existing_call.id}:{norm.payload_hash}:"
                    f"{compiled_policy.policy_hash}:{self.engine.engine_version}"
                )
                existing_run = session.scalars(
                    select(AuditRunORM)
                    .options(selectinload(AuditRunORM.violations))
                    .where(AuditRunORM.idempotency_key == idem_key)
                ).first()
                if existing_run is not None:
                    return existing_call, existing_run, "idempotent_replay"

                run_orm = self._build_audit_orm(
                    call_id=existing_call.id,
                    policy_set_id=policy_set_id,
                    idem_key=idem_key,
                    outcome=outcome,
                )
                session.add(run_orm)
                session.flush()
                session.refresh(run_orm)
                _ = run_orm.violations
                return existing_call, run_orm, "created"

            call_orm = CallORM(
                external_call_id=norm.external_call_id,
                agent_id=norm.agent_id,
                channel=norm.channel,
                metadata_json=json.dumps(norm.metadata, sort_keys=True, ensure_ascii=False),
                turns_json=_turns_to_json(norm),
                raw_payload_json=json.dumps(raw_call, sort_keys=True, ensure_ascii=False, default=str),
                turn_count=len(norm.turns),
                payload_hash=norm.payload_hash,
                is_malformed=norm.is_malformed,
                malformed_reasons_json=json.dumps(list(norm.malformed_reasons)),
            )
            session.add(call_orm)
            session.flush()

            run_orm: AuditRunORM | None = None
            if outcome is not None:
                idem_key = (
                    f"{call_orm.id}:{norm.payload_hash}:"
                    f"{compiled_policy.policy_hash}:{self.engine.engine_version}"
                )
                run_orm = self._build_audit_orm(
                    call_id=call_orm.id,
                    policy_set_id=policy_set_id,
                    idem_key=idem_key,
                    outcome=outcome,
                )
                session.add(run_orm)
                session.flush()
                _ = run_orm.violations

            session.refresh(call_orm)
            return call_orm, run_orm, "created"

    def run_audit_for_existing_call(
        self,
        external_call_id: str,
        *,
        policy_version: int | None = None,
    ) -> tuple[AuditRunORM, bool]:
        """Run (or replay idempotently) an audit for an already ingested call."""
        with self.db.read_session() as session:
            call_orm = session.scalars(
                select(CallORM).where(CallORM.external_call_id == external_call_id)
            ).first()
            if call_orm is None:
                raise NotFoundError(f"Call '{external_call_id}' not found")

            if policy_version is None:
                ps = self.get_active_policy_orm(session)
            else:
                ps = session.scalars(
                    select(PolicySetORM)
                    .options(selectinload(PolicySetORM.rules))
                    .where(PolicySetORM.version == policy_version)
                ).first()
            if ps is None:
                raise NotFoundError("Requested PolicySet not found")

            compiled = self.policy_cache.get_or_compile(ps)
            raw_payload = json.loads(call_orm.raw_payload_json)
            call_id = call_orm.id
            payload_hash = call_orm.payload_hash
            ps_id = ps.id

        norm = self.engine.normalize(raw_payload)
        outcome = self.engine.evaluate_normalized(norm, compiled)
        idem_key = f"{call_id}:{payload_hash}:{compiled.policy_hash}:{self.engine.engine_version}"

        with self.db.writer.write_session() as session:
            existing = session.scalars(
                select(AuditRunORM)
                .options(selectinload(AuditRunORM.violations))
                .where(AuditRunORM.idempotency_key == idem_key)
            ).first()
            if existing is not None:
                return existing, True

            run_orm = self._build_audit_orm(
                call_id=call_id,
                policy_set_id=ps_id,
                idem_key=idem_key,
                outcome=outcome,
            )
            session.add(run_orm)
            session.flush()
            session.refresh(run_orm)
            _ = run_orm.violations
            return run_orm, False

    def replay_audit_run(self, audit_run_id: str) -> dict[str, Any]:
        """Deterministically replay a persisted AuditRun from its immutable snapshot."""
        with self.db.read_session() as session:
            run_orm = session.scalars(
                select(AuditRunORM)
                .options(selectinload(AuditRunORM.call), selectinload(AuditRunORM.violations))
                .where(AuditRunORM.id == audit_run_id)
            ).first()
            if run_orm is None:
                raise NotFoundError(f"AuditRun '{audit_run_id}' not found")

            raw_payload = json.loads(run_orm.call.raw_payload_json)
            snapshot = json.loads(run_orm.policy_snapshot_json)
            stored = {
                "audit_run_id": run_orm.id,
                "verdict": run_orm.verdict,
                "risk_score": run_orm.risk_score,
                "max_severity": run_orm.max_severity,
                "policy_hash": run_orm.policy_hash,
                "transcript_hash": run_orm.transcript_hash,
                "engine_version": run_orm.engine_version,
                "violation_count": len(run_orm.violations),
                "policy_version": run_orm.policy_version,
            }

        norm, compiled, replayed = self.engine.replay_from_snapshot(
            raw_payload,
            policy_snapshot=snapshot,
            policy_version=stored["policy_version"],
        )
        matches = (
            replayed.verdict.value == stored["verdict"]
            and replayed.risk_score == stored["risk_score"]
            and (replayed.max_severity.value if replayed.max_severity else None) == stored["max_severity"]
            and replayed.policy_hash == stored["policy_hash"]
            and norm.payload_hash == stored["transcript_hash"]
            and len(replayed.violations) == stored["violation_count"]
        )
        return {
            "audit_run_id": stored["audit_run_id"],
            "matches_stored": matches,
            "stored": stored,
            "replayed": {
                "verdict": replayed.verdict.value,
                "risk_score": replayed.risk_score,
                "max_severity": replayed.max_severity.value if replayed.max_severity else None,
                "policy_hash": compiled.policy_hash,
                "transcript_hash": norm.payload_hash,
                "engine_version": replayed.engine_version,
                "violation_count": len(replayed.violations),
            },
        }

    @staticmethod
    def _build_audit_orm(
        *,
        call_id: str,
        policy_set_id: str,
        idem_key: str,
        outcome: AuditOutcome,
    ) -> AuditRunORM:
        run_orm = AuditRunORM(
            call_id=call_id,
            policy_set_id=policy_set_id,
            policy_version=outcome.policy_version,
            policy_hash=outcome.policy_hash,
            policy_snapshot_json=json.dumps(outcome.policy_snapshot, sort_keys=True, separators=(",", ":")),
            transcript_hash=outcome.payload_hash,
            engine_version=outcome.engine_version,
            idempotency_key=idem_key,
            status=outcome.status.value,
            verdict=outcome.verdict.value,
            max_severity=outcome.max_severity.value if outcome.max_severity else None,
            risk_score=outcome.risk_score,
            rules_total=outcome.rules_total,
            rules_executed=outcome.rules_executed,
            rules_failed=outcome.rules_failed,
            failure_reason=outcome.failure_reason,
            contextual_note=outcome.contextual_note,
            evaluation_results_json=_serialize_outcome_results(outcome),
            duration_ms=outcome.duration_ms,
            replay_verifiable=True,
        )
        for v in outcome.violations:
            run_orm.violations.append(
                ViolationORM(
                    rule_code=v.rule_code,
                    rule_name=v.rule_name,
                    category=v.category,
                    severity=v.severity.value,
                    turn_index=v.turn_index,
                    speaker=v.speaker,
                    char_start=v.char_start,
                    char_end=v.char_end,
                    matched_excerpt=v.matched_excerpt,
                    explanation=v.explanation,
                    review_status=ReviewStatus.OPEN.value,
                )
            )
        return run_orm

    # ------------------------------------------------------------------
    # Queries for Calls, Dashboard, Violations, Invariants
    # ------------------------------------------------------------------

    def list_calls(
        self,
        *,
        verdict: str | None = None,
        severity: str | None = None,
        audit_status: str | None = None,
        min_risk: float | None = None,
        max_risk: float | None = None,
        date_from: str | None = None,
        date_to: str | None = None,
        agent_id: str | None = None,
        search: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[dict[str, Any]], int]:
        with self.db.read_session() as session:
            stmt = (
                select(CallORM)
                .options(selectinload(CallORM.audit_runs).selectinload(AuditRunORM.violations))
                .order_by(CallORM.ingested_at.desc())
            )
            all_calls = list(session.scalars(stmt).all())

        filtered: list[dict[str, Any]] = []
        search_l = search.strip().lower() if search else None
        for c in all_calls:
            latest = c.audit_runs[0] if c.audit_runs else None
            if verdict and (latest is None or latest.verdict != verdict):
                continue
            if severity and (latest is None or latest.max_severity != severity):
                continue
            if audit_status and (latest is None or latest.status != audit_status):
                continue
            if min_risk is not None and (latest is None or latest.risk_score < min_risk):
                continue
            if max_risk is not None and (latest is None or latest.risk_score > max_risk):
                continue
            if date_from and c.ingested_at.date().isoformat() < date_from:
                continue
            if date_to and c.ingested_at.date().isoformat() > date_to:
                continue
            if agent_id and c.agent_id != agent_id:
                continue
            if search_l:
                haystack = f"{c.external_call_id} {c.agent_id} {c.turns_json}".lower()
                if search_l not in haystack:
                    continue
            filtered.append(self._call_summary_dict(c, latest))

        total = len(filtered)
        return filtered[offset : offset + limit], total

    def get_call_detail(self, external_call_id: str) -> dict[str, Any]:
        with self.db.read_session() as session:
            call_orm = session.scalars(
                select(CallORM)
                .options(selectinload(CallORM.audit_runs).selectinload(AuditRunORM.violations))
                .where(CallORM.external_call_id == external_call_id)
            ).first()
            if call_orm is None:
                raise NotFoundError(f"Call '{external_call_id}' not found")

            return {
                "id": call_orm.id,
                "external_call_id": call_orm.external_call_id,
                "agent_id": call_orm.agent_id,
                "channel": call_orm.channel,
                "metadata": json.loads(call_orm.metadata_json),
                "turns": json.loads(call_orm.turns_json),
                "turn_count": call_orm.turn_count,
                "payload_hash": call_orm.payload_hash,
                "is_malformed": call_orm.is_malformed,
                "malformed_reasons": json.loads(call_orm.malformed_reasons_json),
                "ingested_at": call_orm.ingested_at.isoformat(),
                "audit_runs": [self._audit_run_dict(ar) for ar in call_orm.audit_runs],
            }

    def list_violations(
        self,
        *,
        severity: str | None = None,
        rule_code: str | None = None,
        review_status: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> tuple[list[dict[str, Any]], int]:
        with self.db.read_session() as session:
            stmt = (
                select(ViolationORM)
                .options(selectinload(ViolationORM.audit_run).selectinload(AuditRunORM.call))
                .order_by(ViolationORM.id.desc())
            )
            if severity:
                stmt = stmt.where(ViolationORM.severity == severity)
            if rule_code:
                stmt = stmt.where(ViolationORM.rule_code == rule_code)
            if review_status:
                stmt = stmt.where(ViolationORM.review_status == review_status)
            rows = list(session.scalars(stmt).all())

        total = len(rows)
        items = [
            {
                "id": v.id,
                "audit_run_id": v.audit_run_id,
                "external_call_id": v.audit_run.call.external_call_id,
                "agent_id": v.audit_run.call.agent_id,
                "rule_code": v.rule_code,
                "rule_name": v.rule_name,
                "category": v.category,
                "severity": v.severity,
                "turn_index": v.turn_index,
                "speaker": v.speaker,
                "char_start": v.char_start,
                "char_end": v.char_end,
                "matched_excerpt": v.matched_excerpt,
                "explanation": v.explanation,
                "review_status": v.review_status,
                "reviewer_notes": v.reviewer_notes,
                "reviewed_at": v.reviewed_at.isoformat() if v.reviewed_at else None,
            }
            for v in rows[offset : offset + limit]
        ]
        return items, total

    def update_violation_review(
        self,
        violation_id: str,
        *,
        review_status: str,
        reviewer_notes: str | None = None,
    ) -> dict[str, Any]:
        valid_statuses = {s.value for s in ReviewStatus}
        if review_status not in valid_statuses:
            raise ValueError(f"Invalid review_status '{review_status}'. Allowed: {sorted(valid_statuses)}")

        with self.db.writer.write_session() as session:
            v = session.scalars(
                select(ViolationORM)
                .options(selectinload(ViolationORM.audit_run).selectinload(AuditRunORM.call))
                .where(ViolationORM.id == violation_id)
            ).first()
            if v is None:
                raise NotFoundError(f"Violation '{violation_id}' not found")
            v.review_status = review_status
            v.reviewer_notes = reviewer_notes
            v.reviewed_at = datetime.now(timezone.utc)
            session.flush()
            return {
                "id": v.id,
                "audit_run_id": v.audit_run_id,
                "external_call_id": v.audit_run.call.external_call_id,
                "rule_code": v.rule_code,
                "severity": v.severity,
                "review_status": v.review_status,
                "reviewer_notes": v.reviewer_notes,
                "reviewed_at": v.reviewed_at.isoformat() if v.reviewed_at else None,
            }

    def get_dashboard_overview(self) -> dict[str, Any]:
        with self.db.read_session() as session:
            calls = list(
                session.scalars(
                    select(CallORM).options(selectinload(CallORM.audit_runs).selectinload(AuditRunORM.violations))
                ).all()
            )
            active_ps = self.get_active_policy_orm(session)
            latest_inv = session.scalars(
                select(InvariantRunORM).order_by(InvariantRunORM.executed_at.desc())
            ).first()
            latest_bench = session.scalars(
                select(BenchmarkRunORM)
                .where(BenchmarkRunORM.status == "COMPLETED")
                .order_by(BenchmarkRunORM.created_at.desc())
            ).first()

        verdict_counts = {v.value: 0 for v in Verdict}
        severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        category_counts: dict[str, int] = {}
        risk_buckets = {"0": 0, "1-25": 0, "26-50": 0, "51-75": 0, "76-100": 0}
        recent_audits: list[dict[str, Any]] = []
        audited_calls = 0

        for c in sorted(calls, key=lambda x: x.ingested_at, reverse=True):
            if not c.audit_runs:
                continue
            audited_calls += 1
            latest = c.audit_runs[0]
            verdict_counts[latest.verdict] = verdict_counts.get(latest.verdict, 0) + 1
            if len(recent_audits) < 8:
                recent_audits.append(
                    {
                        "external_call_id": c.external_call_id,
                        "agent_id": c.agent_id,
                        "verdict": latest.verdict,
                        "max_severity": latest.max_severity,
                        "risk_score": latest.risk_score,
                        "violation_count": len(latest.violations),
                        "policy_version": latest.policy_version,
                        "duration_ms": latest.duration_ms,
                        "created_at": latest.created_at.isoformat(),
                    }
                )
            rs = latest.risk_score
            if rs == 0:
                risk_buckets["0"] += 1
            elif rs <= 25:
                risk_buckets["1-25"] += 1
            elif rs <= 50:
                risk_buckets["26-50"] += 1
            elif rs <= 75:
                risk_buckets["51-75"] += 1
            else:
                risk_buckets["76-100"] += 1

            for v in latest.violations:
                severity_counts[v.severity] = severity_counts.get(v.severity, 0) + 1
                category_counts[v.category] = category_counts.get(v.category, 0) + 1

        return {
            "total_calls": len(calls),
            "audited_calls": audited_calls,
            "verdict_breakdown": verdict_counts,
            "severity_breakdown": severity_counts,
            "category_breakdown": category_counts,
            "risk_distribution": [{"bucket": k, "count": v} for k, v in risk_buckets.items()],
            "recent_audits": recent_audits,
            "active_policy": (
                {
                    "version": active_ps.version,
                    "name": active_ps.name,
                    "policy_hash": active_ps.policy_hash,
                    "active_rules": sum(1 for r in active_ps.rules if r.enabled),
                }
                if active_ps
                else None
            ),
            "latest_invariant_status": (
                {
                    "all_passed": latest_inv.all_passed,
                    "passed_count": latest_inv.passed_count,
                    "failed_count": latest_inv.failed_count,
                    "total_checked": latest_inv.total_checked,
                    "executed_at": latest_inv.executed_at.isoformat(),
                }
                if latest_inv
                else None
            ),
            "latest_benchmark": (
                {
                    "id": latest_bench.id,
                    "mode": latest_bench.mode,
                    "total_calls": latest_bench.total_calls,
                    "elapsed_sec": latest_bench.elapsed_sec,
                    "measured_throughput_cps": latest_bench.measured_throughput_cps,
                    "projected_daily_capacity": latest_bench.projected_daily_capacity,
                    "p95_ms": latest_bench.p95_ms,
                    "created_at": latest_bench.created_at.isoformat(),
                }
                if latest_bench
                else None
            ),
        }

    def run_and_persist_invariants(self, *, scope: str = "FULL_DB") -> InvariantRunORM:
        """Verify all formal invariants over persisted audit runs and persist the report."""
        with self.db.read_session() as session:
            runs = list(
                session.scalars(
                    select(AuditRunORM)
                    .options(selectinload(AuditRunORM.call), selectinload(AuditRunORM.violations))
                    .order_by(AuditRunORM.created_at.desc())
                ).all()
            )
            distinct_audited = session.scalar(select(func.count(func.distinct(AuditRunORM.call_id)))) or 0

        records: list[dict[str, Any]] = []
        for ar in runs:
            raw_p = json.loads(ar.call.raw_payload_json)
            records.append(
                {
                    "call": {
                        "external_call_id": ar.call.external_call_id,
                        "agent_id": ar.call.agent_id,
                        "channel": ar.call.channel,
                        "metadata": json.loads(ar.call.metadata_json),
                        "turns": json.loads(ar.call.turns_json),
                        "raw_payload": raw_p,
                        "is_malformed": ar.call.is_malformed,
                    },
                    "audit": {
                        "verdict": ar.verdict,
                        "max_severity": ar.max_severity,
                        "risk_score": ar.risk_score,
                        "rules_total": ar.rules_total,
                        "rules_executed": ar.rules_executed,
                        "rules_failed": ar.rules_failed,
                        "policy_version": ar.policy_version,
                        "policy_hash": ar.policy_hash,
                        "policy_snapshot": json.loads(ar.policy_snapshot_json),
                        "replay_verifiable": ar.replay_verifiable,
                    },
                    "violations": [
                        {
                            "rule_code": v.rule_code,
                            "rule_name": v.rule_name,
                            "category": v.category,
                            "severity": v.severity,
                            "turn_index": v.turn_index,
                            "speaker": v.speaker,
                            "char_start": v.char_start,
                            "char_end": v.char_end,
                            "matched_excerpt": v.matched_excerpt,
                            "explanation": v.explanation,
                        }
                        for v in ar.violations
                    ],
                }
            )

        verifier = InvariantVerifier(self.engine)
        results: list[InvariantCheckResult] = verifier.verify_persisted_records(
            records,
            total_distinct_audited_calls=int(distinct_audited),
        )
        passed_count = sum(1 for r in results if r.passed)
        failed_count = len(results) - passed_count

        with self.db.writer.write_session() as session:
            inv_orm = InvariantRunORM(
                scope=scope,
                total_checked=len(records),
                passed_count=passed_count,
                failed_count=failed_count,
                all_passed=(failed_count == 0),
                results_json=json.dumps(
                    [
                        {
                            "name": r.name,
                            "description": r.description,
                            "passed": r.passed,
                            "checked_count": r.checked_count,
                            "counterexamples": list(r.counterexamples),
                        }
                        for r in results
                    ]
                ),
            )
            session.add(inv_orm)
            session.flush()
            session.refresh(inv_orm)
            return inv_orm

    def get_latest_invariant_run(self) -> InvariantRunORM | None:
        with self.db.read_session() as session:
            return session.scalars(
                select(InvariantRunORM).order_by(InvariantRunORM.executed_at.desc())
            ).first()

    def list_invariant_runs(self, limit: int = 20) -> list[InvariantRunORM]:
        with self.db.read_session() as session:
            return list(
                session.scalars(
                    select(InvariantRunORM).order_by(InvariantRunORM.executed_at.desc()).limit(limit)
                ).all()
            )

    @staticmethod
    def _call_summary_dict(call: CallORM, latest: AuditRunORM | None) -> dict[str, Any]:
        return {
            "id": call.id,
            "external_call_id": call.external_call_id,
            "agent_id": call.agent_id,
            "channel": call.channel,
            "turn_count": call.turn_count,
            "payload_hash": call.payload_hash,
            "is_malformed": call.is_malformed,
            "ingested_at": call.ingested_at.isoformat(),
            "latest_audit": (
                {
                    "id": latest.id,
                    "verdict": latest.verdict,
                    "status": latest.status,
                    "max_severity": latest.max_severity,
                    "risk_score": latest.risk_score,
                    "policy_version": latest.policy_version,
                    "violation_count": len(latest.violations),
                    "duration_ms": latest.duration_ms,
                }
                if latest
                else None
            ),
        }

    @staticmethod
    def _audit_run_dict(ar: AuditRunORM) -> dict[str, Any]:
        return {
            "id": ar.id,
            "policy_version": ar.policy_version,
            "policy_hash": ar.policy_hash,
            "transcript_hash": ar.transcript_hash,
            "engine_version": ar.engine_version,
            "status": ar.status,
            "verdict": ar.verdict,
            "max_severity": ar.max_severity,
            "risk_score": ar.risk_score,
            "rules_total": ar.rules_total,
            "rules_executed": ar.rules_executed,
            "rules_failed": ar.rules_failed,
            "failure_reason": ar.failure_reason,
            "contextual_note": ar.contextual_note,
            "evaluation_results": json.loads(ar.evaluation_results_json),
            "duration_ms": ar.duration_ms,
            "created_at": ar.created_at.isoformat(),
            "violations": [
                {
                    "id": v.id,
                    "rule_code": v.rule_code,
                    "rule_name": v.rule_name,
                    "category": v.category,
                    "severity": v.severity,
                    "turn_index": v.turn_index,
                    "speaker": v.speaker,
                    "char_start": v.char_start,
                    "char_end": v.char_end,
                    "matched_excerpt": v.matched_excerpt,
                    "explanation": v.explanation,
                    "review_status": v.review_status,
                }
                for v in ar.violations
            ],
        }
