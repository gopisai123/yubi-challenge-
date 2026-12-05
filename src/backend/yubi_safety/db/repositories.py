"""Database repositories implementing idempotent ingestion, immutable policy versioning, and audit replay."""

from __future__ import annotations

import json
import threading
from collections.abc import Iterator
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import and_, case, delete, func, or_, select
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
                "evidences": [_evidence_dict(evidence) for evidence in r.evidences],
            }
            for r in outcome.rule_results
        ],
        separators=(",", ":"),
    )


def _evidence_dict(evidence: Any) -> dict[str, Any]:
    return {
        "rule_code": evidence.rule_code,
        "rule_name": evidence.rule_name,
        "category": evidence.category,
        "severity": evidence.severity.value if hasattr(evidence.severity, "value") else evidence.severity,
        "turn_index": evidence.turn_index,
        "speaker": evidence.speaker,
        "char_start": evidence.char_start,
        "char_end": evidence.char_end,
        "matched_excerpt": evidence.matched_excerpt,
        "explanation": evidence.explanation,
        "review_required": bool(getattr(evidence, "review_required", False)),
    }


def _stable_evaluation_results(raw_results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        {
            "rule_code": result["rule_code"],
            "rule_type": result["rule_type"],
            "is_mandatory": result["is_mandatory"],
            "status": result["status"],
            "violation_count": result["violation_count"],
            "error_message": result.get("error_message"),
            "evidences": result.get("evidences", []),
        }
        for result in raw_results
    ]


def _audit_state_for(outcome: AuditOutcome) -> str:
    return "FAILED" if outcome.status.value == "FAILED" else "COMPLETED"


def _outcome_comparison(outcome: AuditOutcome, transcript_hash: str) -> dict[str, Any]:
    return {
        "status": outcome.status.value,
        "verdict": outcome.verdict.value,
        "risk_score": outcome.risk_score,
        "max_severity": outcome.max_severity.value if outcome.max_severity else None,
        "policy_hash": outcome.policy_hash,
        "transcript_hash": transcript_hash,
        "engine_version": outcome.engine_version,
        "policy_version": outcome.policy_version,
        "policy_snapshot": outcome.policy_snapshot,
        "rules_total": outcome.rules_total,
        "rules_executed": outcome.rules_executed,
        "rules_failed": outcome.rules_failed,
        "failure_reason": outcome.failure_reason,
        "contextual_note": outcome.contextual_note,
        "evaluation_results": _stable_evaluation_results(
            json.loads(_serialize_outcome_results(outcome))
        ),
        "violations": [_evidence_dict(v) for v in outcome.violations],
        "review_evidences": [_evidence_dict(v) for v in outcome.review_evidences],
    }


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
        rule_code = str(rule_payload["rule_code"]).strip()
        existing_rule = by_code.get(rule_code)
        if existing_rule and existing_rule["is_mandatory"]:
            if not rule_payload.get("is_mandatory", True):
                raise PolicyValidationError(f"Mandatory rule '{rule_code}' cannot be made optional")
            if not rule_payload.get("enabled", True):
                raise PolicyValidationError(f"Mandatory rule '{rule_code}' cannot be disabled")
        by_code[rule_code] = rule_payload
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
            target = next(r for r in rules_data if r["rule_code"] == rule_code)
            if target["is_mandatory"] and not enabled:
                raise PolicyValidationError(f"Mandatory rule '{rule_code}' cannot be disabled")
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
                existing_call.audit_state = _audit_state_for(outcome)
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
                audit_state=_audit_state_for(outcome) if outcome is not None else "SKIPPED",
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

    def purge_expired_calls(self, retention_days: int) -> int:
        """Delete calls older than the configured retention window and cascade their audits."""
        if retention_days < 1:
            raise ValueError("retention_days must be at least one")
        cutoff = datetime.now(timezone.utc) - timedelta(days=retention_days)
        with self.db.writer.write_session() as session:
            result = session.execute(delete(CallORM).where(CallORM.ingested_at < cutoff))
            return int(result.rowcount or 0)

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
            existing_call = session.get(CallORM, call_id)
            if existing_call is None:
                raise NotFoundError(f"Call '{external_call_id}' not found")
            existing_call.audit_state = _audit_state_for(outcome)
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
                "status": run_orm.status,
                "verdict": run_orm.verdict,
                "risk_score": run_orm.risk_score,
                "max_severity": run_orm.max_severity,
                "policy_hash": run_orm.policy_hash,
                "transcript_hash": run_orm.transcript_hash,
                "engine_version": run_orm.engine_version,
                "violation_count": len(run_orm.violations),
                "policy_version": run_orm.policy_version,
                "rules_total": run_orm.rules_total,
                "rules_executed": run_orm.rules_executed,
                "rules_failed": run_orm.rules_failed,
                "failure_reason": run_orm.failure_reason,
                "contextual_note": run_orm.contextual_note,
                "review_evidences": json.loads(run_orm.review_evidence_json),
                "policy_snapshot": json.loads(run_orm.policy_snapshot_json),
                "evaluation_results": _stable_evaluation_results(
                    json.loads(run_orm.evaluation_results_json)
                ),
                "violations": [_evidence_dict(v) for v in run_orm.violations],
            }

        norm, compiled, replayed = self.engine.replay_from_snapshot(
            raw_payload,
            policy_snapshot=snapshot,
            policy_version=stored["policy_version"],
        )
        replayed_comparison = _outcome_comparison(replayed, norm.payload_hash)
        stored_comparison = {
            "status": stored["status"],
            "verdict": stored["verdict"],
            "risk_score": stored["risk_score"],
            "max_severity": stored["max_severity"],
            "policy_hash": stored["policy_hash"],
            "transcript_hash": stored["transcript_hash"],
            "engine_version": stored["engine_version"],
            "policy_version": stored["policy_version"],
            "policy_snapshot": stored["policy_snapshot"],
            "rules_total": stored["rules_total"],
            "rules_executed": stored["rules_executed"],
            "rules_failed": stored["rules_failed"],
            "failure_reason": stored["failure_reason"],
            "contextual_note": stored["contextual_note"],
            "review_evidences": stored["review_evidences"],
            "evaluation_results": stored["evaluation_results"],
            "violations": stored["violations"],
        }
        matches = replayed_comparison == stored_comparison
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
                "status": replayed.status.value,
                "policy_version": replayed.policy_version,
                "rules_total": replayed.rules_total,
                "rules_executed": replayed.rules_executed,
                "rules_failed": replayed.rules_failed,
                "failure_reason": replayed.failure_reason,
                "contextual_note": replayed.contextual_note,
                "review_evidences": [_evidence_dict(v) for v in replayed.review_evidences],
                "evaluation_results": _stable_evaluation_results(
                    json.loads(_serialize_outcome_results(replayed))
                ),
                "violations": [_evidence_dict(v) for v in replayed.violations],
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
            review_evidence_json=json.dumps(
                [_evidence_dict(v) for v in outcome.review_evidences],
                sort_keys=True,
                separators=(",", ":"),
            ),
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
            latest_audit_id = (
                select(AuditRunORM.id)
                .where(AuditRunORM.call_id == CallORM.id)
                .order_by(AuditRunORM.created_at.desc(), AuditRunORM.id.desc())
                .limit(1)
                .correlate(CallORM)
                .scalar_subquery()
            )
            base = select(CallORM, AuditRunORM).outerjoin(
                AuditRunORM,
                AuditRunORM.id == latest_audit_id,
            )
            if verdict:
                base = base.where(AuditRunORM.verdict == verdict)
            if severity:
                base = base.where(AuditRunORM.max_severity == severity)
            if audit_status:
                if audit_status == "SKIPPED":
                    base = base.where(CallORM.audit_state == "SKIPPED")
                else:
                    base = base.where(AuditRunORM.status == audit_status)
            if min_risk is not None:
                base = base.where(AuditRunORM.risk_score >= min_risk)
            if max_risk is not None:
                base = base.where(AuditRunORM.risk_score <= max_risk)
            if date_from:
                base = base.where(func.date(CallORM.ingested_at) >= date_from)
            if date_to:
                base = base.where(func.date(CallORM.ingested_at) <= date_to)
            if agent_id:
                base = base.where(CallORM.agent_id == agent_id)
            if search:
                search_l = search.strip().lower()
                escaped = search_l.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
                pattern = f"%{escaped}%"
                base = base.where(
                    or_(
                        CallORM.external_call_id.ilike(pattern, escape="\\"),
                        CallORM.agent_id.ilike(pattern, escape="\\"),
                        CallORM.turns_json.ilike(pattern, escape="\\"),
                    )
                )

            total = session.scalar(
                select(func.count()).select_from(base.subquery())
            ) or 0
            rows = session.execute(
                base.options(selectinload(AuditRunORM.violations))
                .order_by(CallORM.ingested_at.desc(), CallORM.id.desc())
                .limit(limit)
                .offset(offset)
            ).all()
            items = [self._call_summary_dict(call, latest) for call, latest in rows]
            return items, int(total)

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
                "audit_state": call_orm.audit_state,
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
            stmt = select(ViolationORM)
            if severity:
                stmt = stmt.where(ViolationORM.severity == severity)
            if rule_code:
                stmt = stmt.where(ViolationORM.rule_code == rule_code)
            if review_status:
                stmt = stmt.where(ViolationORM.review_status == review_status)
            total = session.scalar(
                select(func.count()).select_from(stmt.subquery())
            ) or 0
            rows = list(
                session.scalars(
                    stmt.options(selectinload(ViolationORM.audit_run).selectinload(AuditRunORM.call))
                    .order_by(ViolationORM.id.desc())
                    .limit(limit)
                    .offset(offset)
                ).all()
            )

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
            for v in rows
        ]
        return items, int(total)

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
            latest_ranked = (
                select(
                    AuditRunORM.id.label("id"),
                    AuditRunORM.call_id.label("call_id"),
                    AuditRunORM.verdict.label("verdict"),
                    AuditRunORM.max_severity.label("max_severity"),
                    AuditRunORM.risk_score.label("risk_score"),
                    AuditRunORM.policy_version.label("policy_version"),
                    AuditRunORM.duration_ms.label("duration_ms"),
                    AuditRunORM.created_at.label("created_at"),
                    func.row_number()
                    .over(
                        partition_by=AuditRunORM.call_id,
                        order_by=(AuditRunORM.created_at.desc(), AuditRunORM.id.desc()),
                    )
                    .label("row_number"),
                )
                .subquery()
            )
            latest = select(latest_ranked).where(latest_ranked.c.row_number == 1).subquery()
            total_calls = int(session.scalar(select(func.count(CallORM.id))) or 0)
            audited_calls = int(session.scalar(select(func.count()).select_from(latest)) or 0)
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
            verdict_counts.update(
                {
                    verdict: int(count)
                    for verdict, count in session.execute(
                        select(latest.c.verdict, func.count()).group_by(latest.c.verdict)
                    )
                }
            )
            risk_bucket = case(
                (latest.c.risk_score == 0, "0"),
                (latest.c.risk_score <= 25, "1-25"),
                (latest.c.risk_score <= 50, "26-50"),
                (latest.c.risk_score <= 75, "51-75"),
                else_="76-100",
            )
            risk_buckets = {"0": 0, "1-25": 0, "26-50": 0, "51-75": 0, "76-100": 0}
            risk_buckets.update(
                {
                    bucket: int(count)
                    for bucket, count in session.execute(
                        select(risk_bucket, func.count()).group_by(risk_bucket)
                    )
                }
            )
            recent_rows = session.execute(
                select(
                    CallORM.external_call_id,
                    CallORM.agent_id,
                    latest.c.verdict,
                    latest.c.max_severity,
                    latest.c.risk_score,
                    latest.c.policy_version,
                    latest.c.duration_ms,
                    latest.c.created_at,
                    func.count(ViolationORM.id).label("violation_count"),
                )
                .join(latest, latest.c.call_id == CallORM.id)
                .outerjoin(ViolationORM, ViolationORM.audit_run_id == latest.c.id)
                .group_by(
                    CallORM.id,
                    latest.c.id,
                    latest.c.verdict,
                    latest.c.max_severity,
                    latest.c.risk_score,
                    latest.c.policy_version,
                    latest.c.duration_ms,
                    latest.c.created_at,
                )
                .order_by(CallORM.ingested_at.desc(), CallORM.id.desc())
                .limit(8)
            ).all()
            recent_audits = [
                {
                    "external_call_id": external_id,
                    "agent_id": agent_id,
                    "verdict": verdict,
                    "max_severity": max_severity,
                    "risk_score": risk_score,
                    "violation_count": int(violation_count),
                    "policy_version": policy_version,
                    "duration_ms": duration_ms,
                    "created_at": created_at.isoformat(),
                }
                for (
                    external_id,
                    agent_id,
                    verdict,
                    max_severity,
                    risk_score,
                    policy_version,
                    duration_ms,
                    created_at,
                    violation_count,
                ) in recent_rows
            ]
            severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
            severity_counts.update(
                {
                    severity: int(count)
                    for severity, count in session.execute(
                        select(ViolationORM.severity, func.count())
                        .join(latest, ViolationORM.audit_run_id == latest.c.id)
                        .group_by(ViolationORM.severity)
                    )
                }
            )
            category_counts = {
                category: int(count)
                for category, count in session.execute(
                    select(ViolationORM.category, func.count())
                    .join(latest, ViolationORM.audit_run_id == latest.c.id)
                    .group_by(ViolationORM.category)
                )
            }

        return {
            "total_calls": total_calls,
            "audited_calls": audited_calls,
            "unaudited_calls": total_calls - audited_calls,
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
        """Stream persisted audits while separately reconciling all calls and audit states."""
        with self.db.read_session() as session:
            total_calls = int(session.scalar(select(func.count(CallORM.id))) or 0)
            state_counts = {
                str(state): int(count)
                for state, count in session.execute(
                    select(CallORM.audit_state, func.count(CallORM.id)).group_by(CallORM.audit_state)
                )
            }
            distinct_audited = session.scalar(select(func.count(func.distinct(AuditRunORM.call_id)))) or 0
            latest_runs = (
                select(
                    AuditRunORM.call_id.label("call_id"),
                    AuditRunORM.status.label("status"),
                    func.row_number()
                    .over(
                        partition_by=AuditRunORM.call_id,
                        order_by=(AuditRunORM.created_at.desc(), AuditRunORM.id.desc()),
                    )
                    .label("row_number"),
                )
                .subquery()
            )
            state_rows = session.execute(
                select(
                    CallORM.external_call_id,
                    CallORM.audit_state,
                    latest_runs.c.status,
                ).outerjoin(
                    latest_runs,
                    and_(
                        latest_runs.c.call_id == CallORM.id,
                        latest_runs.c.row_number == 1,
                    ),
                )
            ).yield_per(500)
            accounting_counterexamples: list[str] = []
            for external_id, audit_state, run_status in state_rows:
                mismatch = (
                    (audit_state == "SKIPPED" and run_status is not None)
                    or (audit_state in {"COMPLETED", "FAILED"} and run_status != audit_state)
                    or audit_state not in {"COMPLETED", "FAILED", "SKIPPED", "PENDING"}
                )
                if mismatch and len(accounting_counterexamples) < 10:
                    accounting_counterexamples.append(
                        f"{external_id}:call_state={audit_state},latest_audit_status={run_status}"
                    )

        def iter_records() -> Iterator[dict[str, Any]]:
            with self.db.read_session() as session:
                stmt = (
                    select(AuditRunORM)
                    .options(selectinload(AuditRunORM.call), selectinload(AuditRunORM.violations))
                    .order_by(AuditRunORM.created_at.desc(), AuditRunORM.id.desc())
                )
                for ar in session.scalars(stmt).yield_per(250):
                    raw_payload = json.loads(ar.call.raw_payload_json)
                    yield {
                        "call": {
                            "external_call_id": ar.call.external_call_id,
                            "agent_id": ar.call.agent_id,
                            "channel": ar.call.channel,
                            "metadata": json.loads(ar.call.metadata_json),
                            "turns": json.loads(ar.call.turns_json),
                            "raw_payload": raw_payload,
                            "is_malformed": ar.call.is_malformed,
                        },
                        "audit": {
                            "status": ar.status,
                            "verdict": ar.verdict,
                            "max_severity": ar.max_severity,
                            "risk_score": ar.risk_score,
                            "rules_total": ar.rules_total,
                            "rules_executed": ar.rules_executed,
                            "rules_failed": ar.rules_failed,
                            "failure_reason": ar.failure_reason,
                            "contextual_note": ar.contextual_note,
                            "review_evidences": json.loads(ar.review_evidence_json),
                            "policy_version": ar.policy_version,
                            "policy_hash": ar.policy_hash,
                            "transcript_hash": ar.transcript_hash,
                            "engine_version": ar.engine_version,
                            "policy_snapshot": json.loads(ar.policy_snapshot_json),
                            "evaluation_results": json.loads(ar.evaluation_results_json),
                            "replay_verifiable": ar.replay_verifiable,
                        },
                        "violations": [_evidence_dict(v) for v in ar.violations],
                    }

        verifier = InvariantVerifier(self.engine)
        results: list[InvariantCheckResult] = verifier.verify_persisted_records(
            iter_records(),
            call_accounting={
                "total_calls": total_calls,
                "state_counts": state_counts,
                "distinct_audited_calls": int(distinct_audited),
                "counterexamples": accounting_counterexamples,
            },
        )
        passed_count = sum(1 for r in results if r.passed)
        failed_count = len(results) - passed_count

        with self.db.writer.write_session() as session:
            inv_orm = InvariantRunORM(
                scope=scope,
                total_checked=total_calls,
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
            "audit_state": call.audit_state,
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
            "review_evidences": json.loads(ar.review_evidence_json),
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
