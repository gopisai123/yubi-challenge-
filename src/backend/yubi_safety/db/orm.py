"""SQLAlchemy ORM models with strict uniqueness, foreign-key, and snapshot constraints."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _uuid() -> str:
    return str(uuid.uuid4())


class Base(DeclarativeBase):
    """Declarative base for all ORM entities."""


class CallORM(Base):
    __tablename__ = "calls"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    external_call_id: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    agent_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    channel: Mapped[str] = mapped_column(String(32), nullable=False, default="voice")
    metadata_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    turns_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    raw_payload_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    turn_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    payload_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    is_malformed: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    malformed_reasons_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    audit_state: Mapped[str] = mapped_column(String(24), nullable=False, default="SKIPPED", server_default="SKIPPED")
    ingested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)

    audit_runs: Mapped[list[AuditRunORM]] = relationship(
        back_populates="call",
        cascade="all, delete-orphan",
        order_by="AuditRunORM.created_at.desc()",
    )


class PolicySetORM(Base):
    __tablename__ = "policy_sets"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    version: Mapped[int] = mapped_column(Integer, unique=True, nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    policy_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)

    rules: Mapped[list[PolicyRuleORM]] = relationship(
        back_populates="policy_set",
        cascade="all, delete-orphan",
        order_by="PolicyRuleORM.rule_code.asc()",
    )


class PolicyRuleORM(Base):
    __tablename__ = "policy_rules"
    __table_args__ = (UniqueConstraint("policy_set_id", "rule_code", name="uq_policy_set_rule_code"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    policy_set_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("policy_sets.id", ondelete="CASCADE"), nullable=False, index=True
    )
    rule_code: Mapped[str] = mapped_column(String(64), nullable=False)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    category: Mapped[str] = mapped_column(String(64), nullable=False)
    rule_type: Mapped[str] = mapped_column(String(32), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    is_mandatory: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    config_json: Mapped[str] = mapped_column(Text, nullable=False)

    policy_set: Mapped[PolicySetORM] = relationship(back_populates="rules")


class AuditRunORM(Base):
    __tablename__ = "audit_runs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    call_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("calls.id", ondelete="CASCADE"), nullable=False, index=True
    )
    policy_set_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("policy_sets.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    policy_version: Mapped[int] = mapped_column(Integer, nullable=False)
    policy_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    policy_snapshot_json: Mapped[str] = mapped_column(Text, nullable=False)
    transcript_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    engine_version: Mapped[str] = mapped_column(String(32), nullable=False)
    idempotency_key: Mapped[str] = mapped_column(String(256), unique=True, nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(24), nullable=False)
    verdict: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    max_severity: Mapped[str | None] = mapped_column(String(16), nullable=True)
    risk_score: Mapped[float] = mapped_column(Float, nullable=False)
    rules_total: Mapped[int] = mapped_column(Integer, nullable=False)
    rules_executed: Mapped[int] = mapped_column(Integer, nullable=False)
    rules_failed: Mapped[int] = mapped_column(Integer, nullable=False)
    failure_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    contextual_note: Mapped[str | None] = mapped_column(Text, nullable=True)
    review_evidence_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]", server_default="[]")
    evaluation_results_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    duration_ms: Mapped[float] = mapped_column(Float, nullable=False)
    replay_verifiable: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
    completed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)

    call: Mapped[CallORM] = relationship(back_populates="audit_runs")
    violations: Mapped[list[ViolationORM]] = relationship(
        back_populates="audit_run",
        cascade="all, delete-orphan",
        order_by="(ViolationORM.turn_index.asc(), ViolationORM.char_start.asc(), ViolationORM.rule_code.asc(), ViolationORM.id.asc())",
    )


class ViolationORM(Base):
    __tablename__ = "violations"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    audit_run_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("audit_runs.id", ondelete="CASCADE"), nullable=False, index=True
    )
    rule_code: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    rule_name: Mapped[str] = mapped_column(String(128), nullable=False)
    category: Mapped[str] = mapped_column(String(64), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    turn_index: Mapped[int | None] = mapped_column(Integer, nullable=True)
    speaker: Mapped[str | None] = mapped_column(String(32), nullable=True)
    char_start: Mapped[int | None] = mapped_column(Integer, nullable=True)
    char_end: Mapped[int | None] = mapped_column(Integer, nullable=True)
    matched_excerpt: Mapped[str] = mapped_column(Text, nullable=False)
    explanation: Mapped[str] = mapped_column(Text, nullable=False)
    review_status: Mapped[str] = mapped_column(String(24), nullable=False, default="OPEN", index=True)
    reviewer_notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    audit_run: Mapped[AuditRunORM] = relationship(back_populates="violations")


class InvariantRunORM(Base):
    __tablename__ = "invariant_runs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    scope: Mapped[str] = mapped_column(String(32), nullable=False)
    total_checked: Mapped[int] = mapped_column(Integer, nullable=False)
    passed_count: Mapped[int] = mapped_column(Integer, nullable=False)
    failed_count: Mapped[int] = mapped_column(Integer, nullable=False)
    all_passed: Mapped[bool] = mapped_column(Boolean, nullable=False)
    results_json: Mapped[str] = mapped_column(Text, nullable=False)
    executed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)


class BenchmarkRunORM(Base):
    __tablename__ = "benchmark_runs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    mode: Mapped[str] = mapped_column(String(32), nullable=False)
    policy_profile: Mapped[str] = mapped_column(String(64), nullable=False, default="active")
    total_calls: Mapped[int] = mapped_column(Integer, nullable=False)
    total_attempted: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    progress_processed: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    succeeded_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    replayed_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    conflict_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    failed_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    concurrency: Mapped[int] = mapped_column(Integer, nullable=False)
    batch_size: Mapped[int] = mapped_column(Integer, nullable=False)
    seed: Mapped[int] = mapped_column(Integer, nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False)
    elapsed_sec: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    db_persist_elapsed_sec: Mapped[float | None] = mapped_column(Float, nullable=True)
    measured_throughput_cps: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    projected_daily_capacity: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    mean_ms: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    p50_ms: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    p95_ms: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    p99_ms: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    max_ms: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    peak_memory_mb: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    verdict_breakdown_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    environment_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
