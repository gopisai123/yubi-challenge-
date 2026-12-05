"""Audit execution, sandbox dry-run, and immutable snapshot replay endpoints."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, status

from yubi_safety.api.deps import get_engine, get_repo
from yubi_safety.api.schemas import AuditRunRequest, SandboxAuditRequest
from yubi_safety.core.compiler import compile_policy_snapshot
from yubi_safety.core.engine import SafetyAuditEngine
from yubi_safety.core.invariants import InvariantVerifier
from yubi_safety.db.repositories import NotFoundError, SafetyRepository

router = APIRouter(prefix="/audits", tags=["audits"])


@router.post("/run")
def run_audit(
    req: AuditRunRequest,
    repo: SafetyRepository = Depends(get_repo),
) -> dict[str, Any]:
    """Execute (or idempotently return) an audit for an existing call and policy version."""
    try:
        run_orm, idempotent = repo.run_audit_for_existing_call(
            req.external_call_id,
            policy_version=req.policy_version,
        )
    except NotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc

    return {
        "idempotent_replay": idempotent,
        "audit_run": repo._audit_run_dict(run_orm),
    }


@router.post("/sandbox")
def sandbox_audit(
    req: SandboxAuditRequest,
    engine: SafetyAuditEngine = Depends(get_engine),
    repo: SafetyRepository = Depends(get_repo),
) -> dict[str, Any]:
    """Dry-run an arbitrary transcript payload against active or custom rules without persisting."""
    if req.rules_override is not None:
        try:
            compiled = compile_policy_snapshot(req.rules_override, version=0, name="sandbox", strict=True)
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    else:
        try:
            _, compiled = repo.get_active_compiled_policy()
        except NotFoundError as exc:
            raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc)) from exc

    norm, outcome = engine.evaluate_raw(req.call, compiled)
    verifier = InvariantVerifier(engine)
    inv_results = verifier.verify_outcome(norm, outcome, compiled)

    return {
        "external_call_id": outcome.external_call_id,
        "payload_hash": outcome.payload_hash,
        "is_malformed": norm.is_malformed,
        "malformed_reasons": list(norm.malformed_reasons),
        "policy_version": outcome.policy_version,
        "policy_hash": outcome.policy_hash,
        "engine_version": outcome.engine_version,
        "status": outcome.status.value,
        "verdict": outcome.verdict.value,
        "max_severity": outcome.max_severity.value if outcome.max_severity else None,
        "risk_score": outcome.risk_score,
        "rules_total": outcome.rules_total,
        "rules_executed": outcome.rules_executed,
        "rules_failed": outcome.rules_failed,
        "failure_reason": outcome.failure_reason,
        "contextual_note": outcome.contextual_note,
        "duration_ms": outcome.duration_ms,
        "rule_results": [
            {
                "rule_code": r.rule_code,
                "rule_type": r.rule_type.value,
                "is_mandatory": r.is_mandatory,
                "status": r.status.value,
                "duration_ms": r.duration_ms,
                "error_message": r.error_message,
                "violation_count": len(r.evidences),
                "evidences": [
                    {
                        "rule_code": evidence.rule_code,
                        "rule_name": evidence.rule_name,
                        "category": evidence.category,
                        "severity": evidence.severity.value,
                        "turn_index": evidence.turn_index,
                        "speaker": evidence.speaker,
                        "char_start": evidence.char_start,
                        "char_end": evidence.char_end,
                        "matched_excerpt": evidence.matched_excerpt,
                        "explanation": evidence.explanation,
                        "review_required": evidence.review_required,
                    }
                    for evidence in r.evidences
                ],
            }
            for r in outcome.rule_results
        ],
        "violations": [
            {
                "rule_code": v.rule_code,
                "rule_name": v.rule_name,
                "category": v.category,
                "severity": v.severity.value,
                "turn_index": v.turn_index,
                "speaker": v.speaker,
                "char_start": v.char_start,
                "char_end": v.char_end,
                "matched_excerpt": v.matched_excerpt,
                "explanation": v.explanation,
            }
            for v in outcome.violations
        ],
        "review_evidences": [
            {
                "rule_code": v.rule_code,
                "rule_name": v.rule_name,
                "category": v.category,
                "severity": v.severity.value,
                "turn_index": v.turn_index,
                "speaker": v.speaker,
                "char_start": v.char_start,
                "char_end": v.char_end,
                "matched_excerpt": v.matched_excerpt,
                "explanation": v.explanation,
                "review_required": v.review_required,
            }
            for v in outcome.review_evidences
        ],
        "invariants": [
            {
                "name": i.name,
                "passed": i.passed,
                "checked_count": i.checked_count,
                "counterexamples": list(i.counterexamples),
            }
            for i in inv_results
        ],
    }


@router.post("/{audit_run_id}/replay")
def replay_audit(
    audit_run_id: str,
    repo: SafetyRepository = Depends(get_repo),
) -> dict[str, Any]:
    """Replay a historical audit from its immutable policy snapshot and verify reproducibility."""
    try:
        return repo.replay_audit_run(audit_run_id)
    except NotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
