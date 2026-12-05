"""Pydantic v2 request and response schemas for the REST API."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


class PolicyRuleInput(BaseModel):
    rule_code: str = Field(..., min_length=2, max_length=64)
    name: str = Field(..., min_length=2, max_length=128)
    category: str = Field(default="general", min_length=2, max_length=64)
    rule_type: str = Field(..., pattern="^(regex_pii|sequence|numeric|adversarial)$")
    severity: str = Field(..., pattern="^(LOW|MEDIUM|HIGH|CRITICAL)$")
    is_mandatory: bool = True
    enabled: bool = True
    config: dict[str, Any]


class ToggleRuleRequest(BaseModel):
    enabled: bool


class AuditRunRequest(BaseModel):
    external_call_id: str = Field(..., min_length=1, max_length=128)
    policy_version: int | None = None


class SandboxAuditRequest(BaseModel):
    call: dict[str, Any]
    rules_override: list[dict[str, Any]] | None = None


class ViolationReviewRequest(BaseModel):
    review_status: str = Field(..., pattern="^(OPEN|CONFIRMED|FALSE_POSITIVE|RESOLVED)$")
    reviewer_notes: str | None = Field(default=None, max_length=1000)


class BatchIngestRequest(BaseModel):
    calls: list[dict[str, Any]] = Field(..., min_length=1, max_length=1000)
    run_audit: bool = True
