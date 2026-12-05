export type Verdict = "SAFE" | "VIOLATION" | "REVIEW_REQUIRED" | "EVALUATION_FAILED";
export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
export type ReviewStatus = "OPEN" | "CONFIRMED" | "FALSE_POSITIVE" | "RESOLVED";
export type RuleType = "regex_pii" | "sequence" | "numeric" | "adversarial";

export interface HealthResponse {
  status: string;
  engine_version: string;
  sqlite_journal_mode: string;
  concurrency_model: string;
  active_policy: {
    version: number;
    name: string;
    policy_hash: string;
    active_rules: number;
  } | null;
}

export interface RecentAuditItem {
  external_call_id: string;
  agent_id: string;
  verdict: Verdict;
  max_severity: Severity | null;
  risk_score: number;
  violation_count: number;
  policy_version: number;
  duration_ms: number;
  created_at: string;
}

export interface OverviewResponse {
  total_calls: number;
  audited_calls: number;
  verdict_breakdown: Record<Verdict, number>;
  severity_breakdown: Record<Severity, number>;
  category_breakdown: Record<string, number>;
  risk_distribution: { bucket: string; count: number }[];
  recent_audits: RecentAuditItem[];
  active_policy: {
    version: number;
    name: string;
    policy_hash: string;
    active_rules: number;
  } | null;
  latest_invariant_status: {
    all_passed: boolean;
    passed_count: number;
    failed_count: number;
    total_checked: number;
    executed_at: string;
  } | null;
  latest_benchmark: {
    id: string;
    mode: string;
    total_calls: number;
    elapsed_sec: number;
    measured_throughput_cps: number;
    projected_daily_capacity: number;
    p95_ms: number;
    created_at: string;
  } | null;
}

export interface CallSummary {
  id: string;
  external_call_id: string;
  agent_id: string;
  channel: string;
  turn_count: number;
  payload_hash: string;
  is_malformed: boolean;
  audit_state: "COMPLETED" | "FAILED" | "SKIPPED" | "PENDING";
  ingested_at: string;
  latest_audit: {
    id: string;
    verdict: Verdict;
    status: string;
    max_severity: Severity | null;
    risk_score: number;
    policy_version: number;
    violation_count: number;
    duration_ms: number;
  } | null;
}

export interface CallListResponse {
  total: number;
  limit: number;
  offset: number;
  items: CallSummary[];
}

export interface TranscriptTurn {
  turn_index: number;
  speaker: string;
  text: string;
  timestamp_ms: number | null;
}

export interface ViolationItem {
  id?: string;
  audit_run_id?: string;
  external_call_id?: string;
  agent_id?: string;
  rule_code: string;
  rule_name: string;
  category: string;
  severity: Severity;
  turn_index: number | null;
  speaker: string | null;
  char_start: number | null;
  char_end: number | null;
  matched_excerpt: string;
  explanation: string;
  review_required?: boolean;
  review_status?: ReviewStatus;
  reviewer_notes?: string | null;
  reviewed_at?: string | null;
}

export interface RuleEvalEntry {
  rule_code: string;
  rule_type: string;
  is_mandatory: boolean;
  status: string;
  duration_ms: number;
  violation_count: number;
  error_message: string | null;
  evidences?: ViolationItem[];
}

export interface AuditRunDetail {
  id: string;
  policy_version: number;
  policy_hash: string;
  transcript_hash: string;
  engine_version: string;
  status: string;
  verdict: Verdict;
  max_severity: Severity | null;
  risk_score: number;
  rules_total: number;
  rules_executed: number;
  rules_failed: number;
  failure_reason: string | null;
  contextual_note: string | null;
  review_evidences: ViolationItem[];
  evaluation_results: RuleEvalEntry[];
  duration_ms: number;
  created_at: string;
  violations: ViolationItem[];
}

export interface CallDetailResponse {
  id: string;
  external_call_id: string;
  agent_id: string;
  channel: string;
  metadata: Record<string, unknown>;
  turns: TranscriptTurn[];
  turn_count: number;
  payload_hash: string;
  is_malformed: boolean;
  audit_state: "COMPLETED" | "FAILED" | "SKIPPED" | "PENDING";
  malformed_reasons: string[];
  ingested_at: string;
  audit_runs: AuditRunDetail[];
}

export interface SandboxAuditResponse {
  external_call_id: string;
  payload_hash: string;
  is_malformed: boolean;
  malformed_reasons: string[];
  policy_version: number;
  policy_hash: string;
  engine_version: string;
  status: string;
  verdict: Verdict;
  max_severity: Severity | null;
  risk_score: number;
  rules_total: number;
  rules_executed: number;
  rules_failed: number;
  failure_reason: string | null;
  contextual_note?: string | null;
  duration_ms: number;
  rule_results: RuleEvalEntry[];
  violations: ViolationItem[];
  review_evidences: ViolationItem[];
  invariants: {
    name: string;
    passed: boolean;
    checked_count: number;
    counterexamples: string[];
  }[];
}

export interface PolicyRuleItem {
  id: string;
  rule_code: string;
  name: string;
  category: string;
  rule_type: RuleType;
  severity: Severity;
  is_mandatory: boolean;
  enabled: boolean;
  config: Record<string, unknown>;
}

export interface PolicySetVersion {
  id: string;
  version: number;
  name: string;
  description: string;
  policy_hash: string;
  is_active: boolean;
  created_at: string;
  rules: PolicyRuleItem[];
}

export interface PolicyListResponse {
  total_versions: number;
  versions: PolicySetVersion[];
}

export interface ViolationListResponse {
  total: number;
  limit: number;
  offset: number;
  items: ViolationItem[];
}

export interface InvariantCheckItem {
  name: string;
  description: string;
  passed: boolean;
  checked_count: number;
  counterexamples: string[];
}

export interface InvariantRunResponse {
  id: string;
  scope: string;
  total_checked: number;
  passed_count: number;
  failed_count: number;
  all_passed: boolean;
  executed_at: string;
  results: InvariantCheckItem[];
}

export interface BenchmarkRunItem {
  id: string;
  mode: "ENGINE_ONLY" | "END_TO_END";
  policy_profile: string;
  total_calls: number;
  total_attempted: number;
  progress_processed: number;
  succeeded_count: number;
  replayed_count: number;
  conflict_count: number;
  failed_count: number;
  concurrency: number;
  batch_size: number;
  seed: number;
  status: "RUNNING" | "COMPLETED" | "FAILED";
  elapsed_sec: number;
  db_persist_elapsed_sec: number | null;
  measured_throughput_cps: number;
  projected_daily_capacity: number;
  mean_ms: number;
  p50_ms: number;
  p95_ms: number;
  p99_ms: number;
  max_ms: number;
  peak_memory_mb: number;
  verdict_breakdown: Record<string, number>;
  environment: Record<string, unknown>;
  error_message: string | null;
  created_at: string;
}
