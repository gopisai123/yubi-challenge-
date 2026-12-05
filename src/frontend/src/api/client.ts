import type {
  AuditRunDetail,
  BenchmarkRunItem,
  CallDetailResponse,
  CallListResponse,
  HealthResponse,
  InvariantRunResponse,
  OverviewResponse,
  PolicyListResponse,
  PolicySetVersion,
  ReviewStatus,
  SandboxAuditResponse,
  ViolationItem,
  ViolationListResponse,
} from "./types";
import { clearApiToken, getApiToken } from "@/auth/session";

const BASE = "/api/v1";
export { API_TOKEN_STORAGE_KEY, clearApiToken, setApiToken } from "@/auth/session";

export class ApiError extends Error {
  status: number;
  detail: unknown;

  constructor(status: number, message: string, detail: unknown = null) {
    super(message);
    this.status = status;
    this.detail = detail;
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const headers = new Headers(init?.headers);
  headers.set("Content-Type", "application/json");
  const token = getApiToken();
  if (token) headers.set("Authorization", `Bearer ${token}`);
  const res = await fetch(`${BASE}${path}`, { ...init, headers });

  const text = await res.text();
  let parsed: unknown = null;
  if (text) {
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = text;
    }
  }

  if (!res.ok) {
    if (res.status === 401) clearApiToken();
    const detail = (parsed as { detail?: unknown } | null)?.detail ?? parsed ?? res.statusText;
    const msg =
      typeof detail === "string"
        ? detail
        : (detail as { message?: string } | null)?.message ?? `HTTP ${res.status}`;
    throw new ApiError(res.status, msg, detail);
  }

  return parsed as T;
}

export const api = {
  getHealth: () => request<HealthResponse>("/health"),

  getOverview: () => request<OverviewResponse>("/dashboard/overview"),

  listCalls: (params: {
    verdict?: string;
    severity?: string;
    audit_status?: string;
    min_risk?: string;
    max_risk?: string;
    date_from?: string;
    date_to?: string;
    search?: string;
    limit?: number;
    offset?: number;
  }) => {
    const qs = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== null && v !== "") {
        qs.set(k, String(v));
      }
    });
    return request<CallListResponse>(`/calls?${qs.toString()}`);
  },

  getCallDetail: (externalCallId: string) =>
    request<CallDetailResponse>(`/calls/${encodeURIComponent(externalCallId)}`),

  ingestCall: (payload: Record<string, unknown>) =>
    request<{
      ingest_status: string;
      call_id: string;
      external_call_id: string;
      payload_hash: string;
      is_malformed: boolean;
      audit_run: AuditRunDetail | null;
    }>("/calls/ingest", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  runAudit: (externalCallId: string, policyVersion?: number | null) =>
    request<{ idempotent_replay: boolean; audit_run: AuditRunDetail }>("/audits/run", {
      method: "POST",
      body: JSON.stringify({
        external_call_id: externalCallId,
        policy_version: policyVersion ?? null,
      }),
    }),

  sandboxAudit: (call: Record<string, unknown>, rulesOverride?: Record<string, unknown>[] | null) =>
    request<SandboxAuditResponse>("/audits/sandbox", {
      method: "POST",
      body: JSON.stringify({
        call,
        rules_override: rulesOverride ?? null,
      }),
    }),

  replayAudit: (auditRunId: string) =>
    request<{
      audit_run_id: string;
      matches_stored: boolean;
      stored: Record<string, unknown>;
      replayed: Record<string, unknown>;
    }>(`/audits/${encodeURIComponent(auditRunId)}/replay`, {
      method: "POST",
    }),

  listPolicies: () => request<PolicyListResponse>("/policies"),

  upsertPolicyRule: (rule: {
    rule_code: string;
    name: string;
    category: string;
    rule_type: string;
    severity: string;
    is_mandatory: boolean;
    enabled: boolean;
    config: Record<string, unknown>;
  }) =>
    request<{ policy_set: PolicySetVersion }>("/policies/rules", {
      method: "POST",
      body: JSON.stringify(rule),
    }),

  togglePolicyRule: (ruleCode: string, enabled: boolean) =>
    request<{ policy_set: PolicySetVersion }>(`/policies/rules/${encodeURIComponent(ruleCode)}/toggle`, {
      method: "PATCH",
      body: JSON.stringify({ enabled }),
    }),

  listViolations: (params: {
    severity?: string;
    rule_code?: string;
    review_status?: string;
    limit?: number;
    offset?: number;
  }) => {
    const qs = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== null && v !== "") {
        qs.set(k, String(v));
      }
    });
    return request<ViolationListResponse>(`/violations?${qs.toString()}`);
  },

  reviewViolation: (violationId: string, reviewStatus: ReviewStatus, reviewerNotes: string) =>
    request<ViolationItem>(`/violations/${encodeURIComponent(violationId)}`, {
      method: "PATCH",
      body: JSON.stringify({
        review_status: reviewStatus,
        reviewer_notes: reviewerNotes || null,
      }),
    }),

  verifyInvariants: () =>
    request<InvariantRunResponse>("/invariants/verify", {
      method: "POST",
    }),

  getLatestInvariants: () => request<InvariantRunResponse>("/invariants/latest"),

  listInvariantHistory: () =>
    request<{ total: number; items: InvariantRunResponse[] }>("/invariants/history"),

  runBenchmark: (params: {
    mode: "ENGINE_ONLY" | "END_TO_END";
    total_calls: number;
    batch_size: number;
    seed: number;
    policy_profile: "active" | "baseline" | "strict_zero_waiver";
    include_duplicates_and_conflicts: boolean;
    sync?: boolean;
  }) =>
    request<BenchmarkRunItem>("/benchmarks/run", {
      method: "POST",
      body: JSON.stringify(params),
    }),

  listBenchmarks: () =>
    request<{ total: number; items: BenchmarkRunItem[] }>("/benchmarks"),

  getBenchmark: (id: string) =>
    request<BenchmarkRunItem>(`/benchmarks/${encodeURIComponent(id)}`),
};
