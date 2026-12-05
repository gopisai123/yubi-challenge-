import { render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { AppRoutes } from "@/App";

const mockOverview = {
  total_calls: 11,
  audited_calls: 11,
  verdict_breakdown: { SAFE: 3, VIOLATION: 7, REVIEW_REQUIRED: 0, EVALUATION_FAILED: 1 },
  severity_breakdown: { CRITICAL: 5, HIGH: 4, MEDIUM: 2, LOW: 0 },
  category_breakdown: { pii_protection: 4 },
  risk_distribution: [{ bucket: "0", count: 3 }],
  recent_audits: [
    {
      external_call_id: "CALL-2026-0001",
      agent_id: "voice-emi-assist-v2",
      verdict: "SAFE",
      max_severity: null,
      risk_score: 0,
      violation_count: 0,
      policy_version: 1,
      duration_ms: 0.42,
      created_at: "2026-12-05T00:00:00Z",
    },
  ],
  active_policy: { version: 1, name: "Baseline", policy_hash: "abc123", active_rules: 8 },
  latest_invariant_status: {
    all_passed: true,
    passed_count: 6,
    failed_count: 0,
    total_checked: 11,
    executed_at: "2026-12-05T00:00:00Z",
  },
  latest_benchmark: null,
};

describe("Yubi Safety Intelligence UI", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it("renders Overview page with backend KPIs and recent audits", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation((input) => {
      const url = String(input);
      if (url.includes("/health")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              status: "ok",
              engine_version: "1.0.0",
              sqlite_journal_mode: "wal",
              concurrency_model: "single-worker-serialized-writer",
              active_policy: { version: 1, name: "Baseline", policy_hash: "abc", active_rules: 8 },
            }),
            { status: 200 }
          )
        );
      }
      if (url.includes("/dashboard/overview")) {
        return Promise.resolve(new Response(JSON.stringify(mockOverview), { status: 200 }));
      }
      return Promise.resolve(new Response(JSON.stringify({}), { status: 200 }));
    });

    render(
      <MemoryRouter initialEntries={["/"]}>
        <AppRoutes />
      </MemoryRouter>
    );

    await waitFor(() => expect(screen.getByText("Safety Overview")).toBeInTheDocument());
    expect(screen.getByText("CALL-2026-0001")).toBeInTheDocument();
    expect(screen.getByText("ALL PASSED")).toBeInTheDocument();
  });

  it("renders error banner cleanly when backend fails", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation((input) => {
      const url = String(input);
      if (url.includes("/health")) {
        return Promise.resolve(new Response(JSON.stringify({ status: "ok" }), { status: 200 }));
      }
      return Promise.resolve(
        new Response(JSON.stringify({ detail: "Database unavailable" }), { status: 503 })
      );
    });

    render(
      <MemoryRouter initialEntries={["/"]}>
        <AppRoutes />
      </MemoryRouter>
    );

    await waitFor(() => expect(screen.getByRole("alert")).toHaveTextContent("Database unavailable"));
  });

  it("renders Benchmarking page controls and empty state", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation((input) => {
      const url = String(input);
      if (url.includes("/benchmarks")) {
        return Promise.resolve(new Response(JSON.stringify({ total: 0, items: [] }), { status: 200 }));
      }
      return Promise.resolve(new Response(JSON.stringify({ status: "ok" }), { status: 200 }));
    });

    render(
      <MemoryRouter initialEntries={["/benchmarks"]}>
        <AppRoutes />
      </MemoryRouter>
    );

    await waitFor(() => expect(screen.getByText("Performance Benchmarking")).toBeInTheDocument());
    expect(screen.getByText("No benchmark runs yet")).toBeInTheDocument();
  });
});
