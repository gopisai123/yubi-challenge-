import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { AppRoutes } from "@/App";
import { API_TOKEN_STORAGE_KEY } from "@/api/client";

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

function mockSuccessfulApi() {
  const requests: Array<{ url: string; authorization: string | null }> = [];
  vi.spyOn(globalThis, "fetch").mockImplementation((input, init) => {
    const url = String(input);
    requests.push({
      url,
      authorization: new Headers(init?.headers).get("Authorization"),
    });

    let response: unknown = {};
    if (url.includes("/health")) {
      response = {
        status: "ok",
        engine_version: "1.0.0",
        sqlite_journal_mode: "wal",
        concurrency_model: "single-worker-serialized-writer",
        active_policy: { version: 1, name: "Baseline", policy_hash: "abc", active_rules: 8 },
      };
    } else if (url.includes("/dashboard/overview")) {
      response = mockOverview;
    } else if (url.includes("/calls")) {
      response = { items: [], total: 0 };
    } else if (url.includes("/policies")) {
      response = { versions: [] };
    } else if (url.includes("/violations")) {
      response = { items: [], total: 0 };
    } else if (url.includes("/invariants/history")) {
      response = { items: [] };
    } else if (url.includes("/benchmarks")) {
      response = { items: [], total: 0 };
    }

    return Promise.resolve(new Response(JSON.stringify(response), { status: 200 }));
  });
  return requests;
}

describe("Yubi Safety Intelligence UI", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    window.sessionStorage.clear();
    window.sessionStorage.setItem(API_TOKEN_STORAGE_KEY, "test-ui-token-with-32-characters-min");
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

  it("authenticates once and restores the session after the app is remounted", async () => {
    mockSuccessfulApi();
    window.sessionStorage.clear();
    const firstRender = render(
      <MemoryRouter initialEntries={["/"]}>
        <AppRoutes />
      </MemoryRouter>
    );

    expect(screen.getByLabelText("API bearer token")).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "Call Monitoring" })).not.toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("API bearer token"), {
      target: { value: "test-ui-token-with-32-characters-min" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Connect" }));

    await screen.findByRole("heading", { name: "Safety Overview" });
    expect(window.sessionStorage.getItem(API_TOKEN_STORAGE_KEY)).toBe(
      "test-ui-token-with-32-characters-min"
    );
    expect(screen.queryByLabelText("API bearer token")).not.toBeInTheDocument();

    firstRender.unmount();
    render(
      <MemoryRouter initialEntries={["/"]}>
        <AppRoutes />
      </MemoryRouter>
    );
    await screen.findByRole("heading", { name: "Safety Overview" });
    expect(screen.queryByLabelText("API bearer token")).not.toBeInTheDocument();
  });

  it("keeps every sidebar page in the same authenticated session", async () => {
    const requests = mockSuccessfulApi();
    render(
      <MemoryRouter initialEntries={["/"]}>
        <AppRoutes />
      </MemoryRouter>
    );
    await screen.findByRole("heading", { name: "Safety Overview" });

    const pages = [
      ["Call Monitoring", "Call Monitoring"],
      ["Safety Audit Engine", "Safety Audit Engine"],
      ["Policy Management", "Policy Management"],
      ["Violation Investigation", "Violation Investigation"],
      ["Invariant Verification", "Invariant Verification"],
      ["Performance Benchmarks", "Performance Benchmarking"],
      ["Overview", "Safety Overview"],
    ];
    for (const [linkName, heading] of pages) {
      fireEvent.click(screen.getByRole("link", { name: linkName }));
      await screen.findByRole("heading", { name: heading });
      expect(screen.queryByLabelText("API bearer token")).not.toBeInTheDocument();
    }

    expect(requests.length).toBeGreaterThan(7);
    expect(
      requests.every(
        (request) => request.authorization === "Bearer test-ui-token-with-32-characters-min"
      )
    ).toBe(true);
  });

  it("disconnects and clears the session token", async () => {
    mockSuccessfulApi();
    render(
      <MemoryRouter initialEntries={["/"]}>
        <AppRoutes />
      </MemoryRouter>
    );
    await screen.findByRole("heading", { name: "Safety Overview" });
    fireEvent.click(screen.getByRole("button", { name: "Disconnect" }));

    expect(window.sessionStorage.getItem(API_TOKEN_STORAGE_KEY)).toBeNull();
    expect(screen.getByLabelText("API bearer token")).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "Call Monitoring" })).not.toBeInTheDocument();
  });

  it("clears an invalid session after a protected API request returns 401", async () => {
    const requests: Array<{ url: string; authorization: string | null }> = [];
    vi.spyOn(globalThis, "fetch").mockImplementation((input, init) => {
      const url = String(input);
      requests.push({
        url,
        authorization: new Headers(init?.headers).get("Authorization"),
      });
      if (url.includes("/dashboard/overview")) {
        return Promise.resolve(
          new Response(JSON.stringify({ detail: "Invalid or missing bearer token" }), {
            status: 401,
          })
        );
      }
      return Promise.resolve(new Response(JSON.stringify({ status: "ok" }), { status: 200 }));
    });

    render(
      <MemoryRouter initialEntries={["/"]}>
        <AppRoutes />
      </MemoryRouter>
    );

    await screen.findByLabelText("API bearer token");
    expect(window.sessionStorage.getItem(API_TOKEN_STORAGE_KEY)).toBeNull();
    expect(
      requests.some(
        (request) =>
          request.url.includes("/dashboard/overview") &&
          request.authorization === "Bearer test-ui-token-with-32-characters-min"
      )
    ).toBe(true);
  });
});
