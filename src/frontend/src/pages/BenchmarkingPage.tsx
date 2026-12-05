import { useCallback, useEffect, useState } from "react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { Cpu, Gauge, Play, RefreshCw } from "lucide-react";
import { api } from "@/api/client";
import type { BenchmarkRunItem } from "@/api/types";
import { EmptyState, ErrorBanner, LoadingState, SuccessBanner } from "@/components/StateNotice";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input, Select } from "@/components/ui/primitives";
import { formatDateTime } from "@/lib/utils";

const DATASET_PRESETS = [1000, 10000, 50000, 100000];

export function BenchmarkingPage() {
  const [runs, setRuns] = useState<BenchmarkRunItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const [mode, setMode] = useState<"ENGINE_ONLY" | "END_TO_END">("ENGINE_ONLY");
  const [totalCalls, setTotalCalls] = useState<number>(10000);
  const [batchSize, setBatchSize] = useState<number>(1000);
  const [seed, setSeed] = useState<number>(42);
  const [policyProfile, setPolicyProfile] = useState<"active" | "baseline" | "strict_zero_waiver">("active");
  const [includeDups, setIncludeDups] = useState<boolean>(true);
  const [launching, setLaunching] = useState<boolean>(false);

  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [compareA, setCompareA] = useState<string>("");
  const [compareB, setCompareB] = useState<string>("");

  const loadRuns = useCallback(async () => {
    try {
      const res = await api.listBenchmarks();
      setRuns(res.items);
      if (res.items.length > 0 && !selectedId) {
        setSelectedId(res.items[0].id);
      }
      if (res.items.length >= 2 && !compareA && !compareB) {
        setCompareA(res.items[0].id);
        setCompareB(res.items[1].id);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load benchmark runs");
    } finally {
      setLoading(false);
    }
  }, [selectedId, compareA, compareB]);

  useEffect(() => {
    void loadRuns();
  }, [loadRuns]);

  const hasRunning = runs.some((r) => r.status === "RUNNING");

  useEffect(() => {
    if (!hasRunning) return;
    const timer = window.setInterval(() => {
      void loadRuns();
    }, 600);
    return () => window.clearInterval(timer);
  }, [hasRunning, loadRuns]);

  const handleStart = async () => {
    setLaunching(true);
    setError(null);
    setNotice(null);
    try {
      const created = await api.runBenchmark({
        mode,
        total_calls: totalCalls,
        batch_size: batchSize,
        seed,
        policy_profile: policyProfile,
        include_duplicates_and_conflicts: includeDups,
        sync: false,
      });
      setSelectedId(created.id);
      setNotice(`Started ${mode} benchmark for ${totalCalls.toLocaleString()} synthetic calls (seed=${seed}).`);
      await loadRuns();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to start benchmark");
    } finally {
      setLaunching(false);
    }
  };

  const activeRun = runs.find((r) => r.id === selectedId) ?? runs[0] ?? null;
  const runA = runs.find((r) => r.id === compareA) ?? null;
  const runB = runs.find((r) => r.id === compareB) ?? null;

  if (loading) return <LoadingState label="Loading benchmark telemetry..." />;

  const latencyChartData = activeRun
    ? [
        { metric: "p50", ms: activeRun.p50_ms },
        { metric: "Mean", ms: activeRun.mean_ms },
        { metric: "p95", ms: activeRun.p95_ms },
        { metric: "p99", ms: activeRun.p99_ms },
        { metric: "Max", ms: activeRun.max_ms },
      ]
    : [];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold tracking-tight">Performance Benchmarking</h1>
          <p className="text-sm text-muted-foreground">
            Reproducible synthetic 1k–100k call workloads measuring actual engine & SQLite WAL throughput.
          </p>
        </div>
        <Button variant="outline" size="sm" onClick={loadRuns}>
          <RefreshCw className="h-3.5 w-3.5" />
          Refresh
        </Button>
      </div>

      {error && <ErrorBanner message={error} onRetry={loadRuns} />}
      {notice && <SuccessBanner message={notice} />}

      <Card>
        <CardHeader>
          <CardTitle>Configure & Launch Synthetic Workload</CardTitle>
          <CardDescription>
            ENGINE_ONLY isolates normalization & deterministic rule evaluation. END_TO_END includes SQLite WAL ingestion & persistence.
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
            <div>
              <label className="mb-1 block text-xs text-muted-foreground">Benchmark Mode</label>
              <Select
                value={mode}
                onChange={(e) => setMode(e.target.value as "ENGINE_ONLY" | "END_TO_END")}
              >
                <option value="ENGINE_ONLY">ENGINE_ONLY (No DB)</option>
                <option value="END_TO_END">END_TO_END (SQLite WAL)</option>
              </Select>
            </div>
            <div>
              <label className="mb-1 block text-xs text-muted-foreground">Dataset Size</label>
              <Select
                value={String(totalCalls)}
                onChange={(e) => setTotalCalls(Number(e.target.value))}
              >
                {DATASET_PRESETS.map((n) => (
                  <option key={n} value={String(n)}>
                    {n.toLocaleString()} calls
                  </option>
                ))}
              </Select>
            </div>
            <div>
              <label className="mb-1 block text-xs text-muted-foreground">Batch Size</label>
              <Select
                value={String(batchSize)}
                onChange={(e) => setBatchSize(Number(e.target.value))}
              >
                <option value="500">500</option>
                <option value="1000">1,000</option>
                <option value="2000">2,000</option>
              </Select>
            </div>
            <div>
              <label className="mb-1 block text-xs text-muted-foreground">Random Seed</label>
              <Input
                type="number"
                value={seed}
                onChange={(e) => setSeed(Number(e.target.value) || 0)}
              />
            </div>
            <div>
              <label className="mb-1 block text-xs text-muted-foreground">Policy Profile</label>
              <Select
                value={policyProfile}
                onChange={(e) =>
                  setPolicyProfile(e.target.value as "active" | "baseline" | "strict_zero_waiver")
                }
              >
                <option value="active">active (Live DB)</option>
                <option value="baseline">baseline</option>
                <option value="strict_zero_waiver">strict_zero_waiver</option>
              </Select>
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3">
            <label className="flex items-center gap-2 text-xs text-muted-foreground">
              <input
                type="checkbox"
                checked={includeDups}
                onChange={(e) => setIncludeDups(e.target.checked)}
              />
              <span>Include duplicate replays, 409 conflict injections, and malformed transcripts</span>
            </label>
            <Button onClick={handleStart} disabled={launching || hasRunning}>
              <Play className="h-4 w-4" />
              {hasRunning ? "Benchmark Running..." : `Run ${totalCalls.toLocaleString()}-Call Benchmark`}
            </Button>
          </div>
        </CardContent>
      </Card>

      {!activeRun ? (
        <EmptyState
          title="No benchmark runs yet"
          detail="Run a 1,000 to 100,000 call benchmark above to record empirical latency and throughput."
        />
      ) : (
        <div className="space-y-4">
          {activeRun.status === "RUNNING" && (
            <Card>
              <CardContent className="space-y-2 p-4">
                <div className="flex items-center justify-between text-xs font-medium">
                  <span>
                    Executing {activeRun.mode} ({activeRun.total_calls.toLocaleString()} calls)…
                  </span>
                  <span className="font-mono">
                    {activeRun.progress_processed.toLocaleString()} / {activeRun.total_calls.toLocaleString()} (
                    {Math.round((activeRun.progress_processed / Math.max(activeRun.total_calls, 1)) * 100)}%)
                  </span>
                </div>
                <div className="h-2 w-full overflow-hidden rounded-full bg-muted">
                  <div
                    className="h-full bg-primary transition-all"
                    style={{
                      width: `${Math.min(
                        100,
                        (activeRun.progress_processed / Math.max(activeRun.total_calls, 1)) * 100
                      )}%`,
                    }}
                  />
                </div>
              </CardContent>
            </Card>
          )}

          {activeRun.status === "FAILED" && (
            <ErrorBanner message={`Benchmark failed: ${activeRun.error_message ?? "Unknown error"}`} />
          )}

          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
            <Card>
              <CardContent className="p-4">
                <div className="text-xs text-muted-foreground">Measured Throughput</div>
                <div className="mt-1 font-mono text-2xl font-bold text-primary">
                  {activeRun.measured_throughput_cps.toLocaleString()} /s
                </div>
                <div className="mt-1 text-[11px] text-muted-foreground">
                  Mode: {activeRun.mode} · {activeRun.elapsed_sec.toFixed(2)}s elapsed
                </div>
              </CardContent>
            </Card>
            <Card>
              <CardContent className="p-4">
                <div className="text-xs text-muted-foreground">
                  Theoretical 24h Projection (Extrapolated)
                </div>
                <div className="mt-1 font-mono text-2xl font-bold">
                  {activeRun.projected_daily_capacity.toLocaleString()}
                </div>
                <div className="mt-1 text-[11px] text-muted-foreground">
                  Steady-state extrapolation (Target: 100,000/day)
                </div>
              </CardContent>
            </Card>
            <Card>
              <CardContent className="p-4">
                <div className="text-xs text-muted-foreground">Tail Latency (p95 / p99 / Max)</div>
                <div className="mt-1 font-mono text-lg font-bold">
                  {activeRun.p95_ms.toFixed(2)} / {activeRun.p99_ms.toFixed(2)} / {activeRun.max_ms.toFixed(1)} ms
                </div>
                <div className="mt-1 text-[11px] text-muted-foreground">
                  p50: {activeRun.p50_ms.toFixed(3)} ms · Mean: {activeRun.mean_ms.toFixed(3)} ms
                </div>
              </CardContent>
            </Card>
            <Card>
              <CardContent className="p-4">
                <div className="text-xs text-muted-foreground">Peak Traced Memory & Failures</div>
                <div className="mt-1 font-mono text-2xl font-bold">
                  {activeRun.peak_memory_mb.toFixed(2)} MB
                </div>
                <div className="mt-1 text-[11px] text-muted-foreground">
                  Processing Failures: {activeRun.failed_count} · Attempted:{" "}
                  {activeRun.total_attempted.toLocaleString()}
                </div>
              </CardContent>
            </Card>
          </div>

          <div className="grid gap-4 lg:grid-cols-2">
            <Card>
              <CardHeader>
                <CardTitle>Measured Latency Distribution (ms)</CardTitle>
                <CardDescription>
                  p50, mean, p95, p99, and max latency for run {activeRun.id.slice(0, 8)}
                </CardDescription>
              </CardHeader>
              <CardContent className="h-60">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={latencyChartData}>
                    <CartesianGrid strokeDasharray="3 3" strokeOpacity={0.2} />
                    <XAxis dataKey="metric" fontSize={12} />
                    <YAxis fontSize={12} />
                    <Tooltip />
                    <Bar dataKey="ms" fill="#2563eb" radius={[4, 4, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </CardContent>
            </Card>

            <Card>
              <CardHeader>
                <CardTitle>Accounting, Verdicts & Environment</CardTitle>
                <CardDescription>
                  Complete record reconciliation and hardware telemetry
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-3 text-xs">
                <div className="grid grid-cols-2 gap-2 rounded border border-border p-2.5 font-mono">
                  <div>Attempted: {activeRun.total_attempted.toLocaleString()}</div>
                  <div>New Audited: {activeRun.succeeded_count.toLocaleString()}</div>
                  <div>Idempotent Replays: {activeRun.replayed_count.toLocaleString()}</div>
                  <div>409 Conflicts: {activeRun.conflict_count.toLocaleString()}</div>
                  <div>Errors: {activeRun.failed_count}</div>
                  <div>
                    DB Persist Time:{" "}
                    {activeRun.db_persist_elapsed_sec !== null
                      ? `${activeRun.db_persist_elapsed_sec.toFixed(2)}s`
                      : "N/A (ENGINE_ONLY)"}
                  </div>
                </div>

                <div className="flex flex-wrap gap-2">
                  {Object.entries(activeRun.verdict_breakdown).map(([k, v]) => (
                    <span key={k} className="rounded border border-border bg-muted/40 px-2 py-1 font-mono">
                      {k}: {Number(v).toLocaleString()}
                    </span>
                  ))}
                </div>

                <div className="rounded border border-border bg-muted/30 p-2.5 font-mono text-[11px] text-muted-foreground">
                  <div className="mb-1 flex items-center gap-1 font-sans text-xs font-semibold text-foreground">
                    <Cpu className="h-3.5 w-3.5" />
                    <span>Hardware & Runtime Configuration</span>
                  </div>
                  {Object.entries(activeRun.environment).map(([k, v]) => (
                    <span key={k} className="mr-3 inline-block">
                      {k}={String(v)}
                    </span>
                  ))}
                </div>
              </CardContent>
            </Card>
          </div>
        </div>
      )}

      {runs.length >= 2 && (
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Gauge className="h-4 w-4" />
              Compare Benchmark Runs
            </CardTitle>
            <CardDescription>Side-by-side comparison of measured empirical runs</CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="flex flex-wrap gap-3">
              <Select value={compareA} onChange={(e) => setCompareA(e.target.value)} className="min-w-[240px]">
                {runs.map((r) => (
                  <option key={r.id} value={r.id}>
                    {r.mode} · {r.total_calls.toLocaleString()} calls · {r.measured_throughput_cps}/s ({r.id.slice(0, 6)})
                  </option>
                ))}
              </Select>
              <Select value={compareB} onChange={(e) => setCompareB(e.target.value)} className="min-w-[240px]">
                {runs.map((r) => (
                  <option key={r.id} value={r.id}>
                    {r.mode} · {r.total_calls.toLocaleString()} calls · {r.measured_throughput_cps}/s ({r.id.slice(0, 6)})
                  </option>
                ))}
              </Select>
            </div>

            {runA && runB && (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-border text-muted-foreground">
                      <th className="py-2 pr-4">Metric</th>
                      <th className="py-2 pr-4">Run A ({runA.mode})</th>
                      <th className="py-2">Run B ({runB.mode})</th>
                    </tr>
                  </thead>
                  <tbody className="font-mono">
                    <tr className="border-b border-border/50">
                      <td className="py-1.5 pr-4 font-sans">Dataset Size / Seed</td>
                      <td className="py-1.5 pr-4">
                        {runA.total_calls.toLocaleString()} (seed={runA.seed})
                      </td>
                      <td className="py-1.5">
                        {runB.total_calls.toLocaleString()} (seed={runB.seed})
                      </td>
                    </tr>
                    <tr className="border-b border-border/50">
                      <td className="py-1.5 pr-4 font-sans">Elapsed Time</td>
                      <td className="py-1.5 pr-4">{runA.elapsed_sec.toFixed(3)} s</td>
                      <td className="py-1.5">{runB.elapsed_sec.toFixed(3)} s</td>
                    </tr>
                    <tr className="border-b border-border/50">
                      <td className="py-1.5 pr-4 font-sans">Measured Throughput</td>
                      <td className="py-1.5 pr-4">{runA.measured_throughput_cps.toLocaleString()} calls/s</td>
                      <td className="py-1.5">{runB.measured_throughput_cps.toLocaleString()} calls/s</td>
                    </tr>
                    <tr className="border-b border-border/50">
                      <td className="py-1.5 pr-4 font-sans">p50 / p95 / p99 (ms)</td>
                      <td className="py-1.5 pr-4">
                        {runA.p50_ms.toFixed(2)} / {runA.p95_ms.toFixed(2)} / {runA.p99_ms.toFixed(2)}
                      </td>
                      <td className="py-1.5">
                        {runB.p50_ms.toFixed(2)} / {runB.p95_ms.toFixed(2)} / {runB.p99_ms.toFixed(2)}
                      </td>
                    </tr>
                    <tr>
                      <td className="py-1.5 pr-4 font-sans">Peak Traced Memory</td>
                      <td className="py-1.5 pr-4">{runA.peak_memory_mb.toFixed(2)} MB</td>
                      <td className="py-1.5">{runB.peak_memory_mb.toFixed(2)} MB</td>
                    </tr>
                  </tbody>
                </table>
              </div>
            )}
          </CardContent>
        </Card>
      )}

      <Card>
        <CardHeader>
          <CardTitle>Benchmark History ({runs.length})</CardTitle>
          <CardDescription>Click any run to inspect its detailed telemetry above</CardDescription>
        </CardHeader>
        <CardContent>
          {runs.length === 0 ? (
            <p className="text-xs text-muted-foreground">No historical runs.</p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-border text-muted-foreground">
                    <th className="py-2 pr-3">Created</th>
                    <th className="py-2 pr-3">Mode</th>
                    <th className="py-2 pr-3">Calls</th>
                    <th className="py-2 pr-3">Status</th>
                    <th className="py-2 pr-3">Elapsed</th>
                    <th className="py-2 pr-3">Measured Rate</th>
                    <th className="py-2 pr-3">p95</th>
                    <th className="py-2">Memory</th>
                  </tr>
                </thead>
                <tbody>
                  {runs.map((r) => (
                    <tr
                      key={r.id}
                      onClick={() => setSelectedId(r.id)}
                      className={`cursor-pointer border-b border-border/50 hover:bg-muted/50 ${
                        activeRun?.id === r.id ? "bg-primary/5" : ""
                      }`}
                    >
                      <td className="py-2 pr-3">{formatDateTime(r.created_at)}</td>
                      <td className="py-2 pr-3 font-mono font-semibold">{r.mode}</td>
                      <td className="py-2 pr-3 font-mono">{r.total_calls.toLocaleString()}</td>
                      <td className="py-2 pr-3 font-mono">{r.status}</td>
                      <td className="py-2 pr-3 font-mono">{r.elapsed_sec.toFixed(2)}s</td>
                      <td className="py-2 pr-3 font-mono">{r.measured_throughput_cps.toLocaleString()}/s</td>
                      <td className="py-2 pr-3 font-mono">{r.p95_ms.toFixed(2)}ms</td>
                      <td className="py-2 font-mono">{r.peak_memory_mb.toFixed(1)} MB</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
