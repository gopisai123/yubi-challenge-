import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import {
  AlertOctagon,
  AlertTriangle,
  CheckCircle2,
  Eye,
  Gauge,
  PhoneCall,
  RefreshCw,
  ShieldCheck,
} from "lucide-react";
import { api } from "@/api/client";
import type { OverviewResponse } from "@/api/types";
import { ErrorBanner, LoadingState } from "@/components/StateNotice";
import { SeverityBadge, VerdictBadge } from "@/components/StatusBadges";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { formatDateTime, shortHash } from "@/lib/utils";

const SEVERITY_COLORS: Record<string, string> = {
  CRITICAL: "#dc2626",
  HIGH: "#ea580c",
  MEDIUM: "#d97706",
  LOW: "#64748b",
};

export function OverviewPage() {
  const [data, setData] = useState<OverviewResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.getOverview();
      setData(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load dashboard overview");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void load();
  }, []);

  if (loading) return <LoadingState label="Loading safety overview..." />;
  if (error) return <ErrorBanner message={error} onRetry={load} />;
  if (!data) return null;

  const severityData = Object.entries(data.severity_breakdown).map(([name, count]) => ({
    name,
    count,
  }));

  const kpis = [
    {
      label: "Total Calls Ingested",
      value: data.total_calls,
      icon: PhoneCall,
      tone: "text-foreground",
    },
    {
      label: "Audits Completed",
      value: data.audited_calls,
      icon: ShieldCheck,
      tone: "text-primary",
    },
    {
      label: "Safe Calls",
      value: data.verdict_breakdown.SAFE ?? 0,
      icon: CheckCircle2,
      tone: "text-emerald-600 dark:text-emerald-400",
    },
    {
      label: "Policy Violations",
      value: data.verdict_breakdown.VIOLATION ?? 0,
      icon: AlertTriangle,
      tone: "text-red-600 dark:text-red-400",
    },
    {
      label: "Review Required",
      value: data.verdict_breakdown.REVIEW_REQUIRED ?? 0,
      icon: Eye,
      tone: "text-amber-600 dark:text-amber-400",
    },
    {
      label: "Failed Evaluations",
      value: data.verdict_breakdown.EVALUATION_FAILED ?? 0,
      icon: AlertOctagon,
      tone: "text-rose-700 dark:text-rose-400",
    },
  ];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold tracking-tight">Safety Overview</h1>
          <p className="text-sm text-muted-foreground">
            Real-time deterministic verification telemetry across autonomous voice-agent calls.
          </p>
        </div>
        <Button variant="outline" size="sm" onClick={load}>
          <RefreshCw className="h-3.5 w-3.5" />
          Refresh
        </Button>
      </div>

      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6">
        {kpis.map((kpi) => {
          const Icon = kpi.icon;
          return (
            <Card key={kpi.label}>
              <CardContent className="p-4">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-medium text-muted-foreground">{kpi.label}</span>
                  <Icon className={`h-4 w-4 ${kpi.tone}`} />
                </div>
                <div className={`mt-2 text-2xl font-bold tabular-nums ${kpi.tone}`}>{kpi.value}</div>
              </CardContent>
            </Card>
          );
        })}
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>Violation Severity Distribution</CardTitle>
            <CardDescription>Detected policy breaches grouped by rule severity</CardDescription>
          </CardHeader>
          <CardContent className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={severityData}>
                <CartesianGrid strokeDasharray="3 3" strokeOpacity={0.2} />
                <XAxis dataKey="name" fontSize={12} />
                <YAxis allowDecimals={false} fontSize={12} />
                <Tooltip />
                <Bar dataKey="count" radius={[4, 4, 0, 0]}>
                  {severityData.map((entry) => (
                    <Cell key={entry.name} fill={SEVERITY_COLORS[entry.name] ?? "#3b82f6"} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Risk Score Distribution</CardTitle>
            <CardDescription>Deterministic call risk buckets (0 = SAFE, 100 = Max / Failed)</CardDescription>
          </CardHeader>
          <CardContent className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={data.risk_distribution}>
                <CartesianGrid strokeDasharray="3 3" strokeOpacity={0.2} />
                <XAxis dataKey="bucket" fontSize={12} />
                <YAxis allowDecimals={false} fontSize={12} />
                <Tooltip />
                <Bar dataKey="count" fill="#2563eb" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </CardContent>
        </Card>
      </div>

      <div className="grid gap-4 lg:grid-cols-3">
        <Card>
          <CardHeader>
            <CardTitle>Latest Invariant Verification</CardTitle>
            <CardDescription>Formal safety, grounding, and replay invariants</CardDescription>
          </CardHeader>
          <CardContent className="space-y-3 text-sm">
            {data.latest_invariant_status ? (
              <>
                <div className="flex items-center justify-between">
                  <span className="text-muted-foreground">Status</span>
                  <span
                    className={`font-semibold ${
                      data.latest_invariant_status.all_passed
                        ? "text-emerald-600 dark:text-emerald-400"
                        : "text-red-600 dark:text-red-400"
                    }`}
                  >
                    {data.latest_invariant_status.all_passed ? "ALL PASSED" : "FAILED"}
                  </span>
                </div>
                <div className="flex items-center justify-between">
                  <span className="text-muted-foreground">Checks Passed</span>
                  <span className="font-mono">
                    {data.latest_invariant_status.passed_count} /{" "}
                    {data.latest_invariant_status.passed_count + data.latest_invariant_status.failed_count}
                  </span>
                </div>
                <div className="flex items-center justify-between">
                  <span className="text-muted-foreground">Records Verified</span>
                  <span className="font-mono">{data.latest_invariant_status.total_checked}</span>
                </div>
                <div className="text-xs text-muted-foreground">
                  Last run: {formatDateTime(data.latest_invariant_status.executed_at)}
                </div>
              </>
            ) : (
              <p className="text-xs text-muted-foreground">No invariant sweeps executed yet.</p>
            )}
            <Link
              to="/invariants"
              className="inline-block text-xs font-medium text-primary hover:underline"
            >
              Open Invariant Verification →
            </Link>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Active Policy Snapshot</CardTitle>
            <CardDescription>Immutable ruleset governing live ingestion</CardDescription>
          </CardHeader>
          <CardContent className="space-y-2.5 text-sm">
            {data.active_policy ? (
              <>
                <div className="font-medium">{data.active_policy.name}</div>
                <div className="flex items-center justify-between">
                  <span className="text-muted-foreground">Version</span>
                  <span className="font-mono">v{data.active_policy.version}</span>
                </div>
                <div className="flex items-center justify-between">
                  <span className="text-muted-foreground">Active Rules</span>
                  <span className="font-mono">{data.active_policy.active_rules}</span>
                </div>
                <div className="flex items-center justify-between">
                  <span className="text-muted-foreground">Policy SHA-256</span>
                  <span className="font-mono text-xs">{shortHash(data.active_policy.policy_hash, 16)}</span>
                </div>
              </>
            ) : (
              <p className="text-xs text-muted-foreground">No active policy configured.</p>
            )}
            <Link
              to="/policies"
              className="inline-block text-xs font-medium text-primary hover:underline"
            >
              Manage Policies →
            </Link>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Latest Benchmark Summary</CardTitle>
            <CardDescription>Measured synthetic workload performance</CardDescription>
          </CardHeader>
          <CardContent className="space-y-2.5 text-sm">
            {data.latest_benchmark ? (
              <>
                <div className="flex items-center justify-between">
                  <span className="text-muted-foreground">Mode</span>
                  <span className="font-mono text-xs font-semibold">{data.latest_benchmark.mode}</span>
                </div>
                <div className="flex items-center justify-between">
                  <span className="text-muted-foreground">Dataset Size</span>
                  <span className="font-mono">{data.latest_benchmark.total_calls.toLocaleString()}</span>
                </div>
                <div className="flex items-center justify-between">
                  <span className="text-muted-foreground">Measured Rate</span>
                  <span className="font-mono font-semibold text-primary">
                    {data.latest_benchmark.measured_throughput_cps.toLocaleString()} calls/sec
                  </span>
                </div>
                <div className="flex items-center justify-between">
                  <span className="text-muted-foreground">p95 Latency</span>
                  <span className="font-mono">{data.latest_benchmark.p95_ms.toFixed(3)} ms</span>
                </div>
              </>
            ) : (
              <div className="flex items-center gap-2 text-xs text-muted-foreground">
                <Gauge className="h-4 w-4" />
                <span>No completed benchmarks recorded yet.</span>
              </div>
            )}
            <Link
              to="/benchmarks"
              className="inline-block text-xs font-medium text-primary hover:underline"
            >
              Run 100k Benchmark →
            </Link>
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>Recent Audit Activity</CardTitle>
          <CardDescription>Latest evaluated voice-agent calls from SQLite WAL store</CardDescription>
        </CardHeader>
        <CardContent>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead>
                <tr className="border-b border-border text-xs text-muted-foreground">
                  <th className="py-2 pr-4 font-medium">Call ID</th>
                  <th className="py-2 pr-4 font-medium">Agent</th>
                  <th className="py-2 pr-4 font-medium">Verdict</th>
                  <th className="py-2 pr-4 font-medium">Severity</th>
                  <th className="py-2 pr-4 font-medium">Risk</th>
                  <th className="py-2 pr-4 font-medium">Violations</th>
                  <th className="py-2 pr-4 font-medium">Duration</th>
                  <th className="py-2 font-medium">Audited</th>
                </tr>
              </thead>
              <tbody>
                {data.recent_audits.map((row) => (
                  <tr key={row.external_call_id} className="border-b border-border/60 last:border-0">
                    <td className="py-2.5 pr-4 font-mono text-xs">
                      <Link
                        to={`/calls?selected=${encodeURIComponent(row.external_call_id)}`}
                        className="text-primary hover:underline"
                      >
                        {row.external_call_id}
                      </Link>
                    </td>
                    <td className="py-2.5 pr-4 text-xs">{row.agent_id}</td>
                    <td className="py-2.5 pr-4">
                      <VerdictBadge verdict={row.verdict} />
                    </td>
                    <td className="py-2.5 pr-4">
                      <SeverityBadge severity={row.max_severity} />
                    </td>
                    <td className="py-2.5 pr-4 font-mono text-xs">{row.risk_score.toFixed(1)}</td>
                    <td className="py-2.5 pr-4 font-mono text-xs">{row.violation_count}</td>
                    <td className="py-2.5 pr-4 font-mono text-xs">{row.duration_ms.toFixed(2)} ms</td>
                    <td className="py-2.5 text-xs text-muted-foreground">
                      {formatDateTime(row.created_at)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
