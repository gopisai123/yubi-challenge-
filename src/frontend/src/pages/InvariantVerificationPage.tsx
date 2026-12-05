import { useEffect, useState } from "react";
import { CheckCircle2, Play, ShieldAlert, ShieldCheck } from "lucide-react";
import { api } from "@/api/client";
import type { InvariantRunResponse } from "@/api/types";
import { EmptyState, ErrorBanner, LoadingState, SuccessBanner } from "@/components/StateNotice";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { formatDateTime } from "@/lib/utils";

export function InvariantVerificationPage() {
  const [latest, setLatest] = useState<InvariantRunResponse | null>(null);
  const [history, setHistory] = useState<InvariantRunResponse[]>([]);
  const [loading, setLoading] = useState(true);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const loadAll = async () => {
    setLoading(true);
    setError(null);
    try {
      const hist = await api.listInvariantHistory();
      setHistory(hist.items);
      if (hist.items.length > 0) {
        setLatest(hist.items[0]);
      } else {
        setLatest(null);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load invariant reports");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadAll();
  }, []);

  const handleRunVerification = async () => {
    setRunning(true);
    setError(null);
    setNotice(null);
    try {
      const res = await api.verifyInvariants();
      setLatest(res);
      setNotice(
        res.all_passed
          ? `All ${res.passed_count} formal invariants passed across ${res.total_checked} persisted audit runs.`
          : `${res.failed_count} invariant check(s) failed! Review counterexamples below.`
      );
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Invariant verification failed");
    } finally {
      setRunning(false);
    }
  };

  if (loading) return <LoadingState label="Loading invariant verification suite..." />;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold tracking-tight">Invariant Verification</h1>
          <p className="text-sm text-muted-foreground">
            Mathematical & operational verification over persisted calls, immutable snapshots, and replay determinism.
          </p>
        </div>
        <Button onClick={handleRunVerification} disabled={running}>
          <Play className="h-4 w-4" />
          {running ? "Verifying Database..." : "Run Live Invariant Suite"}
        </Button>
      </div>

      {error && <ErrorBanner message={error} onRetry={loadAll} />}
      {notice && <SuccessBanner message={notice} />}

      {!latest ? (
        <EmptyState
          title="No invariant sweep recorded yet"
          detail="Click 'Run Live Invariant Suite' to verify all persisted audit records."
        />
      ) : (
        <Card>
          <CardHeader>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                {latest.all_passed ? (
                  <ShieldCheck className="h-5 w-5 text-emerald-600 dark:text-emerald-400" />
                ) : (
                  <ShieldAlert className="h-5 w-5 text-red-600" />
                )}
                <CardTitle>
                  Latest Sweep: {latest.all_passed ? "ALL INVARIANTS PASSED" : "VIOLATION DETECTED"}
                </CardTitle>
              </div>
              <span className="font-mono text-xs text-muted-foreground">
                Scope: {latest.scope} · {latest.total_checked} audit runs · {formatDateTime(latest.executed_at)}
              </span>
            </div>
            <CardDescription>
              Passed {latest.passed_count} / {latest.passed_count + latest.failed_count} formal checks
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            {latest.results.map((chk) => (
              <div
                key={chk.name}
                className={`rounded-lg border p-3.5 ${
                  chk.passed
                    ? "border-emerald-500/30 bg-emerald-500/5"
                    : "border-red-500/40 bg-red-500/10"
                }`}
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    {chk.passed ? (
                      <CheckCircle2 className="h-4 w-4 text-emerald-600 dark:text-emerald-400" />
                    ) : (
                      <ShieldAlert className="h-4 w-4 text-red-600" />
                    )}
                    <span className="font-mono text-xs font-bold">{chk.name}</span>
                  </div>
                  <div className="flex items-center gap-3 font-mono text-xs">
                    <span className="text-muted-foreground">Checked: {chk.checked_count}</span>
                    <span
                      className={
                        chk.passed
                          ? "font-semibold text-emerald-600 dark:text-emerald-400"
                          : "font-semibold text-red-600"
                      }
                    >
                      {chk.passed ? "PASS" : "FAIL"}
                    </span>
                  </div>
                </div>
                <p className="mt-1 text-xs text-muted-foreground">{chk.description}</p>
                {chk.counterexamples.length > 0 && (
                  <div className="mt-2 rounded bg-red-500/10 p-2 font-mono text-xs text-red-700 dark:text-red-300">
                    Counterexamples: {chk.counterexamples.join(", ")}
                  </div>
                )}
              </div>
            ))}
          </CardContent>
        </Card>
      )}

      <Card>
        <CardHeader>
          <CardTitle>Verification History</CardTitle>
          <CardDescription>Historical invariant sweeps persisted in SQLite</CardDescription>
        </CardHeader>
        <CardContent>
          {history.length === 0 ? (
            <p className="text-xs text-muted-foreground">No verification runs recorded yet.</p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-border text-muted-foreground">
                    <th className="py-2 pr-4">Executed</th>
                    <th className="py-2 pr-4">Scope</th>
                    <th className="py-2 pr-4">Status</th>
                    <th className="py-2 pr-4">Passed / Failed</th>
                    <th className="py-2">Records Checked</th>
                  </tr>
                </thead>
                <tbody>
                  {history.map((h) => (
                    <tr key={h.id} className="border-b border-border/50 last:border-0">
                      <td className="py-2 pr-4">{formatDateTime(h.executed_at)}</td>
                      <td className="py-2 pr-4 font-mono">{h.scope}</td>
                      <td className="py-2 pr-4 font-semibold">
                        <span className={h.all_passed ? "text-emerald-600 dark:text-emerald-400" : "text-red-600"}>
                          {h.all_passed ? "PASS" : "FAIL"}
                        </span>
                      </td>
                      <td className="py-2 pr-4 font-mono">
                        {h.passed_count} / {h.failed_count}
                      </td>
                      <td className="py-2 font-mono">{h.total_checked}</td>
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
