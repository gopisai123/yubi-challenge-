import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { CheckSquare, ExternalLink } from "lucide-react";
import { api } from "@/api/client";
import type { ReviewStatus, ViolationItem } from "@/api/types";
import { EmptyState, ErrorBanner, LoadingState, SuccessBanner } from "@/components/StateNotice";
import { ReviewStatusBadge, SeverityBadge } from "@/components/StatusBadges";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader } from "@/components/ui/card";
import { Input, Select } from "@/components/ui/primitives";
import { formatDateTime } from "@/lib/utils";

export function ViolationInvestigationPage() {
  const [items, setItems] = useState<ViolationItem[]>([]);
  const [total, setTotal] = useState(0);
  const [severity, setSeverity] = useState("");
  const [reviewStatus, setReviewStatus] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const [notesById, setNotesById] = useState<Record<string, string>>({});
  const [statusById, setStatusById] = useState<Record<string, ReviewStatus>>({});
  const [savingId, setSavingId] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.listViolations({ severity, review_status: reviewStatus, limit: 100 });
      setItems(res.items);
      setTotal(res.total);
      const initNotes: Record<string, string> = {};
      const initStatus: Record<string, ReviewStatus> = {};
      res.items.forEach((v) => {
        if (v.id) {
          initNotes[v.id] = v.reviewer_notes ?? "";
          initStatus[v.id] = v.review_status ?? "OPEN";
        }
      });
      setNotesById(initNotes);
      setStatusById(initStatus);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load violations");
    } finally {
      setLoading(false);
    }
  }, [severity, reviewStatus]);

  useEffect(() => {
    void load();
  }, [load]);

  const handleSave = async (violationId: string) => {
    setSavingId(violationId);
    setError(null);
    setNotice(null);
    try {
      const nextStatus = statusById[violationId] ?? "OPEN";
      const nextNotes = notesById[violationId] ?? "";
      await api.reviewViolation(violationId, nextStatus, nextNotes);
      setNotice(`Updated human investigation disposition to ${nextStatus}. Automated audit verdict remains immutable.`);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to save disposition");
    } finally {
      setSavingId(null);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight">Violation Investigation</h1>
        <p className="text-sm text-muted-foreground">
          Triage policy breaches with exact transcript evidence. Human investigator dispositions track
          remediation without altering deterministic audit verdicts.
        </p>
      </div>

      <Card>
        <CardContent className="flex flex-wrap items-center gap-3 p-4">
          <Select value={severity} onChange={(e) => setSeverity(e.target.value)}>
            <option value="">All Severities</option>
            <option value="CRITICAL">CRITICAL</option>
            <option value="HIGH">HIGH</option>
            <option value="MEDIUM">MEDIUM</option>
            <option value="LOW">LOW</option>
          </Select>
          <Select value={reviewStatus} onChange={(e) => setReviewStatus(e.target.value)}>
            <option value="">All Dispositions</option>
            <option value="OPEN">OPEN</option>
            <option value="CONFIRMED">CONFIRMED</option>
            <option value="FALSE_POSITIVE">FALSE_POSITIVE</option>
            <option value="RESOLVED">RESOLVED</option>
          </Select>
          <span className="ml-auto text-xs text-muted-foreground">Total matching: {total}</span>
        </CardContent>
      </Card>

      {error && <ErrorBanner message={error} onRetry={load} />}
      {notice && <SuccessBanner message={notice} />}

      {loading ? (
        <LoadingState label="Loading violation queue..." />
      ) : items.length === 0 ? (
        <EmptyState title="No violations in queue" detail="Adjust filters to inspect other dispositions." />
      ) : (
        <div className="space-y-3">
          {items.map((v) => {
            const vid = v.id ?? "";
            return (
              <Card key={vid}>
                <CardHeader className="pb-2">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <SeverityBadge severity={v.severity} />
                      <span className="font-mono text-xs font-semibold">{v.rule_code}</span>
                      <span className="text-sm font-medium">{v.rule_name}</span>
                      <span className="rounded bg-muted px-1.5 py-0.5 text-[11px] text-muted-foreground">
                        Automated Verdict: VIOLATION
                      </span>
                    </div>
                    <div className="flex items-center gap-2">
                      <span className="text-xs text-muted-foreground">Human Outcome:</span>
                      <ReviewStatusBadge status={v.review_status} />
                    </div>
                  </div>
                  <CardDescription className="flex flex-wrap items-center gap-3 pt-1">
                    <span>
                      Call:{" "}
                      <Link
                        to={`/calls?selected=${encodeURIComponent(v.external_call_id ?? "")}`}
                        className="inline-flex items-center gap-1 font-mono text-primary hover:underline"
                      >
                        {v.external_call_id}
                        <ExternalLink className="h-3 w-3" />
                      </Link>
                    </span>
                    <span>Agent: {v.agent_id}</span>
                    <span>
                      Turn #{v.turn_index ?? "—"} ({v.speaker ?? "—"})
                    </span>
                    {v.reviewed_at && <span>Reviewed: {formatDateTime(v.reviewed_at)}</span>}
                  </CardDescription>
                </CardHeader>
                <CardContent className="space-y-3 text-sm">
                  <div className="rounded-md border border-red-500/30 bg-red-500/5 p-3">
                    <div className="text-xs text-muted-foreground">{v.explanation}</div>
                    <div className="mt-1 font-mono text-xs text-red-700 dark:text-red-300">
                      Evidence [{v.char_start}:{v.char_end}]: "{v.matched_excerpt}"
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center gap-2">
                    <Select
                      value={statusById[vid] ?? "OPEN"}
                      onChange={(e) =>
                        setStatusById((prev) => ({ ...prev, [vid]: e.target.value as ReviewStatus }))
                      }
                    >
                      <option value="OPEN">OPEN</option>
                      <option value="CONFIRMED">CONFIRMED</option>
                      <option value="FALSE_POSITIVE">FALSE_POSITIVE</option>
                      <option value="RESOLVED">RESOLVED</option>
                    </Select>
                    <Input
                      placeholder="Investigator notes..."
                      value={notesById[vid] ?? ""}
                      onChange={(e) =>
                        setNotesById((prev) => ({ ...prev, [vid]: e.target.value }))
                      }
                      className="min-w-[220px] flex-1"
                    />
                    <Button
                      size="sm"
                      disabled={savingId === vid}
                      onClick={() => handleSave(vid)}
                    >
                      <CheckSquare className="h-3.5 w-3.5" />
                      Save Disposition
                    </Button>
                  </div>
                </CardContent>
              </Card>
            );
          })}
        </div>
      )}
    </div>
  );
}
