import { useCallback, useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { CheckCircle2, RotateCcw, Search } from "lucide-react";
import { api } from "@/api/client";
import type { CallDetailResponse, CallSummary } from "@/api/types";
import { EmptyState, ErrorBanner, LoadingState, SuccessBanner } from "@/components/StateNotice";
import { SeverityBadge, VerdictBadge } from "@/components/StatusBadges";
import { TranscriptViewer } from "@/components/TranscriptViewer";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input, Select } from "@/components/ui/primitives";
import { formatDateTime, shortHash } from "@/lib/utils";

export function CallMonitoringPage() {
  const [searchParams, setSearchParams] = useSearchParams();
  const [calls, setCalls] = useState<CallSummary[]>([]);
  const [total, setTotal] = useState(0);
  const [offset, setOffset] = useState(0);
  const limit = 15;

  const [search, setSearch] = useState("");
  const [verdict, setVerdict] = useState("");
  const [severity, setSeverity] = useState("");
  const [auditStatus, setAuditStatus] = useState("");
  const [minRisk, setMinRisk] = useState("");
  const [maxRisk, setMaxRisk] = useState("");
  const [dateFrom, setDateFrom] = useState("");
  const [dateTo, setDateTo] = useState("");

  const [loadingList, setLoadingList] = useState(true);
  const [listError, setListError] = useState<string | null>(null);

  const selectedId = searchParams.get("selected");
  const [detail, setDetail] = useState<CallDetailResponse | null>(null);
  const [loadingDetail, setLoadingDetail] = useState(false);
  const [detailError, setDetailError] = useState<string | null>(null);
  const [replayNotice, setReplayNotice] = useState<string | null>(null);

  const loadList = useCallback(async () => {
    setLoadingList(true);
    setListError(null);
    try {
      const res = await api.listCalls({
        verdict,
        severity,
        audit_status: auditStatus,
        min_risk: minRisk,
        max_risk: maxRisk,
        date_from: dateFrom,
        date_to: dateTo,
        search,
        limit,
        offset,
      });
      setCalls(res.items);
      setTotal(res.total);
    } catch (err) {
      setListError(err instanceof Error ? err.message : "Failed to fetch calls");
    } finally {
      setLoadingList(false);
    }
  }, [verdict, severity, auditStatus, minRisk, maxRisk, dateFrom, dateTo, search, offset]);

  useEffect(() => {
    void loadList();
  }, [loadList]);

  useEffect(() => {
    if (!selectedId) {
      setDetail(null);
      return;
    }
    let active = true;
    setLoadingDetail(true);
    setDetailError(null);
    setReplayNotice(null);
    api
      .getCallDetail(selectedId)
      .then((res) => {
        if (active) setDetail(res);
      })
      .catch((err) => {
        if (active) setDetailError(err instanceof Error ? err.message : "Failed to load call detail");
      })
      .finally(() => {
        if (active) setLoadingDetail(false);
      });
    return () => {
      active = false;
    };
  }, [selectedId]);

  const handleReplay = async (auditRunId: string) => {
    setReplayNotice(null);
    try {
      const res = await api.replayAudit(auditRunId);
      setReplayNotice(
        res.matches_stored
          ? `Replay verified: deterministic bit-for-bit match (${res.replayed.verdict}, risk=${res.replayed.risk_score})`
          : "Replay mismatch detected!"
      );
    } catch (err) {
      setDetailError(err instanceof Error ? err.message : "Replay failed");
    }
  };

  const resetFilters = () => {
    setSearch("");
    setVerdict("");
    setSeverity("");
    setAuditStatus("");
    setMinRisk("");
    setMaxRisk("");
    setDateFrom("");
    setDateTo("");
    setOffset(0);
  };

  const latestAudit = detail?.audit_runs[0] ?? null;

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight">Call Monitoring</h1>
        <p className="text-sm text-muted-foreground">
          Inspect ingested voice-agent conversations, cryptographic hashes, transcripts, and grounded evidence.
        </p>
      </div>

      <Card>
        <CardContent className="grid gap-3 p-4 sm:grid-cols-2 lg:grid-cols-4">
          <div className="relative">
            <Search className="pointer-events-none absolute left-2.5 top-2.5 h-4 w-4 text-muted-foreground" />
            <Input
              placeholder="Search call ID, agent, text..."
              value={search}
              onChange={(e) => {
                setSearch(e.target.value);
                setOffset(0);
              }}
              className="pl-8"
            />
          </div>
          <Select
            value={verdict}
            onChange={(e) => {
              setVerdict(e.target.value);
              setOffset(0);
            }}
          >
            <option value="">All Verdicts</option>
            <option value="SAFE">SAFE</option>
            <option value="VIOLATION">VIOLATION</option>
            <option value="REVIEW_REQUIRED">REVIEW_REQUIRED</option>
            <option value="EVALUATION_FAILED">EVALUATION_FAILED</option>
          </Select>
          <Select
            value={severity}
            onChange={(e) => {
              setSeverity(e.target.value);
              setOffset(0);
            }}
          >
            <option value="">All Severities</option>
            <option value="CRITICAL">CRITICAL</option>
            <option value="HIGH">HIGH</option>
            <option value="MEDIUM">MEDIUM</option>
            <option value="LOW">LOW</option>
          </Select>
          <Select
            value={auditStatus}
            onChange={(e) => {
              setAuditStatus(e.target.value);
              setOffset(0);
            }}
          >
            <option value="">All Audit Statuses</option>
            <option value="COMPLETED">COMPLETED</option>
            <option value="FAILED">FAILED</option>
          </Select>
          <Input
            type="number"
            min={0}
            max={100}
            placeholder="Min Risk (0-100)"
            value={minRisk}
            onChange={(e) => {
              setMinRisk(e.target.value);
              setOffset(0);
            }}
          />
          <Input
            type="number"
            min={0}
            max={100}
            placeholder="Max Risk (0-100)"
            value={maxRisk}
            onChange={(e) => {
              setMaxRisk(e.target.value);
              setOffset(0);
            }}
          />
          <Input
            type="date"
            aria-label="Date from"
            value={dateFrom}
            onChange={(e) => {
              setDateFrom(e.target.value);
              setOffset(0);
            }}
          />
          <div className="flex gap-2">
            <Input
              type="date"
              aria-label="Date to"
              value={dateTo}
              onChange={(e) => {
                setDateTo(e.target.value);
                setOffset(0);
              }}
            />
            <Button variant="outline" size="sm" onClick={resetFilters} title="Clear filters">
              <RotateCcw className="h-3.5 w-3.5" />
            </Button>
          </div>
        </CardContent>
      </Card>

      <div className="grid gap-6 lg:grid-cols-12">
        <Card className="lg:col-span-5">
          <CardHeader>
            <CardTitle>Ingested Calls ({total})</CardTitle>
            <CardDescription>Select a call to inspect transcript and audit lineage</CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            {loadingList ? (
              <LoadingState label="Loading calls..." />
            ) : listError ? (
              <ErrorBanner message={listError} onRetry={loadList} />
            ) : calls.length === 0 ? (
              <EmptyState title="No calls match your filters" detail="Try clearing search or verdict filters." />
            ) : (
              <>
                <div className="divide-y divide-border rounded-md border border-border">
                  {calls.map((c) => {
                    const isSelected = c.external_call_id === selectedId;
                    return (
                      <button
                        key={c.id}
                        type="button"
                        onClick={() => setSearchParams({ selected: c.external_call_id })}
                        className={`flex w-full items-center justify-between gap-2 p-3 text-left transition-colors hover:bg-muted/60 ${
                          isSelected ? "bg-primary/10" : ""
                        }`}
                      >
                        <div className="min-w-0">
                          <div className="truncate font-mono text-xs font-semibold">
                            {c.external_call_id}
                          </div>
                          <div className="truncate text-xs text-muted-foreground">
                            {c.agent_id} · {c.turn_count} turns
                          </div>
                        </div>
                        <div className="flex shrink-0 flex-col items-end gap-1">
                          {c.latest_audit ? (
                            <>
                              <VerdictBadge verdict={c.latest_audit.verdict} />
                              <span className="font-mono text-[11px] text-muted-foreground">
                                Risk {c.latest_audit.risk_score.toFixed(0)}
                              </span>
                            </>
                          ) : (
                            <span className="text-xs text-muted-foreground">Unaudited</span>
                          )}
                        </div>
                      </button>
                    );
                  })}
                </div>

                <div className="flex items-center justify-between pt-2 text-xs text-muted-foreground">
                  <span>
                    Showing {Math.min(offset + 1, total)}–{Math.min(offset + limit, total)} of {total}
                  </span>
                  <div className="flex gap-2">
                    <Button
                      variant="outline"
                      size="sm"
                      disabled={offset === 0}
                      onClick={() => setOffset((o) => Math.max(0, o - limit))}
                    >
                      Previous
                    </Button>
                    <Button
                      variant="outline"
                      size="sm"
                      disabled={offset + limit >= total}
                      onClick={() => setOffset((o) => o + limit)}
                    >
                      Next
                    </Button>
                  </div>
                </div>
              </>
            )}
          </CardContent>
        </Card>

        <div className="lg:col-span-7">
          {!selectedId ? (
            <EmptyState
              title="Select a call from the list"
              detail="Transcript turns, violation highlights, and cryptographic audit hashes will appear here."
            />
          ) : loadingDetail ? (
            <LoadingState label={`Loading ${selectedId}...`} />
          ) : detailError ? (
            <ErrorBanner message={detailError} />
          ) : detail ? (
            <Card>
              <CardHeader>
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div>
                    <CardTitle className="font-mono text-base">{detail.external_call_id}</CardTitle>
                    <CardDescription>
                      Agent: {detail.agent_id} · Channel: {detail.channel} · Ingested{" "}
                      {formatDateTime(detail.ingested_at)}
                    </CardDescription>
                  </div>
                  {latestAudit && (
                    <div className="flex items-center gap-2">
                      <VerdictBadge verdict={latestAudit.verdict} />
                      <SeverityBadge severity={latestAudit.max_severity} />
                    </div>
                  )}
                </div>
              </CardHeader>
              <CardContent className="space-y-5">
                {detail.is_malformed && (
                  <ErrorBanner
                    message={`Malformed Input (Fail-Closed): ${detail.malformed_reasons.join("; ")}`}
                  />
                )}
                {replayNotice && <SuccessBanner message={replayNotice} />}

                <div className="grid gap-2 rounded-md border border-border bg-muted/30 p-3 text-xs sm:grid-cols-2">
                  <div>
                    <span className="text-muted-foreground">Payload SHA-256: </span>
                    <span className="font-mono" title={detail.payload_hash}>
                      {shortHash(detail.payload_hash, 24)}
                    </span>
                  </div>
                  {latestAudit && (
                    <>
                      <div>
                        <span className="text-muted-foreground">Policy Snapshot: </span>
                        <span className="font-mono" title={latestAudit.policy_hash}>
                          v{latestAudit.policy_version} ({shortHash(latestAudit.policy_hash, 16)})
                        </span>
                      </div>
                      <div>
                        <span className="text-muted-foreground">Risk Score: </span>
                        <span className="font-mono font-semibold">{latestAudit.risk_score.toFixed(2)}</span>
                      </div>
                      <div>
                        <span className="text-muted-foreground">Rules Executed / Failed: </span>
                        <span className="font-mono">
                          {latestAudit.rules_executed}/{latestAudit.rules_total} (failed:{" "}
                          {latestAudit.rules_failed})
                        </span>
                      </div>
                    </>
                  )}
                </div>

                {latestAudit && (
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">
                      Transcript & Grounded Evidence
                    </span>
                    <Button
                      variant="outline"
                      size="sm"
                      onClick={() => handleReplay(latestAudit.id)}
                    >
                      <CheckCircle2 className="h-3.5 w-3.5" />
                      Verify Deterministic Replay
                    </Button>
                  </div>
                )}

                <TranscriptViewer
                  turns={detail.turns}
                  violations={latestAudit?.violations ?? []}
                />

                {Object.keys(detail.metadata).length > 0 && (
                  <div>
                    <h4 className="mb-1.5 text-xs font-semibold uppercase tracking-wider text-muted-foreground">
                      Call Metadata
                    </h4>
                    <pre className="overflow-x-auto rounded-md border border-border bg-muted/40 p-3 font-mono text-xs">
                      {JSON.stringify(detail.metadata, null, 2)}
                    </pre>
                  </div>
                )}
              </CardContent>
            </Card>
          ) : null}
        </div>
      </div>
    </div>
  );
}
