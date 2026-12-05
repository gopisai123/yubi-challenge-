import { Badge } from "@/components/ui/primitives";
import type { ReviewStatus, Severity, Verdict } from "@/api/types";

const VERDICT_STYLES: Record<Verdict, string> = {
  SAFE: "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300",
  VIOLATION: "border-red-500/30 bg-red-500/10 text-red-700 dark:text-red-300",
  REVIEW_REQUIRED: "border-amber-500/30 bg-amber-500/10 text-amber-700 dark:text-amber-300",
  EVALUATION_FAILED: "border-rose-600/40 bg-rose-600/15 text-rose-800 dark:text-rose-200 font-semibold",
};

const SEVERITY_STYLES: Record<Severity, string> = {
  CRITICAL: "border-red-600/40 bg-red-600/15 text-red-700 dark:text-red-300",
  HIGH: "border-orange-500/35 bg-orange-500/10 text-orange-700 dark:text-orange-300",
  MEDIUM: "border-amber-500/35 bg-amber-500/10 text-amber-700 dark:text-amber-300",
  LOW: "border-slate-500/30 bg-slate-500/10 text-slate-700 dark:text-slate-300",
};

const REVIEW_STYLES: Record<ReviewStatus, string> = {
  OPEN: "border-blue-500/30 bg-blue-500/10 text-blue-700 dark:text-blue-300",
  CONFIRMED: "border-red-500/30 bg-red-500/10 text-red-700 dark:text-red-300",
  FALSE_POSITIVE: "border-slate-500/30 bg-slate-500/10 text-slate-600 dark:text-slate-300",
  RESOLVED: "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300",
};

export function VerdictBadge({ verdict }: { verdict: Verdict }) {
  return <Badge className={VERDICT_STYLES[verdict]}>{verdict}</Badge>;
}

export function SeverityBadge({ severity }: { severity?: Severity | null }) {
  if (!severity) {
    return <span className="text-xs text-muted-foreground">—</span>;
  }
  return <Badge className={SEVERITY_STYLES[severity]}>{severity}</Badge>;
}

export function ReviewStatusBadge({ status }: { status?: ReviewStatus }) {
  if (!status) return null;
  return <Badge className={REVIEW_STYLES[status]}>{status}</Badge>;
}
