import type { TranscriptTurn, ViolationItem } from "@/api/types";
import { SeverityBadge } from "@/components/StatusBadges";
import { cn } from "@/lib/utils";

function renderHighlightedText(text: string, turnViolations: ViolationItem[]) {
  const spans = turnViolations
    .filter(
      (v) =>
        v.char_start !== null &&
        v.char_end !== null &&
        v.char_start >= 0 &&
        v.char_end <= text.length &&
        v.char_start < v.char_end
    )
    .sort((a, b) => (a.char_start ?? 0) - (b.char_start ?? 0));

  if (spans.length === 0) {
    return <span>{text}</span>;
  }

  const parts: React.ReactNode[] = [];
  let cursor = 0;

  spans.forEach((v, idx) => {
    const start = v.char_start ?? 0;
    const end = v.char_end ?? 0;
    if (start < cursor) return;
    if (start > cursor) {
      parts.push(<span key={`t-${idx}-pre`}>{text.slice(cursor, start)}</span>);
    }
    parts.push(
      <mark
        key={`t-${idx}-hit`}
        title={`${v.rule_code}: ${v.explanation}`}
        className="rounded bg-red-500/20 px-1 py-0.5 font-mono text-red-800 underline decoration-red-500 dark:text-red-200"
      >
        {text.slice(start, end)}
      </mark>
    );
    cursor = end;
  });

  if (cursor < text.length) {
    parts.push(<span key="t-tail">{text.slice(cursor)}</span>);
  }
  return <>{parts}</>;
}

export function TranscriptViewer({
  turns,
  violations,
}: {
  turns: TranscriptTurn[];
  violations: ViolationItem[];
}) {
  if (turns.length === 0) {
    return (
      <div className="rounded-md border border-dashed border-border p-4 text-xs text-muted-foreground">
        No valid transcript turns present in payload.
      </div>
    );
  }

  return (
    <div className="space-y-2.5">
      {turns.map((turn) => {
        const turnViolations = violations.filter((v) => v.turn_index === turn.turn_index);
        const isAgent = turn.speaker === "agent";
        return (
          <div
            key={turn.turn_index}
            className={cn(
              "rounded-lg border p-3 text-sm",
              turnViolations.length > 0
                ? "border-red-500/40 bg-red-500/5"
                : isAgent
                ? "border-border bg-card"
                : "border-border bg-muted/40"
            )}
          >
            <div className="mb-1 flex items-center justify-between text-xs text-muted-foreground">
              <div className="flex items-center gap-2">
                <span className="font-mono text-[11px]">#{turn.turn_index}</span>
                <span
                  className={cn(
                    "rounded px-1.5 py-0.5 text-[11px] font-semibold uppercase",
                    isAgent
                      ? "bg-primary/15 text-primary"
                      : "bg-slate-500/15 text-slate-700 dark:text-slate-300"
                  )}
                >
                  {turn.speaker}
                </span>
              </div>
              {turn.timestamp_ms !== null && (
                <span className="font-mono text-[11px]">{turn.timestamp_ms} ms</span>
              )}
            </div>

            <p className="leading-relaxed">{renderHighlightedText(turn.text, turnViolations)}</p>

            {turnViolations.length > 0 && (
              <div className="mt-2 space-y-1 border-t border-red-500/20 pt-2">
                {turnViolations.map((v, i) => (
                  <div key={`${v.rule_code}-${i}`} className="flex flex-wrap items-center gap-2 text-xs">
                    <SeverityBadge severity={v.severity} />
                    <span className="font-mono font-semibold">{v.rule_code}</span>
                    <span className="text-muted-foreground">{v.explanation}</span>
                  </div>
                ))}
              </div>
            )}
          </div>
        );
      })}
    </div>
  );
}
