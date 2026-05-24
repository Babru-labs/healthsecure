import { cn } from "@/lib/utils";
import { SEVERITY_COLORS, SEVERITY_ORDER, type Severity } from "@/lib/severity";

interface SeverityCountersProps {
  /** Map of severity → count; missing keys are treated as zero. */
  summary: Partial<Record<Severity, number>>;
  className?: string;
}

/**
 * Five severity counter cards in a row — matches the HTML report's
 * summary band. Top border carries the severity color; numbers use
 * tabular-nums so they don't shift width when the count changes.
 */
export function SeverityCounters({ summary, className }: SeverityCountersProps) {
  return (
    <div
      className={cn(
        "grid grid-cols-2 gap-3 sm:grid-cols-5",
        className,
      )}
    >
      {SEVERITY_ORDER.map((sev) => {
        const count = summary[sev] ?? 0;
        return (
          <div
            key={sev}
            className="rounded-lg border bg-card p-4 shadow-sm"
            style={{ borderTopWidth: 3, borderTopColor: SEVERITY_COLORS[sev] }}
            data-severity={sev}
          >
            <div className="text-3xl font-semibold tabular-nums tracking-tight">
              {count}
            </div>
            <div className="mt-1 text-xs uppercase tracking-wide text-muted-foreground">
              {sev}
            </div>
          </div>
        );
      })}
    </div>
  );
}
