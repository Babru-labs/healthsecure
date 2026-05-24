import { SEVERITY_ORDER, severityTextClass, type Severity } from "@/lib/severity";
import { cn } from "@/lib/utils";

interface SeverityCountSummaryProps {
  summary: Partial<Record<Severity, number>> | undefined | null;
  /** Number of severities to display before collapsing into "+N more". */
  visibleCount?: number;
  className?: string;
}

/**
 * Inline summary like ``3 critical · 5 high · 2 medium · +4 more``.
 * Used in table rows where the five-card SeverityCounters would be too
 * heavy. By default the top three severities are visible; the rest
 * collapse into a count of remaining non-zero buckets.
 */
export function SeverityCountSummary({
  summary,
  visibleCount = 3,
  className,
}: SeverityCountSummaryProps) {
  if (!summary) {
    return <span className={cn("text-muted-foreground", className)}>—</span>;
  }
  const ordered = SEVERITY_ORDER.map((sev) => ({
    sev,
    count: summary[sev] ?? 0,
  }));
  const total = ordered.reduce((sum, x) => sum + x.count, 0);
  if (total === 0) {
    return <span className={cn("text-muted-foreground", className)}>0</span>;
  }
  const visible = ordered.slice(0, visibleCount).filter((x) => x.count > 0);
  const overflow = ordered
    .slice(visibleCount)
    .reduce((sum, x) => sum + x.count, 0);

  return (
    <span
      className={cn(
        "inline-flex flex-wrap items-center gap-x-1.5 text-xs tabular-nums",
        className,
      )}
    >
      {visible.map((entry, idx) => (
        <span key={entry.sev}>
          <span className={cn("font-semibold", severityTextClass(entry.sev))}>
            {entry.count}
          </span>{" "}
          <span className="text-slate-600">{entry.sev}</span>
          {idx < visible.length - 1 || overflow > 0 ? (
            <span className="text-slate-300"> ·</span>
          ) : null}
        </span>
      ))}
      {overflow > 0 ? (
        <span className="text-slate-500">+{overflow} more</span>
      ) : null}
    </span>
  );
}
