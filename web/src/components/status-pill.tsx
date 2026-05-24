import { cn } from "@/lib/utils";
import type { ScanStatus } from "@/lib/api/types";

const STATUS_CLASSES: Record<ScanStatus, string> = {
  queued: "bg-slate-100 text-slate-700 border-slate-200",
  running: "bg-blue-50 text-blue-700 border-blue-200",
  completed: "bg-emerald-50 text-emerald-700 border-emerald-200",
  failed: "bg-red-50 text-red-700 border-red-200",
  cancelled: "bg-zinc-100 text-zinc-600 border-zinc-200",
};

interface StatusPillProps {
  status: ScanStatus | string;
  className?: string;
}

/**
 * Scan-status pill. Distinct palette from severity (which is reserved
 * for findings); this is operational state, not a hazard rating.
 *
 * A subtle pulsing dot marks ``running`` so a glance at the list tells
 * you which scans are still in motion.
 */
export function StatusPill({ status, className }: StatusPillProps) {
  const key = (status as ScanStatus) in STATUS_CLASSES
    ? (status as ScanStatus)
    : ("queued" as ScanStatus);
  return (
    <span
      data-status={key}
      className={cn(
        "inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-medium",
        STATUS_CLASSES[key],
        className,
      )}
    >
      {key === "running" && (
        <span className="relative flex h-1.5 w-1.5">
          <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-blue-500 opacity-60" />
          <span className="relative inline-flex h-1.5 w-1.5 rounded-full bg-blue-500" />
        </span>
      )}
      {key}
    </span>
  );
}
