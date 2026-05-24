import { Badge } from "@/components/ui/badge";
import { cn } from "@/lib/utils";
import { type Severity, severityBadgeClasses } from "@/lib/severity";

interface SeverityPillProps {
  severity: Severity;
  className?: string;
}

/**
 * Single-source-of-truth severity badge. The same colours appear in the
 * exported HTML report; if the palette ever drifts, fix the source in
 * ``@/lib/severity`` and not here.
 */
export function SeverityPill({ severity, className }: SeverityPillProps) {
  return (
    <Badge
      variant="default"
      className={cn(
        severityBadgeClasses(severity),
        "uppercase tracking-wide",
        className,
      )}
    >
      {severity}
    </Badge>
  );
}
