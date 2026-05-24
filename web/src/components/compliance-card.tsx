import { cn } from "@/lib/utils";
import type { ComplianceMapping } from "@/lib/api/types";

const FRAMEWORK_LABELS: ReadonlyArray<{
  key: keyof Pick<ComplianceMapping, "hipaa" | "gdpr" | "hitrust" | "dpdp">;
  label: string;
}> = [
  { key: "hipaa", label: "HIPAA" },
  { key: "gdpr", label: "GDPR" },
  { key: "hitrust", label: "HITRUST" },
  { key: "dpdp", label: "India DPDP" },
];

interface ComplianceCardProps {
  compliance: ComplianceMapping;
  className?: string;
}

/**
 * Render the per-framework citations for a finding.
 *
 * Frameworks with zero citations are omitted entirely — printing
 * "GDPR: none" reads as noise to a CTO scanning for impact.
 *
 * Each citation line splits on " — " into a leading code (the
 * regulation identifier, rendered monospace) and a trailing label.
 */
export function ComplianceCard({ compliance, className }: ComplianceCardProps) {
  const populated = FRAMEWORK_LABELS.filter(({ key }) => {
    const citations = compliance[key];
    return Array.isArray(citations) && citations.length > 0;
  });

  if (populated.length === 0) {
    return (
      <p className="text-sm text-muted-foreground">
        No compliance citations recorded for this finding.
      </p>
    );
  }

  return (
    <div className={cn("space-y-6", className)}>
      {populated.map(({ key, label }) => {
        const citations = compliance[key] as string[];
        return (
          <section key={key} data-framework={key}>
            <h3 className="text-xs font-semibold uppercase tracking-wide text-slate-600">
              {label}
            </h3>
            <ul className="mt-2 space-y-1.5">
              {citations.map((citation, idx) => {
                const split = citation.split(/\s+—\s+/);
                const code = split.length > 1 ? split[0] : null;
                const rest = split.length > 1 ? split.slice(1).join(" — ") : citation;
                return (
                  <li
                    key={idx}
                    className="rounded-md border border-slate-200 bg-white px-3 py-2 text-sm text-slate-900"
                  >
                    {code ? (
                      <>
                        <span className="font-mono text-xs text-slate-700">
                          {code}
                        </span>
                        <span className="text-slate-400"> — </span>
                        <span>{rest}</span>
                      </>
                    ) : (
                      <span>{citation}</span>
                    )}
                  </li>
                );
              })}
            </ul>
          </section>
        );
      })}
    </div>
  );
}
