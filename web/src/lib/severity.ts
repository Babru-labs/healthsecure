/**
 * Canonical severity palette — must match the HTML report colors exactly
 * so the dashboard and exported reports feel like one product.
 */

export const SEVERITY_COLORS = {
  critical: "#B00020",
  high: "#E55934",
  medium: "#F2A65A",
  low: "#4A90E2",
  info: "#6B7280",
} as const;

export type Severity = keyof typeof SEVERITY_COLORS;

export const SEVERITY_ORDER: readonly Severity[] = [
  "critical",
  "high",
  "medium",
  "low",
  "info",
] as const;

/**
 * Background + text classes for a severity badge.
 *
 * Tailwind has to see literal class strings at build time for purging, so
 * we map each severity to a precomputed class instead of interpolating
 * the colour token.
 */
export function severityBadgeClasses(sev: Severity): string {
  switch (sev) {
    case "critical":
      return "bg-[#B00020] text-white border-transparent";
    case "high":
      return "bg-[#E55934] text-white border-transparent";
    case "medium":
      return "bg-[#F2A65A] text-white border-transparent";
    case "low":
      return "bg-[#4A90E2] text-white border-transparent";
    case "info":
      return "bg-[#6B7280] text-white border-transparent";
  }
}

/** Text-only colour for inline labels, charts, etc. */
export function severityTextClass(sev: Severity): string {
  switch (sev) {
    case "critical":
      return "text-[#B00020]";
    case "high":
      return "text-[#E55934]";
    case "medium":
      return "text-[#F2A65A]";
    case "low":
      return "text-[#4A90E2]";
    case "info":
      return "text-[#6B7280]";
  }
}
