/** Small presentation helpers used across the dashboard. */

/**
 * Format a duration in seconds as ``HH:MM:SS``. Used for scan run time.
 * Returns empty string when input is null/undefined so the call site
 * can render an em-dash for missing values.
 */
export function formatDuration(
  startedIso: string | null | undefined,
  completedIso: string | null | undefined,
): string {
  if (!startedIso || !completedIso) return "";
  const startMs = Date.parse(startedIso);
  const endMs = Date.parse(completedIso);
  if (Number.isNaN(startMs) || Number.isNaN(endMs)) return "";
  const total = Math.max(0, Math.floor((endMs - startMs) / 1000));
  const hh = String(Math.floor(total / 3600)).padStart(2, "0");
  const mm = String(Math.floor((total % 3600) / 60)).padStart(2, "0");
  const ss = String(total % 60).padStart(2, "0");
  return `${hh}:${mm}:${ss}`;
}

/** Extract the host (sans scheme/path) from a base_url; safe on bad input. */
export function hostOf(url: string): string {
  try {
    return new URL(url).host;
  } catch {
    return url;
  }
}

/** First 8 chars of a UUID for breadcrumb / row IDs. */
export function shortId(id: string): string {
  return id.split("-")[0] ?? id.slice(0, 8);
}

/**
 * Tiny URL auto-linkifier for remediation text. Splits the string on
 * the first http(s) URL boundary; replaces nothing if no URL present.
 * Keeps the implementation honest (no library) — only handles bare
 * URLs separated by whitespace.
 */
export function splitOnUrls(
  text: string,
): Array<{ kind: "text" | "url"; value: string }> {
  if (!text) return [];
  const parts: Array<{ kind: "text" | "url"; value: string }> = [];
  const re = /(https?:\/\/[^\s)]+[^\s).,;!?])/g;
  let lastIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = re.exec(text)) !== null) {
    if (match.index > lastIndex) {
      parts.push({ kind: "text", value: text.slice(lastIndex, match.index) });
    }
    parts.push({ kind: "url", value: match[0] });
    lastIndex = match.index + match[0].length;
  }
  if (lastIndex < text.length) {
    parts.push({ kind: "text", value: text.slice(lastIndex) });
  }
  return parts;
}
