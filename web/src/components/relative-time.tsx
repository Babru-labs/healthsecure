"use client";

import * as React from "react";
import { formatDistanceToNow } from "date-fns";

interface RelativeTimeProps {
  /** ISO string or null/undefined; renders an em-dash when absent. */
  iso: string | null | undefined;
  /** Adds "ago" suffix (default true). */
  addSuffix?: boolean;
  className?: string;
}

/**
 * "2 minutes ago" with the full ISO timestamp on hover via the
 * ``title`` attribute. Re-renders once a minute so values like
 * "just now" don't get stuck on stale strings.
 */
export function RelativeTime({
  iso,
  addSuffix = true,
  className,
}: RelativeTimeProps) {
  const [, force] = React.useState(0);
  React.useEffect(() => {
    if (!iso) return;
    const id = window.setInterval(() => force((n) => n + 1), 60_000);
    return () => window.clearInterval(id);
  }, [iso]);

  if (!iso) {
    return <span className={className}>—</span>;
  }

  const date = new Date(iso);
  // date-fns sometimes returns "less than a minute" for very recent
  // times; "just now" reads warmer.
  let label: string;
  try {
    const diff = Date.now() - date.getTime();
    if (diff >= 0 && diff < 45_000) {
      label = "just now";
    } else {
      label = formatDistanceToNow(date, { addSuffix });
    }
  } catch {
    label = iso;
  }

  return (
    <time
      dateTime={iso}
      title={date.toISOString()}
      className={className}
    >
      {label}
    </time>
  );
}
