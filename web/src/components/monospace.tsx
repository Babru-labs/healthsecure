import * as React from "react";

import { cn } from "@/lib/utils";

/**
 * Inline or block monospaced span for URLs, fingerprints, IDs.
 * Centralises the visual treatment so all technical values look
 * consistent across the app.
 */
export const Monospace = React.forwardRef<
  HTMLElement,
  React.HTMLAttributes<HTMLElement> & { block?: boolean }
>(({ className, block, children, ...props }, ref) => {
  if (block) {
    return (
      <pre
        ref={ref as React.Ref<HTMLPreElement>}
        className={cn(
          "overflow-x-auto rounded-md bg-slate-100 px-3 py-2 font-mono text-xs text-slate-900",
          className,
        )}
        {...(props as React.HTMLAttributes<HTMLPreElement>)}
      >
        {children}
      </pre>
    );
  }
  return (
    <code
      ref={ref as React.Ref<HTMLElement>}
      className={cn(
        "rounded bg-slate-100 px-1.5 py-0.5 font-mono text-xs text-slate-900",
        className,
      )}
      {...props}
    >
      {children}
    </code>
  );
});
Monospace.displayName = "Monospace";
