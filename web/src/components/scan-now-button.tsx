"use client";

import * as React from "react";
import { useRouter } from "next/navigation";
import { Loader2, Play } from "lucide-react";
import { toast } from "sonner";

import { Button, type ButtonProps } from "@/components/ui/button";
import { ApiError } from "@/lib/api/client";
import { useCreateScan } from "@/lib/api/hooks";
import { cn } from "@/lib/utils";

interface ScanNowButtonProps extends Omit<ButtonProps, "onClick"> {
  targetId: string;
  /** Hide the leading icon (useful inside compact dropdown items). */
  hideIcon?: boolean;
  /** Override the button label. Defaults to "Scan now". */
  label?: string;
  onScanCreated?: (scanId: string) => void;
}

/**
 * Single "trigger a scan against target X" button used across screens.
 *
 * On click:
 *   - POSTs /scans
 *   - Toasts with a "View scan" action
 *   - Disables briefly to debounce double-clicks
 */
export function ScanNowButton({
  targetId,
  hideIcon,
  label = "Scan now",
  onScanCreated,
  className,
  disabled,
  ...buttonProps
}: ScanNowButtonProps) {
  const router = useRouter();
  const createScan = useCreateScan();
  const [debounced, setDebounced] = React.useState(false);

  const handleClick = async () => {
    if (debounced || createScan.isPending) return;
    setDebounced(true);
    setTimeout(() => setDebounced(false), 500);

    try {
      const scan = await createScan.mutateAsync(targetId);
      toast.success("Scan started", {
        action: {
          label: "View scan",
          onClick: () => router.push(`/scans/${scan.id}`),
        },
      });
      onScanCreated?.(scan.id);
    } catch (err) {
      const message =
        err instanceof ApiError
          ? `Couldn't start scan (${err.code})`
          : "Couldn't start scan";
      toast.error(message);
    }
  };

  const busy = createScan.isPending || debounced;

  return (
    <Button
      onClick={handleClick}
      disabled={disabled || busy}
      className={cn(className)}
      {...buttonProps}
    >
      {busy ? (
        <Loader2 className={cn("h-4 w-4 animate-spin", !hideIcon && "mr-1.5")} />
      ) : hideIcon ? null : (
        <Play className="mr-1.5 h-3.5 w-3.5" />
      )}
      {label}
    </Button>
  );
}
