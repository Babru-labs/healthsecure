"use client";

import * as React from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { ChevronDown, Plus } from "lucide-react";

import { RelativeTime } from "@/components/relative-time";
import { ScanNowButton } from "@/components/scan-now-button";
import { SeverityCountSummary } from "@/components/severity-count-summary";
import { StatusPill } from "@/components/status-pill";
import { Button } from "@/components/ui/button";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Skeleton } from "@/components/ui/skeleton";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { useScans } from "@/lib/api/hooks";
import { useTargets } from "@/lib/api/hooks";
import type { Scan, Target } from "@/lib/api/types";
import { formatDuration, hostOf } from "@/lib/format";
import { cn } from "@/lib/utils";
import type { Severity } from "@/lib/severity";

const PAGE_SIZE = 25;

export default function ScansListPage() {
  const router = useRouter();
  const [offset, setOffset] = React.useState(0);

  const { data: scans, isLoading } = useScans({
    limit: PAGE_SIZE,
    offset,
  });
  const { data: targets } = useTargets();

  const targetById = React.useMemo(() => {
    const map = new Map<string, Target>();
    for (const t of targets ?? []) map.set(t.id, t);
    return map;
  }, [targets]);

  const onRowClick = (id: string) => router.push(`/scans/${id}`);

  const visible = scans ?? [];
  const hasNext = visible.length === PAGE_SIZE; // optimistic: list endpoint has no total

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">Scans</h1>
          <p className="text-sm text-muted-foreground">
            Runs of HealthSecure across your targets.
          </p>
        </div>
        <NewScanButton targets={targets ?? []} />
      </header>

      <div className="rounded-lg border bg-card">
        {isLoading ? (
          <ScanListSkeleton />
        ) : visible.length === 0 ? (
          <EmptyState />
        ) : (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead className="w-[110px]">Status</TableHead>
                <TableHead>Target</TableHead>
                <TableHead className="w-[150px]">Triggered</TableHead>
                <TableHead className="w-[150px]">Started</TableHead>
                <TableHead className="w-[110px]">Duration</TableHead>
                <TableHead>Findings</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {visible.map((scan) => (
                <ScanRow
                  key={scan.id}
                  scan={scan}
                  target={targetById.get(scan.target_id)}
                  onClick={() => onRowClick(scan.id)}
                />
              ))}
            </TableBody>
          </Table>
        )}
      </div>

      {visible.length > 0 ? (
        <div className="flex items-center justify-between text-sm text-muted-foreground">
          <span>
            Showing{" "}
            <span className="tabular-nums text-foreground">
              {offset + 1}–{offset + visible.length}
            </span>
          </span>
          <div className="flex gap-2">
            <Button
              variant="outline"
              size="sm"
              disabled={offset === 0}
              onClick={() => setOffset((v) => Math.max(0, v - PAGE_SIZE))}
            >
              Previous
            </Button>
            <Button
              variant="outline"
              size="sm"
              disabled={!hasNext}
              onClick={() => setOffset((v) => v + PAGE_SIZE)}
            >
              Next
            </Button>
          </div>
        </div>
      ) : null}
    </div>
  );
}

function ScanRow({
  scan,
  target,
  onClick,
}: {
  scan: Scan;
  target: Target | undefined;
  onClick: () => void;
}) {
  const duration = formatDuration(scan.started_at, scan.completed_at);
  return (
    <TableRow
      onClick={onClick}
      className={cn("cursor-pointer hover:bg-slate-50")}
    >
      <TableCell>
        <StatusPill status={scan.status} />
      </TableCell>
      <TableCell>
        {target ? (
          <span>
            <span className="font-medium">{target.name}</span>{" "}
            <span className="font-mono text-xs text-muted-foreground">
              ({hostOf(target.base_url)})
            </span>
          </span>
        ) : (
          <span className="text-muted-foreground">unknown target</span>
        )}
      </TableCell>
      <TableCell className="text-sm text-muted-foreground">
        <RelativeTime iso={scan.created_at} />
      </TableCell>
      <TableCell className="text-sm text-muted-foreground">
        <RelativeTime iso={scan.started_at} />
      </TableCell>
      <TableCell className="font-mono text-xs tabular-nums text-muted-foreground">
        {duration || "—"}
      </TableCell>
      <TableCell>
        {scan.status === "queued" || scan.status === "running" ? (
          <span className="text-xs text-muted-foreground">—</span>
        ) : (
          <SeverityCountSummary
            summary={scan.summary as Partial<Record<Severity, number>>}
          />
        )}
      </TableCell>
    </TableRow>
  );
}

function ScanListSkeleton() {
  return (
    <div className="space-y-3 p-4">
      {Array.from({ length: 5 }).map((_, i) => (
        <Skeleton key={i} className="h-12 w-full" />
      ))}
    </div>
  );
}

function EmptyState() {
  return (
    <div className="flex flex-col items-center gap-3 px-6 py-16 text-center">
      <p className="text-base font-medium">No scans yet.</p>
      <p className="max-w-sm text-sm text-muted-foreground">
        Add a target and run your first scan. Findings will land here as they
        come in.
      </p>
      <Button asChild variant="outline">
        <Link href="/targets">Set up a target</Link>
      </Button>
    </div>
  );
}

/**
 * "New scan" entry point. Without any targets it routes to /targets with
 * a tooltip explaining why. With targets it opens a dropdown listing
 * them — clicking a target uses the same ScanNowButton flow as the
 * targets list, keeping the codepath uniform.
 */
function NewScanButton({ targets }: { targets: Target[] }) {
  const router = useRouter();
  if (targets.length === 0) {
    return (
      <span title="Add a target first">
        <Button variant="outline" onClick={() => router.push("/targets")}>
          <Plus className="mr-1.5 h-4 w-4" />
          New scan
        </Button>
      </span>
    );
  }
  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <Button>
          <Plus className="mr-1.5 h-4 w-4" />
          New scan
          <ChevronDown className="ml-1.5 h-4 w-4 opacity-60" />
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end" className="w-72">
        <DropdownMenuLabel>Scan target</DropdownMenuLabel>
        <DropdownMenuSeparator />
        {targets.map((t) => (
          <DropdownMenuItem
            key={t.id}
            // Render-as-div so the inner ScanNowButton owns its own click.
            className="p-0"
            asChild
          >
            <div className="flex items-center justify-between gap-2 px-2 py-1.5">
              <div className="min-w-0 flex-1">
                <div className="truncate text-sm font-medium">{t.name}</div>
                <div className="truncate font-mono text-xs text-muted-foreground">
                  {hostOf(t.base_url)}
                </div>
              </div>
              <ScanNowButton
                targetId={t.id}
                size="sm"
                variant="outline"
                hideIcon
                label="Run"
              />
            </div>
          </DropdownMenuItem>
        ))}
        <DropdownMenuSeparator />
        <DropdownMenuItem
          onClick={() => router.push("/targets")}
          className="text-sm"
        >
          <Plus className="mr-2 h-4 w-4" />
          Add target…
        </DropdownMenuItem>
      </DropdownMenuContent>
    </DropdownMenu>
  );
}
