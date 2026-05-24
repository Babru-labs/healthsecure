"use client";

import * as React from "react";
import Link from "next/link";
import { useParams, useRouter } from "next/navigation";
import { ArrowLeft, Loader2 } from "lucide-react";
import { toast } from "sonner";

import { Monospace } from "@/components/monospace";
import { RelativeTime } from "@/components/relative-time";
import { SeverityCounters } from "@/components/severity-counters";
import { SeverityPill } from "@/components/severity-pill";
import { StatusPill } from "@/components/status-pill";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Skeleton } from "@/components/ui/skeleton";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import {
  useCancelScan,
  useScan,
  useScanFindings,
  useTarget,
} from "@/lib/api/hooks";
import type { Finding, Scan } from "@/lib/api/types";
import { SEVERITY_ORDER, severityScore, type Severity } from "@/lib/severity";
import { formatDuration, hostOf, shortId } from "@/lib/format";
import { ApiError } from "@/lib/api/client";
import { cn } from "@/lib/utils";

const STATUS_OPTIONS = [
  { value: "all", label: "All statuses" },
  { value: "open", label: "Open" },
  { value: "acknowledged", label: "Acknowledged" },
  { value: "false_positive", label: "False positive" },
  { value: "fixed", label: "Fixed" },
];

export default function ScanDetailPage() {
  const params = useParams<{ scan_id: string }>();
  const scanId = params?.scan_id;
  const router = useRouter();

  const { data: scan, isLoading: scanLoading, error: scanError } = useScan(
    scanId,
  );
  const isActive = scan?.status === "queued" || scan?.status === "running";
  const { data: findings, isLoading: findingsLoading } = useScanFindings(
    scanId,
    { refetchInterval: isActive ? 3_000 : false },
  );
  const { data: target } = useTarget(scan?.target_id);

  if (scanError instanceof ApiError && scanError.status === 404) {
    return <NotFound />;
  }

  return (
    <div className="space-y-6">
      <nav
        aria-label="Breadcrumb"
        className="flex items-center gap-2 text-sm text-muted-foreground"
      >
        <Button asChild variant="ghost" size="icon" aria-label="Back to scans">
          <Link href="/scans">
            <ArrowLeft className="h-4 w-4" />
          </Link>
        </Button>
        <Link href="/scans" className="hover:text-foreground">
          Scans
        </Link>
        <span aria-hidden>/</span>
        <span className="font-mono text-xs text-foreground">
          {scanId ? shortId(scanId) : ""}
        </span>
      </nav>

      {scanLoading || !scan ? (
        <ScanDetailSkeleton />
      ) : (
        <>
          <ScanMetadataCard
            scan={scan}
            target={
              target
                ? { name: target.name, base_url: target.base_url }
                : undefined
            }
            onCancelled={() => router.refresh()}
          />

          <section className="space-y-3">
            <h2 className="text-sm font-semibold uppercase tracking-wide text-slate-700">
              Findings by severity
            </h2>
            <SeverityCounters
              summary={scan.summary as Partial<Record<Severity, number>>}
            />
          </section>

          <FindingsSection
            scanId={scan.id}
            findings={findings ?? []}
            loading={findingsLoading}
            isActive={isActive}
          />
        </>
      )}
    </div>
  );
}

// ---------------------------------------------------------------------------
// Metadata
// ---------------------------------------------------------------------------

function ScanMetadataCard({
  scan,
  target,
  onCancelled,
}: {
  scan: Scan;
  target: { name: string; base_url: string } | undefined;
  onCancelled?: () => void;
}) {
  const cancelMutation = useCancelScan();
  const [confirmOpen, setConfirmOpen] = React.useState(false);
  const isActive = scan.status === "queued" || scan.status === "running";

  const handleCancel = async () => {
    try {
      await cancelMutation.mutateAsync(scan.id);
      toast("Scan cancelled");
      setConfirmOpen(false);
      onCancelled?.();
    } catch (err) {
      toast.error(
        err instanceof Error ? err.message : "Failed to cancel scan",
      );
    }
  };

  return (
    <Card>
      <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-3 space-y-0">
        <CardTitle className="text-lg">Scan</CardTitle>
        <div className="flex items-center gap-3">
          <StatusPill status={scan.status} />
          {isActive ? (
            <Button
              variant="destructive"
              size="sm"
              onClick={() => setConfirmOpen(true)}
            >
              Cancel scan
            </Button>
          ) : null}
        </div>
      </CardHeader>
      <CardContent>
        <dl className="grid grid-cols-1 gap-x-8 gap-y-3 text-sm sm:grid-cols-2">
          <MetadataRow label="Target">
            {target ? (
              <>
                <span className="font-medium">{target.name}</span>{" "}
                <Monospace className="text-xs">
                  {hostOf(target.base_url)}
                </Monospace>
              </>
            ) : (
              <span className="text-muted-foreground">unknown</span>
            )}
          </MetadataRow>
          <MetadataRow label="Duration">
            {isActive ? (
              <span className="inline-flex items-center gap-1.5 text-muted-foreground">
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
                still running
              </span>
            ) : (
              <span className="font-mono tabular-nums">
                {formatDuration(scan.started_at, scan.completed_at) || "—"}
              </span>
            )}
          </MetadataRow>
          <MetadataRow label="Started">
            <RelativeTime iso={scan.started_at} />
          </MetadataRow>
          <MetadataRow label="Triggered by">
            <span className="capitalize">{scan.triggered_by}</span>
          </MetadataRow>
          <MetadataRow label="Modules">
            {scan.modules_run.length === 0 ? (
              <span className="text-muted-foreground">—</span>
            ) : (
              <span className="flex flex-wrap gap-1">
                {scan.modules_run.map((m) => (
                  <span
                    key={m}
                    className="rounded border bg-slate-50 px-1.5 py-0.5 font-mono text-xs"
                  >
                    {m}
                  </span>
                ))}
              </span>
            )}
          </MetadataRow>
          <MetadataRow label="Scanner version">
            <Monospace className="text-xs">
              {scan.scanner_version ?? "—"}
            </Monospace>
          </MetadataRow>
          <MetadataRow label="Worker">
            <Monospace className="text-xs">{scan.worker_id ?? "—"}</Monospace>
          </MetadataRow>
          <MetadataRow label="Completed">
            <RelativeTime iso={scan.completed_at} />
          </MetadataRow>
        </dl>

        {scan.errors.length > 0 ? (
          <section className="mt-6">
            <h3 className="mb-2 text-sm font-semibold text-destructive">
              Errors
            </h3>
            <ul className="space-y-2">
              {scan.errors.map((err, i) => (
                <li
                  key={i}
                  className="rounded-md bg-slate-50 px-3 py-2 font-mono text-xs text-slate-800"
                >
                  {err}
                </li>
              ))}
            </ul>
          </section>
        ) : null}
      </CardContent>

      <Dialog open={confirmOpen} onOpenChange={setConfirmOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Cancel this scan?</DialogTitle>
            <DialogDescription>
              The scan will stop accepting new findings. Findings already
              persisted will remain.
            </DialogDescription>
          </DialogHeader>
          <DialogFooter>
            <Button
              variant="outline"
              onClick={() => setConfirmOpen(false)}
              disabled={cancelMutation.isPending}
            >
              Keep running
            </Button>
            <Button
              variant="destructive"
              onClick={handleCancel}
              disabled={cancelMutation.isPending}
            >
              {cancelMutation.isPending ? "Cancelling…" : "Cancel scan"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </Card>
  );
}

function MetadataRow({
  label,
  children,
}: {
  label: string;
  children: React.ReactNode;
}) {
  return (
    <div>
      <dt className="text-xs uppercase tracking-wide text-muted-foreground">
        {label}
      </dt>
      <dd className="mt-1">{children}</dd>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Findings table + filter bar
// ---------------------------------------------------------------------------

function FindingsSection({
  scanId,
  findings,
  loading,
  isActive,
}: {
  scanId: string;
  findings: Finding[];
  loading: boolean;
  isActive: boolean;
}) {
  const router = useRouter();
  const [activeSeverities, setActiveSeverities] = React.useState<Set<Severity>>(
    () => new Set(SEVERITY_ORDER),
  );
  const [statusFilter, setStatusFilter] = React.useState<string>("open");
  const [moduleFilter, setModuleFilter] = React.useState<string>("all");

  const modules = React.useMemo(() => {
    const set = new Set<string>();
    for (const f of findings) set.add(f.module);
    return ["all", ...Array.from(set).sort()];
  }, [findings]);

  const filtered = React.useMemo(() => {
    const matched = findings.filter((f) => {
      if (!activeSeverities.has(f.severity as Severity)) return false;
      if (statusFilter !== "all" && f.status !== statusFilter) return false;
      if (moduleFilter !== "all" && f.module !== moduleFilter) return false;
      return true;
    });
    // Severity desc first (critical at the top); ascending created_at
    // within a severity group so the order a reviewer sees matches the
    // order findings were emitted by the scanner.
    return [...matched].sort((a, b) => {
      const sevDelta = severityScore(b.severity) - severityScore(a.severity);
      if (sevDelta !== 0) return sevDelta;
      return a.created_at.localeCompare(b.created_at);
    });
  }, [findings, activeSeverities, statusFilter, moduleFilter]);

  const toggleSeverity = (sev: Severity) => {
    setActiveSeverities((prev) => {
      const next = new Set(prev);
      if (next.has(sev)) next.delete(sev);
      else next.add(sev);
      return next;
    });
  };

  return (
    <section className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h2 className="text-sm font-semibold uppercase tracking-wide text-slate-700">
          Findings
        </h2>
        {isActive ? (
          <span className="inline-flex items-center gap-1.5 text-xs text-muted-foreground">
            <Loader2 className="h-3 w-3 animate-spin" />
            live — updating every 3s
          </span>
        ) : null}
      </div>

      <div className="flex flex-wrap items-center gap-3 rounded-lg border bg-card p-3">
        <div className="flex flex-wrap gap-1.5">
          {SEVERITY_ORDER.map((sev) => {
            const active = activeSeverities.has(sev);
            return (
              <button
                key={sev}
                type="button"
                onClick={() => toggleSeverity(sev)}
                className={cn(
                  "rounded-full border px-2.5 py-0.5 text-xs uppercase tracking-wide transition-colors",
                  active
                    ? "border-foreground bg-foreground text-background"
                    : "border-slate-200 bg-white text-muted-foreground hover:bg-slate-50",
                )}
                aria-pressed={active}
              >
                {sev}
              </button>
            );
          })}
        </div>

        <Select value={statusFilter} onValueChange={setStatusFilter}>
          <SelectTrigger className="h-8 w-[180px]">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {STATUS_OPTIONS.map((opt) => (
              <SelectItem key={opt.value} value={opt.value}>
                {opt.label}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>

        <Select value={moduleFilter} onValueChange={setModuleFilter}>
          <SelectTrigger className="h-8 w-[180px]">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {modules.map((m) => (
              <SelectItem key={m} value={m}>
                {m === "all" ? "All modules" : m}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>

        <span className="ml-auto text-xs tabular-nums text-muted-foreground">
          {filtered.length} of {findings.length}
        </span>
      </div>

      <div className="rounded-lg border bg-card">
        {loading ? (
          <FindingsTableSkeleton />
        ) : findings.length === 0 ? (
          <div className="px-6 py-12 text-center text-sm text-muted-foreground">
            No findings recorded yet. {isActive ? "Scanning in progress…" : ""}
          </div>
        ) : filtered.length === 0 ? (
          <div className="px-6 py-12 text-center text-sm text-muted-foreground">
            No findings match the current filters.
          </div>
        ) : (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead className="w-[110px]">Severity</TableHead>
                <TableHead>Title</TableHead>
                <TableHead className="w-[140px]">Module</TableHead>
                <TableHead>Location</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {filtered.map((f) => (
                <TableRow
                  key={f.id}
                  onClick={() =>
                    router.push(`/scans/${scanId}/findings/${f.id}`)
                  }
                  className="cursor-pointer hover:bg-slate-50"
                >
                  <TableCell>
                    <SeverityPill severity={f.severity as Severity} />
                  </TableCell>
                  <TableCell className="font-medium">{f.title}</TableCell>
                  <TableCell>
                    <span className="rounded border bg-slate-50 px-1.5 py-0.5 font-mono text-xs">
                      {f.module}
                    </span>
                  </TableCell>
                  <TableCell className="font-mono text-xs text-muted-foreground">
                    {f.location}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        )}
      </div>
    </section>
  );
}

function FindingsTableSkeleton() {
  return (
    <div className="space-y-3 p-4">
      {Array.from({ length: 4 }).map((_, i) => (
        <Skeleton key={i} className="h-10 w-full" />
      ))}
    </div>
  );
}

function ScanDetailSkeleton() {
  return (
    <div className="space-y-6">
      <Skeleton className="h-40 w-full" />
      <Skeleton className="h-24 w-full" />
      <Skeleton className="h-64 w-full" />
    </div>
  );
}

function NotFound() {
  return (
    <div className="rounded-lg border bg-card px-6 py-16 text-center">
      <p className="text-base font-medium">Scan not found</p>
      <p className="mt-2 text-sm text-muted-foreground">
        It may have been deleted, or it belongs to another organization.
      </p>
      <Button asChild variant="outline" className="mt-4">
        <Link href="/scans">Back to scans</Link>
      </Button>
    </div>
  );
}
