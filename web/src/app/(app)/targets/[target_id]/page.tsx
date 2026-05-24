"use client";

import * as React from "react";
import Link from "next/link";
import { useParams, useRouter } from "next/navigation";
import { ArrowLeft, Pencil, Trash2 } from "lucide-react";
import { toast } from "sonner";

import { Monospace } from "@/components/monospace";
import { RelativeTime } from "@/components/relative-time";
import { ScanNowButton } from "@/components/scan-now-button";
import { SeverityCountSummary } from "@/components/severity-count-summary";
import { StatusPill } from "@/components/status-pill";
import { TargetFormDialog } from "@/components/target-form-dialog";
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
import { Skeleton } from "@/components/ui/skeleton";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { ApiError } from "@/lib/api/client";
import {
  useDeleteTarget,
  useScans,
  useTarget,
} from "@/lib/api/hooks";
import type { Scan, Target } from "@/lib/api/types";
import { formatDuration, hostOf } from "@/lib/format";
import { SCANNER_MODULES } from "@/lib/validators/target";
import type { Severity } from "@/lib/severity";

export default function TargetDetailPage() {
  const params = useParams<{ target_id: string }>();
  const targetId = params?.target_id;
  const router = useRouter();

  const { data: target, isLoading, error } = useTarget(targetId);
  const { data: scans } = useScans({ target_id: targetId, limit: 50 });

  const [editOpen, setEditOpen] = React.useState(false);
  const [deleteOpen, setDeleteOpen] = React.useState(false);
  const deleteMutation = useDeleteTarget();

  if (error instanceof ApiError && error.status === 404) {
    return <NotFound />;
  }

  const onDelete = async () => {
    if (!target) return;
    try {
      await deleteMutation.mutateAsync(target.id);
      toast.success(`Deleted ${target.name}`);
      router.push("/targets");
    } catch (err) {
      toast.error(
        err instanceof Error ? err.message : "Failed to delete target",
      );
    }
  };

  return (
    <div className="space-y-6">
      <nav
        aria-label="Breadcrumb"
        className="flex items-center gap-2 text-sm text-muted-foreground"
      >
        <Button asChild variant="ghost" size="icon" aria-label="Back to targets">
          <Link href="/targets">
            <ArrowLeft className="h-4 w-4" />
          </Link>
        </Button>
        <Link href="/targets" className="hover:text-foreground">
          Targets
        </Link>
        <span aria-hidden>/</span>
        <span className="text-foreground">{target?.name ?? "…"}</span>
      </nav>

      {isLoading || !target ? (
        <TargetDetailSkeleton />
      ) : (
        <>
          <div className="flex flex-wrap items-end justify-between gap-3">
            <h1 className="text-2xl font-semibold tracking-tight">
              {target.name}
            </h1>
            <div className="flex gap-2">
              <ScanNowButton targetId={target.id} />
              <Button variant="outline" onClick={() => setEditOpen(true)}>
                <Pencil className="mr-1.5 h-4 w-4" />
                Edit
              </Button>
              <Button
                variant="outline"
                onClick={() => setDeleteOpen(true)}
                className="border-destructive/40 text-destructive hover:bg-destructive/5 hover:text-destructive"
              >
                <Trash2 className="mr-1.5 h-4 w-4" />
                Delete
              </Button>
            </div>
          </div>

          <ConfigurationCard target={target} />

          <ScansForTargetCard
            scans={scans ?? []}
            onRowClick={(id) => router.push(`/scans/${id}`)}
          />

          <TargetFormDialog
            open={editOpen}
            onOpenChange={setEditOpen}
            mode={{ kind: "edit", target }}
          />

          <Dialog open={deleteOpen} onOpenChange={setDeleteOpen}>
            <DialogContent>
              <DialogHeader>
                <DialogTitle>Delete {target.name}?</DialogTitle>
                <DialogDescription>
                  All scans and findings for this target will be removed.
                  This cannot be undone.
                </DialogDescription>
              </DialogHeader>
              <DialogFooter>
                <Button
                  variant="outline"
                  onClick={() => setDeleteOpen(false)}
                  disabled={deleteMutation.isPending}
                >
                  Cancel
                </Button>
                <Button
                  variant="destructive"
                  onClick={onDelete}
                  disabled={deleteMutation.isPending}
                >
                  {deleteMutation.isPending ? "Deleting…" : "Delete target"}
                </Button>
              </DialogFooter>
            </DialogContent>
          </Dialog>
        </>
      )}
    </div>
  );
}

// ---------------------------------------------------------------------------
// Configuration display
// ---------------------------------------------------------------------------

function ConfigurationCard({ target }: { target: Target }) {
  const modules =
    target.enabled_modules.length === 0
      ? [...SCANNER_MODULES]
      : target.enabled_modules;

  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-base">Configuration</CardTitle>
      </CardHeader>
      <CardContent>
        <dl className="grid grid-cols-1 gap-x-8 gap-y-3 text-sm sm:grid-cols-2">
          <Row label="Base URL">
            <Monospace>{target.base_url}</Monospace>
          </Row>
          <Row label="Authentication">
            {target.auth_token_set ? (
              <span className="text-emerald-700">
                Token set{" "}
                <span className="text-muted-foreground">
                  (header: <Monospace className="text-xs">{target.auth_header}</Monospace>)
                </span>
              </span>
            ) : (
              <span className="text-muted-foreground">No token</span>
            )}
          </Row>
          <Row label="Rate limit">
            <span className="font-mono tabular-nums">{target.rate_limit_rps}</span>{" "}
            <span className="text-muted-foreground">req/sec</span>
          </Row>
          <Row label="Modules">
            <span className="flex flex-wrap gap-1">
              {modules.map((m) => (
                <span
                  key={m}
                  className="rounded border bg-slate-50 px-1.5 py-0.5 font-mono text-xs"
                >
                  {m}
                </span>
              ))}
            </span>
          </Row>
          <Row label="Scope">
            <ChipList values={target.scope} empty="Defaults to base URL host" />
          </Row>
          <Row label="Excluded paths">
            <ChipList values={target.excluded_paths} empty="None" />
          </Row>
          <Row label="Test user IDs">
            <ChipList values={target.test_user_ids} empty="None" />
          </Row>
          <Row label="Active">
            <span className={target.is_active ? "" : "text-muted-foreground"}>
              {target.is_active ? "Enabled" : "Disabled"}
            </span>
          </Row>
        </dl>
      </CardContent>
    </Card>
  );
}

function Row({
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

function ChipList({ values, empty }: { values: string[]; empty: string }) {
  if (values.length === 0) {
    return <span className="text-muted-foreground">{empty}</span>;
  }
  return (
    <span className="flex flex-wrap gap-1">
      {values.map((v) => (
        <span key={v} className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-xs">
          {v}
        </span>
      ))}
    </span>
  );
}

// ---------------------------------------------------------------------------
// Scan history
// ---------------------------------------------------------------------------

function ScansForTargetCard({
  scans,
  onRowClick,
}: {
  scans: Scan[];
  onRowClick: (id: string) => void;
}) {
  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-base">Recent scans</CardTitle>
      </CardHeader>
      <CardContent className="px-0 pb-0">
        {scans.length === 0 ? (
          <div className="border-t px-6 py-12 text-center text-sm text-muted-foreground">
            No scans yet. Click <span className="font-medium">Scan now</span>{" "}
            above to run the first one.
          </div>
        ) : (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead className="w-[110px]">Status</TableHead>
                <TableHead className="w-[180px]">Started</TableHead>
                <TableHead className="w-[110px]">Duration</TableHead>
                <TableHead>Findings</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {scans.map((scan) => (
                <TableRow
                  key={scan.id}
                  className="cursor-pointer hover:bg-slate-50"
                  onClick={() => onRowClick(scan.id)}
                >
                  <TableCell>
                    <StatusPill status={scan.status} />
                  </TableCell>
                  <TableCell className="text-sm text-muted-foreground">
                    <RelativeTime iso={scan.started_at ?? scan.created_at} />
                  </TableCell>
                  <TableCell className="font-mono text-xs tabular-nums text-muted-foreground">
                    {formatDuration(scan.started_at, scan.completed_at) || "—"}
                  </TableCell>
                  <TableCell>
                    {scan.status === "queued" || scan.status === "running" ? (
                      <span className="text-xs text-muted-foreground">—</span>
                    ) : (
                      <SeverityCountSummary
                        summary={
                          scan.summary as Partial<Record<Severity, number>>
                        }
                      />
                    )}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        )}
      </CardContent>
    </Card>
  );
}

function TargetDetailSkeleton() {
  return (
    <div className="space-y-6">
      <Skeleton className="h-8 w-1/3" />
      <Skeleton className="h-40 w-full" />
      <Skeleton className="h-40 w-full" />
    </div>
  );
}

function NotFound() {
  return (
    <div className="rounded-lg border bg-card px-6 py-16 text-center">
      <p className="text-base font-medium">Target not found</p>
      <p className="mt-2 text-sm text-muted-foreground">
        It may have been deleted, or it belongs to another organization.
      </p>
      <Button asChild variant="outline" className="mt-4">
        <Link href="/targets">Back to targets</Link>
      </Button>
    </div>
  );
}
