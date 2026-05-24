"use client";

import * as React from "react";
import { useRouter } from "next/navigation";
import { MoreHorizontal, Plus } from "lucide-react";
import { toast } from "sonner";

import { Monospace } from "@/components/monospace";
import { RelativeTime } from "@/components/relative-time";
import { ScanNowButton } from "@/components/scan-now-button";
import { SeverityCountSummary } from "@/components/severity-count-summary";
import { TargetFormDialog } from "@/components/target-form-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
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
import {
  useDeleteTarget,
  useScans,
  useTargets,
} from "@/lib/api/hooks";
import type { Scan, Target } from "@/lib/api/types";
import { hostOf } from "@/lib/format";
import type { Severity } from "@/lib/severity";
import { cn } from "@/lib/utils";

export default function TargetsPage() {
  const router = useRouter();
  const { data: targets, isLoading } = useTargets();
  const { data: scans } = useScans({ limit: 200 });

  const [dialogOpen, setDialogOpen] = React.useState(false);
  const [editing, setEditing] = React.useState<Target | null>(null);
  const [deleteCandidate, setDeleteCandidate] = React.useState<Target | null>(
    null,
  );

  const scansByTarget = React.useMemo(() => {
    const map = new Map<string, Scan[]>();
    for (const s of scans ?? []) {
      const arr = map.get(s.target_id) ?? [];
      arr.push(s);
      map.set(s.target_id, arr);
    }
    // Order so the most-recent scan is at index 0 (API already returns
    // desc by created_at; this is defensive in case caching reorders).
    map.forEach((arr) =>
      arr.sort((a, b) => b.created_at.localeCompare(a.created_at)),
    );
    return map;
  }, [scans]);

  const openCreate = () => {
    setEditing(null);
    setDialogOpen(true);
  };
  const openEdit = (t: Target) => {
    setEditing(t);
    setDialogOpen(true);
  };

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">Targets</h1>
          <p className="text-sm text-muted-foreground">
            APIs and services HealthSecure scans.
          </p>
        </div>
        <Button onClick={openCreate}>
          <Plus className="mr-1.5 h-4 w-4" />
          Add target
        </Button>
      </header>

      <div className="rounded-lg border bg-card">
        {isLoading ? (
          <TargetsTableSkeleton />
        ) : (targets ?? []).length === 0 ? (
          <EmptyState onAddTarget={openCreate} />
        ) : (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Name</TableHead>
                <TableHead>Base URL</TableHead>
                <TableHead className="w-[110px]">Auth</TableHead>
                <TableHead className="w-[160px]">Last scan</TableHead>
                <TableHead>Status</TableHead>
                <TableHead className="w-[200px] text-right">Actions</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {(targets ?? []).map((target) => (
                <TargetRow
                  key={target.id}
                  target={target}
                  scans={scansByTarget.get(target.id) ?? []}
                  onRowClick={() => router.push(`/targets/${target.id}`)}
                  onEdit={() => openEdit(target)}
                  onDelete={() => setDeleteCandidate(target)}
                />
              ))}
            </TableBody>
          </Table>
        )}
      </div>

      <TargetFormDialog
        open={dialogOpen}
        onOpenChange={setDialogOpen}
        mode={editing ? { kind: "edit", target: editing } : { kind: "create" }}
      />

      <DeleteConfirmDialog
        target={deleteCandidate}
        onClose={() => setDeleteCandidate(null)}
      />
    </div>
  );
}

// ---------------------------------------------------------------------------
// Row
// ---------------------------------------------------------------------------

function TargetRow({
  target,
  scans,
  onRowClick,
  onEdit,
  onDelete,
}: {
  target: Target;
  scans: Scan[];
  onRowClick: () => void;
  onEdit: () => void;
  onDelete: () => void;
}) {
  const mostRecent = scans[0];
  const isActive =
    mostRecent &&
    (mostRecent.status === "queued" || mostRecent.status === "running");

  // Click-elsewhere navigates; the actions cell stops propagation so it
  // doesn't fight the row click handler.
  const stop = (e: React.MouseEvent) => e.stopPropagation();

  return (
    <TableRow
      onClick={onRowClick}
      className="group cursor-pointer hover:bg-slate-50"
    >
      <TableCell className="font-medium">{target.name}</TableCell>
      <TableCell>
        <Monospace className="text-xs">{hostOf(target.base_url)}</Monospace>
      </TableCell>
      <TableCell>
        {target.auth_token_set ? (
          <Badge
            variant="secondary"
            className="bg-emerald-50 text-emerald-700 border-emerald-200"
          >
            token set
          </Badge>
        ) : (
          <Badge variant="outline" className="text-muted-foreground">
            no auth
          </Badge>
        )}
      </TableCell>
      <TableCell className="text-sm text-muted-foreground">
        {mostRecent ? (
          <RelativeTime iso={mostRecent.created_at} />
        ) : (
          <span>Never</span>
        )}
      </TableCell>
      <TableCell>
        {!mostRecent ? (
          <span className="text-xs text-muted-foreground">Never scanned</span>
        ) : isActive ? (
          <span className="inline-flex items-center gap-1.5 text-xs text-muted-foreground">
            <span className="relative flex h-1.5 w-1.5">
              <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-blue-500 opacity-60" />
              <span className="relative inline-flex h-1.5 w-1.5 rounded-full bg-blue-500" />
            </span>
            scanning…
          </span>
        ) : (
          <SeverityCountSummary
            summary={mostRecent.summary as Partial<Record<Severity, number>>}
          />
        )}
      </TableCell>
      <TableCell
        onClick={stop}
        className="text-right opacity-0 transition-opacity group-hover:opacity-100 focus-within:opacity-100"
      >
        <div className="flex justify-end gap-1.5">
          <ScanNowButton
            targetId={target.id}
            variant="outline"
            size="sm"
            label="Scan now"
          />
          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <Button
                variant="ghost"
                size="icon"
                className="h-8 w-8"
                aria-label="Target actions"
              >
                <MoreHorizontal className="h-4 w-4" />
              </Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="end">
              <DropdownMenuItem onClick={onEdit}>Edit</DropdownMenuItem>
              <DropdownMenuItem
                onClick={onDelete}
                className="text-destructive focus:text-destructive"
              >
                Delete
              </DropdownMenuItem>
            </DropdownMenuContent>
          </DropdownMenu>
        </div>
      </TableCell>
    </TableRow>
  );
}

// ---------------------------------------------------------------------------
// Bits
// ---------------------------------------------------------------------------

function EmptyState({ onAddTarget }: { onAddTarget: () => void }) {
  return (
    <div className={cn("flex flex-col items-center gap-3 px-6 py-16 text-center")}>
      <p className="text-base font-medium">No targets yet.</p>
      <p className="max-w-sm text-sm text-muted-foreground">
        Add your first API endpoint to get started. HealthSecure will run
        every scanner module against it and surface findings here.
      </p>
      <Button onClick={onAddTarget}>
        <Plus className="mr-1.5 h-4 w-4" />
        Add target
      </Button>
    </div>
  );
}

function TargetsTableSkeleton() {
  return (
    <div className="space-y-3 p-4">
      {Array.from({ length: 4 }).map((_, i) => (
        <Skeleton key={i} className="h-12 w-full" />
      ))}
    </div>
  );
}

function DeleteConfirmDialog({
  target,
  onClose,
}: {
  target: Target | null;
  onClose: () => void;
}) {
  const mutation = useDeleteTarget();
  const open = target !== null;

  const onConfirm = async () => {
    if (!target) return;
    try {
      await mutation.mutateAsync(target.id);
      toast.success(`Deleted ${target.name}`);
      onClose();
    } catch (err) {
      toast.error(
        err instanceof Error ? err.message : "Failed to delete target",
      );
    }
  };

  return (
    <Dialog
      open={open}
      onOpenChange={(o) => {
        if (!o) onClose();
      }}
    >
      <DialogContent>
        <DialogHeader>
          <DialogTitle>Delete this target?</DialogTitle>
          <DialogDescription>
            All scans and findings for <span className="font-medium">{target?.name}</span>{" "}
            will be removed. This cannot be undone.
          </DialogDescription>
        </DialogHeader>
        <DialogFooter>
          <Button
            variant="outline"
            onClick={onClose}
            disabled={mutation.isPending}
          >
            Cancel
          </Button>
          <Button
            variant="destructive"
            onClick={onConfirm}
            disabled={mutation.isPending}
          >
            {mutation.isPending ? "Deleting…" : "Delete target"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
