/** Tanstack Query hooks wrapping the API modules.
 *
 * Mutation hooks invalidate the relevant query keys so dependent screens
 * refresh without manual cache surgery. Keep keys flat and predictable
 * — no factories.
 *
 * Polling: list/detail scan queries auto-refresh while any visible scan
 * is non-terminal. Polling stops the moment everything settles, so an
 * idle dashboard tab doesn't generate traffic.
 */

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import * as authApi from "@/lib/api/auth";
import * as findingsApi from "@/lib/api/findings";
import * as orgsApi from "@/lib/api/organizations";
import * as scansApi from "@/lib/api/scans";
import * as targetsApi from "@/lib/api/targets";
import { TERMINAL_SCAN_STATUSES, type Scan } from "@/lib/api/types";

const LIST_POLL_MS = 5_000;
const DETAIL_POLL_MS = 3_000;

function isActiveStatus(status: string): boolean {
  return !(TERMINAL_SCAN_STATUSES as readonly string[]).includes(status);
}

// ---------------------------------------------------------------------------
// Me + organization
// ---------------------------------------------------------------------------

export const useMe = () =>
  useQuery({ queryKey: ["me"], queryFn: authApi.getMe });

export const useCurrentOrganization = () =>
  useQuery({
    queryKey: ["organizations", "current"],
    queryFn: orgsApi.getCurrentOrganization,
  });

export function useUpdateCurrentOrganization() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: orgsApi.updateCurrentOrganization,
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["organizations", "current"] });
      qc.invalidateQueries({ queryKey: ["me"] });
    },
  });
}

// ---------------------------------------------------------------------------
// Targets
// ---------------------------------------------------------------------------

export const useTargets = () =>
  useQuery({ queryKey: ["targets"], queryFn: targetsApi.listTargets });

export const useTarget = (id: string | undefined) =>
  useQuery({
    queryKey: ["targets", id],
    queryFn: () => targetsApi.getTarget(id as string),
    enabled: !!id,
  });

export function useCreateTarget() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: targetsApi.createTarget,
    onSuccess: () => qc.invalidateQueries({ queryKey: ["targets"] }),
  });
}

export function useUpdateTarget() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({
      id,
      values,
    }: {
      id: string;
      values: targetsApi.TargetUpdateValues;
    }) => targetsApi.updateTarget(id, values),
    onSuccess: (_, { id }) => {
      qc.invalidateQueries({ queryKey: ["targets"] });
      qc.invalidateQueries({ queryKey: ["targets", id] });
    },
  });
}

export function useDeleteTarget() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: targetsApi.deleteTarget,
    onSuccess: () => qc.invalidateQueries({ queryKey: ["targets"] }),
  });
}

// ---------------------------------------------------------------------------
// Scans
// ---------------------------------------------------------------------------

export const useScans = (filters: scansApi.ScanListFilters = {}) =>
  useQuery({
    queryKey: ["scans", filters],
    queryFn: () => scansApi.listScans(filters),
    // Live-poll while any visible scan is non-terminal so the dashboard
    // reflects worker progress without a manual refresh.
    refetchInterval: (query) => {
      const data = query.state.data as Scan[] | undefined;
      const hasActive = data?.some((s) => isActiveStatus(s.status)) ?? false;
      return hasActive ? LIST_POLL_MS : false;
    },
  });

export const useScan = (id: string | undefined) =>
  useQuery({
    queryKey: ["scans", id],
    queryFn: () => scansApi.getScan(id as string),
    enabled: !!id,
    refetchInterval: (query) => {
      const status = (query.state.data as Scan | undefined)?.status;
      return status && isActiveStatus(status) ? DETAIL_POLL_MS : false;
    },
  });

export function useCreateScan() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: scansApi.createScan,
    onSuccess: () => qc.invalidateQueries({ queryKey: ["scans"] }),
  });
}

export function useCancelScan() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: scansApi.cancelScan,
    // Optimistic cache update so the status pill flips immediately;
    // a refetch will follow via the invalidate below.
    onMutate: async (id) => {
      await qc.cancelQueries({ queryKey: ["scans", id] });
      const previous = qc.getQueryData<Scan>(["scans", id]);
      if (previous) {
        qc.setQueryData<Scan>(["scans", id], {
          ...previous,
          status: "cancelled",
        });
      }
      return { previous };
    },
    onError: (_err, id, ctx) => {
      if (ctx?.previous) qc.setQueryData(["scans", id], ctx.previous);
    },
    onSuccess: (_, id) => {
      qc.invalidateQueries({ queryKey: ["scans"] });
      qc.invalidateQueries({ queryKey: ["scans", id] });
    },
  });
}

/**
 * Findings of one scan. ``refetchInterval`` is exposed so the page can
 * mirror the parent scan's status (poll while running, idle when
 * terminal) without re-implementing the timer in every caller.
 */
export const useScanFindings = (
  scan_id: string | undefined,
  options: {
    severity?: string;
    refetchInterval?: number | false;
  } = {},
) =>
  useQuery({
    queryKey: ["scans", scan_id, "findings", { severity: options.severity }],
    queryFn: () =>
      scansApi.listScanFindings(scan_id as string, {
        severity: options.severity,
      }),
    enabled: !!scan_id,
    refetchInterval: options.refetchInterval ?? false,
  });

// ---------------------------------------------------------------------------
// Findings
// ---------------------------------------------------------------------------

export const useFindings = (filters: findingsApi.FindingListFilters = {}) =>
  useQuery({
    queryKey: ["findings", filters],
    queryFn: () => findingsApi.listFindings(filters),
  });

export const useFinding = (id: string | undefined) =>
  useQuery({
    queryKey: ["findings", id],
    queryFn: () => findingsApi.getFinding(id as string),
    enabled: !!id,
  });

// ---------------------------------------------------------------------------
// Dashboard composite
// ---------------------------------------------------------------------------

/**
 * Single hook backing the dashboard home metrics. Composes the three
 * underlying queries so the page can render with one loading flag and
 * one error path. ``scansLast30Days`` is computed client-side because
 * the API doesn't take a created_at range filter (yet).
 */
export function useDashboardMetrics() {
  const targetsQuery = useTargets();
  const recentScansQuery = useScans({ limit: 200, offset: 0 });
  const openFindingsQuery = useFindings({ status: "open", limit: 500 });

  const since = Date.now() - 30 * 24 * 60 * 60 * 1000;
  const scansLast30Days = (recentScansQuery.data ?? []).filter((s) => {
    const ts = Date.parse(s.created_at);
    return Number.isFinite(ts) && ts >= since;
  });

  const openFindings = openFindingsQuery.data ?? [];
  const openSummary: Record<string, number> = {};
  for (const f of openFindings) {
    openSummary[f.severity] = (openSummary[f.severity] ?? 0) + 1;
  }

  return {
    targets: targetsQuery.data ?? [],
    scans: recentScansQuery.data ?? [],
    scansLast30Days,
    openFindings,
    openSummary,
    isLoading:
      targetsQuery.isLoading ||
      recentScansQuery.isLoading ||
      openFindingsQuery.isLoading,
    error:
      targetsQuery.error ?? recentScansQuery.error ?? openFindingsQuery.error,
  };
}

export function useUpdateFindingStatus() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({
      id,
      status,
    }: {
      id: string;
      status: "open" | "acknowledged" | "false_positive" | "fixed";
    }) => findingsApi.updateFindingStatus(id, status),
    // Optimistic update so the dropdown reflects the change immediately;
    // a refetch reconciles state if the server rejects the transition.
    onMutate: async ({ id, status }) => {
      await qc.cancelQueries({ queryKey: ["findings", id] });
      const previous = qc.getQueryData<findingsApi.FindingListFilters>([
        "findings",
        id,
      ]);
      qc.setQueryData(["findings", id], (old: unknown) =>
        old && typeof old === "object"
          ? { ...(old as object), status }
          : old,
      );
      return { previous };
    },
    onError: (_err, { id }, ctx) => {
      if (ctx?.previous) qc.setQueryData(["findings", id], ctx.previous);
    },
    onSuccess: (_, { id }) => {
      qc.invalidateQueries({ queryKey: ["findings"] });
      qc.invalidateQueries({ queryKey: ["findings", id] });
      qc.invalidateQueries({ queryKey: ["scans"] });
    },
  });
}
