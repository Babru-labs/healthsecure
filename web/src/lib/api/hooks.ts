/** Tanstack Query hooks wrapping the API modules.
 *
 * Mutation hooks invalidate the relevant query keys so dependent screens
 * refresh without manual cache surgery. Keep keys flat and predictable
 * — no factories.
 */

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import * as authApi from "@/lib/api/auth";
import * as findingsApi from "@/lib/api/findings";
import * as orgsApi from "@/lib/api/organizations";
import * as scansApi from "@/lib/api/scans";
import * as targetsApi from "@/lib/api/targets";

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
  });

export const useScan = (id: string | undefined) =>
  useQuery({
    queryKey: ["scans", id],
    queryFn: () => scansApi.getScan(id as string),
    enabled: !!id,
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
    onSuccess: (_, id) => {
      qc.invalidateQueries({ queryKey: ["scans"] });
      qc.invalidateQueries({ queryKey: ["scans", id] });
    },
  });
}

export const useScanFindings = (
  scan_id: string | undefined,
  filters: { severity?: string } = {},
) =>
  useQuery({
    queryKey: ["scans", scan_id, "findings", filters],
    queryFn: () => scansApi.listScanFindings(scan_id as string, filters),
    enabled: !!scan_id,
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
    onSuccess: (_, { id }) => {
      qc.invalidateQueries({ queryKey: ["findings"] });
      qc.invalidateQueries({ queryKey: ["findings", id] });
      qc.invalidateQueries({ queryKey: ["scans"] });
    },
  });
}
