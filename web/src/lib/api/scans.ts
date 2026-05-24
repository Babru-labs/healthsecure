/** Scan API calls — list/create/cancel + findings sub-resource. */

import { z } from "zod";

import { apiFetch } from "@/lib/api/client";
import { FindingSchema, ScanSchema } from "@/lib/api/types";

const ScanListSchema = z.array(ScanSchema);
const FindingListSchema = z.array(FindingSchema);

export type ScanListFilters = {
  target_id?: string;
  status?: string;
  limit?: number;
  offset?: number;
};

function qs(params: Record<string, string | number | undefined>): string {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined && value !== "") search.set(key, String(value));
  }
  const s = search.toString();
  return s ? `?${s}` : "";
}

export function listScans(filters: ScanListFilters = {}) {
  return apiFetch(`/scans${qs(filters)}`, { schema: ScanListSchema });
}

export function getScan(id: string) {
  return apiFetch(`/scans/${id}`, { schema: ScanSchema });
}

export function createScan(target_id: string) {
  return apiFetch("/scans", {
    method: "POST",
    body: { target_id },
    schema: ScanSchema,
  });
}

export function cancelScan(id: string) {
  return apiFetch(`/scans/${id}/cancel`, {
    method: "POST",
    schema: ScanSchema,
  });
}

export function listScanFindings(
  scan_id: string,
  filters: { severity?: string; limit?: number; offset?: number } = {},
) {
  return apiFetch(`/scans/${scan_id}/findings${qs(filters)}`, {
    schema: FindingListSchema,
  });
}
