/** Finding API calls — list across the org + status update. */

import { z } from "zod";

import { apiFetch } from "@/lib/api/client";
import { FindingSchema } from "@/lib/api/types";

const FindingListSchema = z.array(FindingSchema);

export type FindingListFilters = {
  severity?: string;
  status?: string;
  target_id?: string;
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

export function listFindings(filters: FindingListFilters = {}) {
  return apiFetch(`/findings${qs(filters)}`, { schema: FindingListSchema });
}

export function getFinding(id: string) {
  return apiFetch(`/findings/${id}`, { schema: FindingSchema });
}

export function updateFindingStatus(
  id: string,
  status: "open" | "acknowledged" | "false_positive" | "fixed",
) {
  return apiFetch(`/findings/${id}/status`, {
    method: "PATCH",
    body: { status },
    schema: FindingSchema,
  });
}
