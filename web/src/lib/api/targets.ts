/** Target API calls — tenant-scoped CRUD. */

import { z } from "zod";

import { apiFetch } from "@/lib/api/client";
import { TargetSchema } from "@/lib/api/types";

const TargetListSchema = z.array(TargetSchema);

export type TargetCreateValues = {
  name: string;
  base_url: string;
  auth_token?: string;
  auth_header?: string;
  scope?: string[];
  excluded_paths?: string[];
  test_user_ids?: string[];
  rate_limit_rps?: number;
  enabled_modules?: string[];
};

export type TargetUpdateValues = Partial<TargetCreateValues> & {
  is_active?: boolean;
};

export function listTargets() {
  return apiFetch("/targets", { schema: TargetListSchema });
}

export function getTarget(id: string) {
  return apiFetch(`/targets/${id}`, { schema: TargetSchema });
}

export function createTarget(values: TargetCreateValues) {
  return apiFetch("/targets", {
    method: "POST",
    body: values,
    schema: TargetSchema,
  });
}

export function updateTarget(id: string, values: TargetUpdateValues) {
  return apiFetch(`/targets/${id}`, {
    method: "PATCH",
    body: values,
    schema: TargetSchema,
  });
}

export function deleteTarget(id: string) {
  return apiFetch(`/targets/${id}`, {
    method: "DELETE",
    schema: z.null(),
  });
}
