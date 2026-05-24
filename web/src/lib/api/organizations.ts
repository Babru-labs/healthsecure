/** Organization API calls — current org only (no listing in v1). */

import { apiFetch } from "@/lib/api/client";
import { OrganizationSchema } from "@/lib/api/types";

export function getCurrentOrganization() {
  return apiFetch("/organizations/current", { schema: OrganizationSchema });
}

export function updateCurrentOrganization(values: { name?: string }) {
  return apiFetch("/organizations/current", {
    method: "PATCH",
    body: values,
    schema: OrganizationSchema,
  });
}
