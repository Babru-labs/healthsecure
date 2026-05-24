/**
 * Zod schemas mirroring the FastAPI response shapes.
 *
 * Validating on the wire catches API drift early — a backend rename or
 * field removal lights up a clear error here instead of producing
 * undefined-property crashes deep in the UI.
 */

import { z } from "zod";

export const UuidSchema = z.string().uuid();

export const UserSchema = z.object({
  id: UuidSchema,
  email: z.string().email(),
  is_active: z.boolean(),
  is_superuser: z.boolean(),
  is_verified: z.boolean(),
  organization_id: UuidSchema,
  role: z.string(),
});
export type User = z.infer<typeof UserSchema>;

export const OrganizationSchema = z.object({
  id: UuidSchema,
  name: z.string(),
  slug: z.string(),
  plan: z.string(),
  is_active: z.boolean(),
  created_at: z.string(),
  updated_at: z.string(),
});
export type Organization = z.infer<typeof OrganizationSchema>;

export const SignupResponseSchema = z.object({
  user: UserSchema,
  organization: OrganizationSchema,
  access_token: z.string(),
  token_type: z.literal("bearer"),
});
export type SignupResponse = z.infer<typeof SignupResponseSchema>;

export const LoginResponseSchema = z.object({
  access_token: z.string(),
  token_type: z.literal("bearer"),
});
export type LoginResponse = z.infer<typeof LoginResponseSchema>;

export const MeResponseSchema = z.object({
  user: UserSchema,
  organization: OrganizationSchema,
});
export type MeResponse = z.infer<typeof MeResponseSchema>;

export const TargetSchema = z.object({
  id: UuidSchema,
  organization_id: UuidSchema,
  name: z.string(),
  base_url: z.string(),
  scope: z.array(z.string()),
  excluded_paths: z.array(z.string()),
  test_user_ids: z.array(z.string()),
  auth_header: z.string(),
  auth_token_set: z.boolean(),
  rate_limit_rps: z.number(),
  enabled_modules: z.array(z.string()),
  is_active: z.boolean(),
  created_at: z.string(),
  updated_at: z.string(),
});
export type Target = z.infer<typeof TargetSchema>;

export const ScanStatusSchema = z.enum([
  "queued",
  "running",
  "completed",
  "failed",
  "cancelled",
]);
export type ScanStatus = z.infer<typeof ScanStatusSchema>;

export const TERMINAL_SCAN_STATUSES: readonly ScanStatus[] = [
  "completed",
  "failed",
  "cancelled",
] as const;

/**
 * Compliance citations attached to a finding. Each framework is a list
 * of citation strings; an empty list means the framework wasn't impacted.
 * ``passthrough`` lets the API add new frameworks without breaking the UI.
 */
export const ComplianceMappingSchema = z
  .object({
    hipaa: z.array(z.string()).default([]),
    gdpr: z.array(z.string()).default([]),
    hitrust: z.array(z.string()).default([]),
    dpdp: z.array(z.string()).default([]),
  })
  .passthrough();
export type ComplianceMapping = z.infer<typeof ComplianceMappingSchema>;

export const FindingStatusSchema = z.enum([
  "open",
  "acknowledged",
  "false_positive",
  "fixed",
]);
export type FindingStatus = z.infer<typeof FindingStatusSchema>;

export const ScanSchema = z.object({
  id: UuidSchema,
  organization_id: UuidSchema,
  target_id: UuidSchema,
  status: z.string(),
  triggered_by: z.string(),
  triggered_by_user_id: UuidSchema.nullable(),
  started_at: z.string().nullable(),
  completed_at: z.string().nullable(),
  modules_run: z.array(z.string()),
  errors: z.array(z.string()),
  summary: z.record(z.string(), z.number()),
  worker_id: z.string().nullable(),
  scanner_version: z.string().nullable(),
  created_at: z.string(),
  updated_at: z.string(),
});
export type Scan = z.infer<typeof ScanSchema>;

export const SeverityEnumSchema = z.enum([
  "critical",
  "high",
  "medium",
  "low",
  "info",
]);

export const FindingSchema = z.object({
  id: UuidSchema,
  organization_id: UuidSchema,
  scan_id: UuidSchema,
  module: z.string(),
  category: z.string(),
  severity: z.string(),
  title: z.string(),
  description: z.string(),
  location: z.string(),
  evidence: z.string(),
  remediation: z.string(),
  compliance: ComplianceMappingSchema,
  cwe: z.string().nullable(),
  owasp: z.string().nullable(),
  references: z.array(z.string()),
  fingerprint: z.string(),
  status: z.string(),
  acknowledged_at: z.string().nullable(),
  acknowledged_by_user_id: UuidSchema.nullable(),
  created_at: z.string(),
  updated_at: z.string(),
});
export type Finding = z.infer<typeof FindingSchema>;
