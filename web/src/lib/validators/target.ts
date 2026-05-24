/** Validators for the create + edit target form. */

import { z } from "zod";

export const SCANNER_MODULES = [
  "phi_leakage",
  "idor",
  "auth",
  "headers",
  "tls",
] as const;
export type ScannerModule = (typeof SCANNER_MODULES)[number];

const URL_RE = /^https?:\/\/.+/i;
const HOSTNAME_RE =
  /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(:\d{1,5})?$/i;

export const TargetFormSchema = z.object({
  name: z
    .string()
    .min(1, "Name is required")
    .max(255, "Must be 255 characters or fewer"),
  base_url: z
    .string()
    .min(1, "Base URL is required")
    .regex(URL_RE, "Must be a valid http:// or https:// URL"),
  auth_header: z
    .string()
    .max(255, "Must be 255 characters or fewer"),
  // ``z.string()`` (not ``.optional()``) so the input/output types
  // match — react-hook-form's Resolver can't unify a string-or-undefined
  // input with a required-string output when the schema also has
  // ``.default(...)``. The form's default value is "", and we treat
  // empty string as "no token" at submit time.
  auth_token: z
    .string()
    .refine(
      (v) => v === "" || v.length >= 8,
      "Token must be at least 8 characters",
    ),
  scope: z.array(z.string().regex(HOSTNAME_RE, "Hostname only — no scheme or path")),
  excluded_paths: z.array(
    z.string().refine((p) => p.startsWith("/"), "Path must start with '/'"),
  ),
  test_user_ids: z.array(z.string().min(1)),
  rate_limit_rps: z
    .number({ message: "Must be a number" })
    .min(0.1, "Minimum 0.1 req/sec")
    .max(50, "Maximum 50 req/sec"),
  enabled_modules: z.array(z.enum(SCANNER_MODULES)),
});
export type TargetFormValues = z.infer<typeof TargetFormSchema>;

export const DEFAULT_TARGET_FORM_VALUES: TargetFormValues = {
  name: "",
  base_url: "",
  auth_header: "Authorization",
  auth_token: "",
  scope: [],
  excluded_paths: [],
  test_user_ids: [],
  rate_limit_rps: 5.0,
  // Default: all five modules selected. The serializer (in the dialog)
  // collapses "all five" → [] so the scanner runs every registered
  // module, matching the API's "empty means all" convention.
  enabled_modules: [...SCANNER_MODULES],
};
