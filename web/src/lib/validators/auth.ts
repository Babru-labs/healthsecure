/** Zod schemas for the login and signup forms.
 *
 * Server-side rules (password length, slug regex, etc.) are mirrored so
 * the user gets fast feedback before a network round-trip. Server-only
 * checks (slug taken, email taken) surface as ApiError and are mapped
 * onto the relevant field in the page component.
 */

import { z } from "zod";

const SLUG_PATTERN = /^[a-z0-9][a-z0-9-]*[a-z0-9]$/;

export const LoginSchema = z.object({
  email: z.string().min(1, "Email is required").email("Enter a valid email"),
  password: z.string().min(1, "Password is required"),
});
export type LoginValues = z.infer<typeof LoginSchema>;

export const SignupSchema = z.object({
  email: z.string().min(1, "Email is required").email("Enter a valid email"),
  password: z
    .string()
    .min(12, "Must be at least 12 characters")
    .regex(/[A-Za-z]/, "Must contain at least one letter")
    .regex(/\d/, "Must contain at least one digit"),
  organization_name: z
    .string()
    .min(1, "Organization name is required")
    .max(255, "Must be 255 characters or fewer"),
  organization_slug: z
    .string()
    .min(2, "Slug must be at least 2 characters")
    .max(63, "Slug must be 63 characters or fewer")
    .regex(
      SLUG_PATTERN,
      "Lowercase letters, digits, and hyphens; can't start or end with a hyphen",
    ),
});
export type SignupValues = z.infer<typeof SignupSchema>;

/** Kebab-case an org name into a slug suggestion. */
export function toSlug(input: string): string {
  return input
    .toLowerCase()
    .normalize("NFKD")
    .replace(/[^a-z0-9\s-]/g, "")
    .trim()
    .replace(/\s+/g, "-")
    .replace(/-+/g, "-")
    .replace(/^-|-$/g, "")
    .slice(0, 63);
}
