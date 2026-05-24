/**
 * Tiny fetch wrapper. Single responsibility per call:
 *   - inject the bearer token from the auth store
 *   - serialize / accept JSON
 *   - validate the response body through a zod schema (caller provides)
 *   - on 401, clear the session so the UI redirects to /login
 *   - throw a typed ``ApiError`` on non-2xx
 *
 * Designed to be the ONLY code in the app that talks to fetch().
 */

import { z } from "zod";

import { useAuthStore } from "@/lib/auth/store";

const API_BASE_URL =
  process.env.NEXT_PUBLIC_API_URL ?? "http://localhost:8000";

export class ApiError extends Error {
  readonly status: number;
  /**
   * The API's ``detail`` field when present (we use string codes like
   * ``"email_taken"`` for machine-readable error reasons). Falls back to
   * the HTTP status text if the body wasn't JSON.
   */
  readonly code: string;

  constructor(status: number, code: string, message?: string) {
    super(message ?? code);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
  }
}

type ApiFetchOptions<TSchema extends z.ZodTypeAny> = {
  method?: "GET" | "POST" | "PATCH" | "DELETE";
  body?: unknown;
  /** zod schema validating the response body — required so we don't have any() leaking out. */
  schema: TSchema;
  /**
   * Optional override for the body's content type. Defaults to
   * ``application/json`` for object bodies and is set to
   * ``application/x-www-form-urlencoded`` when ``body`` is a
   * ``URLSearchParams`` (used by FastAPI-Users' /auth/jwt/login).
   */
  contentType?: string;
  /** Skip auth header injection (signup, login). */
  skipAuth?: boolean;
};

export async function apiFetch<TSchema extends z.ZodTypeAny>(
  path: string,
  options: ApiFetchOptions<TSchema>,
): Promise<z.infer<TSchema>> {
  const headers: Record<string, string> = { Accept: "application/json" };

  if (!options.skipAuth) {
    const token = useAuthStore.getState().accessToken;
    if (token) headers.Authorization = `Bearer ${token}`;
  }

  let body: BodyInit | undefined;
  if (options.body !== undefined) {
    if (options.body instanceof URLSearchParams) {
      body = options.body;
      headers["Content-Type"] =
        options.contentType ?? "application/x-www-form-urlencoded";
    } else {
      body = JSON.stringify(options.body);
      headers["Content-Type"] = options.contentType ?? "application/json";
    }
  }

  const response = await fetch(`${API_BASE_URL}${path}`, {
    method: options.method ?? "GET",
    headers,
    body,
  });

  if (response.status === 204) {
    return options.schema.parse(null);
  }

  let payload: unknown = null;
  const contentType = response.headers.get("content-type") ?? "";
  if (contentType.includes("application/json")) {
    payload = await response.json().catch(() => null);
  }

  if (!response.ok) {
    if (response.status === 401 && !options.skipAuth) {
      useAuthStore.getState().clearSession();
    }
    const detail =
      (payload as { detail?: unknown })?.detail !== undefined
        ? (payload as { detail?: unknown }).detail
        : response.statusText;
    const code = typeof detail === "string" ? detail : JSON.stringify(detail);
    throw new ApiError(response.status, code);
  }

  const parsed = options.schema.safeParse(payload);
  if (!parsed.success) {
    // eslint-disable-next-line no-console
    console.error("API response failed schema validation", parsed.error);
    throw new ApiError(
      response.status,
      "schema_mismatch",
      "API response did not match the expected shape.",
    );
  }
  return parsed.data;
}
