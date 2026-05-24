/** Auth API calls: signup, login, logout, getMe. */

import { apiFetch } from "@/lib/api/client";
import {
  LoginResponseSchema,
  MeResponseSchema,
  SignupResponseSchema,
} from "@/lib/api/types";

export type SignupArgs = {
  email: string;
  password: string;
  organization_name: string;
  organization_slug: string;
};

export function signup(args: SignupArgs) {
  return apiFetch("/signup", {
    method: "POST",
    body: args,
    schema: SignupResponseSchema,
    skipAuth: true,
  });
}

export function login(email: string, password: string) {
  // FastAPI-Users' /auth/jwt/login expects form-encoded credentials with
  // OAuth2's ``username`` field name even though it's an email.
  const body = new URLSearchParams({ username: email, password });
  return apiFetch("/auth/jwt/login", {
    method: "POST",
    body,
    schema: LoginResponseSchema,
    skipAuth: true,
  });
}

export function logout() {
  return apiFetch("/auth/jwt/logout", {
    method: "POST",
    schema: SignupResponseSchema.optional() as never,
  }).catch(() => undefined);
  // The backend returns 204; we never need the body. If logout fails the
  // store-clear below handles it from the caller side anyway.
}

export function getMe() {
  return apiFetch("/me", { schema: MeResponseSchema });
}
