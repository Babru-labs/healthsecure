/**
 * Auth session — Zustand store backed by sessionStorage.
 *
 * Tokens deliberately do NOT persist across browser close. Until the
 * dashboard has SSO / refresh tokens / proper SOC 2 controls, "sign in
 * each session" is the safest default. When that changes, swap the
 * storage to localStorage and add refresh logic.
 *
 * Bearer tokens (vs. httpOnly cookies) keep CORS simple and dodge the
 * CSRF token plumbing a cookie-based session would require. That choice
 * is paired with the API setting ``allow_credentials=False``.
 */

import { create } from "zustand";
import { persist, createJSONStorage } from "zustand/middleware";

import type { Organization, User } from "@/lib/api/types";

type SessionPayload = {
  accessToken: string;
  user: User;
  organization: Organization;
};

interface AuthState {
  accessToken: string | null;
  user: User | null;
  organization: Organization | null;
  setSession: (payload: SessionPayload) => void;
  clearSession: () => void;
}

// sessionStorage isn't available during SSR; fall back to a noop storage
// shim that Zustand's persist middleware accepts.
function getStorage() {
  if (typeof window === "undefined") {
    return {
      getItem: () => null,
      setItem: () => undefined,
      removeItem: () => undefined,
    };
  }
  return window.sessionStorage;
}

export const useAuthStore = create<AuthState>()(
  persist(
    (set) => ({
      accessToken: null,
      user: null,
      organization: null,
      setSession: ({ accessToken, user, organization }) =>
        set({ accessToken, user, organization }),
      clearSession: () =>
        set({ accessToken: null, user: null, organization: null }),
    }),
    {
      name: "healthsecure.session",
      storage: createJSONStorage(() => getStorage()),
    },
  ),
);
