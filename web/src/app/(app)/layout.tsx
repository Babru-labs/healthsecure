"use client";

/**
 * Auth gate for everything under (app). On mount, if there's no session
 * token, redirect to /login. While the auth-store rehydrates from
 * sessionStorage (Zustand persist), we render nothing — the flash of
 * unauthenticated content is jarring on slow CPUs.
 */

import * as React from "react";
import { useRouter } from "next/navigation";

import { AppShell } from "@/components/app-shell";
import { useAuthStore } from "@/lib/auth/store";

export default function AppLayout({ children }: { children: React.ReactNode }) {
  const router = useRouter();
  const accessToken = useAuthStore((s) => s.accessToken);
  const [hydrated, setHydrated] = React.useState(false);

  React.useEffect(() => {
    // Zustand persist rehydrates on mount; one more tick guarantees the
    // first render after hydration sees the rehydrated value.
    setHydrated(true);
  }, []);

  React.useEffect(() => {
    if (hydrated && !accessToken) {
      router.replace("/login");
    }
  }, [hydrated, accessToken, router]);

  if (!hydrated || !accessToken) {
    return null;
  }

  return <AppShell>{children}</AppShell>;
}
