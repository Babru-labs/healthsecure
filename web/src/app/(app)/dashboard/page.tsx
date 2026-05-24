"use client";

import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { useAuthStore } from "@/lib/auth/store";

/**
 * Placeholder dashboard. Real scan / target / finding panels land
 * shortly; for now we just confirm the auth handshake. The org name is
 * deliberately kept OUT of every heading on this page — long tenant
 * names broke layout when interpolated into an H1, and the top bar
 * already shows the org context.
 */
export default function DashboardPage() {
  const { user, organization } = useAuthStore();

  return (
    <div className="space-y-6">
      <header>
        <h1 className="text-2xl font-semibold tracking-tight">Dashboard</h1>
        <p className="text-sm text-muted-foreground">
          Welcome back. Your security overview will live here.
        </p>
      </header>

      <Card>
        <CardHeader>
          <CardTitle>Welcome back</CardTitle>
        </CardHeader>
        <CardContent className="space-y-2 text-sm">
          <div>
            <span className="text-muted-foreground">Slug:</span>{" "}
            <span className="font-medium">{organization?.slug}</span>
          </div>
          <div>
            <span className="text-muted-foreground">Plan:</span>{" "}
            <span className="font-medium capitalize">{organization?.plan}</span>
          </div>
          <div>
            <span className="text-muted-foreground">Role:</span>{" "}
            <span className="font-medium capitalize">{user?.role}</span>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
