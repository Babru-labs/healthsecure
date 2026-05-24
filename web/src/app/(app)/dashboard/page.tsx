"use client";

import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { useAuthStore } from "@/lib/auth/store";

/**
 * Placeholder dashboard. Real scan / target / finding panels land in
 * Prompt 5; for now we just confirm the auth handshake by greeting the
 * authenticated user.
 */
export default function DashboardPage() {
  const { user, organization } = useAuthStore();

  return (
    <div className="space-y-6">
      <header>
        <h1 className="text-2xl font-semibold tracking-tight">Dashboard</h1>
        <p className="text-sm text-muted-foreground">
          Welcome to HealthSecure. Real metrics will appear here once the next prompt lands.
        </p>
      </header>

      <Card>
        <CardHeader>
          <CardTitle>Welcome, {user?.email}</CardTitle>
        </CardHeader>
        <CardContent className="space-y-2 text-sm">
          <div>
            <span className="text-muted-foreground">Organization:</span>{" "}
            <span className="font-medium">{organization?.name}</span>{" "}
            <span className="text-muted-foreground">({organization?.slug})</span>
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

      <p className="text-sm text-muted-foreground">
        Scans, targets, and findings panels are coming in the next prompt.
      </p>
    </div>
  );
}
