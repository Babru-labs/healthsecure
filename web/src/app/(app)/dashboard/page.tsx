"use client";

import * as React from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { ListChecks, Plus, ShieldCheck, Target as TargetIcon } from "lucide-react";

import { RelativeTime } from "@/components/relative-time";
import { SeverityCountSummary } from "@/components/severity-count-summary";
import { SeverityPill } from "@/components/severity-pill";
import { StatusPill } from "@/components/status-pill";
import { TargetFormDialog } from "@/components/target-form-dialog";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { useDashboardMetrics } from "@/lib/api/hooks";
import type { Scan, Target } from "@/lib/api/types";
import { hostOf } from "@/lib/format";
import {
  SEVERITY_COLORS,
  SEVERITY_ORDER,
  severityScore,
  type Severity,
} from "@/lib/severity";

const RECENT_SCANS_LIMIT = 5;
const RECENT_CRITICAL_LIMIT = 5;

export default function DashboardPage() {
  const metrics = useDashboardMetrics();
  const [targetDialogOpen, setTargetDialogOpen] = React.useState(false);

  if (metrics.isLoading) {
    return <DashboardSkeleton />;
  }

  if (metrics.targets.length === 0) {
    return (
      <>
        <Onboarding onAddTarget={() => setTargetDialogOpen(true)} />
        <TargetFormDialog
          open={targetDialogOpen}
          onOpenChange={setTargetDialogOpen}
          mode={{ kind: "create" }}
        />
      </>
    );
  }

  return (
    <>
      <DashboardWithData
        metrics={metrics}
        onAddTarget={() => setTargetDialogOpen(true)}
      />
      <TargetFormDialog
        open={targetDialogOpen}
        onOpenChange={setTargetDialogOpen}
        mode={{ kind: "create" }}
      />
    </>
  );
}

// ---------------------------------------------------------------------------
// Empty / onboarding
// ---------------------------------------------------------------------------

function Onboarding({ onAddTarget }: { onAddTarget: () => void }) {
  return (
    <div className="flex items-center justify-center py-12">
      <Card className="max-w-xl">
        <CardHeader className="text-center">
          <div className="mx-auto mb-2 flex h-10 w-10 items-center justify-center rounded-md bg-primary text-primary-foreground">
            <ShieldCheck className="h-5 w-5" />
          </div>
          <CardTitle>Set up your first target</CardTitle>
        </CardHeader>
        <CardContent className="space-y-4 text-center">
          <p className="text-sm text-muted-foreground">
            HealthSecure scans your health-tech APIs for PHI leaks, broken
            authentication, IDOR, weak transport, and missing security
            headers — then maps each finding to HIPAA, GDPR, HITRUST, and
            India DPDP citations.
          </p>
          <p className="text-sm text-muted-foreground">
            Point us at an API endpoint to get started.
          </p>
          <div>
            <Button onClick={onAddTarget}>
              <Plus className="mr-1.5 h-4 w-4" />
              Add target
            </Button>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Populated dashboard
// ---------------------------------------------------------------------------

function DashboardWithData({
  metrics,
  onAddTarget,
}: {
  metrics: ReturnType<typeof useDashboardMetrics>;
  onAddTarget: () => void;
}) {
  const targetById = React.useMemo(() => {
    const map = new Map<string, Target>();
    for (const t of metrics.targets) map.set(t.id, t);
    return map;
  }, [metrics.targets]);

  const recentScans = metrics.scans.slice(0, RECENT_SCANS_LIMIT);
  const recentCriticalFindings = React.useMemo(() => {
    return [...metrics.openFindings]
      .filter((f) => f.severity === "critical")
      .sort((a, b) => {
        const sevDelta = severityScore(b.severity) - severityScore(a.severity);
        if (sevDelta !== 0) return sevDelta;
        return b.created_at.localeCompare(a.created_at);
      })
      .slice(0, RECENT_CRITICAL_LIMIT);
  }, [metrics.openFindings]);

  return (
    <div className="space-y-6">
      <header>
        <h1 className="text-2xl font-semibold tracking-tight">Welcome back</h1>
        <p className="text-sm text-muted-foreground">Your security overview.</p>
      </header>

      {/* Metric row */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        <MetricCard
          label="Targets"
          icon={<TargetIcon className="h-4 w-4 text-muted-foreground" />}
        >
          <div className="flex items-end justify-between gap-3">
            <div className="text-3xl font-semibold tabular-nums">
              {metrics.targets.length}
            </div>
            <Button size="sm" variant="outline" onClick={onAddTarget}>
              <Plus className="mr-1 h-3.5 w-3.5" />
              Add target
            </Button>
          </div>
        </MetricCard>

        <MetricCard
          label="Scans (last 30 days)"
          icon={<ShieldCheck className="h-4 w-4 text-muted-foreground" />}
        >
          <div className="text-3xl font-semibold tabular-nums">
            {metrics.scansLast30Days.length}
          </div>
          <p className="mt-1 text-xs text-muted-foreground">
            {metrics.scans.length} all-time
          </p>
        </MetricCard>

        <MetricCard
          label="Open findings"
          icon={<ListChecks className="h-4 w-4 text-muted-foreground" />}
        >
          <OpenFindingsBreakdown summary={metrics.openSummary} />
        </MetricCard>
      </div>

      {/* Recent scans */}
      <Card>
        <CardHeader className="flex flex-row items-center justify-between space-y-0">
          <CardTitle className="text-base">Recent scans</CardTitle>
          <Button asChild variant="ghost" size="sm">
            <Link href="/scans">View all scans →</Link>
          </Button>
        </CardHeader>
        <CardContent className="px-0 pb-0">
          {recentScans.length === 0 ? (
            <div className="border-t px-6 py-12 text-center text-sm text-muted-foreground">
              No scans yet — run one from a target's row in{" "}
              <Link href="/targets" className="font-medium hover:underline">
                Targets
              </Link>
              .
            </div>
          ) : (
            <RecentScansTable scans={recentScans} targetById={targetById} />
          )}
        </CardContent>
      </Card>

      {/* Recent critical findings */}
      <Card>
        <CardHeader className="flex flex-row items-center justify-between space-y-0">
          <CardTitle className="text-base">Open critical findings</CardTitle>
          {/* Match the sidebar's "Coming soon" treatment: same visual
              language across the app so a disabled control reads
              consistently. */}
          <span
            title="Coming soon"
            className="cursor-not-allowed px-3 py-1 text-sm text-muted-foreground opacity-60"
          >
            View all findings →
          </span>
        </CardHeader>
        <CardContent className="px-0 pb-0">
          {recentCriticalFindings.length === 0 ? (
            <div className="border-t px-6 py-12 text-center text-sm text-muted-foreground">
              No open critical findings. Nice.
            </div>
          ) : (
            <CriticalFindingsTable findings={recentCriticalFindings} />
          )}
        </CardContent>
      </Card>
    </div>
  );
}

function MetricCard({
  label,
  icon,
  children,
}: {
  label: string;
  icon?: React.ReactNode;
  children: React.ReactNode;
}) {
  return (
    <Card>
      <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
        <CardTitle className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">
          {label}
        </CardTitle>
        {icon}
      </CardHeader>
      <CardContent>{children}</CardContent>
    </Card>
  );
}

function OpenFindingsBreakdown({
  summary,
}: {
  summary: Record<string, number>;
}) {
  const total = Object.values(summary).reduce((a, b) => a + b, 0);
  return (
    <div className="space-y-2">
      <div className="text-3xl font-semibold tabular-nums">{total}</div>
      <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-xs">
        {SEVERITY_ORDER.map((sev) => {
          const count = summary[sev] ?? 0;
          if (count === 0) return null;
          return (
            <span
              key={sev}
              className="inline-flex items-center gap-1 tabular-nums"
            >
              <span
                className="inline-block h-2 w-2 rounded-sm"
                style={{ backgroundColor: SEVERITY_COLORS[sev] }}
                aria-hidden
              />
              <span className="font-medium">{count}</span>
              <span className="text-muted-foreground">{sev}</span>
            </span>
          );
        })}
        {total === 0 ? (
          <span className="text-muted-foreground">none</span>
        ) : null}
      </div>
    </div>
  );
}

function RecentScansTable({
  scans,
  targetById,
}: {
  scans: Scan[];
  targetById: Map<string, Target>;
}) {
  const router = useRouter();
  return (
    <Table>
      <TableHeader>
        <TableRow>
          <TableHead className="w-[110px]">Status</TableHead>
          <TableHead>Target</TableHead>
          <TableHead className="w-[160px]">Triggered</TableHead>
          <TableHead>Findings</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        {scans.map((scan) => {
          const target = targetById.get(scan.target_id);
          return (
            <TableRow
              key={scan.id}
              className="cursor-pointer hover:bg-slate-50"
              onClick={() => router.push(`/scans/${scan.id}`)}
            >
              <TableCell>
                <StatusPill status={scan.status} />
              </TableCell>
              <TableCell>
                {target ? (
                  <span>
                    <span className="font-medium">{target.name}</span>{" "}
                    <span className="font-mono text-xs text-muted-foreground">
                      ({hostOf(target.base_url)})
                    </span>
                  </span>
                ) : (
                  <span className="text-muted-foreground">unknown target</span>
                )}
              </TableCell>
              <TableCell className="text-sm text-muted-foreground">
                <RelativeTime iso={scan.created_at} />
              </TableCell>
              <TableCell>
                {scan.status === "queued" || scan.status === "running" ? (
                  <span className="text-xs text-muted-foreground">—</span>
                ) : (
                  <SeverityCountSummary
                    summary={scan.summary as Partial<Record<Severity, number>>}
                  />
                )}
              </TableCell>
            </TableRow>
          );
        })}
      </TableBody>
    </Table>
  );
}

function CriticalFindingsTable({
  findings,
}: {
  findings: ReturnType<typeof useDashboardMetrics>["openFindings"];
}) {
  const router = useRouter();
  return (
    <Table>
      <TableHeader>
        <TableRow>
          <TableHead className="w-[100px]">Severity</TableHead>
          <TableHead>Title</TableHead>
          <TableHead className="w-[140px]">Module</TableHead>
          <TableHead className="w-[160px]">Discovered</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        {findings.map((f) => (
          <TableRow
            key={f.id}
            className="cursor-pointer hover:bg-slate-50"
            onClick={() => router.push(`/scans/${f.scan_id}/findings/${f.id}`)}
          >
            <TableCell>
              <SeverityPill severity={f.severity as Severity} />
            </TableCell>
            <TableCell className="font-medium">{f.title}</TableCell>
            <TableCell>
              <span className="rounded border bg-slate-50 px-1.5 py-0.5 font-mono text-xs">
                {f.module}
              </span>
            </TableCell>
            <TableCell className="text-sm text-muted-foreground">
              <RelativeTime iso={f.created_at} />
            </TableCell>
          </TableRow>
        ))}
      </TableBody>
    </Table>
  );
}

function DashboardSkeleton() {
  return (
    <div className="space-y-6">
      <Skeleton className="h-8 w-1/3" />
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        <Skeleton className="h-28 w-full" />
        <Skeleton className="h-28 w-full" />
        <Skeleton className="h-28 w-full" />
      </div>
      <Skeleton className="h-60 w-full" />
    </div>
  );
}
