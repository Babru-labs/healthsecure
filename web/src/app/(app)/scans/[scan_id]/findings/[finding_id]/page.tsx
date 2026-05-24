"use client";

import * as React from "react";
import Link from "next/link";
import { useParams } from "next/navigation";
import {
  ArrowLeft,
  CheckCircle2,
  Copy as CopyIcon,
  ShieldOff,
} from "lucide-react";
import { toast } from "sonner";

import { ComplianceCard } from "@/components/compliance-card";
import { Monospace } from "@/components/monospace";
import { RelativeTime } from "@/components/relative-time";
import { SeverityPill } from "@/components/severity-pill";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Skeleton } from "@/components/ui/skeleton";
import { ApiError } from "@/lib/api/client";
import {
  useFinding,
  useMe,
  useUpdateFindingStatus,
} from "@/lib/api/hooks";
import type { Finding, FindingStatus } from "@/lib/api/types";
import { shortId, splitOnUrls } from "@/lib/format";
import type { Severity } from "@/lib/severity";

const STATUS_OPTIONS: ReadonlyArray<{ value: FindingStatus; label: string }> = [
  { value: "open", label: "Open" },
  { value: "acknowledged", label: "Acknowledged" },
  { value: "false_positive", label: "False positive" },
  { value: "fixed", label: "Fixed" },
];

export default function FindingDetailPage() {
  const params = useParams<{ scan_id: string; finding_id: string }>();
  const scanId = params?.scan_id;
  const findingId = params?.finding_id;

  const { data: finding, isLoading, error } = useFinding(findingId);
  const { data: me } = useMe();

  if (error instanceof ApiError && error.status === 404) {
    return <NotFound scanId={scanId} />;
  }

  return (
    <div className="space-y-6">
      <nav
        aria-label="Breadcrumb"
        className="flex items-center gap-2 text-sm text-muted-foreground"
      >
        <Button
          asChild
          variant="ghost"
          size="icon"
          aria-label="Back to scan"
        >
          <Link href={`/scans/${scanId}`}>
            <ArrowLeft className="h-4 w-4" />
          </Link>
        </Button>
        <Link href="/scans" className="hover:text-foreground">
          Scans
        </Link>
        <span aria-hidden>/</span>
        <Link
          href={`/scans/${scanId}`}
          className="font-mono text-xs hover:text-foreground"
        >
          {scanId ? shortId(scanId) : ""}
        </Link>
        <span aria-hidden>/</span>
        <span className="text-foreground">Finding</span>
      </nav>

      {isLoading || !finding ? <FindingDetailSkeleton /> : (
        <FindingDetailBody
          finding={finding}
          acknowledgerEmail={
            finding.acknowledged_by_user_id &&
            me?.user.id === finding.acknowledged_by_user_id
              ? me.user.email
              : null
          }
        />
      )}
    </div>
  );
}

// ---------------------------------------------------------------------------
// Body
// ---------------------------------------------------------------------------

function FindingDetailBody({
  finding,
  acknowledgerEmail,
}: {
  finding: Finding;
  acknowledgerEmail: string | null;
}) {
  return (
    <div className="grid gap-6 lg:grid-cols-[minmax(0,1fr)_280px]">
      <div className="space-y-6 min-w-0">
        <FindingHeader finding={finding} acknowledgerEmail={acknowledgerEmail} />

        <Card>
          <CardHeader>
            <CardTitle className="text-base">Description</CardTitle>
          </CardHeader>
          <CardContent className="prose prose-sm max-w-prose text-sm">
            <p className="whitespace-pre-line text-slate-800">
              {finding.description}
            </p>
          </CardContent>
        </Card>

        {finding.evidence ? (
          <Card>
            <CardHeader>
              <CardTitle className="text-base">Evidence</CardTitle>
            </CardHeader>
            <CardContent>
              <EvidenceBlock evidence={finding.evidence} />
            </CardContent>
          </Card>
        ) : null}

        {finding.remediation ? (
          <Card>
            <CardHeader>
              <CardTitle className="text-base">Remediation</CardTitle>
            </CardHeader>
            <CardContent>
              <p className="whitespace-pre-line text-sm text-slate-800">
                <LinkifiedText text={finding.remediation} />
              </p>
            </CardContent>
          </Card>
        ) : null}

        <Card>
          <CardHeader>
            <CardTitle className="text-base">Compliance impact</CardTitle>
          </CardHeader>
          <CardContent>
            <ComplianceCard compliance={finding.compliance} />
          </CardContent>
        </Card>

        {finding.references && finding.references.length > 0 ? (
          <Card>
            <CardHeader>
              <CardTitle className="text-base">References</CardTitle>
            </CardHeader>
            <CardContent>
              <ul className="space-y-1.5 text-sm">
                {finding.references.map((ref, i) => (
                  <li key={i}>
                    <a
                      href={ref}
                      target="_blank"
                      rel="noreferrer noopener"
                      className="text-blue-700 hover:underline"
                    >
                      {ref}
                    </a>
                  </li>
                ))}
              </ul>
            </CardContent>
          </Card>
        ) : null}
      </div>

      <ActionPanel finding={finding} />
    </div>
  );
}

// ---------------------------------------------------------------------------
// Header
// ---------------------------------------------------------------------------

function FindingHeader({
  finding,
  acknowledgerEmail,
}: {
  finding: Finding;
  acknowledgerEmail: string | null;
}) {
  const copyLocation = async () => {
    try {
      await navigator.clipboard.writeText(finding.location);
      toast("Location copied");
    } catch {
      toast.error("Couldn't copy to clipboard");
    }
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-2">
        <SeverityPill severity={finding.severity as Severity} />
        <span className="rounded border bg-slate-50 px-2 py-0.5 font-mono text-xs">
          {finding.module}
        </span>
        {finding.cwe ? (
          <span className="rounded border border-slate-200 px-2 py-0.5 text-xs text-slate-700">
            {finding.cwe}
          </span>
        ) : null}
        {finding.owasp ? (
          <span className="rounded border border-slate-200 px-2 py-0.5 text-xs text-slate-700">
            {finding.owasp}
          </span>
        ) : null}
      </div>

      <h1 className="text-2xl font-semibold tracking-tight text-slate-900">
        {finding.title}
      </h1>

      <div className="flex flex-wrap items-center gap-2 text-sm">
        <span className="text-muted-foreground">Location:</span>
        <Monospace>{finding.location}</Monospace>
        <Button
          variant="ghost"
          size="icon"
          className="h-6 w-6"
          onClick={copyLocation}
          aria-label="Copy location"
        >
          <CopyIcon className="h-3.5 w-3.5" />
        </Button>
      </div>

      {finding.status !== "open" ? (
        <p className="text-xs text-muted-foreground">
          <span className="capitalize">{finding.status.replace("_", " ")}</span>{" "}
          <RelativeTime iso={finding.acknowledged_at} />{" "}
          {acknowledgerEmail
            ? `by ${acknowledgerEmail}`
            : finding.acknowledged_by_user_id
            ? `by ${shortId(finding.acknowledged_by_user_id)}`
            : null}
        </p>
      ) : null}
    </div>
  );
}

function EvidenceBlock({ evidence }: { evidence: string }) {
  const lines = evidence.split("\n");
  if (lines.length <= 1) {
    return <Monospace block>{evidence}</Monospace>;
  }
  return (
    <Monospace block className="text-xs leading-relaxed">
      {lines.map((line, idx) => (
        <div key={idx} className="flex">
          <span className="mr-3 select-none text-slate-400 tabular-nums">
            {String(idx + 1).padStart(2, " ")}
          </span>
          <span className="flex-1 whitespace-pre">{line}</span>
        </div>
      ))}
    </Monospace>
  );
}

function LinkifiedText({ text }: { text: string }) {
  const parts = splitOnUrls(text);
  return (
    <>
      {parts.map((p, i) =>
        p.kind === "url" ? (
          <a
            key={i}
            href={p.value}
            target="_blank"
            rel="noreferrer noopener"
            className="text-blue-700 hover:underline"
          >
            {p.value}
          </a>
        ) : (
          <React.Fragment key={i}>{p.value}</React.Fragment>
        ),
      )}
    </>
  );
}

// ---------------------------------------------------------------------------
// Action panel
// ---------------------------------------------------------------------------

function ActionPanel({ finding }: { finding: Finding }) {
  const update = useUpdateFindingStatus();

  const change = async (status: FindingStatus) => {
    try {
      await update.mutateAsync({ id: finding.id, status });
      toast(`Marked as ${status.replace("_", " ")}`);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Update failed");
    }
  };

  return (
    <aside className="space-y-3 lg:sticky lg:top-20 lg:self-start">
      <Card>
        <CardHeader>
          <CardTitle className="text-sm uppercase tracking-wide text-slate-600">
            Status
          </CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          <Select
            value={finding.status}
            onValueChange={(v) => change(v as FindingStatus)}
            disabled={update.isPending}
          >
            <SelectTrigger>
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {STATUS_OPTIONS.map((opt) => (
                <SelectItem key={opt.value} value={opt.value}>
                  {opt.label}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>

          <div className="grid gap-2">
            <Button
              variant="outline"
              className="justify-start"
              onClick={() => change("false_positive")}
              disabled={update.isPending || finding.status === "false_positive"}
            >
              <ShieldOff className="mr-2 h-4 w-4" />
              Mark as false positive
            </Button>
            <Button
              variant="outline"
              className="justify-start"
              onClick={() => change("fixed")}
              disabled={update.isPending || finding.status === "fixed"}
            >
              <CheckCircle2 className="mr-2 h-4 w-4" />
              Mark as fixed
            </Button>
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="text-sm uppercase tracking-wide text-slate-600">
            Fingerprint
          </CardTitle>
        </CardHeader>
        <CardContent>
          <Monospace className="break-all text-[11px]">
            {finding.fingerprint}
          </Monospace>
        </CardContent>
      </Card>
    </aside>
  );
}

// ---------------------------------------------------------------------------
// States
// ---------------------------------------------------------------------------

function FindingDetailSkeleton() {
  return (
    <div className="grid gap-6 lg:grid-cols-[minmax(0,1fr)_280px]">
      <div className="space-y-4">
        <Skeleton className="h-6 w-32" />
        <Skeleton className="h-10 w-2/3" />
        <Skeleton className="h-40 w-full" />
        <Skeleton className="h-40 w-full" />
      </div>
      <Skeleton className="h-60 w-full" />
    </div>
  );
}

function NotFound({ scanId }: { scanId: string | undefined }) {
  return (
    <div className="rounded-lg border bg-card px-6 py-16 text-center">
      <p className="text-base font-medium">Finding not found</p>
      <p className="mt-2 text-sm text-muted-foreground">
        It may have been removed, or it belongs to another organization.
      </p>
      <Button asChild variant="outline" className="mt-4">
        <Link href={scanId ? `/scans/${scanId}` : "/scans"}>Back</Link>
      </Button>
    </div>
  );
}
