import { afterEach, describe, expect, it, vi } from "vitest";
import { z } from "zod";

import { ApiError, apiFetch } from "@/lib/api/client";
import {
  ComplianceMappingSchema,
  FindingSchema,
  ScanSchema,
  TargetSchema,
} from "@/lib/api/types";

afterEach(() => {
  vi.restoreAllMocks();
});

describe("apiFetch", () => {
  it("throws an ApiError carrying the status and the API's detail code", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        new Response(JSON.stringify({ detail: "email_taken" }), {
          status: 409,
          headers: { "Content-Type": "application/json" },
        }),
      ),
    );

    await expect(
      apiFetch("/signup", {
        method: "POST",
        body: {},
        schema: z.object({}),
        skipAuth: true,
      }),
    ).rejects.toMatchObject({
      name: "ApiError",
      status: 409,
      code: "email_taken",
    });

    expect(
      (
        await apiFetch("/signup", {
          method: "POST",
          body: {},
          schema: z.object({}),
          skipAuth: true,
        }).catch((e) => e)
      ) instanceof ApiError,
    ).toBe(true);
  });
});

describe("Scan / Finding schemas", () => {
  it("ScanSchema parses a representative API response", () => {
    const payload = {
      id: "00000000-0000-0000-0000-000000000001",
      organization_id: "00000000-0000-0000-0000-000000000002",
      target_id: "00000000-0000-0000-0000-000000000003",
      status: "completed",
      triggered_by: "manual",
      triggered_by_user_id: "00000000-0000-0000-0000-000000000004",
      started_at: "2026-05-24T00:00:00Z",
      completed_at: "2026-05-24T00:01:00Z",
      modules_run: ["phi_leakage", "headers"],
      errors: [],
      summary: { critical: 5, high: 4, medium: 2, low: 4, info: 0 },
      worker_id: "host/123/abcd",
      scanner_version: "0.1.0",
      created_at: "2026-05-24T00:00:00Z",
      updated_at: "2026-05-24T00:01:00Z",
    };
    const parsed = ScanSchema.parse(payload);
    expect(parsed.summary.critical).toBe(5);
    expect(parsed.modules_run).toEqual(["phi_leakage", "headers"]);
  });

  it("FindingSchema parses with structured compliance mapping", () => {
    const payload = {
      id: "00000000-0000-0000-0000-000000000010",
      organization_id: "00000000-0000-0000-0000-000000000002",
      scan_id: "00000000-0000-0000-0000-000000000001",
      module: "phi_leakage",
      category: "phi_leakage",
      severity: "critical",
      title: "SSN exposed in /health",
      description: "...",
      location: "GET /health",
      evidence: "redacted",
      remediation: "Remove PHI from public endpoints",
      compliance: {
        hipaa: ["164.502(a) — Uses and disclosures"],
        gdpr: [],
        hitrust: [],
        dpdp: [],
      },
      cwe: "CWE-359",
      owasp: "API3:2023",
      references: [],
      fingerprint: "f".repeat(64),
      status: "open",
      acknowledged_at: null,
      acknowledged_by_user_id: null,
      created_at: "2026-05-24T00:00:00Z",
      updated_at: "2026-05-24T00:00:00Z",
    };
    const parsed = FindingSchema.parse(payload);
    expect(parsed.compliance.hipaa).toEqual([
      "164.502(a) — Uses and disclosures",
    ]);
    expect(parsed.compliance.gdpr).toEqual([]);
  });

  it("ComplianceMappingSchema defaults missing framework arrays to []", () => {
    const parsed = ComplianceMappingSchema.parse({
      hipaa: ["x"],
    });
    expect(parsed.hipaa).toEqual(["x"]);
    expect(parsed.gdpr).toEqual([]);
    expect(parsed.hitrust).toEqual([]);
    expect(parsed.dpdp).toEqual([]);
  });

  it("TargetSchema parses a target without an auth token set", () => {
    const payload = {
      id: "00000000-0000-0000-0000-000000000020",
      organization_id: "00000000-0000-0000-0000-000000000002",
      name: "demo",
      base_url: "https://api.example.com",
      scope: [],
      excluded_paths: [],
      test_user_ids: [],
      auth_header: "Authorization",
      auth_token_set: false,
      rate_limit_rps: 5,
      enabled_modules: ["phi_leakage", "headers"],
      is_active: true,
      created_at: "2026-05-24T00:00:00Z",
      updated_at: "2026-05-24T00:00:00Z",
    };
    const parsed = TargetSchema.parse(payload);
    expect(parsed.auth_token_set).toBe(false);
    expect(parsed.enabled_modules).toEqual(["phi_leakage", "headers"]);
  });
});
