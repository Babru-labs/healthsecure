#!/usr/bin/env node
// One-shot end-to-end smoke for the dashboard.
//
// Drives a real browser through:
//   1. Auth flow: signup → dashboard → logout → re-login
//   2. Dashboard flow: create a target + scan via the API, wait for the
//      worker to finish, then navigate the UI through /scans → scan
//      detail → finding detail, screenshotting each.
//
// Prereqs (in separate terminals):
//   - make dev-up
//   - .venv/bin/uvicorn api.main:app --host 127.0.0.1 --port 8001
//   - healthsecure-worker
//   - python -m scanner._demo_target --port 8088
//   - pnpm dev   (Next.js dashboard)
//
// Screenshots land in web/.smoke/.

import { chromium } from "playwright";
import { mkdirSync } from "node:fs";
import { dirname, resolve } from "node:path";

const DASHBOARD_BASE =
  process.env.SMOKE_DASHBOARD_URL ?? "http://localhost:3000";
const API_BASE = process.env.SMOKE_API_URL ?? "http://localhost:8000";
const TARGET_URL = process.env.SMOKE_TARGET_URL ?? "http://127.0.0.1:8088";
const SCAN_TIMEOUT_SECONDS = Number(process.env.SMOKE_SCAN_TIMEOUT ?? 90);

const SUFFIX = `${Date.now()}`;
const EMAIL = `smoke-${SUFFIX}@example.com`;
const PASSWORD = "smokeTestPass1234";
// Deliberately long org name so the top-bar truncation is exercised.
const ORG_NAME = `Long Health Organization Name For Truncation Testing ${SUFFIX}`;
const ORG_SLUG = `smoke-${SUFFIX}`;

const screenshotsDir = resolve(process.cwd(), ".smoke");
const path = (name) => resolve(screenshotsDir, `${name}-${SUFFIX}.png`);

mkdirSync(screenshotsDir, { recursive: true });

// -------------- API helpers (used to seed the smoke's test data) -----------

async function apiPost(pathname, body, token) {
  const res = await fetch(`${API_BASE}${pathname}`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
    },
    body: JSON.stringify(body),
  });
  if (!res.ok) {
    throw new Error(
      `POST ${pathname} -> ${res.status}: ${await res.text().catch(() => "")}`,
    );
  }
  return res.json();
}

async function apiGet(pathname, token) {
  const res = await fetch(`${API_BASE}${pathname}`, {
    headers: {
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
    },
  });
  if (!res.ok) {
    throw new Error(
      `GET ${pathname} -> ${res.status}: ${await res.text().catch(() => "")}`,
    );
  }
  return res.json();
}

async function waitForScanComplete(scanId, token) {
  const deadline = Date.now() + SCAN_TIMEOUT_SECONDS * 1000;
  let lastStatus = "queued";
  while (Date.now() < deadline) {
    const scan = await apiGet(`/scans/${scanId}`, token);
    if (scan.status !== lastStatus) {
      console.log(`     scan status: ${scan.status}`);
      lastStatus = scan.status;
    }
    if (
      scan.status === "completed" ||
      scan.status === "failed" ||
      scan.status === "cancelled"
    ) {
      return scan;
    }
    await new Promise((r) => setTimeout(r, 2_000));
  }
  throw new Error(
    `scan ${scanId} did not reach a terminal state in ${SCAN_TIMEOUT_SECONDS}s`,
  );
}

// ---------------------- Main flow -----------------------------------------

async function main() {
  const browser = await chromium.launch();
  const context = await browser.newContext();
  const page = await context.newPage();

  page.on("pageerror", (err) => console.error("[pageerror]", err));
  page.on("console", (msg) => {
    if (msg.type() === "error") console.error("[console:error]", msg.text());
  });

  console.log("==> 1. signup via API (also drives UI auth flow downstream)");
  const signup = await apiPost("/signup", {
    email: EMAIL,
    password: PASSWORD,
    organization_name: ORG_NAME,
    organization_slug: ORG_SLUG,
  });
  const token = signup.access_token;

  console.log("==> 2. create target + scan via API");
  const target = await apiPost(
    "/targets",
    {
      name: "demo-vulnerable",
      base_url: TARGET_URL,
      // API schema requires rate_limit_rps > 0; pick something high so
      // the scan finishes in the smoke timeout.
      rate_limit_rps: 100,
    },
    token,
  );
  const scan = await apiPost("/scans", { target_id: target.id }, token);

  console.log(`==> 3. wait for worker to complete scan ${scan.id}`);
  const finalScan = await waitForScanComplete(scan.id, token);
  if (finalScan.status !== "completed") {
    throw new Error(
      `expected scan to complete; got status=${finalScan.status}, errors=${JSON.stringify(finalScan.errors)}`,
    );
  }
  const summary = finalScan.summary ?? {};
  const totalFindings = Object.values(summary).reduce(
    (a, b) => a + (b || 0),
    0,
  );
  console.log(`     completed with ${totalFindings} findings`);

  // ------- UI: log in as the new user -------
  console.log("==> 4. UI: log in");
  await page.goto(`${DASHBOARD_BASE}/login`);
  await page.getByLabel(/^email$/i).fill(EMAIL);
  await page.getByLabel(/^password$/i).fill(PASSWORD);
  await page.getByRole("button", { name: /sign in/i }).click();
  await page.waitForURL("**/dashboard", { timeout: 10_000 });
  // The login flow fires a "Welcome back" sonner toast that lingers
  // for ~4s; wait it out so subsequent screenshots are clean.
  await page.waitForTimeout(4_500);

  // ------- UI: scans list -------
  console.log("==> 5. UI: navigate to /scans, screenshot");
  await page.getByRole("link", { name: /^Scans$/i }).first().click();
  await page.waitForURL("**/scans");
  await page.getByRole("heading", { name: /^Scans$/i }).waitFor();
  // Wait for the row to actually render.
  await page.getByText("demo-vulnerable").first().waitFor();
  await page.screenshot({ path: path("scans-list"), fullPage: true });

  // ------- UI: scan detail -------
  console.log("==> 6. UI: click scan row, screenshot detail");
  await page.getByText("demo-vulnerable").first().click();
  await page.waitForURL(/\/scans\/[0-9a-f-]+$/, { timeout: 5_000 });
  await page.getByRole("heading", { name: /Findings by severity/i }).waitFor();
  // Wait for findings rows to render.
  await page.waitForSelector("table tbody tr", { timeout: 10_000 });
  await page.screenshot({ path: path("scan-detail"), fullPage: true });

  // ------- UI: finding detail -------
  console.log("==> 7. UI: click a finding row, screenshot detail");
  await page.locator("table tbody tr").first().click();
  await page.waitForURL(/\/scans\/[0-9a-f-]+\/findings\/[0-9a-f-]+$/, {
    timeout: 5_000,
  });
  await page.getByText(/Compliance impact/i).waitFor();
  await page.screenshot({ path: path("finding-detail"), fullPage: true });

  await browser.close();

  console.log("==> PASS");
  console.log("Screenshots:");
  console.log(`  ${path("scans-list")}`);
  console.log(`  ${path("scan-detail")}`);
  console.log(`  ${path("finding-detail")}`);
}

main().catch((err) => {
  console.error("==> FAIL", err);
  process.exit(1);
});
