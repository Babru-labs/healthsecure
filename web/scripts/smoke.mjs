#!/usr/bin/env node
// One-shot end-to-end smoke for the dashboard.
//
// Drives a real browser through the full signup → first target → first
// scan → review-findings loop, screenshotting at each milestone.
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
const TARGET_NAME = "demo-vulnerable";

const screenshotsDir = resolve(process.cwd(), ".smoke");
const path = (name) => resolve(screenshotsDir, `${name}-${SUFFIX}.png`);

mkdirSync(screenshotsDir, { recursive: true });

// -------------- API helpers ----------------------------------------------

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
    headers: { ...(token ? { Authorization: `Bearer ${token}` } : {}) },
  });
  if (!res.ok) {
    throw new Error(
      `GET ${pathname} -> ${res.status}: ${await res.text().catch(() => "")}`,
    );
  }
  return res.json();
}

async function waitForScanCompletion(token) {
  // Poll the org's scans list, return when the most-recent one is terminal.
  const deadline = Date.now() + SCAN_TIMEOUT_SECONDS * 1000;
  let lastStatus = "";
  while (Date.now() < deadline) {
    const scans = await apiGet("/scans?limit=1", token);
    const top = scans[0];
    if (top && top.status !== lastStatus) {
      console.log(`     scan ${top.id}: ${top.status}`);
      lastStatus = top.status;
    }
    if (
      top &&
      (top.status === "completed" ||
        top.status === "failed" ||
        top.status === "cancelled")
    ) {
      return top;
    }
    await new Promise((r) => setTimeout(r, 2_000));
  }
  throw new Error(
    `no scan reached a terminal state in ${SCAN_TIMEOUT_SECONDS}s`,
  );
}

// ---------------------- Main flow ----------------------------------------

async function main() {
  const browser = await chromium.launch();
  // 1280×800 is the spec viewport for the dialog density check —
  // a "shorter than typical" laptop where Cancel/Save must remain
  // visible without scroll when Advanced is collapsed.
  const context = await browser.newContext({ viewport: { width: 1280, height: 800 } });
  const page = await context.newPage();

  page.on("pageerror", (err) => console.error("[pageerror]", err));
  page.on("console", (msg) => {
    if (msg.type() === "error") console.error("[console:error]", msg.text());
  });

  // ---- 1. signup via API to skip the UI signup form for the bulk ----
  console.log("==> 1. signup via API");
  const signup = await apiPost("/signup", {
    email: EMAIL,
    password: PASSWORD,
    organization_name: ORG_NAME,
    organization_slug: ORG_SLUG,
  });
  const token = signup.access_token;

  // ---- 2. UI login ----
  console.log("==> 2. UI: log in");
  await page.goto(`${DASHBOARD_BASE}/login`);
  await page.getByLabel(/^email$/i).fill(EMAIL);
  await page.getByLabel(/^password$/i).fill(PASSWORD);
  await page.getByRole("button", { name: /sign in/i }).click();
  await page.waitForURL("**/dashboard", { timeout: 10_000 });
  // Wait the "Welcome back" toast out for clean screenshots.
  await page.waitForTimeout(4_500);

  // ---- 3. Dashboard onboarding (no targets yet) ----
  console.log("==> 3. capture dashboard-onboarding");
  await page.getByText(/Set up your first target/i).waitFor();
  await page.screenshot({ path: path("dashboard-onboarding"), fullPage: true });

  // ---- 4. Open the Add target dialog from the onboarding card, fill it ----
  console.log("==> 4. open Add target dialog, fill, capture form (Advanced collapsed)");
  await page
    .getByRole("button", { name: /^Add target$/i })
    .first()
    .click();
  // Wait for the dialog AND its backdrop fade-in to complete before
  // screenshotting. Without this, Playwright can capture mid-animation
  // and the backdrop comes out faint/missing in the PNG even though it
  // renders fully in a real browser.
  await page.locator('[role="dialog"]').waitFor({ state: "visible" });
  await page.waitForTimeout(300);
  await page.getByLabel(/^name \*$/i).fill(TARGET_NAME);
  await page.getByLabel(/base url/i).fill(TARGET_URL);
  // Screenshot in the DEFAULT state — Advanced collapsed, Cancel/Save
  // visible — so we can verify the dialog fits a 1280×800 viewport.
  // ``fullPage: false`` captures only the viewport: if the form clips,
  // it'll be obvious in the saved PNG.
  await page.screenshot({ path: path("target-form-filled"), fullPage: false });

  // Then expand Advanced and bump the rate limit so the worker scan
  // completes inside the smoke timeout. Not captured.
  await page.getByRole("button", { name: /^Advanced$/i }).click();
  const rateInput = page.getByLabel(/rate limit/i);
  // Form validator caps rate_limit at 50; 50 is plenty for the demo
  // target on loopback to finish inside the scan timeout.
  await rateInput.fill("50");

  // ---- 5. Submit ----
  console.log("==> 5. submit the form, wait for the row in /targets");
  await page.getByRole("button", { name: /^Add target$/i }).last().click();
  // Dialog closes on success; row should appear on the next screen render.
  // The dashboard onboarding state goes away once the target list refetches.
  await page.waitForTimeout(800);

  // ---- 6. Navigate to /targets, screenshot the list with one row ----
  // Direct goto is more reliable than sidebar clicks here — the dialog's
  // close transition + the dashboard refetch race the click otherwise.
  console.log("==> 6. capture targets list");
  await page.goto(`${DASHBOARD_BASE}/targets`);
  await page.getByRole("heading", { name: /^Targets$/i }).waitFor();
  await page.getByText(TARGET_NAME).first().waitFor();
  await page.waitForTimeout(800); // let row hover-actions settle
  await page.screenshot({ path: path("targets-list"), fullPage: true });

  // ---- 7. Click Scan now on the target row ----
  console.log("==> 7. click Scan now on the target row");
  // The row-action cell is opacity:0 by default and reveals on hover.
  // Hover the row first so Playwright sees the button as actionable.
  const row = page.locator("tr", { hasText: TARGET_NAME });
  await row.hover();
  await row.getByRole("button", { name: /Scan now/i }).click();

  // ---- 8. Wait for the worker to finish ----
  console.log(`==> 8. wait for scan completion (<= ${SCAN_TIMEOUT_SECONDS}s)`);
  const finalScan = await waitForScanCompletion(token);
  if (finalScan.status !== "completed") {
    throw new Error(
      `expected scan to complete; got status=${finalScan.status}`,
    );
  }

  // ---- 9. Back to /dashboard for the populated metrics screenshot ----
  console.log("==> 9. capture dashboard-with-data");
  await page.goto(`${DASHBOARD_BASE}/dashboard`);
  // Wait for the metric cards to render.
  await page.getByText(/Recent scans/i).waitFor();
  await page.waitForTimeout(800);
  await page.screenshot({ path: path("dashboard-with-data"), fullPage: true });

  // ---- 10–12. Existing flows: /scans → detail → finding detail ----
  console.log("==> 10. capture scans-list");
  await page.goto(`${DASHBOARD_BASE}/scans`);
  await page.getByRole("heading", { name: /^Scans$/i }).waitFor();
  await page.getByText(TARGET_NAME).first().waitFor();
  await page.screenshot({ path: path("scans-list"), fullPage: true });

  console.log("==> 11. capture scan-detail");
  await page.getByText(TARGET_NAME).first().click();
  await page.waitForURL(/\/scans\/[0-9a-f-]+$/, { timeout: 5_000 });
  await page.getByRole("heading", { name: /Findings by severity/i }).waitFor();
  await page.waitForSelector("table tbody tr", { timeout: 10_000 });
  await page.screenshot({ path: path("scan-detail"), fullPage: true });

  console.log("==> 12. capture finding-detail");
  await page.locator("table tbody tr").first().click();
  await page.waitForURL(/\/scans\/[0-9a-f-]+\/findings\/[0-9a-f-]+$/, {
    timeout: 5_000,
  });
  await page.getByText(/Compliance impact/i).waitFor();
  await page.screenshot({ path: path("finding-detail"), fullPage: true });

  await browser.close();

  console.log("==> PASS");
  console.log("Screenshots:");
  for (const name of [
    "dashboard-onboarding",
    "target-form-filled",
    "targets-list",
    "dashboard-with-data",
    "scans-list",
    "scan-detail",
    "finding-detail",
  ]) {
    console.log(`  ${path(name)}`);
  }
}

main().catch((err) => {
  console.error("==> FAIL", err);
  process.exit(1);
});
