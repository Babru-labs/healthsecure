#!/usr/bin/env node
// One-shot end-to-end smoke for the auth flow.
//
// Drives a real browser through signup → dashboard → logout → login →
// dashboard, screenshotting the dashboard view at the end. Designed to
// be run while the API (:8001) and Next dev server (:3000) are both up.
//
// Not part of the long-term test suite — `pnpm dlx playwright` keeps it
// off the dependency manifest.

import { chromium } from "playwright";
import { mkdirSync } from "node:fs";
import { dirname, resolve } from "node:path";

const BASE = process.env.SMOKE_DASHBOARD_URL ?? "http://localhost:3000";
const SUFFIX = `${Date.now()}`;
const EMAIL = `smoke-${SUFFIX}@example.com`;
const PASSWORD = "smokeTestPass1234";
// Deliberately long org name (~60 chars) so the top-bar truncation is
// exercised end-to-end. If the truncate class ever regresses, the
// screenshot will show the name pushing the user menu off-screen.
const ORG_NAME = `Long Health Organization Name For Truncation Testing ${SUFFIX}`;
const ORG_SLUG = `smoke-${SUFFIX}`;

const screenshotPath = resolve(
  process.cwd(),
  ".smoke",
  `dashboard-${SUFFIX}.png`,
);

async function main() {
  mkdirSync(dirname(screenshotPath), { recursive: true });

  const browser = await chromium.launch();
  const context = await browser.newContext();
  const page = await context.newPage();

  page.on("pageerror", (err) => console.error("[pageerror]", err));
  page.on("console", (msg) => {
    if (msg.type() === "error") console.error("[console:error]", msg.text());
  });

  // 1. Root redirects to /login (we have no session yet).
  console.log("==> 1. visit root, expect redirect to /login");
  await page.goto(BASE);
  await page.waitForURL("**/login", { timeout: 5_000 });

  // 2. Navigate to signup.
  console.log("==> 2. click Sign up");
  await page.getByRole("link", { name: /sign up/i }).click();
  await page.waitForURL("**/signup");

  // 3. Fill the signup form.
  console.log("==> 3. fill signup form");
  await page.getByLabel(/organization name/i).fill(ORG_NAME);
  // Slug is auto-derived but force a deterministic value.
  const slugInput = page.getByLabel(/^slug$/i);
  await slugInput.fill(ORG_SLUG);
  await page.getByLabel(/^email$/i).fill(EMAIL);
  await page.getByLabel(/^password$/i).fill(PASSWORD);
  await page.getByRole("button", { name: /create account/i }).click();

  // 4. Land on the dashboard.
  console.log("==> 4. wait for /dashboard");
  await page.waitForURL("**/dashboard", { timeout: 10_000 });
  await page.getByRole("heading", { name: /dashboard/i }).waitFor();

  console.log("==> 5. capture dashboard screenshot");
  await page.screenshot({ path: screenshotPath, fullPage: true });

  // 5. Logout via the user menu.
  console.log("==> 6. logout via user menu");
  await page.getByRole("button", { name: /user menu/i }).click();
  await page.getByRole("menuitem", { name: /^logout$/i }).click();
  await page.waitForURL("**/login", { timeout: 5_000 });

  // 6. Log back in with the same credentials.
  console.log("==> 7. log back in");
  await page.getByLabel(/^email$/i).fill(EMAIL);
  await page.getByLabel(/^password$/i).fill(PASSWORD);
  await page.getByRole("button", { name: /sign in/i }).click();
  await page.waitForURL("**/dashboard", { timeout: 10_000 });

  await browser.close();

  console.log(`==> PASS`);
  console.log(`Screenshot: ${screenshotPath}`);
}

main().catch((err) => {
  console.error("==> FAIL", err);
  process.exit(1);
});
