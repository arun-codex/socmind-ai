import path from "node:path";
import { expect, test } from "@playwright/test";
import {
  ADMIN_HANDLE,
  ADMIN_PW,
  ANALYST_HANDLE,
  ANALYST_PW,
  SCREENSHOT_DIR,
  assertCreds,
  attachErrorTrackers,
  loginUi,
} from "./helpers";

test("Authentication, CSRF, session logout, and Admin vs Analyst RBAC", async ({ page }) => {
  assertCreds();
  const tracker = attachErrorTrackers(page);

  // 1. Login validation state & screenshot
  await page.goto("/");
  await expect(page.getByRole("textbox", { name: /Email or username/i })).toBeVisible();
  await page.screenshot({ path: path.join(SCREENSHOT_DIR, "01_login.png"), fullPage: true });

  await page.getByRole("textbox", { name: /Email or username/i }).fill(ADMIN_HANDLE);
  await page.getByPlaceholder("Enter your password").fill("WrongPassword!123");
  tracker.setAllowIntentionalHttp(true);
  await page.getByRole("button", { name: /sign in/i }).click();
  await expect(page.locator("form")).toContainText(/invalid|credentials|failed/i);
  tracker.setAllowIntentionalHttp(false);

  // 2. Valid Admin sign-in & admin-only pages
  await loginUi(page, ADMIN_HANDLE, ADMIN_PW);
  await page.goto("/admin");
  await expect(page.locator("h1").first()).toBeVisible();
  await page.goto("/sources");
  await expect(page.getByText("Synthetic Demo Lab Generator")).toBeVisible();

  // Admin creates a Copilot conversation so we can verify cross-user isolation
  const adminConvTitle = `AdminPrivate-${Date.now()}`;
  const adminConvId = await page.evaluate(async (title) => {
    const me = await fetch("/api/v1/session").then((r) => r.json());
    const res = await fetch("/api/v1/copilot/conversations", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-CSRF-Token": me.csrf_token,
      },
      body: JSON.stringify({ title, mode: "analyst", language: "en", data_mode: "demo" }),
    });
    const j = await res.json();
    return j.id as string;
  }, adminConvTitle);
  expect(adminConvId).toBeTruthy();

  // 3. Sign out -> unauthenticated API denied (401)
  await page.goto("/profile");
  await page.getByRole("button", { name: /sign out/i }).click();
  await expect(page.getByRole("textbox", { name: /Email or username/i })).toBeVisible();

  tracker.setAllowIntentionalHttp(true);
  const unauthStatus = await page.evaluate(async () => (await fetch("/api/v1/alerts?data_mode=demo")).status);
  tracker.setAllowIntentionalHttp(false);
  expect(unauthStatus).toBe(401);

  // 4. Analyst RBAC + cross-user Copilot isolation
  await loginUi(page, ANALYST_HANDLE, ANALYST_PW);
  tracker.setAllowIntentionalHttp(true);
  const rbac = await page.evaluate(async (targetConvId) => {
    const me = await fetch("/api/v1/session").then((r) => r.json());
    const auditSt = (await fetch("/api/v1/audit")).status;
    const srcSt = (
      await fetch("/api/v1/sources", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": me.csrf_token,
        },
        body: JSON.stringify({ name: "ForbiddenSrc", source_type: "ingest_api", data_mode: "live" }),
      })
    ).status;
    const convGetSt = (await fetch(`/api/v1/copilot/conversations/${targetConvId}`)).status;
    return { auditSt, srcSt, convGetSt };
  }, adminConvId);
  tracker.setAllowIntentionalHttp(false);

  expect(rbac.auditSt).toBe(403);
  expect(rbac.srcSt).toBe(403);
  expect([403, 404]).toContain(rbac.convGetSt);

  tracker.assertClean();
});
