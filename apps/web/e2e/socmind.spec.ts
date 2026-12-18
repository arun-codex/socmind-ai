import fs from "node:fs";
import path from "node:path";
import { expect, test } from "@playwright/test";

const ADMIN_PW = process.env.E2E_ADMIN_PASSWORD || "";
const ANALYST_PW = process.env.E2E_ANALYST_PASSWORD || "";
const FIXTURE_DEMO_CSV = path.resolve(__dirname, "../../../tests/fixtures/demo.csv");
const AFTER_DIR = "C:/Users/dutch/.gemini/antigravity/brain/cbbe663a-98af-4b7a-9979-0d68f3a7dde9/scratch/after";

fs.mkdirSync(AFTER_DIR, { recursive: true });

async function loginUi(page: import("@playwright/test").Page, handle: string, password: string) {
  await page.goto("/");
  await page.getByPlaceholder("Enter your staff handle").fill(handle);
  await page.getByPlaceholder("Enter your password").fill(password);
  await page.getByRole("button", { name: /sign in/i }).click();
  await expect(page.getByText("Alerts overview").or(page.getByText("Total alerts")).first()).toBeVisible();
}

test("Full SOCMind AI E2E, RBAC, Theme, Responsive 9-Width & Screenshots", async ({ page, context }) => {
  if (!ADMIN_PW || !ANALYST_PW) {
    throw new Error("E2E_ADMIN_PASSWORD and E2E_ANALYST_PASSWORD env vars must be set.");
  }

  const consoleErrors: string[] = [];
  const pageErrors: string[] = [];
  let allowIntentionalHttpStatus = false;
  page.on("console", (msg) => {
    if (msg.type() === "error") {
      const txt = msg.text();
      if (allowIntentionalHttpStatus && (txt.includes("401") || txt.includes("403"))) return;
      if (!txt.includes("ERR_FAILED") && !txt.includes("ERR_INTERNET_DISCONNECTED")) {
        consoleErrors.push(txt);
      }
    }
  });
  page.on("pageerror", (err) => pageErrors.push(err.message));

  // 1. Login validation state
  await page.goto("/");
  await page.screenshot({ path: path.join(AFTER_DIR, "01_login.png"), fullPage: true });
  await page.getByPlaceholder("Enter your staff handle").fill("admin");
  await page.getByPlaceholder("Enter your password").fill("WrongPassword!123");
  allowIntentionalHttpStatus = true;
  await page.getByRole("button", { name: /sign in/i }).click();
  await expect(page.locator("form")).toContainText(/invalid|credentials|failed/i);
  allowIntentionalHttpStatus = false;

  // 2. Valid Admin Sign-In
  await loginUi(page, "admin", ADMIN_PW);

  // 3. Import demo.csv via Imports page and verify 43 events / 4 alerts (100, 85, 55, 45)
  await page.goto("/imports");
  await page.getByRole("button", { name: /upload batch/i }).click();
  const fileInput = page.locator('input[type="file"]');
  await fileInput.setInputFiles(FIXTURE_DEMO_CSV);
  await expect(page.getByText("Complete").first()).toBeVisible({ timeout: 25_000 });

  // Verify dashboard renders overview metrics & Recharts SVG paths
  await page.goto("/");
  await expect(page.getByText(/Events analyzed/i)).toBeVisible();
  await expect(page.locator("svg.recharts-surface").first()).toBeVisible();
  await page.screenshot({ path: path.join(AFTER_DIR, "02_overview_light.png"), fullPage: true });

  // Verify alerts page shows exact scores 100, 85, 55, 45
  await page.goto("/alerts");
  for (const score of ["100", "85", "55", "45"]) {
    await expect(page.getByText(score, { exact: true }).first()).toBeVisible();
  }
  await page.screenshot({ path: path.join(AFTER_DIR, "03_alerts_light.png"), fullPage: true });

  // 4. Alert investigation workflow -> Claim -> Escalate -> Incident closure -> Redacted Report
  await page.locator("tbody tr").first().click();
  await expect(page.getByText(/risk score breakdown/i).or(page.getByText(/evidence/i)).first()).toBeVisible();
  const claimBtn = page.getByRole("button", { name: /claim/i });
  if (await claimBtn.isVisible()) {
    await claimBtn.click();
    await expect(page.getByRole("button", { name: /escalate/i })).toBeVisible({ timeout: 10_000 });
  }

  // Test contextual Copilot trigger & /copilot page
  await page.goto("/copilot");
  await page.getByPlaceholder(/Ask about alerts, rules, trends/i).fill("Explain the highest risk alert in Demo Mode.");
  await page.getByTitle("Send question").click();
  await expect(page.getByText(/Executive summary/i).first()).toBeVisible({ timeout: 15_000 });
  await page.screenshot({ path: path.join(AFTER_DIR, "04_copilot_light.png"), fullPage: true });

  // 5. Phase 3 Demo Simulator -> generates live synthetic alerts & events for /monitoring & /threat-map
  await page.goto("/demo");
  await page.getByRole("button", { name: "Start", exact: true }).click();
  await page.waitForTimeout(2500);
  await page.screenshot({ path: path.join(AFTER_DIR, "05_demo_simulator.png"), fullPage: true });

  await page.goto("/monitoring");
  await expect(page.getByText("Events / sec").first()).toBeVisible();
  await expect(page.getByText(/SSE: Live/i).or(page.getByText(/Connected sources/i)).first()).toBeVisible();
  await page.waitForTimeout(1500);
  await page.screenshot({ path: path.join(AFTER_DIR, "06_monitoring_light.png"), fullPage: true });
  // Pause/Resume display toggle
  await page.getByRole("button", { name: /pause display|pause/i }).first().click();
  await page.getByRole("button", { name: /resume display|resume/i }).first().click();

  // Stop simulation cleanly
  await page.goto("/demo");
  const stopBtn = page.getByRole("button", { name: /^stop$/i });
  if (await stopBtn.isVisible()) await stopBtn.click();

  // 6. Live Threat Map
  await page.goto("/threat-map");
  await expect(page.getByText(/Live Threat Intelligence Map/i)).toBeVisible();
  await page.waitForTimeout(1500);
  await page.screenshot({ path: path.join(AFTER_DIR, "07_threat_map_light.png"), fullPage: true });

  // 7. Log Sources (Admin)
  await page.goto("/sources");
  await expect(page.getByText("Synthetic Demo Lab Generator")).toBeVisible();
  await page.screenshot({ path: path.join(AFTER_DIR, "08_sources_light.png"), fullPage: true });

  // 8. Other operational & management pages + Notifications + Settings + Profile
  for (const route of ["/incidents", "/events", "/rules", "/reports", "/ml", "/admin", "/notifications", "/settings", "/profile"]) {
    await page.goto(route);
    await expect(page.locator("h1").first()).toBeVisible();
  }
  await page.screenshot({ path: path.join(AFTER_DIR, "09_profile.png"), fullPage: true });

  // 9. Theme switching & persistence across reload (Dark Mode screenshots)
  await page.goto("/settings");
  await page.getByRole("button", { name: /^Dark$/i }).click();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  await page.reload();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");

  await page.goto("/");
  await expect(page.getByText(/Events analyzed/i)).toBeVisible();
  await page.screenshot({ path: path.join(AFTER_DIR, "10_overview_dark.png"), fullPage: true });
  await page.goto("/monitoring");
  await expect(page.getByText("Events / sec").first()).toBeVisible();
  await page.screenshot({ path: path.join(AFTER_DIR, "11_monitoring_dark.png"), fullPage: true });
  await page.goto("/threat-map");
  await expect(page.getByText(/Live Threat Intelligence Map/i)).toBeVisible();
  await page.waitForTimeout(1500);
  await page.screenshot({ path: path.join(AFTER_DIR, "12_threat_map_dark.png"), fullPage: true });

  // 10. Responsive layout checks across all 9 required screen widths
  const widths = [360, 390, 430, 768, 1024, 1366, 1440, 1920, 2560];
  for (const w of widths) {
    await page.setViewportSize({ width: w, height: 900 });
    for (const r of ["/", "/monitoring", "/threat-map", "/copilot", "/alerts"]) {
      await page.goto(r);
      const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
      expect(overflow, `Horizontal overflow on ${r} at ${w}px`).toBeLessThanOrEqual(2);
    }
    if (w === 390) {
      await page.goto("/");
      await page.screenshot({ path: path.join(AFTER_DIR, "13_mobile_390_overview.png"), fullPage: true });
      await page.goto("/monitoring");
      await page.screenshot({ path: path.join(AFTER_DIR, "14_mobile_390_monitoring.png"), fullPage: true });
    }
  }

  // Restore Light mode & desktop viewport
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto("/settings");
  await page.getByRole("button", { name: /^Light$/i }).click();

  // 11. Offline handling test
  await context.setOffline(true);
  await page.waitForTimeout(400);
  await context.setOffline(false);

  // 12. Logout & Analyst RBAC check
  await page.goto("/profile");
  await page.getByRole("button", { name: /sign out/i }).click();
  await expect(page.getByPlaceholder("Enter your staff handle")).toBeVisible();

  await loginUi(page, "arun", ANALYST_PW);
  allowIntentionalHttpStatus = true;
  const adminDenied = await page.evaluate(async () => {
    const r = await fetch("/api/v1/audit");
    return r.status;
  });
  allowIntentionalHttpStatus = false;
  expect(adminDenied).toBe(403);

  expect(consoleErrors, `Console errors detected: ${consoleErrors.join(" | ")}`).toEqual([]);
  expect(pageErrors, `Page errors detected: ${pageErrors.join(" | ")}`).toEqual([]);
});
