import path from "node:path";
import { expect, test } from "@playwright/test";
import {
  ADMIN_HANDLE,
  ADMIN_PW,
  ANALYST_HANDLE,
  ANALYST_PW,
  FIXTURE_DEMO_CSV,
  SCREENSHOT_DIR,
  assertCreds,
  attachErrorTrackers,
  loginUi,
} from "./helpers";

test("Phase 3.6 Investigation walkthrough, Hinglish/Beginner toggles, Benchmarks, System Health, and Monitoring offline state", async ({
  page,
  context,
}) => {
  assertCreds();
  const tracker = attachErrorTrackers(page);

  await loginUi(page, ADMIN_HANDLE, ADMIN_PW);

  // Ensure demo.csv fixture is imported so the 85-pt alert is available
  await page.goto("/alerts");
  const alertRows = await page.locator("tbody tr").count();
  if (alertRows < 4) {
    await page.goto("/imports");
    await page.getByRole("button", { name: /upload batch/i }).click();
    await page.locator('input[type="file"]').setInputFiles(FIXTURE_DEMO_CSV);
    await expect(page.getByText("Complete").first()).toBeVisible({ timeout: 25_000 });
  }

  // 1. Investigation (/investigation): defaults to 85-pt alert, dot timeline, Hinglish/Beginner, live Copilot query
  await page.goto("/investigation");
  await expect(page.getByRole("heading", { name: "Investigation" })).toBeVisible();
  await expect(page.getByText("Risk / 100")).toBeVisible();
  await page.getByRole("button", { name: "Why 85?" }).click();
  await expect(page.getByText("75 + 10 = 85").first()).toBeVisible();
  await expect(page.getByText(/Rules explanation/i).first()).toBeVisible();

  // Click a dot in the sign-in sequence timeline
  await page.getByRole("button", { name: /Inspect event 1/i }).click();
  await expect(page.getByText(/UTC/).first()).toBeVisible();

  // Capture desktop screenshot (English, Analyst, 85-pt default)
  await page.screenshot({ path: path.join(SCREENSHOT_DIR, "p36_investigation_desktop_en.png"), fullPage: true });

  // Switch to Hinglish & Beginner mode
  await page.getByRole("button", { name: "Hinglish", exact: true }).click();
  await expect(page.getByRole("button", { name: "Kya hua?" })).toBeVisible();
  await expect(page.getByRole("button", { name: /Score 85 kyun/i })).toBeVisible();
  await page.getByRole("button", { name: /Score 85 kyun/i }).click();
  await expect(page.getByText(/R1 dobara add nahi hota/i)).toBeVisible();
  await expect(page.getByText("Kya confirm nahi hai")).toBeVisible();
  await page.getByRole("button", { name: "Beginner", exact: true }).click();
  await page.screenshot({ path: path.join(SCREENSHOT_DIR, "p36_investigation_hinglish.png"), fullPage: true });

  // Query backend Copilot button — must remain honestly labeled as Rules explanation
  await page.getByRole("button", { name: /Explain locally|Query backend Copilot/i }).click();
  await expect(page.getByText(/Rules explanation/i).first()).toBeVisible({ timeout: 15_000 });
  await expect(page.getByText(/Ollama ·/i)).toHaveCount(0);

  // Switch back to English and open full AlertDrawer from /investigation
  await page.getByRole("button", { name: "English", exact: true }).click();
  await page.getByRole("button", { name: "Open alert" }).click();
  await expect(page.getByRole("dialog", { name: /Alert ·/ })).toBeVisible();
  await page.getByRole("button", { name: "Close panel" }).last().click();

  // 2. Benchmarks (/benchmarks) dated report & 2,180 reconciliation note
  await page.goto("/benchmarks");
  await expect(page.getByRole("heading", { name: "Benchmarks" })).toBeVisible();
  await expect(page.getByText(/Historical dated report/i)).toBeVisible();
  await expect(page.getByText(/2,180 warmup events/i)).toBeVisible();
  await page.screenshot({ path: path.join(SCREENSHOT_DIR, "p36_benchmarks_desktop.png"), fullPage: true });

  // 3. System Health modal: admin sees Copilot Provider, Local GeoIP MMDB, and API Instance
  await page.getByRole("button", { name: "System Health" }).click();
  await expect(page.getByText("Copilot Provider")).toBeVisible();
  await expect(page.getByText("Local GeoIP MMDB")).toBeVisible();
  await expect(page.getByText("API Instance")).toBeVisible();
  await page.screenshot({ path: path.join(SCREENSHOT_DIR, "p36_system_health_admin.png"), fullPage: true });
  await page.keyboard.press("Escape");

  // 4. Monitoring (/monitoring) pause/resume & offline indicator
  await page.goto("/monitoring");
  await expect(page.getByText("Events / sec").first()).toBeVisible();
  await page.getByRole("button", { name: /pause display|pause/i }).first().click();
  await expect(page.getByRole("status")).toContainText(/Paused/i);
  await page.getByRole("button", { name: /resume display|resume/i }).first().click();
  await context.setOffline(true);
  await expect(page.getByRole("status")).toContainText(/Offline/i, { timeout: 5_000 });
  await context.setOffline(false);

  // 5. Mobile 390px overflow + screenshots for /investigation & /benchmarks
  await page.setViewportSize({ width: 390, height: 844 });
  for (const route of ["/investigation", "/benchmarks", "/copilot"]) {
    await page.goto(route);
    await expect(page.locator("main")).toBeVisible();
    const overflow = await page.evaluate(
      () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
    );
    expect(overflow, `Mobile 390px horizontal overflow on ${route}`).toBeLessThanOrEqual(2);
  }
  await page.goto("/investigation");
  await expect(page.getByText("Risk / 100")).toBeVisible();
  await page.screenshot({ path: path.join(SCREENSHOT_DIR, "p36_investigation_mobile_390.png"), fullPage: true });
  await page.goto("/benchmarks");
  await expect(page.getByRole("heading", { name: "Benchmarks" })).toBeVisible();
  await page.screenshot({ path: path.join(SCREENSHOT_DIR, "p36_benchmarks_mobile_390.png"), fullPage: true });

  // 6. Verify Analyst role does NOT see admin-only API Instance field in System Health modal
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto("/profile");
  await page.getByRole("button", { name: /sign out/i }).click();
  await loginUi(page, ANALYST_HANDLE, ANALYST_PW);
  await page.getByRole("button", { name: "System Health" }).click();
  await expect(page.getByText("Copilot Provider")).toBeVisible();
  await expect(page.getByText("API Instance")).toHaveCount(0);
  await page.keyboard.press("Escape");

  tracker.assertClean();
});
