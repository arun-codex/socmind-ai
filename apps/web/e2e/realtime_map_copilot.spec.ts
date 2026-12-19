import path from "node:path";
import { expect, test } from "@playwright/test";
import {
  ADMIN_HANDLE,
  ADMIN_PW,
  SCREENSHOT_DIR,
  assertCreds,
  attachErrorTrackers,
  loginUi,
} from "./helpers";

test("Real-time monitoring SSE, Demo simulator, Live Threat Map, Copilot XSS/grounding, and Notifications", async ({
  page,
}) => {
  assertCreds();
  const tracker = attachErrorTrackers(page);

  await loginUi(page, ADMIN_HANDLE, ADMIN_PW);

  // 1. Synthetic Demo Simulator -> generate live demo events & alerts
  await page.goto("/demo");
  await expect(page.getByRole("button", { name: "Start", exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Start", exact: true }).click();
  await page.waitForTimeout(2500);
  await page.screenshot({ path: path.join(SCREENSHOT_DIR, "05_demo_simulator.png"), fullPage: true });

  // 2. Real-time Monitoring (/monitoring) + SSE status + pause/resume
  await page.goto("/monitoring");
  await expect(page.getByText("Events / sec").first()).toBeVisible();
  await expect(page.getByText(/SSE: Live/i).or(page.getByText(/Connected sources/i)).first()).toBeVisible();
  await page.waitForTimeout(1500);
  await page.screenshot({ path: path.join(SCREENSHOT_DIR, "06_monitoring_light.png"), fullPage: true });
  await page.getByRole("button", { name: /pause display|pause/i }).first().click();
  await page.getByRole("button", { name: /resume display|resume/i }).first().click();

  // Stop simulation cleanly
  await page.goto("/demo");
  const stopBtn = page.getByRole("button", { name: /^stop$/i });
  if (await stopBtn.isVisible()) await stopBtn.click();

  // 3. Live Threat Map (/threat-map)
  await page.goto("/threat-map");
  await expect(page.getByText(/Live Threat Intelligence Map/i)).toBeVisible();
  await page.waitForTimeout(1500);
  await page.screenshot({ path: path.join(SCREENSHOT_DIR, "07_threat_map_light.png"), fullPage: true });

  // 4. Copilot (/copilot) grounded response + HTML/script sanitization
  await page.goto("/copilot");
  await page.getByPlaceholder(/Ask about alerts, rules, trends/i).fill("Explain why the 85 risk alert triggered in Demo Mode.");
  await page.getByTitle("Send question").click();
  await expect(page.getByText(/Executive summary/i).first()).toBeVisible({ timeout: 15_000 });
  await expect(page.getByText(/Rules explanation|Deterministic analysis/i).first()).toBeVisible();
  await page.screenshot({ path: path.join(SCREENSHOT_DIR, "08_copilot_light.png"), fullPage: true });

  // Verify Markdown XSS payload is sanitized cleanly (no alert dialog or script tag execution)
  let dialogTriggered = false;
  page.on("dialog", () => {
    dialogTriggered = true;
  });
  await page
    .getByPlaceholder(/Ask about alerts, rules, trends/i)
    .fill('Summarize <img src=x onerror="window.__xss=1"><script>alert(1)</script>');
  await page.getByTitle("Send question").click();
  await expect(page.getByText(/Observed facts|Executive summary/i).first()).toBeVisible({ timeout: 15_000 });
  const xssState = await page.evaluate(() => Boolean((window as unknown as { __xss?: number }).__xss));
  expect(xssState).toBe(false);
  expect(dialogTriggered).toBe(false);

  // 5. Log Sources & Notification Center & other core pages render cleanly
  await page.goto("/sources");
  await expect(page.getByText("Synthetic Demo Lab Generator")).toBeVisible();
  await page.screenshot({ path: path.join(SCREENSHOT_DIR, "09_sources_light.png"), fullPage: true });

  await page.goto("/notifications");
  await expect(page.locator("h1").first()).toBeVisible();

  for (const route of ["/events", "/rules", "/reports", "/ml", "/settings", "/profile"]) {
    await page.goto(route);
    await expect(page.locator("h1").first()).toBeVisible();
  }

  tracker.assertClean();
});
