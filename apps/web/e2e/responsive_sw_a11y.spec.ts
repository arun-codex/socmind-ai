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

test("Theme persistence, 9 responsive widths, Service Worker cache isolation, offline guard, and accessibility checks", async ({
  page,
  context,
}) => {
  assertCreds();
  const tracker = attachErrorTrackers(page);

  await loginUi(page, ADMIN_HANDLE, ADMIN_PW);

  // 1. Dark theme toggle & persistence across reload + dark screenshots
  await page.goto("/settings");
  await page.getByRole("button", { name: /^Dark$/i }).click();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  await page.reload();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");

  await page.goto("/");
  await expect(page.getByText(/Events analyzed/i)).toBeVisible();
  await page.screenshot({ path: path.join(SCREENSHOT_DIR, "10_overview_dark.png"), fullPage: true });

  await page.goto("/monitoring");
  await expect(page.getByText("Events / sec").first()).toBeVisible();
  await page.screenshot({ path: path.join(SCREENSHOT_DIR, "11_monitoring_dark.png"), fullPage: true });

  await page.goto("/threat-map");
  await expect(page.getByText(/Live Threat Intelligence Map/i)).toBeVisible();
  await page.waitForTimeout(1500);
  await page.screenshot({ path: path.join(SCREENSHOT_DIR, "12_threat_map_dark.png"), fullPage: true });

  // 2. Responsive checks across all 9 required viewport widths
  const widths = [360, 390, 430, 768, 1024, 1366, 1440, 1920, 2560];
  for (const w of widths) {
    await page.setViewportSize({ width: w, height: 900 });
    for (const r of ["/", "/monitoring", "/threat-map", "/copilot", "/alerts"]) {
      await page.goto(r);
      await expect(page.locator("main")).toBeVisible();
      const overflow = await page.evaluate(
        () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
      );
      expect(overflow, `Horizontal overflow on ${r} at ${w}px`).toBeLessThanOrEqual(2);
    }
    if (w === 390) {
      await page.goto("/");
      await expect(page.getByText(/Events analyzed/i)).toBeVisible();
      await page.screenshot({ path: path.join(SCREENSHOT_DIR, "13_mobile_390_overview.png"), fullPage: true });
      await page.goto("/monitoring");
      await expect(page.getByText("Events / sec").first()).toBeVisible();
      await page.screenshot({ path: path.join(SCREENSHOT_DIR, "14_mobile_390_monitoring.png"), fullPage: true });
    }
  }

  // Restore Light mode & desktop viewport
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto("/settings");
  await page.getByRole("button", { name: /^Light$/i }).click();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "light");

  // 3. Accessibility checks: landmark presence, keyboard Tab focus, accessible button names, reduced motion
  await page.emulateMedia({ reducedMotion: "reduce" });
  await page.goto("/alerts");
  await expect(page.locator("main")).toBeVisible();
  const a11yReport = await page.evaluate(() => {
    const mainEl = document.querySelector("main");
    const navEl = document.querySelector("nav");
    const unnamedButtons: string[] = [];
    for (const btn of Array.from(document.querySelectorAll("button"))) {
      const label = (btn.getAttribute("aria-label") || btn.getAttribute("title") || btn.textContent || "").trim();
      if (!label) unnamedButtons.push(btn.outerHTML.slice(0, 80));
    }
    return {
      hasMain: Boolean(mainEl),
      hasNav: Boolean(navEl),
      unnamedButtons,
    };
  });
  expect(a11yReport.hasMain).toBe(true);
  expect(a11yReport.hasNav).toBe(true);
  expect(a11yReport.unnamedButtons, `Buttons missing accessible names: ${a11yReport.unnamedButtons.join(", ")}`).toEqual([]);

  await page.keyboard.press("Tab");
  const focusedTag = await page.evaluate(() => document.activeElement?.tagName || "");
  expect(focusedTag).not.toBe("");
  await page.emulateMedia({ reducedMotion: null });

  // 4. Service Worker cache isolation: only public shell cached, NEVER /api/v1/*
  const swCheck = await page.evaluate(async () => {
    if (!("caches" in window)) return { supported: false, cachedUrls: [] as string[] };
    const names = await caches.keys();
    const urls: string[] = [];
    for (const name of names) {
      const c = await caches.open(name);
      const reqs = await c.keys();
      for (const req of reqs) urls.push(new URL(req.url).pathname);
    }
    return { supported: true, cachedUrls: urls };
  });
  for (const cachedPath of swCheck.cachedUrls) {
    expect(cachedPath.startsWith("/api/"), `SW must never cache API path: ${cachedPath}`).toBe(false);
  }

  // 5. Offline write protection: opening an alert drawer offline disables mutating actions cleanly
  await page.goto("/alerts");
  const firstRow = page.locator("tbody tr").first();
  if ((await firstRow.count()) > 0) {
    await firstRow.click();
    await context.setOffline(true);
    await page.waitForTimeout(300);
    const claimBtn = page.getByRole("button", { name: /claim alert/i });
    const resolveBtn = page.getByRole("button", { name: /^Resolve$/i });
    if (await claimBtn.isVisible()) await expect(claimBtn).toBeDisabled();
    if (await resolveBtn.isVisible()) await expect(resolveBtn).toBeDisabled();
    await context.setOffline(false);
    await page.keyboard.press("Escape");
  }

  tracker.assertClean();
});
