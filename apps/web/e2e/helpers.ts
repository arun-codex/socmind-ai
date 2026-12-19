import fs from "node:fs";
import path from "node:path";
import { expect, type Page } from "@playwright/test";

export const ADMIN_PW = process.env.E2E_ADMIN_PASSWORD || "";
export const ANALYST_PW = process.env.E2E_ANALYST_PASSWORD || "";
export const ADMIN_HANDLE = process.env.E2E_ADMIN_HANDLE || "admin";
export const ANALYST_HANDLE = process.env.E2E_ANALYST_HANDLE || "arun";
export const FIXTURE_DEMO_CSV = path.resolve(__dirname, "../../../tests/fixtures/demo.csv");
export const SCREENSHOT_DIR =
  process.env.E2E_SCREENSHOT_DIR ||
  path.resolve(__dirname, "../../../artifacts/phase-3.5/run_20261218_210845/screenshots");

fs.mkdirSync(SCREENSHOT_DIR, { recursive: true });

export function assertCreds() {
  if (!ADMIN_PW || !ANALYST_PW) {
    throw new Error("E2E_ADMIN_PASSWORD and E2E_ANALYST_PASSWORD env vars must be set.");
  }
}

export async function loginUi(page: Page, handle: string, password: string) {
  await page.goto("/");
  await page.getByRole("textbox", { name: /Email or username/i }).fill(handle);
  await page.getByPlaceholder("Enter your password").fill(password);
  await page.getByRole("button", { name: /sign in/i }).click();
  await expect(page.getByText("Alerts overview").or(page.getByText("Total alerts")).first()).toBeVisible();
}

export function attachErrorTrackers(page: Page) {
  const consoleErrors: string[] = [];
  const pageErrors: string[] = [];
  const http5xx: string[] = [];
  let allowIntentionalHttp = false;

  page.on("console", (msg) => {
    if (msg.type() === "error") {
      const txt = msg.text();
      if (allowIntentionalHttp && (txt.includes("401") || txt.includes("403") || txt.includes("409"))) return;
      if (!txt.includes("ERR_FAILED") && !txt.includes("ERR_INTERNET_DISCONNECTED")) {
        consoleErrors.push(txt);
      }
    }
  });
  page.on("pageerror", (err) => pageErrors.push(err.message));
  page.on("response", (res) => {
    if (res.status() >= 500) {
      http5xx.push(`${res.status()} ${res.url()}`);
    }
  });

  return {
    setAllowIntentionalHttp: (v: boolean) => {
      allowIntentionalHttp = v;
    },
    assertClean: () => {
      expect(consoleErrors, `Console errors: ${consoleErrors.join(" | ")}`).toEqual([]);
      expect(pageErrors, `Page errors: ${pageErrors.join(" | ")}`).toEqual([]);
      expect(http5xx, `HTTP 5xx errors: ${http5xx.join(" | ")}`).toEqual([]);
    },
  };
}
