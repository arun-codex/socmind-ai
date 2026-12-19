import path from "node:path";
import { expect, test } from "@playwright/test";
import {
  ADMIN_HANDLE,
  ADMIN_PW,
  FIXTURE_DEMO_CSV,
  SCREENSHOT_DIR,
  assertCreds,
  attachErrorTrackers,
  loginUi,
} from "./helpers";

test("Full triage workflow: demo.csv -> claim -> note -> multi-alert incident -> 409 guard -> resolve -> close -> redacted report", async ({
  page,
}) => {
  assertCreds();
  const tracker = attachErrorTrackers(page);

  await loginUi(page, ADMIN_HANDLE, ADMIN_PW);

  // 1. Overview charts & KPIs
  await page.goto("/");
  await expect(page.getByText(/Events analyzed/i)).toBeVisible();
  await expect(page.locator("svg.recharts-surface").first()).toBeVisible();
  await page.screenshot({ path: path.join(SCREENSHOT_DIR, "02_overview_light.png"), fullPage: true });

  // 2. Ensure demo.csv fixture is imported & check exact [100, 85, 55, 45] scores
  await page.goto("/alerts");
  const hasAlerts = await page.locator("tbody tr").count();
  if (hasAlerts < 4) {
    await page.goto("/imports");
    await page.getByRole("button", { name: /upload batch/i }).click();
    await page.locator('input[type="file"]').setInputFiles(FIXTURE_DEMO_CSV);
    await expect(page.getByText("Complete").first()).toBeVisible({ timeout: 25_000 });
    await page.goto("/alerts");
  }
  for (const score of ["100", "85", "55", "45"]) {
    await expect(page.getByText(score, { exact: true }).first()).toBeVisible();
  }
  await page.screenshot({ path: path.join(SCREENSHOT_DIR, "03_alerts_light.png"), fullPage: true });

  // 3. Pick a New 85-pt alert (or any New alert if 85s were already triaged)
  let row1 = page.locator("tbody tr", { hasText: "85" }).filter({ hasText: "New" }).first();
  if ((await row1.count()) === 0) {
    row1 = page.locator("tbody tr", { hasText: "New" }).first();
  }
  await expect(row1).toBeVisible();
  await row1.click();

  await page.getByRole("button", { name: /claim alert/i }).click();
  await expect(page.getByRole("button", { name: /escalate to incident/i })).toBeVisible({ timeout: 10_000 });

  // Append permanent note
  const noteText = `E2E triage evidence check ${Date.now()}`;
  await page.getByRole("tab", { name: /notes/i }).click();
  await page.getByPlaceholder(/Document evidence/i).fill(noteText);
  await page.getByRole("button", { name: /save permanent note/i }).click();
  await expect(page.getByText(noteText)).toBeVisible({ timeout: 10_000 });

  // Escalate alert 1 into a new incident
  const caseTitle = `E2E Triage Case ${Date.now()}`;
  await page.getByRole("button", { name: /escalate to incident/i }).click();
  await page.getByLabel(/Incident title/i).fill(caseTitle);
  await page.getByRole("button", { name: /create & escalate/i }).click();
  await expect(page.getByText(/Escalated to incident/i).first()).toBeVisible({ timeout: 10_000 });
  await page.getByRole("button", { name: "Close panel" }).last().click();

  // 4. Pick a 2nd New alert and attach it to the open case
  let row2 = page.locator("tbody tr", { hasText: "55" }).filter({ hasText: "New" }).first();
  if ((await row2.count()) === 0) {
    row2 = page.locator("tbody tr", { hasText: "New" }).first();
  }
  if ((await row2.count()) > 0) {
    await row2.click();
    await page.getByRole("button", { name: /claim alert/i }).click();
    await expect(page.getByRole("button", { name: /escalate to incident/i })).toBeVisible({ timeout: 10_000 });
    await page.getByRole("button", { name: /escalate to incident/i }).click();
    await page.getByRole("button", { name: /attach to open case/i }).click();
    await page.getByLabel(/Select open or investigating case/i).selectOption({ label: `${caseTitle} (Open)` });
    await page.getByRole("button", { name: /link alert/i }).click();
    await expect(page.getByText(/Escalated to incident/i).first()).toBeVisible({ timeout: 10_000 });
    await page.getByRole("button", { name: "Close panel" }).last().click();
  }

  // 5. Open the incident & verify incomplete closure guard (both UI disabled + API 409)
  await page.goto("/incidents");
  const openCaseCard = () => page.getByRole("button", { name: new RegExp(caseTitle) }).first();
  await openCaseCard().click();
  await expect(page.getByText(/Closure checklist/i)).toBeVisible();

  await page.getByRole("button", { name: /close incident/i }).click();
  await expect(page.getByRole("button", { name: /confirm case closure/i })).toBeDisabled();
  await page.getByRole("button", { name: /^Cancel$/i }).click();

  tracker.setAllowIntentionalHttp(true);
  const prematureStatus = await page.evaluate(async (title) => {
    const me = await fetch("/api/v1/session").then((r) => r.json());
    const list = await fetch("/api/v1/incidents?data_mode=demo&limit=50").then((r) => r.json());
    const inc = list.items.find((i: { title: string }) => i.title === title);
    const res = await fetch(`/api/v1/incidents/${inc.id}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json", "X-CSRF-Token": me.csrf_token },
      body: JSON.stringify({ version: inc.version, state: "closed", resolution: "premature test" }),
    });
    return res.status;
  }, caseTitle);
  tracker.setAllowIntentionalHttp(false);
  expect(prematureStatus).toBe(409);

  // 6. Resolve every linked alert via UI, then close the incident
  for (let i = 0; i < 4; i++) {
    if (!(await page.getByText(/Closure checklist/i).isVisible())) {
      await openCaseCard().click();
      await expect(page.getByText(/Closure checklist/i)).toBeVisible();
    }
    const openLink = page
      .locator("button", { hasText: /192\.0\.2\./ })
      .filter({ hasNotText: /Resolved|False Positive/i })
      .first();
    if ((await openLink.count()) === 0) break;
    await openLink.click();
    await page.getByRole("button", { name: /^Resolve$/i }).click();
    await page.getByPlaceholder(/Explain the verified evidence/i).fill("Verified and contained during E2E triage.");
    await page.getByRole("button", { name: /confirm closure/i }).click();
    await expect(page.getByText(/Terminal record/i)).toBeVisible({ timeout: 10_000 });
    const alertDialog = page.getByRole("dialog", { name: /Alert ·/ });
    await alertDialog.getByRole("button", { name: "Close panel" }).click();
    await expect(alertDialog).toBeHidden();
  }

  if (!(await page.getByText(/Closure checklist/i).isVisible())) {
    await openCaseCard().click();
    await expect(page.getByText(/Closure checklist/i)).toBeVisible();
  }
  const refBtn = page.getByRole("button", { name: /^Refresh$/i });
  if (await refBtn.isVisible()) await refBtn.click();
  await expect(page.getByText(/All linked alerts are resolved/i)).toBeVisible({ timeout: 10_000 });

  await page.getByRole("button", { name: /close incident/i }).click();
  await page.getByRole("dialog", { name: /Close incident/i }).locator("textarea").fill("All linked brute-force alerts resolved and containment verified.");
  await page.getByRole("button", { name: /confirm case closure/i }).click();
  await expect(page.getByText(/Final resolution/i)).toBeVisible({ timeout: 10_000 });

  // 7. Verify Redacted Report omits IPs and analyst notes
  await page.getByRole("button", { name: /redacted report/i }).click();
  await expect(page.getByText(/Redaction policy enforced by server/i)).toBeVisible();
  const reportDialog = page.getByRole("dialog", { name: /Redacted incident report/i });
  const modalBody = await reportDialog.innerText();
  expect(modalBody).not.toContain("192.0.2.");
  expect(modalBody).not.toContain(noteText);
  await page.screenshot({ path: path.join(SCREENSHOT_DIR, "04_incident_report_light.png"), fullPage: true });
  await reportDialog.getByRole("button", { name: "Close dialog" }).click();

  // 8. Verify Audit trail on /admin
  await page.goto("/admin");
  await expect(page.getByText(/report\.exported|incident\.closed/i).first()).toBeVisible({ timeout: 10_000 });

  tracker.assertClean();
});
