import { chromium } from 'playwright';
import fs from 'node:fs';
import path from 'node:path';

const OUT = 'C:/Users/dutch/.gemini/antigravity/brain/cbbe663a-98af-4b7a-9979-0d68f3a7dde9/scratch/before';
fs.mkdirSync(OUT, { recursive: true });

const browser = await chromium.launch();
const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
const page = await context.newPage();

const errors = [];
page.on('console', msg => { if (msg.type() === 'error') errors.push(msg.text()); });
page.on('pageerror', err => errors.push(err.message));

await page.goto('http://localhost:3000', { waitUntil: 'networkidle' });
await page.screenshot({ path: path.join(OUT, '01_login.png'), fullPage: true });

// Sign in
await page.fill('input[placeholder="arun or admin"]', 'admin');
await page.fill('input[placeholder="Enter password"]', 'AdminLab!2026');
await page.click('button[type="submit"]');
await page.waitForSelector('text=Security overview', { timeout: 15000 });
await page.waitForTimeout(600);

// Import demo.csv if no imports exist yet
const hasEmpty = await page.locator('text=No authentication batches imported yet').isVisible().catch(() => false);
if (hasEmpty) {
  await page.click('button:has-text("Import demo.csv")');
  await page.waitForSelector('button:has-text("Import demo.csv (43 events)")');
  await page.click('button:has-text("Import demo.csv (43 events)")');
  await page.waitForSelector('text=Priority queue', { timeout: 25000 });
  await page.waitForTimeout(800);
}

const routes = [
  ['02_overview.png', '/'],
  ['03_alerts.png', '/alerts'],
  ['04_incidents.png', '/incidents'],
  ['05_imports.png', '/imports'],
  ['06_events.png', '/events'],
  ['07_rules.png', '/rules'],
  ['08_reports.png', '/reports'],
  ['09_ml.png', '/ml'],
  ['10_admin.png', '/admin'],
];

for (const [fname, route] of routes) {
  await page.goto(`http://localhost:3000${route}`, { waitUntil: 'networkidle' });
  await page.waitForTimeout(700);
  await page.screenshot({ path: path.join(OUT, fname), fullPage: true });
}

// Capture mobile 390px overview too
await page.setViewportSize({ width: 390, height: 844 });
await page.goto('http://localhost:3000/', { waitUntil: 'networkidle' });
await page.waitForTimeout(600);
await page.screenshot({ path: path.join(OUT, '11_mobile_overview.png'), fullPage: true });

await browser.close();
console.log('Captured before screenshots. Console errors:', JSON.stringify(errors));
