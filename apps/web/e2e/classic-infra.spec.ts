import { expect, test } from "@playwright/test";
import { findInfraPages, matchesOutcome, monitorCsv, observationRow } from "../src/lib/classic-infra";

test("empty search keeps the classic commands and search finds infrastructure", () => {
  expect(findInfraPages(" ", "live", "admin")).toEqual([]);
  expect(findInfraPages("infra", "live", "admin")).toHaveLength(8);
  expect(findInfraPages("Azure", "live", "analyst")[0].href).toBe("/infrastructure/servers");
  expect(findInfraPages("wifi", "live", "admin")[0].href).toBe("/infrastructure/networks");
  expect(findInfraPages("collectors", "demo", "admin")).toEqual([]);
  expect(findInfraPages("infra", "live", "viewer")).toEqual([]);
  expect(findInfraPages("infra", "live", undefined)).toEqual([]);
});

const sample = {
  id: "web-id", kind: "website_check", severity: "high", title: "DOWN: Test site",
  summary: "HTTP 503", asset_name: "Test site", asset_type: "website",
  timestamp: "2026-01-01T00:00:00Z", status: "down",
};

test("infra preserves source, status, time and detail links", () => {
  const check = observationRow(sample);
  expect(check.detailUrl).toBe("/infrastructure/websites");
  expect(check.occurred_at).toBe(sample.timestamp);
  expect(check.outcome).toBe("down");
  expect(matchesOutcome(check, "failure")).toBe(true);
  expect(matchesOutcome(check, "success")).toBe(false);
  expect(matchesOutcome(observationRow({ ...sample, status: "ok" }), "success")).toBe(true);
  const incident = observationRow({ ...sample, kind: "incident", status: "open" });
  expect(incident.detailUrl).toBe("/infrastructure/command-center");
  expect(matchesOutcome(incident, "")).toBe(true);
  expect(matchesOutcome(incident, "success")).toBe(false);
  expect(matchesOutcome(incident, "failure")).toBe(false);
  const endpoint = observationRow({ ...sample, kind: "endpoint_event", status: "recorded" });
  expect(endpoint.detailUrl).toBe("/infrastructure/endpoints");
  expect(matchesOutcome(endpoint, "success")).toBe(false);
});

test("export preserves quoted names and escapes spreadsheet formulas", () => {
  const csv = monitorCsv([observationRow({ ...sample, asset_name: 'North, "A"', title: "=1+1" })]);
  expect(csv).toContain('"North, ""A"""');
  expect(csv).toContain(",'=1+1,down,");
});
