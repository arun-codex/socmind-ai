import type { api } from "./api";
import type { DataMode, LiveEventItem, UserRole } from "./types";

type Timeline = Awaited<ReturnType<typeof api.getInfraTimeline>>;
type Observation = Timeline["items"][number];

const pages = [
  ["command-center", "Command Center", "health status timeline incidents"],
  ["websites", "Websites", "site uptime latency tls http"],
  ["servers", "Cloud Servers", "azure vm linux cpu ram disk"],
  ["networks", "Wi-Fi & Networks", "wifi router devices"],
  ["endpoints", "Endpoints", "windows linux ssh logons"],
  ["docker", "Docker Containers", "containers images"],
  ["github", "GitHub Repositories", "repo commits workflow"],
  ["integrations", "Integrations", "collectors tokens setup"],
] as const;

export function canReadLiveInfra(role?: UserRole) {
  return role === "admin" || role === "analyst";
}

// Keep the original quick actions intact until someone searches.
export function findInfraPages(query: string, mode: DataMode, role?: UserRole) {
  const q = query.trim().toLowerCase();
  if (!q || !canReadLiveInfra(role)) return [];
  return pages
    .filter(([slug, label, tags]) =>
      (slug !== "integrations" || mode === "live") &&
      [label.toLowerCase(), "infrastructure", slug, tags].some(value => value.includes(q))
    )
    .map(([slug, label]) => ({ label: "Go to " + label, href: "/infrastructure/" + slug }));
}

const details: Record<string, string> = {
  website: "websites", vm: "servers", docker_host: "docker",
  router: "networks", endpoint: "endpoints", github_repo: "github",
};

export function observationRow(item: Observation) {
  const page = item.kind === "endpoint_event" ? "endpoints"
    : item.kind === "incident" ? "command-center" : details[item.asset_type] || "command-center";
  return {
    id: "infra:" + item.id, event_ref: item.id, occurred_at: item.timestamp,
    category: item.kind, severity: item.severity, source_name: item.asset_type,
    source_ip: "", user_ref: "", asset_ref: item.asset_name, action: item.title,
    outcome: item.status, country_code: null, data_mode: "live" as const,
    detailUrl: "/infrastructure/" + page, observation: item,
  };
}

export type MonitorRow = LiveEventItem | ReturnType<typeof observationRow>;

export function matchesOutcome(row: MonitorRow, filter: string) {
  if (!filter) return true;
  if ("observation" in row) {
    // Open, resolved and recorded are states, never sign-in results.
    return row.category === "website_check" &&
      ((row.outcome === "ok" && filter === "success") ||
       (row.outcome === "down" && filter === "failure"));
  }
  return row.outcome === filter;
}

export function monitorCsv(rows: MonitorRow[]) {
  const cell = (value: string) => {
    const safe = /^\s*[=+@-]/.test(value) ? "'" + value : value;
    return /[",\n\r]/.test(safe) ? '"' + safe.replace(/"/g, '""') + '"' : safe;
  };
  return ["event_ref,occurred_at,category,source,source_ip,asset,user,action,outcome,country",
    ...rows.map(e => [e.event_ref, e.occurred_at, e.category, e.source_name || "", e.source_ip,
      e.asset_ref, e.user_ref, e.action, e.outcome, e.country_code || ""].map(cell).join(",")),
  ].join("\r\n");
}
