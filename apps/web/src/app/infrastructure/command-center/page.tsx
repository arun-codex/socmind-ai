"use client";

import React, { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import {
  Activity,
  Box,
  GitBranch,
  Globe2,
  Laptop,
  Radio,
  RefreshCw,
  Server,
  ShieldAlert,
  Wifi,
} from "lucide-react";
import { api } from "@/lib/api";
import type { InfraOverview } from "@/lib/types";
import { useSocStore } from "@/store/use-soc-store";
import { useInfraStream } from "@/components/infra/use-infra-stream";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";

interface TimelineItem {
  id: string;
  kind: string;
  severity: string;
  title: string;
  summary: string;
  asset_name: string;
  asset_type: string;
  status: string;
  timestamp: string;
}

export default function CommandCenterPage() {
  const { dataMode } = useSocStore();
  const [overview, setOverview] = useState<InfraOverview | null>(null);
  const [timeline, setTimeline] = useState<TimelineItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [resolvingId, setResolvingId] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [ov, tl] = await Promise.all([
        api.getInfraOverview(dataMode),
        api.getInfraTimeline(dataMode, 30),
      ]);
      setOverview(ov);
      setTimeline(tl.items);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load command center.");
    } finally {
      setLoading(false);
    }
  }, [dataMode]);

  useEffect(() => {
    void load();
  }, [load]);

  const stream = useInfraStream(() => {
    void load();
  });

  const handleResolve = async (timelineId: string) => {
    const incidentId = timelineId.startsWith("inc-") ? timelineId.slice(4) : timelineId;
    setResolvingId(timelineId);
    setError(null);
    try {
      await api.resolveInfraIncident(incidentId);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to resolve incident.");
    } finally {
      setResolvingId(null);
    }
  };

  const statTiles = [
    { label: "Total Assets", value: overview?.total_assets ?? 0, href: "/infrastructure/integrations", icon: Activity },
    { label: "Online", value: overview?.by_status?.online ?? 0, href: "/infrastructure/servers", icon: Server },
    { label: "Degraded / Offline", value: (overview?.by_status?.degraded ?? 0) + (overview?.by_status?.offline ?? 0), href: "/infrastructure/websites", icon: ShieldAlert },
    { label: "Healthy Collectors", value: `${overview?.collectors_healthy ?? 0} / ${overview?.collectors_total ?? 0}`, href: "/infrastructure/integrations", icon: Radio },
    { label: "Open Infra Incidents", value: overview?.open_incidents ?? 0, href: "/infrastructure/servers", icon: ShieldAlert },
  ];

  const domainLinks = [
    { label: "Websites", count: overview?.by_type?.website ?? 0, href: "/infrastructure/websites", icon: Globe2 },
    { label: "Cloud Servers", count: overview?.by_type?.vm ?? 0, href: "/infrastructure/servers", icon: Server },
    { label: "Docker Hosts", count: overview?.by_type?.docker_host ?? 0, href: "/infrastructure/docker", icon: Box },
    { label: "Wi-Fi & Networks", count: overview?.by_type?.router ?? 0, href: "/infrastructure/networks", icon: Wifi },
    { label: "Endpoints", count: overview?.by_type?.endpoint ?? 0, href: "/infrastructure/endpoints", icon: Laptop },
    { label: "GitHub Repos", count: overview?.by_type?.github_repo ?? 0, href: "/infrastructure/github", icon: GitBranch },
  ];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold tracking-tight">Unified Command Center</h1>
          <p className="text-sm text-muted">
            Real operational telemetry overview ({dataMode} mode) · Live stream:{" "}
            <strong className={stream.status === "connected" ? "text-emerald-500" : "text-amber-500"}>
              {stream.status}
            </strong>
            {overview?.updated_at && ` · Updated ${new Date(overview.updated_at).toLocaleTimeString()}`}
            {" · Gemini external telemetry: blocked"}
          </p>
        </div>
        <Button variant="default" onClick={() => void load()} disabled={loading}>
          <RefreshCw className={`h-4 w-4 mr-1.5 ${loading ? "animate-spin" : ""}`} /> Refresh
        </Button>
      </div>

      {error && (
        <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-4 py-3 text-sm text-rose-500">
          {error}
        </div>
      )}

      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
        {statTiles.map((t) => {
          const Icon = t.icon;
          return (
            <Link key={t.label} href={t.href}>
              <Card className="p-4 hover:border-primary/50 transition-colors">
                <div className="flex items-center justify-between text-xs text-muted">
                  <span>{t.label}</span>
                  <Icon className="h-4 w-4" />
                </div>
                <div className="text-2xl font-bold tabular-nums mt-1">{t.value}</div>
              </Card>
            </Link>
          );
        })}
      </div>

      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
        {domainLinks.map((d) => {
          const Icon = d.icon;
          return (
            <Link key={d.label} href={d.href}>
              <Card className="p-4 flex items-center justify-between hover:border-primary/50 transition-colors">
                <div className="flex items-center gap-3">
                  <Icon className="h-5 w-5 text-primary" />
                  <div>
                    <div className="font-semibold text-sm">{d.label}</div>
                    <div className="text-xs text-muted">{d.count} registered</div>
                  </div>
                </div>
                <span className="text-xs text-primary font-medium">Open →</span>
              </Card>
            </Link>
          );
        })}
      </div>

      <Card className="p-4 space-y-3">
        <div className="flex items-center justify-between">
          <h2 className="font-semibold text-sm">Unified Live Timeline</h2>
          <span className="text-xs text-muted">{timeline.length} event(s)</span>
        </div>
        {timeline.length === 0 ? (
          <p className="text-sm text-muted py-4 text-center">
            No live infrastructure events recorded yet. Connect a collector or run a website check via Live → Search → Integrations.
          </p>
        ) : (
          <div className="divide-y divide-border/60">
            {timeline.map((ev) => (
              <div key={ev.id} className="py-2.5 flex flex-wrap items-center justify-between gap-2 text-sm">
                <div>
                  <span className="font-medium">{ev.title}</span>
                  <span className="text-xs text-muted ml-2">({ev.asset_name})</span>
                  <div className="text-xs text-muted">{ev.summary}</div>
                </div>
                <div className="flex items-center gap-3">
                  {ev.kind === "incident" && ev.status === "open" && (
                    <Button
                      variant="default"
                      size="sm"
                      disabled={resolvingId === ev.id}
                      onClick={() => void handleResolve(ev.id)}
                    >
                      {resolvingId === ev.id ? "Resolving…" : "Resolve"}
                    </Button>
                  )}
                  <div className="text-right text-xs text-muted tabular-nums">
                    <div className="uppercase font-semibold">{ev.severity}</div>
                    <div>{new Date(ev.timestamp).toLocaleString()}</div>
                  </div>
                </div>
              </div>
            ))}
          </div>
        )}
      </Card>
    </div>
  );
}
