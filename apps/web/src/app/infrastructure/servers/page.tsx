"use client";

import React, { useCallback, useEffect, useState } from "react";
import { RefreshCw, Server, ShieldAlert } from "lucide-react";
import { api } from "@/lib/api";
import type { InfraAsset, InfraMetricPoint } from "@/lib/types";
import { useSocStore } from "@/store/use-soc-store";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { EmptyState } from "@/components/ui/empty-state";

function latestValue(metrics: InfraMetricPoint[], name: string): string {
  const matches = metrics.filter((m) => m.metric_name === name);
  if (!matches.length) return "No data";
  const last = matches[matches.length - 1];
  return `${last.metric_value.toFixed(1)}${last.unit}`;
}

export default function CloudServersPage() {
  const { dataMode } = useSocStore();
  const [servers, setServers] = useState<InfraAsset[]>([]);
  const [metricsByAsset, setMetricsByAsset] = useState<Record<string, InfraMetricPoint[]>>({});
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [assetsRes, metricsRes] = await Promise.all([
        api.listInfraAssets({ asset_type: "vm", data_mode: dataMode }),
        api.queryInfraMetrics({ hours: 24, data_mode: dataMode }),
      ]);
      setServers(assetsRes.items);
      const grouped: Record<string, InfraMetricPoint[]> = {};
      for (const m of metricsRes.items) {
        (grouped[m.asset_id] ||= []).push(m);
      }
      setMetricsByAsset(grouped);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load cloud servers.");
    } finally {
      setLoading(false);
    }
  }, [dataMode]);

  useEffect(() => {
    void load();
  }, [load]);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold tracking-tight flex items-center gap-2">
            <Server className="h-5 w-5 text-primary" /> Cloud Servers
          </h1>
          <p className="text-sm text-muted">
            Live CPU, RAM, disk, load, and network metrics reported by the SOCMind Collector ({dataMode} mode).
            Real infrastructure telemetry is never sent to Gemini.
          </p>
        </div>
        <Button variant="default" onClick={() => void load()} disabled={loading}>
          <RefreshCw className={`h-4 w-4 mr-1.5 ${loading ? "animate-spin" : ""}`} /> Refresh
        </Button>
      </div>

      {error && (
        <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-4 py-3 text-sm text-rose-500 flex items-center gap-2">
          <ShieldAlert className="h-4 w-4 shrink-0" /> {error}
        </div>
      )}

      {!loading && servers.length === 0 ? (
        <EmptyState
          icon={<Server className="h-6 w-6" />}
          title="No cloud servers registered"
          description="Register your Azure VM under System → Integrations and start collector/socmind_collector.py with a per-collector token to stream real telemetry."
        />
      ) : (
        <div className="grid gap-4 md:grid-cols-2">
          {servers.map((vm) => {
            const ms = metricsByAsset[vm.id] || [];
            return (
              <Card key={vm.id} className="p-5 space-y-3">
                <div className="flex items-start justify-between gap-3">
                  <div>
                    <h2 className="font-semibold text-base">{vm.name}</h2>
                    <p className="text-xs text-muted">{vm.target} · {vm.environment}</p>
                  </div>
                  <span className="text-xs font-semibold uppercase px-2.5 py-1 rounded-full border border-border">
                    {vm.status}
                  </span>
                </div>
                <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-sm">
                  <div className="rounded-lg border border-border bg-bg/60 p-2.5">
                    <div className="text-[11px] text-muted">CPU</div>
                    <div className="font-semibold tabular-nums">{latestValue(ms, "cpu_percent")}</div>
                  </div>
                  <div className="rounded-lg border border-border bg-bg/60 p-2.5">
                    <div className="text-[11px] text-muted">RAM</div>
                    <div className="font-semibold tabular-nums">{latestValue(ms, "memory_percent")}</div>
                  </div>
                  <div className="rounded-lg border border-border bg-bg/60 p-2.5">
                    <div className="text-[11px] text-muted">Disk</div>
                    <div className="font-semibold tabular-nums">{latestValue(ms, "disk_percent")}</div>
                  </div>
                  <div className="rounded-lg border border-border bg-bg/60 p-2.5">
                    <div className="text-[11px] text-muted">Load 1m</div>
                    <div className="font-semibold tabular-nums">{latestValue(ms, "load_1m")}</div>
                  </div>
                </div>
                <div className="text-xs text-muted">
                  Last seen: {vm.last_seen_at ? new Date(vm.last_seen_at).toLocaleString() : "Waiting for collector heartbeat"}
                </div>
              </Card>
            );
          })}
        </div>
      )}
    </div>
  );
}
