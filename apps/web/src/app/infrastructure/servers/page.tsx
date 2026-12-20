"use client";

import React, { useCallback, useEffect, useState } from "react";
import { RefreshCw, Server, ShieldAlert } from "lucide-react";
import { api } from "@/lib/api";
import type { InfraAsset } from "@/lib/types";
import { useSocStore } from "@/store/use-soc-store";
import { useInfraStream } from "@/components/infra/use-infra-stream";
import { MetricSeriesChart, type SeriesPoint } from "@/components/infra/metric-series-chart";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { EmptyState } from "@/components/ui/empty-state";

interface ServerCharts {
  cpu: SeriesPoint[];
  mem: SeriesPoint[];
  disk: SeriesPoint[];
}

export default function CloudServersPage() {
  const { dataMode } = useSocStore();
  const [hours, setHours] = useState(24);
  const [servers, setServers] = useState<InfraAsset[]>([]);
  const [charts, setCharts] = useState<Record<string, ServerCharts>>({});
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const assetsRes = await api.listInfraAssets({ asset_type: "vm", data_mode: dataMode });
      setServers(assetsRes.items);
      const bucket = hours <= 6 ? 1 : hours <= 24 ? 5 : 30;
      const entries = await Promise.all(
        assetsRes.items.map(async (vm) => {
          const [cpu, mem, disk] = await Promise.all([
            api.getMetricSeries({ asset_id: vm.id, metric_name: "cpu_percent", hours, bucket_minutes: bucket, data_mode: dataMode }),
            api.getMetricSeries({ asset_id: vm.id, metric_name: "memory_percent", hours, bucket_minutes: bucket, data_mode: dataMode }),
            api.getMetricSeries({ asset_id: vm.id, metric_name: "disk_percent", hours, bucket_minutes: bucket, data_mode: dataMode }),
          ]);
          return [vm.id, { cpu: cpu.points, mem: mem.points, disk: disk.points }] as const;
        })
      );
      setCharts(Object.fromEntries(entries));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load cloud servers.");
    } finally {
      setLoading(false);
    }
  }, [dataMode, hours]);

  useEffect(() => {
    void load();
  }, [load]);

  const stream = useInfraStream(event => {
    if (event.type === "metrics_ingested") void load();
  }, dataMode === "live");

  const isStale = (iso: string | null) => !iso || Date.now() - new Date(iso).getTime() > 5 * 60 * 1000;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold tracking-tight flex items-center gap-2">
            <Server className="h-5 w-5 text-primary" /> Servers & Workstations
          </h1>
          <p className="text-sm text-muted">
            Live CPU, RAM, and disk metrics ({dataMode} mode) · SSE:{" "}
            <strong className={stream.status === "connected" ? "text-emerald-500" : "text-amber-500"}>
              {stream.status}
            </strong>
            . Real infrastructure telemetry is never sent to Gemini.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <select
            value={hours}
            onChange={(e) => setHours(Number(e.target.value))}
            className="rounded-lg border border-border bg-bg px-2.5 py-1.5 text-sm"
            aria-label="Time range"
          >
            <option value={1}>Last 1h</option>
            <option value={6}>Last 6h</option>
            <option value={24}>Last 24h</option>
            <option value={168}>Last 7d</option>
          </select>
          <Button variant="default" onClick={() => void load()} disabled={loading}>
            <RefreshCw className={`h-4 w-4 mr-1.5 ${loading ? "animate-spin" : ""}`} /> Refresh
          </Button>
        </div>
      </div>

      {error && (
        <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-4 py-3 text-sm text-rose-500 flex items-center gap-2">
          <ShieldAlert className="h-4 w-4 shrink-0" /> {error}
        </div>
      )}

      {!loading && servers.length === 0 ? (
        <EmptyState
          icon={<Server className="h-6 w-6" />}
          title="No hosts registered"
          description="Register your cloud VM or Kali workstation via Live → Search → Integrations and start collector/socmind_collector.py with a per-collector token to stream real telemetry."
        />
      ) : (
        <div className="space-y-4">
          {servers.map((vm) => {
            const c = charts[vm.id] || { cpu: [], mem: [], disk: [] };
            const stale = isStale(vm.last_seen_at);
            return (
              <Card key={vm.id} className="p-5 space-y-4">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div>
                    <h2 className="font-semibold text-base">{vm.name}</h2>
                    <p className="text-xs text-muted">
                      {vm.target} · {vm.environment} · Last seen:{" "}
                      {vm.last_seen_at ? new Date(vm.last_seen_at).toLocaleString() : "Waiting for heartbeat"}
                    </p>
                  </div>
                  <div className="flex items-center gap-2">
                    {stale && (
                      <span className="text-xs px-2.5 py-1 rounded-full border border-amber-500/40 bg-amber-500/10 text-amber-500 font-medium">
                        Stale / Disconnected
                      </span>
                    )}
                    <span className="text-xs font-semibold uppercase px-2.5 py-1 rounded-full border border-border">
                      {vm.status}
                    </span>
                  </div>
                </div>
                <div className="grid gap-3 md:grid-cols-3">
                  <MetricSeriesChart title="CPU" unit="%" points={c.cpu} color="#3b82f6" />
                  <MetricSeriesChart title="RAM" unit="%" points={c.mem} color="#10b981" />
                  <MetricSeriesChart title="Disk" unit="%" points={c.disk} color="#f59e0b" />
                </div>
              </Card>
            );
          })}
        </div>
      )}
    </div>
  );
}
