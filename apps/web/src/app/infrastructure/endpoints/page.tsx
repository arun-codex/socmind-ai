"use client";

import React, { useCallback, useEffect, useState } from "react";
import { Laptop, RefreshCw, ShieldAlert } from "lucide-react";
import { useSocStore } from "@/store/use-soc-store";
import { api } from "@/lib/api";
import { useInfraStream } from "@/components/infra/use-infra-stream";
import type { InfraAsset } from "@/lib/types";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { EmptyState } from "@/components/ui/empty-state";

interface EndpointEvent {
  id: string;
  asset_id: string;
  event_type: string;
  severity: string;
  summary: string;
  source_ip: string | null;
  username: string | null;
  recorded_at: string;
}

export default function EndpointsPage() {
  const { dataMode } = useSocStore();
  const [assets, setAssets] = useState<InfraAsset[]>([]);
  const [assetId, setAssetId] = useState("");
  const [events, setEvents] = useState<EndpointEvent[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [res, registry] = await Promise.all([api.listEndpointEvents(assetId || undefined, dataMode), api.listInfraAssets({data_mode: dataMode})]);
      setEvents(res.items);
      setAssets(registry.items);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load endpoint events.");
    } finally {
      setLoading(false);
    }
  }, [dataMode, assetId]);

  useEffect(() => {
    void load();
  }, [load]);

  useEffect(() => { setAssetId(""); }, [dataMode]);
  const stream = useInfraStream(event => {
    if (event.type === "endpoint_events_ingested") void load();
  }, dataMode === "live");

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold tracking-tight flex items-center gap-2">
            <Laptop className="h-5 w-5 text-primary" /> Endpoints
          </h1>
          <p className="text-sm text-muted">
            Linux (Ubuntu/Kali) and Windows security and system log summaries. Live stream: {stream.status}.
            No personal files, passwords, screenshots, or keystrokes are collected.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
        <select aria-label="Filter host" value={assetId} onChange={e => setAssetId(e.target.value)} className="rounded-lg border border-border bg-bg px-2.5 py-1.5 text-sm">
          <option value="">All hosts</option>
          {assets.filter(a => a.asset_type === "vm" || a.asset_type === "endpoint").map(a => <option key={a.id} value={a.id}>{a.name}</option>)}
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

      {!loading && events.length === 0 ? (
        <EmptyState
          icon={<Laptop className="h-6 w-6" />}
          title="No endpoint security events yet"
          description="Deploy collector/socmind_collector.py (Linux) or collector/windows_collector.py (Windows) with a collector token to stream device health and security event summaries."
        />
      ) : (
        <Card className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b border-border text-left text-xs uppercase text-muted">
                <th className="px-4 py-3">Host</th>
                <th className="px-4 py-3">Type</th>
                <th className="px-4 py-3">Severity</th>
                <th className="px-4 py-3">Summary</th>
                <th className="px-4 py-3">Source IP</th>
                <th className="px-4 py-3">User</th>
                <th className="px-4 py-3">Time</th>
              </tr>
            </thead>
            <tbody>
              {events.map((ev) => (
                <tr key={ev.id} className="border-b border-border/60 last:border-0">
                  <td className="px-4 py-3">{assets.find(a => a.id === ev.asset_id)?.name || "Unknown host"}</td>
                  <td className="px-4 py-3 font-medium">{ev.event_type}</td>
                  <td className="px-4 py-3 uppercase text-xs">{ev.severity}</td>
                  <td className="px-4 py-3">{ev.summary}</td>
                  <td className="px-4 py-3 font-mono text-xs">{ev.source_ip || "—"}</td>
                  <td className="px-4 py-3 text-xs">{ev.username || "—"}</td>
                  <td className="px-4 py-3 text-xs text-muted">{new Date(ev.recorded_at).toLocaleString()}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </Card>
      )}
    </div>
  );
}
