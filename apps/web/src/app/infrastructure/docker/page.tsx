"use client";

import React, { useCallback, useEffect, useState } from "react";
import { Box, RefreshCw, ShieldAlert } from "lucide-react";
import { useSocStore } from "@/store/use-soc-store";
import { api } from "@/lib/api";
import type { DockerContainerItem } from "@/lib/types";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { EmptyState } from "@/components/ui/empty-state";

export default function DockerContainersPage() {
  const { dataMode } = useSocStore();
  const [items, setItems] = useState<DockerContainerItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.listDockerContainers(undefined, dataMode);
      setItems(res.items);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load Docker snapshots.");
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
            <Box className="h-5 w-5 text-primary" /> Docker Containers
          </h1>
          <p className="text-sm text-muted">
            Container health, CPU, memory, and restart counts collected locally via read-only Unix socket.
            The Docker socket is never exposed to the public API or browser.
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

      {!loading && items.length === 0 ? (
        <EmptyState
          icon={<Box className="h-6 w-6" />}
          title="No container snapshots yet"
          description="Enable SOCMIND_ENABLE_DOCKER=true in your local SOCMind Collector to report real container status and resource usage."
        />
      ) : (
        <Card className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b border-border text-left text-xs uppercase text-muted">
                <th className="px-4 py-3">Container</th>
                <th className="px-4 py-3">Image</th>
                <th className="px-4 py-3">State</th>
                <th className="px-4 py-3">Health</th>
                <th className="px-4 py-3">CPU</th>
                <th className="px-4 py-3">Memory</th>
                <th className="px-4 py-3">Restarts</th>
                <th className="px-4 py-3">Updated</th>
              </tr>
            </thead>
            <tbody>
              {items.map((c) => (
                <tr key={`${c.asset_id}-${c.container_id}`} className="border-b border-border/60 last:border-0">
                  <td className="px-4 py-3 font-medium">{c.container_name}</td>
                  <td className="px-4 py-3 text-xs text-muted">{c.image}</td>
                  <td className="px-4 py-3">{c.state}</td>
                  <td className="px-4 py-3">{c.health_status}</td>
                  <td className="px-4 py-3 tabular-nums">{c.cpu_percent !== null ? `${c.cpu_percent.toFixed(1)}%` : "N/A"}</td>
                  <td className="px-4 py-3 tabular-nums">{c.memory_mb !== null ? `${c.memory_mb.toFixed(1)} MB` : "N/A"}</td>
                  <td className="px-4 py-3 tabular-nums">{c.restart_count}</td>
                  <td className="px-4 py-3 text-xs text-muted">{new Date(c.recorded_at).toLocaleString()}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </Card>
      )}
    </div>
  );
}
