"use client";

import React, { useCallback, useEffect, useState } from "react";
import { Check, RefreshCw, ShieldAlert, Wifi } from "lucide-react";
import { useSocStore } from "@/store/use-soc-store";
import { api } from "@/lib/api";
import { useAuth } from "@/components/auth-provider";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { EmptyState } from "@/components/ui/empty-state";

interface NetDevice {
  id: string;
  asset_id: string;
  mac_address: string;
  ip_address: string | null;
  hostname: string | null;
  vendor: string | null;
  status: string;
  is_known: boolean;
  first_seen_at: string;
  last_seen_at: string;
}

export default function NetworksPage() {
  const { dataMode } = useSocStore();
  const { session } = useAuth();
  const isAdmin = session?.user.role === "admin";
  const [devices, setDevices] = useState<NetDevice[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.listNetworkDevices(undefined, dataMode);
      setDevices(res.items);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load network devices.");
    } finally {
      setLoading(false);
    }
  }, [dataMode]);

  useEffect(() => {
    void load();
  }, [load]);

  const handleAck = async (id: string) => {
    try {
      await api.acknowledgeNetworkDevice(id);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to acknowledge device.");
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold tracking-tight flex items-center gap-2">
            <Wifi className="h-5 w-5 text-primary" /> Wi-Fi &amp; Networks
          </h1>
          <p className="text-sm text-muted">
            Authorized neighbor-table devices, gateway latency, and interface throughput.
            No packet payloads or browsing history are collected.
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

      {!loading && devices.length === 0 ? (
        <EmptyState
          icon={<Wifi className="h-6 w-6" />}
          title="No network devices reported yet"
          description="Register a router/network asset via Live → Search → Integrations and run collector/network_collector.py with a collector token. No simulated devices are shown."
        />
      ) : (
        <Card className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b border-border text-left text-xs uppercase text-muted">
                <th className="px-4 py-3">Device / Hostname</th>
                <th className="px-4 py-3">IP Address</th>
                <th className="px-4 py-3">MAC Address</th>
                <th className="px-4 py-3">Status</th>
                <th className="px-4 py-3">Trust</th>
                <th className="px-4 py-3">Last Seen</th>
                {isAdmin && <th className="px-4 py-3">Action</th>}
              </tr>
            </thead>
            <tbody>
              {devices.map((d) => (
                <tr key={d.id} className="border-b border-border/60 last:border-0">
                  <td className="px-4 py-3 font-medium">{d.hostname || "Unknown"}</td>
                  <td className="px-4 py-3 font-mono text-xs">{d.ip_address || "N/A"}</td>
                  <td className="px-4 py-3 font-mono text-xs">{d.mac_address}</td>
                  <td className="px-4 py-3">{d.status}</td>
                  <td className="px-4 py-3">{d.is_known ? "Known" : "New / Unreviewed"}</td>
                  <td className="px-4 py-3 text-xs text-muted">{new Date(d.last_seen_at).toLocaleString()}</td>
                  {isAdmin && (
                    <td className="px-4 py-3">
                      {!d.is_known && (
                        <Button variant="ghost" onClick={() => void handleAck(d.id)}>
                          <Check className="h-4 w-4 mr-1" /> Mark Known
                        </Button>
                      )}
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        </Card>
      )}
    </div>
  );
}
