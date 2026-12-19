"use client";

import React, { useCallback, useEffect, useState } from "react";
import { KeyRound, Plug, Plus, RefreshCw, ShieldAlert } from "lucide-react";
import { api } from "@/lib/api";
import type { InfraAsset, InfraAssetType, InfraCollector } from "@/lib/types";
import { useAuth } from "@/components/auth-provider";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";

export default function IntegrationsPage() {
  const { session } = useAuth();
  const isAdmin = session?.user.role === "admin";
  const canRead = isAdmin || session?.user.role === "analyst";

  const [assets, setAssets] = useState<InfraAsset[]>([]);
  const [collectors, setCollectors] = useState<InfraCollector[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  const [assetName, setAssetName] = useState("");
  const [assetType, setAssetType] = useState<InfraAssetType>("vm");
  const [assetTarget, setAssetTarget] = useState("");

  const [colName, setColName] = useState("");
  const [colType, setColType] = useState<InfraCollector["collector_type"]>("vm");
  const [colAssetId, setColAssetId] = useState("");
  const [issuedToken, setIssuedToken] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const aRes = await api.listInfraAssets({ data_mode: "live" });
      setAssets(aRes.items);
      if (canRead) {
        const cRes = await api.listInfraCollectors("live");
        setCollectors(cRes.items);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load integrations.");
    } finally {
      setLoading(false);
    }
  }, [canRead]);

  useEffect(() => {
    void load();
  }, [load]);

  const handleCreateAsset = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    try {
      await api.createInfraAsset({ name: assetName.trim(), asset_type: assetType, target: assetTarget.trim() });
      setAssetName("");
      setAssetTarget("");
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to register asset.");
    }
  };

  const handleCreateCollector = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    try {
      const res = await api.createInfraCollector({
        name: colName.trim(),
        collector_type: colType,
        asset_id: colAssetId || null,
      });
      setIssuedToken(res.token || null);
      setColName("");
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create collector.");
    }
  };

  const handleRevoke = async (id: string) => {
    try {
      await api.revokeInfraCollector(id);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to revoke collector.");
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold tracking-tight flex items-center gap-2">
            <Plug className="h-5 w-5 text-primary" /> Integrations & Collectors
          </h1>
          <p className="text-sm text-muted">
            Manage monitored infrastructure assets and per-collector authentication tokens (SHA-256 hashed at rest).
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

      {issuedToken && (
        <Card className="p-4 border-amber-500/40 bg-amber-500/10 space-y-2">
          <div className="text-sm font-semibold flex items-center gap-2">
            <KeyRound className="h-4 w-4" /> Collector Token (shown once only)
          </div>
          <code className="block text-xs break-all bg-bg rounded p-2 border border-border">{issuedToken}</code>
          <Button variant="default" onClick={() => setIssuedToken(null)}>Dismiss</Button>
        </Card>
      )}

      {isAdmin && (
        <div className="grid gap-4 md:grid-cols-2">
          <Card className="p-4 space-y-3">
            <h2 className="font-semibold text-sm">Register Asset</h2>
            <form onSubmit={handleCreateAsset} className="space-y-2.5">
              <input value={assetName} onChange={(e) => setAssetName(e.target.value)} placeholder="Asset name (e.g. socmind-server)" className="w-full rounded-lg border border-border bg-bg px-3 py-2 text-sm" required />
              <select value={assetType} onChange={(e) => setAssetType(e.target.value as InfraAssetType)} className="w-full rounded-lg border border-border bg-bg px-3 py-2 text-sm">
                <option value="vm">Cloud Server (VM)</option>
                <option value="website">Website</option>
                <option value="docker_host">Docker Host</option>
                <option value="router">Wi-Fi / Router</option>
                <option value="endpoint">Endpoint</option>
                <option value="github_repo">GitHub Repository</option>
              </select>
              <input value={assetTarget} onChange={(e) => setAssetTarget(e.target.value)} placeholder="Hostname, URL, or owner/repo" className="w-full rounded-lg border border-border bg-bg px-3 py-2 text-sm" required />
              <Button type="submit"><Plus className="h-4 w-4 mr-1.5" /> Add Asset</Button>
            </form>
          </Card>

          <Card className="p-4 space-y-3">
            <h2 className="font-semibold text-sm">Issue Collector Token</h2>
            <form onSubmit={handleCreateCollector} className="space-y-2.5">
              <input value={colName} onChange={(e) => setColName(e.target.value)} placeholder="Collector name (e.g. azure-vm-collector)" className="w-full rounded-lg border border-border bg-bg px-3 py-2 text-sm" required />
              <select value={colType} onChange={(e) => setColType(e.target.value as InfraCollector["collector_type"])} className="w-full rounded-lg border border-border bg-bg px-3 py-2 text-sm">
                <option value="vm">VM & Docker Collector</option>
                <option value="docker">Docker Only</option>
                <option value="website_probe">Website Probe</option>
                <option value="network">Network Collector</option>
                <option value="endpoint">Endpoint Agent</option>
                <option value="github">GitHub Integration</option>
              </select>
              <select value={colAssetId} onChange={(e) => setColAssetId(e.target.value)} className="w-full rounded-lg border border-border bg-bg px-3 py-2 text-sm">
                <option value="">Unscoped (any asset)</option>
                {assets.map((a) => (
                  <option key={a.id} value={a.id}>{a.name} ({a.asset_type})</option>
                ))}
              </select>
              <Button type="submit"><KeyRound className="h-4 w-4 mr-1.5" /> Generate Token</Button>
            </form>
          </Card>
        </div>
      )}

      {canRead && (
        <Card className="overflow-x-auto">
          <div className="px-4 py-3 border-b border-border font-semibold text-sm">Registered Collectors</div>
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b border-border text-left text-xs uppercase text-muted">
                <th className="px-4 py-2.5">Name</th>
                <th className="px-4 py-2.5">Type</th>
                <th className="px-4 py-2.5">Prefix</th>
                <th className="px-4 py-2.5">Status</th>
                <th className="px-4 py-2.5">Last Heartbeat</th>
                {isAdmin && <th className="px-4 py-2.5">Action</th>}
              </tr>
            </thead>
            <tbody>
              {collectors.length === 0 ? (
                <tr><td colSpan={6} className="px-4 py-6 text-center text-muted">No collectors issued yet.</td></tr>
              ) : (
                collectors.map((c) => (
                  <tr key={c.id} className="border-b border-border/60 last:border-0">
                    <td className="px-4 py-2.5 font-medium">{c.name}</td>
                    <td className="px-4 py-2.5">{c.collector_type}</td>
                    <td className="px-4 py-2.5 font-mono text-xs">{c.token_prefix}…</td>
                    <td className="px-4 py-2.5">{!c.active ? "Revoked" : c.stale ? "Stale / Disconnected" : "Healthy"}</td>
                    <td className="px-4 py-2.5 text-xs text-muted">{c.last_heartbeat_at ? new Date(c.last_heartbeat_at).toLocaleString() : "Never"}</td>
                    {isAdmin && (
                      <td className="px-4 py-2.5">
                        {c.active && <Button variant="ghost" onClick={() => void handleRevoke(c.id)}>Revoke</Button>}
                      </td>
                    )}
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </Card>
      )}
    </div>
  );
}
