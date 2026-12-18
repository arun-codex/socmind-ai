"use client";

import React, { useCallback, useEffect, useState } from "react";
import {
  CheckCircle2,
  Copy,
  KeyRound,
  Plus,
  RefreshCw,
  Server,
  ShieldAlert,
  Wrench,
} from "lucide-react";
import { ApiError, api } from "@/lib/api";
import type { LogSource } from "@/lib/types";
import { formatUtcDateTime, titleCase } from "@/lib/utils";
import { useAuth } from "@/components/auth-provider";
import { useSocStore } from "@/store/use-soc-store";
import { Button } from "@/components/ui/button";
import { Card, CardHeader, CardTitle } from "@/components/ui/card";
import { Modal } from "@/components/ui/dialog";
import { EmptyState } from "@/components/ui/empty-state";
import { TableSkeleton } from "@/components/ui/skeleton";
import { useToast } from "@/components/ui/toast";

export default function SourcesPage() {
  const { session, isOnline } = useAuth();
  const { dataMode } = useSocStore();
  const { notify } = useToast();

  const [sources, setSources] = useState<LogSource[]>([]);
  const [quarantine, setQuarantine] = useState<Array<{ id: string; error_code: string; error_message: string; raw_excerpt: string; created_at: string }>>([]);
  const [loading, setLoading] = useState(true);
  const [addOpen, setAddOpen] = useState(false);
  const [newKeyModal, setNewKeyModal] = useState<{ name: string; key: string } | null>(null);

  const [name, setName] = useState("");
  const [sourceType, setSourceType] = useState<LogSource["source_type"]>("linux_auth");
  const [defaultAsset, setDefaultAsset] = useState("payroll");
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const [sRes, qRes] = await Promise.all([
        api.listSources(),
        api.listQuarantine(dataMode),
      ]);
      setSources(sRes.items);
      setQuarantine(qRes.items);
    } finally {
      setLoading(false);
    }
  }, [dataMode]);

  useEffect(() => {
    void load();
  }, [load]);

  const isAdmin = session?.user.role === "admin";

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      const res = await api.createSource({
        name: name.trim(),
        source_type: sourceType,
        data_mode: "live",
        enabled: true,
        config_json: { default_asset: defaultAsset },
      });
      setSources((prev) => [...prev, res.source]);
      setAddOpen(false);
      setName("");
      setNewKeyModal({ name: res.source.name, key: res.ingestion_key_once });
      notify("Log source created");
    } catch (err) {
      notify(err instanceof ApiError ? err.message : "Failed to create source", "error");
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-[1.6rem] sm:text-[1.9rem] font-semibold tracking-[-0.04em] text-ink">
            Log sources
          </h1>
          <p className="text-[0.875rem] text-muted mt-1">
            Explicitly authorized adapters, source health metrics, and scoped ingestion credentials.
          </p>
        </div>
        {isAdmin && (
          <Button variant="primary" size="sm" onClick={() => setAddOpen(true)} disabled={!isOnline}>
            <Plus className="h-4 w-4" />
            Add log source
          </Button>
        )}
      </div>

      {!isAdmin && (
        <Card className="p-4 text-[0.85rem] text-secondary flex items-center gap-2">
          <ShieldAlert className="h-4 w-4 text-amber shrink-0" />
          Read-only view. Only administrators can add, configure, test, or rotate credentials for log sources.
        </Card>
      )}

      <Card>
        <CardHeader>
          <CardTitle>Configured sources ({sources.length})</CardTitle>
          <Button size="sm" variant="default" onClick={() => void load()}>
            <RefreshCw className="h-3.5 w-3.5" /> Refresh
          </Button>
        </CardHeader>

        {loading ? (
          <TableSkeleton rows={3} />
        ) : sources.length === 0 ? (
          <EmptyState
            icon={<Server className="h-6 w-6" />}
            title="No log sources configured"
            description="Add an authorized authentication, Linux, web-access, or firewall source."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-left text-[0.85rem] text-secondary">
              <thead>
                <tr className="bg-soft text-[0.76rem] font-semibold text-muted border-y border-border">
                  <th className="py-2.5 pl-5 pr-3">Source</th>
                  <th className="py-2.5 px-3">Mode</th>
                  <th className="py-2.5 px-3">Status</th>
                  <th className="py-2.5 px-3">Events</th>
                  <th className="py-2.5 px-3">Errors</th>
                  <th className="py-2.5 px-3">Latency</th>
                  <th className="py-2.5 pr-5 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border">
                {sources.map((s) => (
                  <tr key={s.id}>
                    <td className="py-3.5 pl-5 pr-3">
                      <div className="font-semibold text-ink">{s.name}</div>
                      <div className="text-[0.76rem] text-muted">{s.source_type}</div>
                    </td>
                    <td className="py-3.5 px-3 font-medium">{titleCase(s.data_mode)}</td>
                    <td className="py-3.5 px-3">
                      <span
                        className={`inline-flex items-center gap-1.5 font-semibold ${
                          s.status === "connected"
                            ? "text-success"
                            : s.status === "degraded" || s.status === "error"
                              ? "text-danger"
                              : "text-muted"
                        }`}
                      >
                        <CheckCircle2 className="h-3.5 w-3.5" />
                        {titleCase(s.status)}
                      </span>
                    </td>
                    <td className="py-3.5 px-3 tabular-nums">{s.health.events_received}</td>
                    <td className="py-3.5 px-3 tabular-nums">{s.health.parsing_errors}</td>
                    <td className="py-3.5 px-3 tabular-nums">{s.health.avg_latency_ms} ms</td>
                    <td className="py-3.5 pr-5 text-right space-x-1.5 whitespace-nowrap">
                      {isAdmin && (
                        <>
                          <Button
                            size="sm"
                            variant="default"
                            onClick={async () => {
                              const r = await api.testSource(s.id);
                              notify(r.message);
                              void load();
                            }}
                          >
                            <Wrench className="h-3.5 w-3.5" /> Test
                          </Button>
                          <Button
                            size="sm"
                            variant="default"
                            onClick={async () => {
                              const r = await api.rotateSourceKey(s.id);
                              setNewKeyModal({ name: s.name, key: r.ingestion_key_once });
                            }}
                          >
                            <KeyRound className="h-3.5 w-3.5" /> Rotate key
                          </Button>
                          <Button
                            size="sm"
                            variant={s.enabled ? "danger" : "primary"}
                            onClick={async () => {
                              await api.patchSource(s.id, { enabled: !s.enabled });
                              void load();
                            }}
                          >
                            {s.enabled ? "Disable" : "Enable"}
                          </Button>
                        </>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      {/* Quarantined Events */}
      <Card>
        <CardHeader>
          <CardTitle>Failed-event quarantine ({quarantine.length})</CardTitle>
        </CardHeader>
        {quarantine.length === 0 ? (
          <div className="px-5 pb-5 text-[0.85rem] text-muted">
            No quarantined ingestion errors in {dataMode} mode.
          </div>
        ) : (
          <div className="divide-y divide-border border-t border-border">
            {quarantine.slice(0, 15).map((q) => (
              <div key={q.id} className="px-5 py-3 text-[0.82rem] space-y-1">
                <div className="flex justify-between font-semibold text-danger">
                  <span>{q.error_code}: {q.error_message}</span>
                  <span className="text-muted tabular-nums">{formatUtcDateTime(q.created_at)}</span>
                </div>
                <pre className="text-[0.75rem] text-muted overflow-x-auto">{q.raw_excerpt}</pre>
              </div>
            ))}
          </div>
        )}
      </Card>

      <Modal open={addOpen} onClose={() => setAddOpen(false)} title="Register authorized log source">
        <form onSubmit={handleCreate} className="p-5 space-y-4">
          <label className="block text-[0.875rem] font-medium text-ink">
            Source name
            <input
              type="text"
              required
              minLength={2}
              maxLength={100}
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="e.g., Campus SSH Bastion"
              className="mt-1.5 w-full rounded-[9px] border border-border bg-surface px-3 py-2 text-[0.9rem]"
            />
          </label>
          <label className="block text-[0.875rem] font-medium text-ink">
            Adapter type
            <select
              value={sourceType}
              onChange={(e) => setSourceType(e.target.value as LogSource["source_type"])}
              className="mt-1.5 w-full rounded-[9px] border border-border bg-surface px-3 py-2 text-[0.9rem]"
            >
              <option value="app_auth">Application authentication logs</option>
              <option value="linux_auth">Authorized Linux authentication (SSH)</option>
              <option value="web_access">Authorized web-server access logs</option>
              <option value="firewall">Firewall event exports</option>
              <option value="ingest_api">Generic JSON ingestion API</option>
            </select>
          </label>
          <label className="block text-[0.875rem] font-medium text-ink">
            Default asset alias
            <select
              value={defaultAsset}
              onChange={(e) => setDefaultAsset(e.target.value)}
              className="mt-1.5 w-full rounded-[9px] border border-border bg-surface px-3 py-2 text-[0.9rem]"
            >
              <option value="payroll">payroll (critical)</option>
              <option value="vpn-gateway">vpn-gateway (critical)</option>
              <option value="portal">portal (ordinary)</option>
              <option value="web-api">web-api (ordinary)</option>
            </select>
          </label>
          <div className="flex justify-end gap-2">
            <Button variant="default" onClick={() => setAddOpen(false)}>Cancel</Button>
            <Button type="submit" variant="primary" disabled={busy}>Create & issue key</Button>
          </div>
        </form>
      </Modal>

      <Modal open={Boolean(newKeyModal)} onClose={() => setNewKeyModal(null)} title="One-time ingestion key">
        {newKeyModal && (
          <div className="p-5 space-y-4">
            <p className="text-[0.86rem] text-secondary">
              Copy this scoped ingestion credential for <b>{newKeyModal.name}</b> now. Only its SHA-256
              digest is stored on the server; it cannot be viewed again.
            </p>
            <div className="flex items-center gap-2 rounded-[10px] bg-soft border border-border p-3 font-mono text-[0.84rem] break-all">
              <span className="flex-1">{newKeyModal.key}</span>
              <Button
                size="sm"
                onClick={() => {
                  void navigator.clipboard.writeText(newKeyModal.key);
                  notify("Ingestion key copied");
                }}
              >
                <Copy className="h-3.5 w-3.5" />
              </Button>
            </div>
            <p className="text-[0.78rem] text-muted">
              Send authenticated events to <code>POST /api/v1/ingest/events</code> with header{" "}
              <code>X-Ingest-Key</code>.
            </p>
          </div>
        )}
      </Modal>
    </>
  );
}
