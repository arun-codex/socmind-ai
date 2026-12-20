"use client";

import React, { useCallback, useEffect, useState } from "react";
import { Lock, RefreshCw, RotateCcw, Shield, ShieldAlert, ShieldCheck, ShieldOff } from "lucide-react";
import { api } from "@/lib/api";
import { useAuth } from "@/components/auth-provider";
import { useSocStore } from "@/store/use-soc-store";
import { Card } from "@/components/ui/card";
import { Button } from "@/components/ui/button";

type NacOverview = Awaited<ReturnType<typeof api.nacOverview>>;

export function NacPanel() {
  const { session } = useAuth();
  const dataMode = useSocStore((s) => s.dataMode);
  const isAdmin = session?.user?.role === "admin";

  const [data, setData] = useState<NacOverview | null>(null);
  const [loading, setLoading] = useState(true);
  const [message, setMessage] = useState<{ kind: "ok" | "err"; text: string } | null>(null);
  const [pendingAction, setPendingAction] = useState<{
    deviceId: string;
    label: string;
    action: "block" | "unblock" | "pause" | "quarantine";
  } | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const res = await api.nacOverview(dataMode);
      setData(res);
    } catch (e: unknown) {
      setMessage({ kind: "err", text: e instanceof Error ? e.message : "Failed to load access control status." });
    } finally {
      setLoading(false);
    }
  }, [dataMode]);

  useEffect(() => {
    load();
  }, [load]);

  const badge = (status: string) => {
    if (status === "supported" || status === "verified" || status === "allowed") {
      return "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300";
    }
    if (status === "unsupported" || status === "blocked" || status === "failed" || status === "rejected") {
      return "bg-rose-500/15 text-rose-700 dark:text-rose-300";
    }
    return "bg-amber-500/15 text-amber-700 dark:text-amber-300";
  };

  const executeConfirmedAction = async () => {
    if (!pendingAction || !data?.asset) return;
    setMessage(null);
    try {
      await api.nacQueueCommand({
        asset_id: data.asset.id,
        device_id: pendingAction.deviceId,
        action: pendingAction.action,
        confirm: true,
        duration_minutes: pendingAction.action === "pause" ? 30 : undefined,
      });
      setMessage({ kind: "ok", text: `Queued '${pendingAction.action}' command for edge verification.` });
      setPendingAction(null);
      await load();
    } catch (e: unknown) {
      setMessage({ kind: "err", text: e instanceof Error ? e.message : "Action refused by router policy or capability gate." });
      setPendingAction(null);
    }
  };

  const toggleProtection = async (deviceId: string, nextProtected: boolean) => {
    setMessage(null);
    try {
      await api.nacSetProtection(deviceId, { protected: nextProtected, reason: nextProtected ? "Marked essential by admin" : undefined });
      await load();
    } catch (e: unknown) {
      setMessage({ kind: "err", text: e instanceof Error ? e.message : "Cannot change protection on essential device." });
    }
  };

  const rollback = async (commandId: string) => {
    setMessage(null);
    try {
      await api.nacRollbackCommand(commandId);
      setMessage({ kind: "ok", text: "Rollback command queued." });
      await load();
    } catch (e: unknown) {
      setMessage({ kind: "err", text: e instanceof Error ? e.message : "Rollback failed." });
    }
  };

  return (
    <div className="space-y-4 text-xs">
      {/* Safety Banner */}
      <Card className="p-3.5 flex flex-wrap items-center justify-between gap-2 border-emerald-500/30 bg-emerald-500/5">
        <div className="flex items-center gap-2 text-ink">
          <ShieldCheck className="h-4 w-4 text-emerald-600 dark:text-emerald-400 shrink-0" />
          <span>
            <strong>Auto-blocking: DISABLED</strong> · Outbound command channel only · Gateway &amp; monitoring workstation auto-protected · Explicit admin confirmation required.
          </span>
        </div>
        <Button variant="default" size="sm" onClick={load} disabled={loading}>
          <RefreshCw className={`h-3.5 w-3.5 mr-1.5 ${loading ? "animate-spin" : ""}`} />
          Refresh
        </Button>
      </Card>

      {message && (
        <div
          className={`rounded-lg border px-3 py-2 text-xs ${
            message.kind === "ok"
              ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-800 dark:text-emerald-200"
              : "border-amber-500/40 bg-amber-500/10 text-amber-800 dark:text-amber-200"
          }`}
        >
          {message.text}
        </div>
      )}

      {/* Confirmation Modal Inline */}
      {pendingAction && (
        <Card className="p-4 border-amber-500/50 bg-amber-500/10 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2 text-ink">
            <ShieldAlert className="h-4 w-4 text-amber-600 shrink-0" />
            <span>
              Confirm <strong>{pendingAction.action}</strong> for <strong>{pendingAction.label}</strong>? Router capability and verification checks will be enforced.
            </span>
          </div>
          <div className="flex items-center gap-2">
            <Button variant="default" size="sm" onClick={() => setPendingAction(null)}>Cancel</Button>
            <Button variant="primary" size="sm" onClick={executeConfirmedAction}>Confirm Action</Button>
          </div>
        </Card>
      )}

      {/* Native Router Capabilities */}
      <Card className="p-4 space-y-2.5">
        <div className="flex items-center justify-between">
          <div className="font-semibold text-sm text-ink">
            Native Router Access-Control Capabilities {data?.asset ? `· ${data.asset.name}` : ""}
          </div>
          <span className="text-[11px] text-muted">Honest discovery status (never simulated)</span>
        </div>
        {!data || data.capabilities.length === 0 ? (
          <p className="text-muted">No router asset configured in {dataMode} mode.</p>
        ) : (
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2">
            {data.capabilities.map((cap) => (
              <div key={cap.capability_key} className="rounded-lg border border-border p-2.5 space-y-1">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-medium text-ink truncate">{cap.label}</span>
                  <span className={`rounded px-1.5 py-0.5 text-[10px] font-medium shrink-0 uppercase ${badge(cap.status)}`}>
                    {cap.status.replace("_", " ")}
                  </span>
                </div>
                <p className="text-[11px] text-muted line-clamp-2">{cap.evidence_note}</p>
              </div>
            ))}
          </div>
        )}
      </Card>

      {/* Connected Device Access Control */}
      <Card className="p-4 space-y-2.5">
        <div className="font-semibold text-sm text-ink">
          Device Access Policies ({data?.devices.length ?? 0})
        </div>
        {!data || data.devices.length === 0 ? (
          <p className="text-muted">No connected devices observed for this router asset.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-border text-[11px] text-muted">
                  <th className="py-2 pr-3">Device</th>
                  <th className="py-2 pr-3">IP / MAC</th>
                  <th className="py-2 pr-3">State</th>
                  <th className="py-2 pr-3">Protection</th>
                  <th className="py-2 pr-3">BW Limit</th>
                  <th className="py-2 text-right">Controls</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border/60">
                {data.devices.map((d) => (
                  <tr key={d.id}>
                    <td className="py-2 pr-3 font-medium text-ink">
                      {d.hostname || "Unnamed device"}
                      <div className="text-[10px] text-muted">{d.status} · {d.is_known ? "trusted" : "unknown"}</div>
                    </td>
                    <td className="py-2 pr-3 font-mono text-[11px] text-muted">
                      {d.ip_address || "—"}
                      <div>{d.mac_address}</div>
                    </td>
                    <td className="py-2 pr-3">
                      <span className={`rounded px-1.5 py-0.5 text-[10px] font-medium uppercase ${badge(d.access_state)}`}>
                        {d.access_state}
                      </span>
                    </td>
                    <td className="py-2 pr-3">
                      {d.protected ? (
                        <span className="inline-flex items-center gap-1 rounded bg-sky-500/15 px-1.5 py-0.5 text-[10px] text-sky-700 dark:text-sky-300">
                          <Lock className="h-3 w-3" /> {d.protection_reason || "Protected"}
                        </span>
                      ) : (
                        <span className="text-muted">Standard</span>
                      )}
                    </td>
                    <td className="py-2 pr-3 text-muted">
                      {d.bandwidth_limit_kbps ? `${d.bandwidth_limit_kbps} kbps` : "Unsupported / none"}
                    </td>
                    <td className="py-2 text-right whitespace-nowrap space-x-1">
                      {isAdmin ? (
                        <>
                          <Button
                            variant="default"
                            size="sm"
                            onClick={() => toggleProtection(d.id, !d.protected)}
                            title={d.protected ? "Remove protection" : "Protect device"}
                          >
                            {d.protected ? <ShieldOff className="h-3 w-3" /> : <Shield className="h-3 w-3" />}
                          </Button>
                          <Button
                            variant="default"
                            size="sm"
                            disabled={d.protected}
                            onClick={() =>
                              setPendingAction({
                                deviceId: d.id,
                                label: d.hostname || d.mac_address,
                                action: d.access_state === "blocked" ? "unblock" : "block",
                              })
                            }
                          >
                            {d.access_state === "blocked" ? "Unblock" : "Block"}
                          </Button>
                          <Button
                            variant="default"
                            size="sm"
                            disabled={d.protected}
                            onClick={() =>
                              setPendingAction({
                                deviceId: d.id,
                                label: d.hostname || d.mac_address,
                                action: "pause",
                              })
                            }
                          >
                            Pause
                          </Button>
                        </>
                      ) : (
                        <span className="text-muted">Admin only</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      {/* Command Audit Log */}
      <Card className="p-4 space-y-2.5">
        <div className="font-semibold text-sm text-ink">
          Outbound Command Queue &amp; Verification Log ({data?.commands.length ?? 0})
        </div>
        {!data || data.commands.length === 0 ? (
          <p className="text-muted">No access-control commands have been queued.</p>
        ) : (
          <div className="divide-y divide-border/60">
            {data.commands.map((cmd) => (
              <div key={cmd.id} className="py-2 flex flex-wrap items-center justify-between gap-2">
                <div className="min-w-0">
                  <span className="font-medium text-ink uppercase">{cmd.action}</span>
                  <span className="ml-2 font-mono text-[11px] text-muted">{cmd.mac_address}</span>
                  <span className={`ml-2 rounded px-1.5 py-0.5 text-[10px] uppercase ${badge(cmd.status)}`}>
                    {cmd.status}
                  </span>
                  {cmd.verification_note && (
                    <div className="text-[11px] text-muted truncate">{cmd.verification_note}</div>
                  )}
                </div>
                {isAdmin && (cmd.status === "verified" || cmd.status === "pending") && (
                  <Button variant="default" size="sm" onClick={() => rollback(cmd.id)}>
                    <RotateCcw className="h-3 w-3 mr-1" /> Rollback
                  </Button>
                )}
              </div>
            ))}
          </div>
        )}
      </Card>
    </div>
  );
}
