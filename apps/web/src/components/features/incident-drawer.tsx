"use client";

import React, { useCallback, useEffect, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  ChevronRight,
  FileDown,
  Printer,
  ShieldAlert,
  Sparkles,
} from "lucide-react";
import { ApiError, api } from "@/lib/api";
import type { Alert, Incident, Note, RedactedReport, User } from "@/lib/types";
import { formatUtcDateTime, titleCase } from "@/lib/utils";
import { useAuth } from "@/components/auth-provider";
import { useSocStore } from "@/store/use-soc-store";
import { AlertStateBadge, IncidentStateBadge, SeverityBadge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Drawer, Modal } from "@/components/ui/dialog";
import { TableSkeleton } from "@/components/ui/skeleton";
import { useToast } from "@/components/ui/toast";

interface IncidentDrawerProps {
  incident: Incident | null;
  users: User[];
  onClose: () => void;
  onUpdated: (inc: Incident) => void;
  onInspectAlert: (alert: Alert) => void;
}

export function IncidentDrawer({
  incident,
  users,
  onClose,
  onUpdated,
  onInspectAlert,
}: IncidentDrawerProps) {
  const { session, isOnline } = useAuth();
  const { notify } = useToast();
  const { openCopilot } = useSocStore();

  const [linkedAlerts, setLinkedAlerts] = useState<Alert[]>([]);
  const [notes, setNotes] = useState<Note[]>([]);
  const [loading, setLoading] = useState(false);
  const [busy, setBusy] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [noteDraft, setNoteDraft] = useState("");
  const [resolutionDraft, setResolutionDraft] = useState("");
  const [closeOpen, setCloseOpen] = useState(false);
  const [reportData, setReportData] = useState<RedactedReport | null>(null);

  const userMap = Object.fromEntries(users.map((u) => [u.id, u]));

  const loadCase = useCallback(async (inc: Incident) => {
    setLoading(true);
    setErrorMsg(null);
    try {
      const [aRes, nRes] = await Promise.all([
        api.listIncidentAlerts(inc.id, 100),
        api.listIncidentNotes(inc.id, 50),
      ]);
      setLinkedAlerts(aRes.items);
      setNotes(nRes.items);
    } catch (err) {
      if (err instanceof ApiError) setErrorMsg(err.message);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (incident) {
      setCloseOpen(false);
      setResolutionDraft("");
      setReportData(null);
      void loadCase(incident);
    }
  }, [incident, loadCase]);

  if (!incident) return null;

  const isClosed = incident.state === "closed";
  const isOwnerOrAdmin =
    session?.user.role === "admin" || incident.owner_id === session?.user.id;
  const unresolvedCount = linkedAlerts.filter(
    (a) => a.state !== "resolved" && a.state !== "false_positive"
  ).length;
  const canClose = !isClosed && isOwnerOrAdmin && unresolvedCount === 0;

  const handleMoveInvestigating = async () => {
    setBusy(true);
    setErrorMsg(null);
    try {
      const updated = await api.patchIncident(incident.id, {
        version: incident.version,
        state: "investigating",
      });
      onUpdated(updated);
      notify("Incident moved to Investigating");
    } catch (err) {
      if (err instanceof ApiError) setErrorMsg(err.message);
    } finally {
      setBusy(false);
    }
  };

  const handleSaveNote = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!noteDraft.trim()) return;
    setBusy(true);
    setErrorMsg(null);
    try {
      const created = await api.addIncidentNote(incident.id, noteDraft.trim());
      setNotes((prev) => [created, ...prev]);
      setNoteDraft("");
      notify("Case note saved");
    } catch (err) {
      if (err instanceof ApiError) setErrorMsg(err.message);
    } finally {
      setBusy(false);
    }
  };

  const handleCloseSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!resolutionDraft.trim()) return;
    setBusy(true);
    setErrorMsg(null);
    try {
      const updated = await api.patchIncident(incident.id, {
        version: incident.version,
        state: "closed",
        resolution: resolutionDraft.trim(),
      });
      onUpdated(updated);
      setCloseOpen(false);
      notify("Incident closed with audit record");
    } catch (err) {
      if (err instanceof ApiError) setErrorMsg(err.message);
    } finally {
      setBusy(false);
    }
  };

  const handleOpenReport = async () => {
    setBusy(true);
    setErrorMsg(null);
    try {
      const rep = await api.getIncidentReport(incident.id);
      setReportData(rep);
    } catch (err) {
      if (err instanceof ApiError) setErrorMsg(err.message);
    } finally {
      setBusy(false);
    }
  };

  const footer = (
    <>
      <Button
        variant="default"
        onClick={() =>
          openCopilot({
            type: "incident",
            id: incident.id,
            label: incident.title,
            initialPrompt: "Summarize the current incident and draft a redacted investigation report.",
          })
        }
      >
        <Sparkles className="h-4 w-4 text-primary" />
        Analyze with AI
      </Button>
      <Button variant="default" onClick={handleOpenReport} disabled={busy}>
        <Printer className="h-4 w-4" />
        Redacted report
      </Button>
      {!isClosed && isOwnerOrAdmin && incident.state === "open" && (
        <Button variant="default" onClick={handleMoveInvestigating} disabled={busy || !isOnline}>
          Start investigating
        </Button>
      )}
      {!isClosed && isOwnerOrAdmin && (
        <Button
          variant="primary"
          onClick={() => setCloseOpen(true)}
          disabled={busy || !isOnline}
        >
          <CheckCircle2 className="h-4 w-4" />
          Close incident
        </Button>
      )}
    </>
  );

  return (
    <>
      <Drawer
        open={Boolean(incident)}
        onClose={onClose}
        title={`Incident · ${incident.id.slice(0, 8)}`}
        footer={footer}
      >
        <div className="p-5 space-y-5">
          <div className="flex items-center justify-between gap-2">
            <IncidentStateBadge state={incident.state} />
            <span className="text-[0.8rem] text-muted tabular-nums">Version {incident.version}</span>
          </div>

          <div>
            <h3 className="text-[1.25rem] font-semibold tracking-[-0.03em] text-ink">
              {incident.title}
            </h3>
            <p className="text-[0.85rem] text-muted mt-1">
              Owner: <b className="text-ink">{userMap[incident.owner_id]?.handle || incident.owner_id.slice(0, 8)}</b> · Opened{" "}
              {formatUtcDateTime(incident.created_at)}
            </p>
          </div>

          {incident.resolution && (
            <div className="rounded-[12px] bg-soft border border-border p-3.5">
              <div className="text-[0.76rem] font-semibold uppercase tracking-wider text-muted mb-1">
                Final resolution
              </div>
              <p className="text-[0.875rem] text-ink whitespace-pre-wrap">{incident.resolution}</p>
            </div>
          )}

          {errorMsg && (
            <div
              role="alert"
              className="flex items-start gap-2 rounded-[10px] border border-[color-mix(in_srgb,var(--red)_35%,var(--border))] bg-[color-mix(in_srgb,var(--red)_8%,var(--surface))] px-3.5 py-2.5 text-[0.85rem] text-danger"
            >
              <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5" />
              <span>{errorMsg}</span>
            </div>
          )}

          {/* Closure checklist */}
          {!isClosed && (
            <div className="rounded-[12px] bg-soft border border-border p-3.5 space-y-1.5 text-[0.83rem]">
              <div className="font-semibold text-ink">Closure checklist</div>
              <div className={unresolvedCount === 0 ? "text-success" : "text-secondary"}>
                {unresolvedCount === 0
                  ? "✓ All linked alerts are resolved or marked false positive."
                  : `• ${unresolvedCount} linked alert(s) still require resolution before closing.`}
              </div>
              <div className="text-secondary">• Provide a written resolution summary when closing.</div>
            </div>
          )}

          {/* Linked Alerts */}
          <div className="space-y-2.5">
            <div className="flex items-center justify-between">
              <h4 className="text-[0.82rem] font-semibold uppercase tracking-wider text-muted">
                Linked alerts ({linkedAlerts.length})
              </h4>
              <button
                type="button"
                onClick={() => void loadCase(incident)}
                className="text-[0.8rem] text-primary font-medium hover:underline"
              >
                Refresh
              </button>
            </div>
            {loading ? (
              <TableSkeleton rows={2} />
            ) : (
              <div className="rounded-[12px] border border-border divide-y divide-border overflow-hidden">
                {linkedAlerts.map((a) => (
                  <button
                    key={a.id}
                    type="button"
                    onClick={() => onInspectAlert(a)}
                    className="w-full flex items-center justify-between gap-3 px-3.5 py-3 text-left bg-surface hover:bg-pale transition-colors"
                  >
                    <div className="flex items-center gap-2.5 min-w-0">
                      <span className="h-8 w-8 rounded-[9px] bg-soft border border-border grid place-items-center shrink-0 text-secondary">
                        <ShieldAlert className="h-4 w-4" />
                      </span>
                      <div className="min-w-0">
                        <div className="text-[0.875rem] font-semibold text-ink truncate">
                          {a.facts.edge_intelligence ? "Local observation" : a.source_ip} → {a.asset_ref} ({a.rule_ids.join(", ")})
                        </div>
                        <div className="text-[0.76rem] text-muted tabular-nums">
                          Risk {a.risk} · {formatUtcDateTime(a.window_start)}
                        </div>
                      </div>
                    </div>
                    <div className="flex items-center gap-2 shrink-0">
                      <SeverityBadge severity={a.severity} />
                      <AlertStateBadge state={a.state} />
                      <ChevronRight className="h-4 w-4 text-muted" />
                    </div>
                  </button>
                ))}
              </div>
            )}
          </div>

          {/* Case Notes */}
          <div className="space-y-3 border-t border-border pt-4">
            <h4 className="text-[0.82rem] font-semibold uppercase tracking-wider text-muted">
              Case notes ({notes.length})
            </h4>
            {!isClosed && isOwnerOrAdmin && (
              <form onSubmit={handleSaveNote} className="space-y-2">
                <textarea
                  required
                  maxLength={2000}
                  value={noteDraft}
                  onChange={(e) => setNoteDraft(e.target.value)}
                  placeholder="Record case chronology or coordination findings…"
                  className="w-full min-h-[80px] rounded-[9px] border border-border bg-surface px-3 py-2 text-[0.875rem] text-ink"
                />
                <Button type="submit" variant="default" size="sm" disabled={busy || !noteDraft.trim() || !isOnline}>
                  Append case note
                </Button>
              </form>
            )}
            <div className="space-y-2">
              {notes.length === 0 ? (
                <p className="text-[0.84rem] text-muted">No case notes yet.</p>
              ) : (
                notes.map((n) => (
                  <div key={n.id} className="rounded-[10px] bg-soft border border-border p-3 space-y-1">
                    <div className="text-[0.75rem] text-muted flex justify-between">
                      <span className="font-semibold text-secondary">
                        {userMap[n.author_id]?.handle || n.author_id.slice(0, 8)}
                      </span>
                      <span className="tabular-nums">{formatUtcDateTime(n.created_at)}</span>
                    </div>
                    <p className="text-[0.875rem] text-ink whitespace-pre-wrap">{n.body}</p>
                  </div>
                ))
              )}
            </div>
          </div>
        </div>
      </Drawer>

      {/* Close Incident Modal */}
      <Modal open={closeOpen} onClose={() => setCloseOpen(false)} title="Close incident">
        <form onSubmit={handleCloseSubmit} className="p-5 space-y-4">
          {!canClose && (
            <div className="rounded-[10px] border border-[color-mix(in_srgb,var(--amber)_35%,var(--border))] bg-[color-mix(in_srgb,var(--amber)_10%,var(--surface))] p-3 text-[0.84rem] text-ink">
              All linked alerts must be marked <b>Resolved</b> or <b>False positive</b> before closing
              ({unresolvedCount} remaining). Click a linked alert in the drawer to resolve it first.
            </div>
          )}
          <label className="block text-[0.875rem] font-medium text-ink">
            Resolution summary (required)
            <textarea
              required
              maxLength={2000}
              value={resolutionDraft}
              onChange={(e) => setResolutionDraft(e.target.value)}
              placeholder="Summarize findings, remediation, and final conclusion…"
              className="mt-1.5 w-full min-h-[100px] rounded-[9px] border border-border bg-surface px-3 py-2 text-[0.9rem] text-ink"
            />
          </label>
          <div className="flex justify-end gap-2">
            <Button variant="default" onClick={() => setCloseOpen(false)}>
              Cancel
            </Button>
            <Button type="submit" variant="primary" disabled={busy || !canClose || !resolutionDraft.trim()}>
              Confirm case closure
            </Button>
          </div>
        </form>
      </Modal>

      {/* Redacted Report Modal */}
      <Modal
        open={Boolean(reportData)}
        onClose={() => setReportData(null)}
        title="Redacted incident report"
        maxWidthClass="max-w-[660px]"
      >
        {reportData && (
          <div className="p-5 space-y-4">
            <div className="rounded-[10px] bg-soft border border-border p-3 text-[0.82rem] text-secondary">
              Redaction policy enforced by server: excludes source IPs, account aliases, free-text notes,
              and raw login events. This export has been logged in the audit trail.
            </div>
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-[0.85rem]">
              <div>
                <div className="text-muted text-[0.76rem]">Case reference</div>
                <b className="text-ink tabular-nums">{reportData.case_ref.slice(0, 8)}</b>
              </div>
              <div>
                <div className="text-muted text-[0.76rem]">Status</div>
                <b className="text-ink">{titleCase(reportData.state)}</b>
              </div>
              <div>
                <div className="text-muted text-[0.76rem]">Alerts</div>
                <b className="text-ink tabular-nums">{reportData.alert_count}</b>
              </div>
              <div>
                <div className="text-muted text-[0.76rem]">Generated (UTC)</div>
                <b className="text-ink tabular-nums">{formatUtcDateTime(reportData.generated_at)}</b>
              </div>
            </div>

            <div className="overflow-x-auto rounded-[12px] border border-border">
              <table className="w-full text-left text-[0.84rem] border-collapse">
                <thead className="bg-soft text-muted text-[0.76rem]">
                  <tr>
                    <th className="py-2.5 px-3 border-b border-border">Window (UTC)</th>
                    <th className="py-2.5 px-3 border-b border-border">Rules</th>
                    <th className="py-2.5 px-3 border-b border-border">Severity</th>
                    <th className="py-2.5 px-3 border-b border-border">Risk</th>
                    <th className="py-2.5 px-3 border-b border-border">State</th>
                  </tr>
                </thead>
                <tbody>
                  {reportData.alerts.map((ra, idx) => (
                    <tr key={idx} className="border-b border-border last:border-b-0">
                      <td className="py-2.5 px-3 tabular-nums">{formatUtcDateTime(ra.window_start)}</td>
                      <td className="py-2.5 px-3 font-medium">{ra.rule_ids.join(" + ")}</td>
                      <td className="py-2.5 px-3">
                        <SeverityBadge severity={ra.severity} />
                      </td>
                      <td className="py-2.5 px-3 font-semibold tabular-nums">{ra.risk}</td>
                      <td className="py-2.5 px-3">{titleCase(ra.state)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <div className="flex justify-end gap-2 no-print">
              <Button
                variant="default"
                onClick={() => {
                  const blob = new Blob([JSON.stringify(reportData, null, 2)], { type: "application/json" });
                  const url = URL.createObjectURL(blob);
                  const a = document.createElement("a");
                  a.href = url;
                  a.download = `socmind-report-${reportData.case_ref.slice(0, 8)}.json`;
                  a.click();
                  setTimeout(() => URL.revokeObjectURL(url), 2000);
                }}
              >
                <FileDown className="h-4 w-4" />
                Download JSON
              </Button>
              <Button variant="primary" onClick={() => window.print()}>
                <Printer className="h-4 w-4" />
                Print summary
              </Button>
            </div>
          </div>
        )}
      </Modal>
    </>
  );
}
