"use client";

import React, { useCallback, useEffect, useState } from "react";
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  FolderPlus,
  LockKeyholeOpen,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Users,
  X,
} from "lucide-react";
import { ApiError, api } from "@/lib/api";
import type { Alert, EventRecord, Incident, Note, User } from "@/lib/types";
import { formatUtcDateTime, formatUtcTime, titleCase } from "@/lib/utils";
import { useAuth } from "@/components/auth-provider";
import { useSocStore } from "@/store/use-soc-store";
import { AlertStateBadge, SeverityBadge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Drawer, Modal } from "@/components/ui/dialog";
import { TableSkeleton } from "@/components/ui/skeleton";
import { useToast } from "@/components/ui/toast";

interface AlertDrawerProps {
  alert: Alert | null;
  users: User[];
  onClose: () => void;
  onUpdated: (updated: Alert) => void;
  onOpenIncident?: (incidentId: string) => void;
}

const RULE_COPY: Record<string, { title: string; desc: string }> = {
  R1: {
    title: "R1 · Repeated failures",
    desc: "At least five failures for one account within an inclusive 120-second span.",
  },
  R2: {
    title: "R2 · Multiple accounts",
    desc: "Failures against at least five distinct account aliases in one five-minute window.",
  },
  R3: {
    title: "R3 · Success after failures",
    desc: "An account that met R1 later signed in successfully within the same window.",
  },
};

export function AlertDrawer({
  alert,
  users,
  onClose,
  onUpdated,
  onOpenIncident,
}: AlertDrawerProps) {
  const { session, isOnline } = useAuth();
  const { notify } = useToast();
  const { openCopilot } = useSocStore();

  const [tab, setTab] = useState<"overview" | "evidence" | "notes">("overview");
  const [events, setEvents] = useState<EventRecord[]>([]);
  const [notes, setNotes] = useState<Note[]>([]);
  const [loadingSub, setLoadingSub] = useState(false);

  const [noteDraft, setNoteDraft] = useState("");
  const [busy, setBusy] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const [resolveOpen, setResolveOpen] = useState(false);
  const [dispositionChoice, setDispositionChoice] = useState<"resolved" | "false_positive">("resolved");
  const [dispositionText, setDispositionText] = useState("");

  const [escalateOpen, setEscalateOpen] = useState(false);
  const [escalateMode, setEscalateMode] = useState<"new" | "existing">("new");
  const [caseTitle, setCaseTitle] = useState("");
  const [openCases, setOpenCases] = useState<Incident[]>([]);
  const [targetCaseId, setTargetCaseId] = useState("");

  const userMap = Object.fromEntries(users.map((u) => [u.id, u]));

  const loadDetails = useCallback(async (a: Alert) => {
    setLoadingSub(true);
    setErrorMsg(null);
    try {
      const [evRes, noteRes] = await Promise.all([
        api.listAlertEvents(a.id, 100),
        api.listAlertNotes(a.id, 50),
      ]);
      setEvents(evRes.items);
      setNotes(noteRes.items);
    } catch (err) {
      if (err instanceof ApiError) setErrorMsg(err.message);
    } finally {
      setLoadingSub(false);
    }
  }, []);

  useEffect(() => {
    if (alert) {
      setTab("overview");
      setErrorMsg(null);
      setResolveOpen(false);
      setEscalateOpen(false);
      setDispositionText("");
      setCaseTitle(alert.facts.edge_intelligence ? (alert.facts.edge_title || "Edge review") : `Investigate ${alert.asset_ref} activity from ${alert.source_ip}`);
      void loadDetails(alert);
    }
  }, [alert, loadDetails]);

  if (!alert) return null;

  const isTerminal = alert.state === "resolved" || alert.state === "false_positive";
  const isOwnerOrAdmin =
    session?.user.role === "admin" ||
    (alert.owner_id !== null && alert.owner_id === session?.user.id);
  const canEdit = !isTerminal && isOnline && (alert.state === "new" || isOwnerOrAdmin);

  const handleApiError = async (err: unknown) => {
    if (err instanceof ApiError) {
      setErrorMsg(err.message);
      if (err.status === 409) {
        try {
          const fresh = await api.getAlert(alert.id);
          onUpdated(fresh);
          notify("Record updated by another user — reloaded latest version", "error");
        } catch {
          // ignore
        }
      }
    } else {
      setErrorMsg("Request failed.");
    }
  };

  const handleClaim = async () => {
    if (!session) return;
    setBusy(true);
    setErrorMsg(null);
    try {
      const updated = await api.patchAlert(alert.id, {
        version: alert.version,
        state: "investigating",
        owner_id: session.user.id,
      });
      onUpdated(updated);
      notify("Alert claimed for investigation");
    } catch (err) {
      await handleApiError(err);
    } finally {
      setBusy(false);
    }
  };

  const handleReassign = async (newOwnerId: string) => {
    if (!newOwnerId) return;
    setBusy(true);
    setErrorMsg(null);
    try {
      const updated = await api.patchAlert(alert.id, {
        version: alert.version,
        owner_id: newOwnerId,
        state: alert.state === "new" ? "investigating" : undefined,
      });
      onUpdated(updated);
      notify("Alert assignee updated");
    } catch (err) {
      await handleApiError(err);
    } finally {
      setBusy(false);
    }
  };

  const handleSaveNote = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = noteDraft.trim();
    if (!trimmed) return;
    setBusy(true);
    setErrorMsg(null);
    try {
      const created = await api.addAlertNote(alert.id, trimmed);
      setNotes((prev) => [created, ...prev]);
      setNoteDraft("");
      notify("Investigation note recorded");
    } catch (err) {
      // Preserve unsaved note draft on error/conflict
      await handleApiError(err);
    } finally {
      setBusy(false);
    }
  };

  const openEscalateModal = async () => {
    setEscalateOpen(true);
    try {
      const res = await api.listIncidents({ limit: 50 });
      const activeCases = res.items.filter((c) => c.state !== "closed");
      setOpenCases(activeCases);
      if (activeCases.length > 0) {
        setTargetCaseId(activeCases[0].id);
      }
    } catch {
      setOpenCases([]);
    }
  };

  const handleEscalateSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!session) return;
    setBusy(true);
    setErrorMsg(null);
    try {
      let inc: Incident;
      if (escalateMode === "new") {
        inc = await api.createIncident({
          title: caseTitle.trim(),
          owner_id: session.user.id,
          alert_id: alert.id,
          alert_version: alert.version,
        });
      } else {
        const chosen = openCases.find((c) => c.id === targetCaseId);
        if (!chosen) return;
        inc = await api.linkAlertToIncident(chosen.id, {
          version: chosen.version,
          alert_id: alert.id,
          alert_version: alert.version,
        });
      }
      const freshAlert = await api.getAlert(alert.id);
      onUpdated(freshAlert);
      setEscalateOpen(false);
      notify(`Escalated to incident ${inc.title}`);
    } catch (err) {
      await handleApiError(err);
    } finally {
      setBusy(false);
    }
  };

  const handleResolveSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!dispositionText.trim()) return;
    setBusy(true);
    setErrorMsg(null);
    try {
      const updated = await api.patchAlert(alert.id, {
        version: alert.version,
        state: dispositionChoice,
        disposition: dispositionText.trim(),
      });
      onUpdated(updated);
      setResolveOpen(false);
      notify(`Alert marked ${titleCase(dispositionChoice)}`);
    } catch (err) {
      await handleApiError(err);
    } finally {
      setBusy(false);
    }
  };

  const edge = alert.facts.edge_intelligence;
  const breakdown = alert.facts.score_breakdown;
  const ownerName = alert.owner_id ? userMap[alert.owner_id]?.handle || alert.owner_id.slice(0, 8) : "Unassigned";

  const footer = !isTerminal ? (
    <>
      {!edge && <Button
        variant="default"
        onClick={() =>
          openCopilot({
            type: "alert",
            id: alert.id,
            label: `${alert.asset_ref} · Risk ${alert.risk}`,
            initialPrompt: `Explain why this alert scored ${alert.risk} and what evidence supports it.`,
          })
        }
      >
        <Sparkles className="h-4 w-4 text-primary" />
        Explain with AI
      </Button>}
      {alert.state === "new" ? (
        <Button variant="primary" onClick={handleClaim} disabled={busy || !isOnline}>
          <ShieldCheck className="h-4 w-4" />
          Claim alert
        </Button>
      ) : (
        <>
          {!alert.incident_id && isOwnerOrAdmin && (
            <Button variant="default" onClick={openEscalateModal} disabled={busy || !isOnline}>
              <FolderPlus className="h-4 w-4" />
              Escalate to incident
            </Button>
          )}
          {isOwnerOrAdmin && (
            <Button variant="primary" onClick={() => setResolveOpen(true)} disabled={busy || !isOnline}>
              <CheckCircle2 className="h-4 w-4" />
              Resolve
            </Button>
          )}
        </>
      )}
    </>
  ) : (
    <span className="text-[0.82rem] text-muted">
      Terminal record ({titleCase(alert.state)}) · Version {alert.version}
    </span>
  );

  return (
    <>
      <Drawer
        open={Boolean(alert)}
        onClose={onClose}
        title={`Alert · ${edge ? "Local observation" : alert.source_ip} → ${alert.facts.edge_asset_name || alert.asset_ref}`}
        footer={footer}
      >
        <div className="p-5 space-y-5">
          <div className="flex items-center justify-between gap-3 flex-wrap">
            <div className="flex items-center gap-2">
              <SeverityBadge severity={alert.severity} />
              <span className="inline-flex items-center rounded-[7px] bg-soft border border-border px-2 py-0.5 text-[0.76rem] font-semibold text-secondary">
                {edge ? "ATT&CK not established" : "MITRE T1110"}
              </span>
            </div>
            <AlertStateBadge state={alert.state} />
          </div>

          <div>
            <h3 className="text-[1.25rem] font-semibold tracking-[-0.03em] text-ink">
              {edge ? alert.facts.edge_title : alert.rule_ids.includes("R3")
                ? "Success after repeated failures"
                : alert.rule_ids.includes("R2")
                  ? "Failed logins across multiple accounts"
                  : "Repeated login failures"}
            </h3>
            <p className="text-[0.875rem] text-muted mt-1">
              {edge ? "Local review candidate; not a confirmed attack. " : <>{alert.facts.failure_count ?? 0} failed attempts across{" "}
              {alert.facts.distinct_failed_accounts ?? 0} account(s) on{" "}
              <span className="font-medium text-ink">{alert.asset_ref}</span>.{" "}
              {alert.rule_ids.includes("R3") ? "A successful login followed." : ""}</>}
            </p>
          </div>

          {alert.incident_id && (
            <div className="rounded-[12px] bg-pale border border-primary/25 p-3.5 flex items-center justify-between gap-3">
              <div>
                <div className="text-[0.76rem] font-semibold uppercase tracking-wider text-primary">
                  Escalated to incident
                </div>
                <div className="text-[0.875rem] font-semibold text-ink tabular-nums">
                  Case {alert.incident_id.slice(0, 8)}
                </div>
              </div>
              {onOpenIncident && (
                <Button size="sm" onClick={() => onOpenIncident(alert.incident_id!)}>
                  Open case
                </Button>
              )}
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

          {/* Tab Bar */}
          <div className="flex gap-5 border-b border-border" role="tablist">
            {(
              [
                ["overview", "Overview"],
                ["evidence", `Evidence (${events.length})`],
                ["notes", `Notes (${notes.length})`],
              ] as const
            ).map(([key, label]) => (
              <button
                key={key}
                type="button"
                role="tab"
                aria-selected={tab === key}
                onClick={() => setTab(key)}
                className={
                  tab === key
                    ? "pb-2.5 text-[0.875rem] font-semibold text-primary border-b-2 border-primary"
                    : "pb-2.5 text-[0.875rem] font-medium text-muted hover:text-ink border-b-2 border-transparent"
                }
              >
                {label}
              </button>
            ))}
          </div>

          {tab === "overview" && (
            <div className="space-y-5">
              {/* Score Breakdown */}
              <div className="rounded-[12px] bg-soft border border-border p-4 space-y-2.5 text-[0.875rem]">
                <div className="flex items-baseline justify-between pb-1 border-b border-border/70">
                  <div>
                    <h4 className="font-semibold text-ink">Risk priority score</h4>
                    <span className="text-[0.76rem] text-muted">
                      {alert.model_version
                        ? `Hybrid model: ${alert.model_version}`
                        : alert.facts.ml_status === "fallback"
                          ? "Rules-only fallback (model unavailable)"
                          : "Rules-only mode (ML disabled)"}
                    </span>
                  </div>
                  <div className="tabular-nums">
                    <span className="text-[1.6rem] font-bold text-ink">{alert.risk}</span>
                    <span className="text-muted text-[0.85rem]"> / 100</span>
                  </div>
                </div>

                <div className="flex justify-between text-secondary">
                  <span>Strongest rule ({breakdown?.strongest_rule || alert.rule_ids.at(-1)})</span>
                  <b className="text-ink tabular-nums">+{breakdown?.strongest_points ?? alert.rule_points}</b>
                </div>
                {(breakdown?.breadth_bonus ?? 0) > 0 && (
                  <div className="flex justify-between text-secondary">
                    <span>Breadth bonus (R1 + R2)</span>
                    <b className="text-ink tabular-nums">+{breakdown?.breadth_bonus}</b>
                  </div>
                )}
                {(breakdown?.asset_bonus ?? 0) > 0 && (
                  <div className="flex justify-between text-secondary">
                    <span>Critical asset ({alert.asset_ref})</span>
                    <b className="text-ink tabular-nums">+{breakdown?.asset_bonus}</b>
                  </div>
                )}
                {(breakdown?.volume_bonus ?? 0) > 0 && (
                  <div className="flex justify-between text-secondary">
                    <span>Volume bonus (≥10 failures)</span>
                    <b className="text-ink tabular-nums">+{breakdown?.volume_bonus}</b>
                  </div>
                )}
                <div className="flex justify-between text-secondary">
                  <span>
                    ML adjustment{" "}
                    {alert.model_score !== null ? `(p=${alert.model_score.toFixed(4)})` : "(not applied)"}
                  </span>
                  <b className="text-ink tabular-nums">+{breakdown?.ml_adjustment ?? 0}</b>
                </div>
              </div>

              {/* Facts & Ownership */}
              <div className="space-y-2.5 text-[0.875rem]">
                <div className="flex justify-between">
                  <span className="text-muted">Source IP</span>
                  <b className="text-ink tabular-nums">{edge ? "Not attributed" : alert.source_ip}</b>
                </div>
                <div className="flex justify-between">
                  <span className="text-muted">Target asset</span>
                  <b className="text-ink">{alert.facts.edge_asset_name || alert.asset_ref}</b>
                </div>
                <div className="flex justify-between">
                  <span className="text-muted">{edge ? "Observed episode opened (UTC)" : "5-min UTC window"}</span>
                  <b className="text-ink tabular-nums">{formatUtcDateTime(alert.window_start)}</b>
                </div>
                <div className="flex justify-between items-center">
                  <span className="text-muted">Owner</span>
                  {session?.user.role === "admin" && !isTerminal ? (
                    <select
                      aria-label="Reassign alert owner"
                      disabled={busy || !isOnline}
                      value={alert.owner_id || ""}
                      onChange={(e) => void handleReassign(e.target.value)}
                      className="rounded-[8px] border border-border bg-surface px-2.5 py-1 text-[0.84rem] text-ink"
                    >
                      <option value="" disabled>
                        Unassigned
                      </option>
                      {users
                        .filter((u) => u.active)
                        .map((u) => (
                          <option key={u.id} value={u.id}>
                            {u.handle} ({u.role})
                          </option>
                        ))}
                    </select>
                  ) : (
                    <b className="text-ink">{ownerName}</b>
                  )}
                </div>
                <div className="flex justify-between">
                  <span className="text-muted">Rule version · Record version</span>
                  <b className="text-ink tabular-nums">
                    {alert.rule_version} · v{alert.version}
                  </b>
                </div>
                {alert.disposition && (
                  <div className="rounded-[10px] bg-soft border border-border p-3 mt-2">
                    <div className="text-[0.76rem] font-semibold uppercase tracking-wider text-muted mb-1">
                      Disposition
                    </div>
                    <p className="text-[0.86rem] text-ink whitespace-pre-wrap">{alert.disposition}</p>
                  </div>
                )}
              </div>

              {/* Matched rules */}
              <div className="border-t border-border pt-4 space-y-3">
                <div className="text-[0.78rem] font-semibold uppercase tracking-wider text-muted">
                  Matched detection rules
                </div>
                {alert.rule_ids.map((rid) => {
                  const info = RULE_COPY[rid] || { title: rid, desc: "Rule matched." };
                  return (
                    <div key={rid} className="flex items-start gap-2.5">
                      <span className="h-8 w-8 rounded-[9px] bg-pale text-primary grid place-items-center shrink-0">
                        {rid === "R3" ? (
                          <LockKeyholeOpen className="h-4 w-4" />
                        ) : rid === "R2" ? (
                          <Users className="h-4 w-4" />
                        ) : (
                          <ShieldAlert className="h-4 w-4" />
                        )}
                      </span>
                      <div>
                        <div className="text-[0.9rem] font-semibold text-ink">{info.title}</div>
                        <p className="text-[0.82rem] text-muted">{info.desc}</p>
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          )}

          {tab === "evidence" && (
            <div>
              {loadingSub ? (
                <TableSkeleton rows={4} />
              ) : events.length === 0 ? (
                edge ? <div className="text-[0.875rem] space-y-2">
                  <p>{alert.facts.mitre_reason}</p>
                  {Object.entries(alert.facts.edge_evidence || {}).map(([k,v]) => <div key={k} className="flex justify-between gap-3"><span className="text-muted">{k.replaceAll("_"," ")}</span><span>{typeof v === "object" ? Object.entries(v as Record<string, unknown>).map(([n,c]) => n + ": " + String(c)).join(", ") : String(v)}</span></div>)}
                </div> : <p className="text-[0.875rem] text-muted py-4">No linked events found.</p>
              ) : (
                <div className="divide-y divide-border">
                  {events.map((ev) => (
                    <div
                      key={ev.event_ref}
                      className="grid grid-cols-[auto_1fr_auto] items-center gap-3 py-2.5 text-[0.85rem]"
                    >
                      <span
                        className="h-7 w-7 rounded-[8px] grid place-items-center shrink-0"
                        style={{
                          color: ev.outcome === "failure" ? "var(--red)" : "var(--success)",
                          backgroundColor:
                            ev.outcome === "failure"
                              ? "color-mix(in srgb, var(--red) 10%, var(--surface))"
                              : "color-mix(in srgb, var(--success) 10%, var(--surface))",
                        }}
                      >
                        {ev.outcome === "failure" ? <X className="h-3.5 w-3.5" /> : <Check className="h-3.5 w-3.5" />}
                      </span>
                      <div className="min-w-0">
                        <div className="font-semibold text-ink truncate">
                          {titleCase(ev.outcome)} · {ev.user_ref}
                        </div>
                        <div className="text-[0.78rem] text-muted truncate">
                          {ev.source_ip} · {ev.asset_ref}
                        </div>
                      </div>
                      <div className="text-right tabular-nums">
                        <div className="text-[0.8rem] font-medium text-secondary">
                          {formatUtcTime(ev.occurred_at)} UTC
                        </div>
                        <div className="text-[0.74rem] text-muted">{ev.event_ref}</div>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}

          {tab === "notes" && (
            <div className="space-y-4">
              {canEdit && alert.state !== "new" ? (
                <form onSubmit={handleSaveNote} className="space-y-2.5">
                  <label className="block text-[0.85rem] font-medium text-ink">
                    Append investigation note
                    <textarea
                      required
                      maxLength={2000}
                      value={noteDraft}
                      onChange={(e) => setNoteDraft(e.target.value)}
                      placeholder="Document evidence, alternative benign explanations, or verification steps…"
                      className="mt-1.5 w-full min-h-[88px] rounded-[9px] border border-border bg-surface px-3 py-2 text-[0.9rem] text-ink placeholder:text-muted"
                    />
                  </label>
                  <Button type="submit" variant="primary" size="sm" disabled={busy || !noteDraft.trim()}>
                    Save permanent note
                  </Button>
                </form>
              ) : (
                <p className="text-[0.84rem] text-muted bg-soft border border-border rounded-[10px] p-3">
                  {alert.state === "new"
                    ? "Claim this alert first to record append-only investigation notes."
                    : isTerminal
                      ? "This alert is closed. Notes are locked."
                      : "Only the assigned owner or an administrator can add notes."}
                </p>
              )}

              <div className="space-y-2.5">
                {notes.length === 0 ? (
                  <p className="text-[0.85rem] text-muted">No notes recorded yet.</p>
                ) : (
                  notes.map((n) => (
                    <div key={n.id} className="rounded-[10px] bg-soft border border-border p-3 space-y-1">
                      <div className="text-[0.76rem] text-muted flex justify-between gap-2">
                        <span className="font-semibold text-secondary">
                          {userMap[n.author_id]?.handle || n.author_id.slice(0, 8)}
                        </span>
                        <span className="tabular-nums">{formatUtcDateTime(n.created_at)}</span>
                      </div>
                      <p className="text-[0.875rem] text-ink whitespace-pre-wrap break-words">{n.body}</p>
                    </div>
                  ))
                )}
              </div>
            </div>
          )}
        </div>
      </Drawer>

      {/* Escalate Modal */}
      <Modal
        open={escalateOpen}
        onClose={() => setEscalateOpen(false)}
        title="Escalate alert to incident"
      >
        <form onSubmit={handleEscalateSubmit} className="p-5 space-y-4">
          <div className="flex gap-2">
            <Button
              variant={escalateMode === "new" ? "primary" : "default"}
              size="sm"
              onClick={() => setEscalateMode("new")}
            >
              New incident
            </Button>
            <Button
              variant={escalateMode === "existing" ? "primary" : "default"}
              size="sm"
              disabled={openCases.length === 0}
              onClick={() => setEscalateMode("existing")}
            >
              Attach to open case ({openCases.length})
            </Button>
          </div>

          {escalateMode === "new" ? (
            <label className="block text-[0.875rem] font-medium text-ink">
              Incident title
              <input
                type="text"
                required
                maxLength={120}
                value={caseTitle}
                onChange={(e) => setCaseTitle(e.target.value)}
                className="mt-1.5 w-full rounded-[9px] border border-border bg-surface px-3 py-2.5 text-[0.92rem] text-ink"
              />
            </label>
          ) : (
            <label className="block text-[0.875rem] font-medium text-ink">
              Select open or investigating case
              <select
                value={targetCaseId}
                onChange={(e) => setTargetCaseId(e.target.value)}
                className="mt-1.5 w-full rounded-[9px] border border-border bg-surface px-3 py-2.5 text-[0.92rem] text-ink"
              >
                {openCases.map((c) => (
                  <option key={c.id} value={c.id}>
                    {c.title} ({titleCase(c.state)})
                  </option>
                ))}
              </select>
            </label>
          )}

          <div className="flex justify-end gap-2 pt-2">
            <Button variant="default" onClick={() => setEscalateOpen(false)}>
              Cancel
            </Button>
            <Button type="submit" variant="primary" disabled={busy}>
              {escalateMode === "new" ? "Create & escalate" : "Link alert"}
            </Button>
          </div>
        </form>
      </Modal>

      {/* Resolve Modal */}
      <Modal
        open={resolveOpen}
        onClose={() => setResolveOpen(false)}
        title="Close alert investigation"
      >
        <form onSubmit={handleResolveSubmit} className="p-5 space-y-4">
          <label className="block text-[0.875rem] font-medium text-ink">
            Outcome
            <select
              value={dispositionChoice}
              onChange={(e) => setDispositionChoice(e.target.value as "resolved" | "false_positive")}
              className="mt-1.5 w-full rounded-[9px] border border-border bg-surface px-3 py-2.5 text-[0.92rem] text-ink"
            >
              <option value="resolved">Resolved (confirmed issue handled)</option>
              <option value="false_positive">False positive (benign explanation verified)</option>
            </select>
          </label>
          <label className="block text-[0.875rem] font-medium text-ink">
            Disposition reason (required)
            <textarea
              required
              maxLength={2000}
              value={dispositionText}
              onChange={(e) => setDispositionText(e.target.value)}
              placeholder="Explain the verified evidence and outcome…"
              className="mt-1.5 w-full min-h-[100px] rounded-[9px] border border-border bg-surface px-3 py-2.5 text-[0.92rem] text-ink"
            />
          </label>
          <div className="flex justify-end gap-2">
            <Button variant="default" onClick={() => setResolveOpen(false)}>
              Cancel
            </Button>
            <Button type="submit" variant="primary" disabled={busy || !dispositionText.trim()}>
              Confirm closure
            </Button>
          </div>
        </form>
      </Modal>
    </>
  );
}
