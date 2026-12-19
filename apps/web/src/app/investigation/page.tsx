"use client";

import React, { Suspense, useCallback, useEffect, useRef, useState } from "react";
import Link from "next/link";
import { useSearchParams } from "next/navigation";
import {
  Check,
  ChevronRight,
  MessageSquareText,
  PanelRight,
  ShieldCheck,
  X,
} from "lucide-react";
import { api } from "@/lib/api";
import type { Alert, CopilotAskResponse, CopilotPreviewResponse, CopilotStatus, EventRecord, User } from "@/lib/types";
import { formatUtcTime, titleCase } from "@/lib/utils";
import { useSocStore } from "@/store/use-soc-store";
import { AlertDrawer } from "@/components/features/alert-drawer";
import { AlertStateBadge, SeverityBadge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Modal } from "@/components/ui/dialog";
import { EmptyState } from "@/components/ui/empty-state";
import { TableSkeleton } from "@/components/ui/skeleton";

const SEV_VAR: Record<string, string> = {
  critical: "var(--red)",
  high: "var(--orange)",
  medium: "var(--amber)",
  low: "var(--success)",
  informational: "var(--muted)",
};

const RULE_NAMES: Record<string, string> = {
  R1: "Repeated failures",
  R2: "Multiple accounts",
  R3: "Success after failures",
};

function InvestigationContent() {
  const searchParams = useSearchParams();
  const requestedAlertId = searchParams.get("alert");
  const { dataMode } = useSocStore();
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [users, setUsers] = useState<User[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [events, setEvents] = useState<EventRecord[]>([]);
  const [selectedEventIdx, setSelectedEventIdx] = useState<number | null>(null);
  const [drawerAlert, setDrawerAlert] = useState<Alert | null>(null);
  const [loading, setLoading] = useState(true);

  const [copilotStatus, setCopilotStatus] = useState<CopilotStatus | null>(null);
  const [lang, setLang] = useState<"en" | "hinglish">("en");
  const [depth, setDepth] = useState<"analyst" | "beginner">("analyst");
  const [tab, setTab] = useState<0 | 1 | 2>(0);
  const [copilotText, setCopilotText] = useState<string>("");
  const [copilotProviderLabel, setCopilotProviderLabel] = useState<string>("Rules explanation");
  const [copilotBusy, setCopilotBusy] = useState(false);
  const [askResult, setAskResult] = useState<CopilotAskResponse | null>(null);
  const [previewData, setPreviewData] = useState<CopilotPreviewResponse | null>(null);
  const [previewOpen, setPreviewOpen] = useState(false);
  const [previewBusy, setPreviewBusy] = useState(false);
  const [geminiBusy, setGeminiBusy] = useState(false);

  const abortRef = useRef<AbortController | null>(null);

  const loadAlerts = useCallback(async () => {
    setLoading(true);
    try {
      const [alRes, usrRes, st] = await Promise.all([
        api.listAlerts({ data_mode: dataMode, limit: 20 }),
        api.listUsers(false, 100),
        api.getCopilotStatus().catch(() => null),
      ]);
      setAlerts(alRes.items);
      setUsers(usrRes.items);
      if (st) {
        setCopilotStatus(st);
        setCopilotProviderLabel(st.provider_label || "Rules explanation");
      }
      if (alRes.items.length > 0) {
        // Respect explicit ?alert=<id>, else default to 85-pt payroll reference alert, else top risk alert
        const requested = requestedAlertId ? alRes.items.find((a) => a.id === requestedAlertId) : null;
        const preferred = requested || alRes.items.find((a) => a.risk === 85) || alRes.items[0];
        setSelectedId((prev) =>
          requested ? requested.id : prev && alRes.items.some((x) => x.id === prev) ? prev : preferred.id
        );
      } else {
        setSelectedId(null);
        setEvents([]);
      }
    } finally {
      setLoading(false);
    }
  }, [dataMode, requestedAlertId]);

  useEffect(() => {
    void loadAlerts();
  }, [loadAlerts]);

  const activeAlert = alerts.find((a) => a.id === selectedId) || alerts[0] || null;

  useEffect(() => {
    if (!activeAlert) return;
    let cancelled = false;
    setSelectedEventIdx(null);
    api
      .listAlertEvents(activeAlert.id, 100)
      .then((res) => {
        if (!cancelled) setEvents(res.items);
      })
      .catch(() => {
        if (!cancelled) setEvents([]);
      });
    return () => {
      cancelled = true;
    };
  }, [activeAlert]);

  // Cancel stale Copilot/Gemini queries whenever alert, language, depth, or tab changes
  useEffect(() => {
    abortRef.current?.abort();
    setAskResult(null);
    setPreviewData(null);
    setPreviewOpen(false);
    return () => {
      abortRef.current?.abort();
    };
  }, [activeAlert?.id, lang, depth, tab]);

  const currentIntent = tab === 0 ? "explain_alert" : tab === 1 ? "why_score" : "next_check";

  const handleOpenGeminiPreview = async () => {
    if (!activeAlert) return;
    abortRef.current?.abort();
    const ctrl = new AbortController();
    abortRef.current = ctrl;
    setPreviewBusy(true);
    try {
      const pv = await api.previewCopilot(
        {
          alert_id: activeAlert.id,
          alert_version: activeAlert.version,
          intent: currentIntent,
          language: lang,
          level: depth,
        },
        ctrl.signal
      );
      if (ctrl.signal.aborted) return;
      setPreviewData(pv);
      setPreviewOpen(true);
    } catch {
      if (!ctrl.signal.aborted) {
        setCopilotProviderLabel("Rules explanation · preview unavailable");
      }
    } finally {
      if (!ctrl.signal.aborted) setPreviewBusy(false);
    }
  };

  const handleConfirmGeminiSend = async () => {
    if (!activeAlert || !previewData?.preview_token) return;
    abortRef.current?.abort();
    const ctrl = new AbortController();
    abortRef.current = ctrl;
    setGeminiBusy(true);
    try {
      const res = await api.askCopilot(
        {
          alert_id: activeAlert.id,
          alert_version: activeAlert.version,
          intent: currentIntent,
          language: lang,
          level: depth,
          mode: "gemini",
          preview_token: previewData.preview_token,
          client_request_id: `ui-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
        },
        ctrl.signal
      );
      if (ctrl.signal.aborted) return;
      setAskResult(res);
      setCopilotProviderLabel(res.label);
      setPreviewOpen(false);
      setPreviewData(null);
    } catch {
      if (!ctrl.signal.aborted) {
        setCopilotProviderLabel("Rules fallback · request failed");
        setPreviewOpen(false);
      }
    } finally {
      if (!ctrl.signal.aborted) setGeminiBusy(false);
    }
  };

  const runLiveCopilotCheck = async () => {
    if (!activeAlert) return;
    abortRef.current?.abort();
    const ctrl = new AbortController();
    abortRef.current = ctrl;
    setCopilotBusy(true);
    setCopilotText("");

    try {
      const prompt =
        tab === 0
          ? "What happened in this alert?"
          : tab === 1
            ? `Explain why this alert scored ${activeAlert.risk}.`
            : "What should I check next? Does this prove account takeover?";
      const conv = await api.createConversation({
        title: `Investigate ${activeAlert.asset_ref} ${activeAlert.risk}`,
        mode: depth,
        language: lang,
        data_mode: dataMode,
        context_type: "alert",
        context_id: activeAlert.id,
      });
      if (ctrl.signal.aborted) return;
      let acc = "";
      await api.streamCopilotMessage(
        conv.id,
        prompt,
        (chunk) => {
          if (ctrl.signal.aborted) return;
          acc += chunk;
          setCopilotText(acc);
        },
        (meta) => {
          if (ctrl.signal.aborted) return;
          setCopilotProviderLabel(
            String(meta.structured_json?.provider_label || "") ||
              (meta.provider === "deterministic" ? "Rules explanation" : `${meta.provider} · ${meta.model_name || ""}`)
          );
        },
        ctrl.signal
      );
    } catch {
      if (!ctrl.signal.aborted) {
        setCopilotProviderLabel("Unavailable");
      }
    } finally {
      if (!ctrl.signal.aborted) setCopilotBusy(false);
    }
  };

  if (loading) {
    return (
      <div className="space-y-4">
        <h1 className="text-[1.75rem] font-semibold tracking-[-0.04em] text-ink">Investigation</h1>
        <TableSkeleton rows={5} />
      </div>
    );
  }

  if (!activeAlert) {
    return (
      <div className="space-y-4">
        <h1 className="text-[1.75rem] font-semibold tracking-[-0.04em] text-ink">Investigation</h1>
        <Card className="p-6">
          <EmptyState
            icon={<ShieldCheck className="h-6 w-6 text-primary" />}
            title={`No alerts in ${titleCase(dataMode)} mode`}
            description="Import demo.csv in Imports or start the Demo Simulator to inspect evidence-backed alerts."
            action={
              <Link href="/imports">
                <Button variant="primary">Import logs</Button>
              </Link>
            }
          />
        </Card>
      </div>
    );
  }

  // Canonical server-derived facts (fallback computed from stored alert record without inventing anything)
  const bd = activeAlert.facts.score_breakdown;
  const strongestRule = activeAlert.rule_ids[activeAlert.rule_ids.length - 1] || "R1";
  const strongestPts = bd?.strongest_points ?? activeAlert.rule_points;
  const pointsRows = [
    { label: `${strongestRule} · ${RULE_NAMES[strongestRule] || strongestRule}`, pts: strongestPts },
    { label: "R1 + R2 · Account breadth", pts: bd?.breadth_bonus ?? 0 },
    { label: "Critical asset", pts: bd?.asset_bonus ?? 0 },
    { label: "10+ failures", pts: bd?.volume_bonus ?? 0 },
    { label: "ML adjustment", pts: bd?.ml_adjustment ?? 0 },
  ].filter((r) => r.pts > 0);

  const eqStr = pointsRows.map((r) => r.pts).join(" + ") + " = " + activeAlert.risk;
  const fails = events.filter((e) => e.outcome === "failure");
  const succs = events.filter((e) => e.outcome === "success");
  const hasR3 = activeAlert.rule_ids.includes("R3");
  let timingSummary =
    lang === "hinglish"
      ? `${titleCase(activeAlert.asset_ref)} par ${activeAlert.facts.failure_count ?? fails.length} login failures aur ${activeAlert.facts.success_count ?? succs.length} success record hue.`
      : `${activeAlert.facts.failure_count ?? fails.length} failed sign-in(s) and ${activeAlert.facts.success_count ?? succs.length} successful sign-in(s) recorded on ${titleCase(activeAlert.asset_ref)}.`;

  if (fails.length === 5 && succs.length === 1 && events.length === 6) {
    const f0 = Date.parse(fails[0].occurred_at);
    const f4 = Date.parse(fails[4].occurred_at);
    const s0 = Date.parse(succs[0].occurred_at);
    const span = Math.round((f4 - f0) / 1000);
    const wait = Math.round((s0 - f4) / 1000);
    if (Number.isFinite(span) && Number.isFinite(wait) && wait > 0) {
      timingSummary =
        lang === "hinglish"
          ? `${titleCase(activeAlert.asset_ref)} ke ek account par ${span} seconds mein 5 login attempts fail hue. ${wait} seconds baad usi account par login successful hua.`
          : `One ${titleCase(activeAlert.asset_ref)} account had five failed sign-ins spanning ${span} seconds. A sign-in to that account succeeded ${wait} seconds later.`;
    }
  }

  const whyText =
    lang === "hinglish"
      ? `${eqStr}. Strongest rule ${strongestRule} (${strongestPts} pts) base score set karta hai.` +
        (activeAlert.rule_ids.includes("R1") && hasR3 ? " R1 dobara add nahi hota." : "") +
        " Risk score review priority hai, compromise probability nahi."
      : `${eqStr}. ${strongestRule} sets the base score (${strongestPts} pts).` +
        (activeAlert.rule_ids.includes("R1") && hasR3 ? " R1 triggered too, but is not added a second time." : "") +
        " Risk points prioritize review order and are not a probability of compromise.";

  const nextText =
    lang === "hinglish"
      ? "Account owner se login verify karo. Agar MFA ya device records hain, time aur device match karo. Jo confirm ho use Notes mein likho."
      : hasR3
        ? "Verify the sign-in timestamp with the account owner and cross-check MFA or session records where available. Record confirmed findings in Notes."
        : "Check whether the failures reflect mistyped credentials, shared NAT gateways, or expected service retries before escalating.";

  const uncertaintyText =
    lang === "hinglish"
      ? "Sirf login events se account takeover confirm nahi hota. Legitimate password retry bhi possible hai."
      : hasR3
        ? "This sequence needs review, but a legitimate user retrying a password remains possible. Login records alone cannot confirm account takeover."
        : "These failures deserve review, though the alert does not establish unauthorized access.";

  const tabTitles =
    lang === "hinglish"
      ? ["Kya hua?", `Score ${activeAlert.risk} kyun?`, "Ab kya karein?"]
      : ["What happened?", `Why ${activeAlert.risk}?`, "Next checks"];
  const tabAnswers = [timingSummary, whyText, nextText];

  const levColor = SEV_VAR[activeAlert.severity] || "var(--blue)";
  const topFour = alerts.slice(0, 4);
  const pickedEvent = selectedEventIdx !== null ? events[selectedEventIdx] : null;

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <div className="flex items-center gap-2.5 flex-wrap">
            <h1 className="text-[1.75rem] sm:text-[2.05rem] font-semibold tracking-[-0.045em] text-ink">
              Investigation
            </h1>
            <span className="px-2.5 py-0.5 rounded-full text-[0.75rem] font-semibold bg-soft border border-border text-secondary">
              {dataMode === "demo" ? "Demo Mode · Synthetic" : "Live Mode"}
            </span>
          </div>
          <p className="text-[0.875rem] text-muted mt-1">
            Evidence-backed alert walkthrough with canonical score math and read-only Copilot guidance.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Link href="/">
            <Button variant="default" size="sm">View overview</Button>
          </Link>
          <Link href="/monitoring">
            <Button variant="primary" size="sm">Live monitoring</Button>
          </Link>
        </div>
      </div>

      {/* 4-Card Alert Switcher */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
        {topFour.map((al) => {
          const active = al.id === activeAlert.id;
          const c = SEV_VAR[al.severity] || "var(--blue)";
          return (
            <button
              key={al.id}
              type="button"
              aria-pressed={active}
              onClick={() => {
                setSelectedId(al.id);
                setTab(0);
                setCopilotText("");
              }}
              className={`flex items-center gap-3 rounded-[13px] border p-3.5 text-left transition-all ${
                active
                  ? "border-primary bg-pale shadow-[inset_0_0_0_1px_var(--primary)]"
                  : "border-border bg-surface hover:border-primary/40"
              }`}
            >
              <span
                className="h-11 w-11 rounded-[11px] grid place-items-center font-semibold text-[1.1rem] tabular-nums shrink-0"
                style={{
                  color: c,
                  backgroundColor: `color-mix(in srgb, ${c} 12%, var(--surface))`,
                }}
              >
                {al.risk}
              </span>
              <div className="min-w-0">
                <div className="font-semibold text-[0.92rem] text-ink truncate">
                  {titleCase(al.asset_ref)}
                </div>
                <div className="text-[0.75rem] text-muted tabular-nums truncate">
                  {al.rule_ids.join(" · ")} · {al.id.slice(0, 8)}
                </div>
              </div>
            </button>
          );
        })}
      </div>

      {/* Split Facts + Contextual Copilot */}
      <div className="grid grid-cols-1 lg:grid-cols-[1fr_1.07fr] gap-5 items-stretch">
        {/* Left: Canonical Evidence & Risk Breakdown */}
        <Card className="p-5 sm:p-6 flex flex-col gap-5">
          <div className="flex items-center gap-4 sm:gap-5">
            <div
              className="w-[96px] sm:w-[112px] aspect-square rounded-full p-2 grid place-items-center shrink-0"
              style={{
                background: `conic-gradient(${levColor} ${activeAlert.risk}%, var(--soft) 0)`,
              }}
            >
              <div className="w-full h-full rounded-full bg-surface flex flex-col items-center justify-center">
                <span className="text-[1.9rem] sm:text-[2.1rem] font-semibold tracking-[-0.05em] leading-none tabular-nums text-ink">
                  {activeAlert.risk}
                </span>
                <span className="text-[0.69rem] text-muted mt-1">Risk / 100</span>
              </div>
            </div>
            <div className="min-w-0 space-y-1.5">
              <div className="flex items-center gap-2 flex-wrap">
                <SeverityBadge severity={activeAlert.severity} />
                <span className="text-[0.76rem] text-muted tabular-nums">{activeAlert.id.slice(0, 8)}</span>
              </div>
              <h2 className="text-[1.15rem] sm:text-[1.3rem] font-semibold tracking-[-0.03em] text-ink">
                {activeAlert.rule_ids.includes("R3") && activeAlert.rule_ids.includes("R2")
                  ? "Multi-account login followed by success"
                  : activeAlert.rule_ids.includes("R3")
                    ? "Success after repeated failures"
                    : activeAlert.rule_ids.includes("R2")
                      ? "Failed logins across multiple accounts"
                      : "Repeated login failures"}
              </h2>
              <p className="text-[0.8rem] text-muted tabular-nums">
                {titleCase(activeAlert.asset_ref)} · {activeAlert.source_ip}
              </p>
            </div>
          </div>

          <div className="rounded-[12px] bg-soft border border-border p-4 space-y-2 text-[0.87rem]">
            {pointsRows.map((row) => (
              <div key={row.label} className="flex justify-between gap-2 text-secondary">
                <span>{row.label}</span>
                <b className="text-ink tabular-nums">+{row.pts}</b>
              </div>
            ))}
          </div>

          {/* Interactive Sign-in Sequence Dot Timeline */}
          <div className="space-y-2">
            <div className="flex items-center justify-between">
              <h3 className="text-[0.92rem] font-semibold text-ink">Sign-in sequence</h3>
              <button
                type="button"
                onClick={() => setDrawerAlert(activeAlert)}
                className="text-[0.8rem] text-primary font-medium hover:underline inline-flex items-center gap-1"
              >
                {events.length} events <ChevronRight className="h-3.5 w-3.5" />
              </button>
            </div>
            <div className="relative flex items-center justify-between gap-1 py-2">
              <div className="absolute left-3 right-3 h-[2px] bg-border" aria-hidden="true" />
              {events.slice(0, 12).map((ev, i) => {
                const isFail = ev.outcome === "failure";
                const c = isFail ? "var(--red)" : "var(--success)";
                return (
                  <button
                    key={ev.event_ref}
                    type="button"
                    title={`${ev.event_ref} · ${formatUtcTime(ev.occurred_at)} UTC`}
                    aria-label={`Inspect event ${i + 1} ${ev.outcome}`}
                    onClick={() => setSelectedEventIdx(selectedEventIdx === i ? null : i)}
                    className="relative z-10 h-7 w-7 rounded-full grid place-items-center border transition-transform hover:scale-110"
                    style={{
                      color: c,
                      borderColor: `color-mix(in srgb, ${c} 45%, var(--surface))`,
                      backgroundColor: `color-mix(in srgb, ${c} 12%, var(--surface))`,
                    }}
                  >
                    {isFail ? <X className="h-3.5 w-3.5" /> : <Check className="h-3.5 w-3.5" />}
                  </button>
                );
              })}
            </div>
            <div className="flex justify-between text-[0.75rem] text-muted tabular-nums">
              <span>{events[0] ? `${formatUtcTime(events[0].occurred_at)} UTC` : "—"}</span>
              <span>
                {events.length > 12
                  ? `First 12 of ${events.length}`
                  : events[events.length - 1]
                    ? `${formatUtcTime(events[events.length - 1].occurred_at)} UTC`
                    : "—"}
              </span>
            </div>
            {pickedEvent && (
              <div className="rounded-[10px] border border-border bg-soft px-3.5 py-2.5 text-[0.8rem] flex justify-between gap-3">
                <span className="font-medium text-ink">
                  {titleCase(pickedEvent.outcome)} · {pickedEvent.user_ref} ({pickedEvent.event_ref})
                </span>
                <span className="text-muted tabular-nums">{formatUtcTime(pickedEvent.occurred_at)} UTC</span>
              </div>
            )}
          </div>

          <div className="mt-auto pt-2 flex items-center justify-between gap-3 flex-wrap">
            <AlertStateBadge state={activeAlert.state} />
            <Button variant="default" size="sm" onClick={() => setDrawerAlert(activeAlert)}>
              <PanelRight className="h-3.5 w-3.5" />
              Open alert
            </Button>
          </div>
        </Card>

        {/* Right: Contextual Read-Only Copilot */}
        <Card className="p-5 sm:p-6 flex flex-col gap-5 bg-gradient-to-br from-pale/70 via-surface to-surface">
          <div className="flex items-start justify-between gap-3 flex-wrap">
            <div className="flex items-center gap-3">
              <span className="h-10 w-10 rounded-[12px] bg-primary text-white grid place-items-center shrink-0">
                <MessageSquareText className="h-5 w-5" />
              </span>
              <div>
                <h2 className="text-[1.12rem] font-semibold tracking-[-0.02em] text-ink">SOCMind Copilot</h2>
                <div className="text-[0.76rem] text-muted">
                  {copilotProviderLabel}
                  {copilotStatus?.provider === "deterministic" ? " · No LLM" : ""}
                </div>
              </div>
            </div>

            <div className="flex items-center gap-2">
              <div className="inline-flex rounded-[9px] border border-border bg-soft p-0.5 text-[0.74rem]" role="group" aria-label="Language">
                <button
                  type="button"
                  aria-pressed={lang === "en"}
                  onClick={() => setLang("en")}
                  className={`px-2.5 py-1 rounded-[7px] font-medium ${lang === "en" ? "bg-surface text-primary shadow-sm" : "text-muted"}`}
                >
                  English
                </button>
                <button
                  type="button"
                  aria-pressed={lang === "hinglish"}
                  onClick={() => setLang("hinglish")}
                  className={`px-2.5 py-1 rounded-[7px] font-medium ${lang === "hinglish" ? "bg-surface text-primary shadow-sm" : "text-muted"}`}
                >
                  Hinglish
                </button>
              </div>
              <div className="inline-flex rounded-[9px] border border-border bg-soft p-0.5 text-[0.74rem]" role="group" aria-label="Depth">
                <button
                  type="button"
                  aria-pressed={depth === "analyst"}
                  onClick={() => setDepth("analyst")}
                  className={`px-2 py-1 rounded-[7px] font-medium ${depth === "analyst" ? "bg-surface text-primary shadow-sm" : "text-muted"}`}
                >
                  Analyst
                </button>
                <button
                  type="button"
                  aria-pressed={depth === "beginner"}
                  onClick={() => setDepth("beginner")}
                  className={`px-2 py-1 rounded-[7px] font-medium ${depth === "beginner" ? "bg-surface text-primary shadow-sm" : "text-muted"}`}
                >
                  Beginner
                </button>
              </div>
            </div>
          </div>

          <div className="flex flex-wrap gap-1.5 border-b border-border pb-3">
            {tabTitles.map((title, idx) => (
              <button
                key={title}
                type="button"
                aria-pressed={tab === idx}
                onClick={() => {
                  setTab(idx as 0 | 1 | 2);
                  setCopilotText("");
                }}
                className={`px-3 py-1.5 rounded-[8px] text-[0.8rem] font-medium transition-colors ${
                  tab === idx
                    ? "bg-tint text-primary font-semibold"
                    : "text-secondary hover:bg-soft hover:text-ink"
                }`}
              >
                {title}
              </button>
            ))}
          </div>

          <div className="space-y-3" aria-live="polite">
            <h3 className="text-[0.95rem] font-semibold text-ink">{tabTitles[tab]}</h3>
            <p className="text-[0.9rem] leading-relaxed text-secondary">
              {copilotText ? copilotText.slice(0, 420) : tabAnswers[tab]}
            </p>
            <div className="flex flex-wrap gap-2">
              <button
                type="button"
                onClick={() => setDrawerAlert(activeAlert)}
                className="inline-flex items-center gap-1 rounded-[7px] border border-border bg-surface px-2.5 py-1 text-[0.77rem] font-medium text-primary hover:border-primary"
              >
                {events.length} events
              </button>
              {activeAlert.rule_ids.map((rid) => (
                <Link
                  key={rid}
                  href="/rules"
                  className="inline-flex items-center rounded-[7px] border border-border bg-surface px-2.5 py-1 text-[0.77rem] font-medium text-primary hover:border-primary"
                >
                  {rid}
                </Link>
              ))}
              <Button variant="default" size="sm" onClick={() => void runLiveCopilotCheck()} disabled={copilotBusy}>
                {copilotBusy ? "Checking…" : "Explain locally"}
              </Button>
              {dataMode === "live" ? (
                <span className="inline-flex items-center rounded-[7px] border border-border bg-soft px-2.5 py-1 text-[0.76rem] font-medium text-muted">
                  Local analysis only
                </span>
              ) : (
                <Button
                  variant="primary"
                  size="sm"
                  onClick={() => void handleOpenGeminiPreview()}
                  disabled={previewBusy || geminiBusy}
                >
                  {previewBusy ? "Preparing…" : "Ask Gemini"}
                </Button>
              )}
            </div>

            {askResult?.gemini_suggestion && (
              <div className="rounded-[10px] border border-primary/30 bg-surface p-3.5 space-y-1.5">
                <div className="flex items-center justify-between gap-2 text-[0.74rem]">
                  <span className="font-semibold text-primary">Gemini suggested this check</span>
                  <span className="text-muted tabular-nums">
                    {askResult.model_reported || askResult.model_configured} · {askResult.latency_ms} ms
                  </span>
                </div>
                <div className="text-[0.88rem] font-medium text-ink">
                  {askResult.gemini_suggestion.question}
                </div>
                <div className="text-[0.77rem] text-secondary">
                  {askResult.gemini_suggestion.check_meaning} · Citations:{" "}
                  {askResult.gemini_suggestion.evidence_refs.join(", ")}
                </div>
                <div className="text-[0.72rem] text-muted">
                  Numeric score &amp; rules calculated by SOCMind ({askResult.local_explanation.score_equation}).
                </div>
              </div>
            )}
          </div>

          <div className="border-l-[3px] border-primary pl-3.5 py-0.5">
            <h3 className="text-[0.86rem] font-semibold text-ink">
              {lang === "hinglish" ? "Kya confirm nahi hai" : "What remains uncertain"}
            </h3>
            <p className="text-[0.83rem] text-secondary mt-1">{uncertaintyText}</p>
          </div>

          <div className="mt-auto pt-2 flex items-center justify-between gap-2 text-[0.78rem] text-muted flex-wrap">
            <span>{dataMode === "demo" ? "Synthetic data · Read-only" : "Authorized live scope · Read-only"}</span>
            <Link href="/copilot" className="text-primary font-semibold hover:underline">
              Open full Copilot workspace →
            </Link>
          </div>
        </Card>
      </div>

      <AlertDrawer
        alert={drawerAlert}
        users={users}
        onClose={() => setDrawerAlert(null)}
        onUpdated={(updated) => {
          setDrawerAlert(updated);
          setAlerts((prev) => prev.map((x) => (x.id === updated.id ? updated : x)));
        }}
      />

      <Modal
        open={previewOpen}
        title="Review synthetic summary before sending to Google Gemini"
        onClose={() => {
          setPreviewOpen(false);
          setPreviewData(null);
        }}
      >
        {previewData && (
          <div className="space-y-4 text-[0.85rem]">
            <p className="text-secondary leading-relaxed">{previewData.disclosure}</p>
            <div className="flex flex-wrap gap-2 text-[0.75rem]">
              <span className="rounded-[6px] bg-soft border border-border px-2 py-0.5 text-ink font-medium">
                Model: {previewData.model}
              </span>
              <span className="rounded-[6px] bg-soft border border-border px-2 py-0.5 text-ink font-medium">
                Scope: {previewData.data_scope}
              </span>
              <span className="rounded-[6px] bg-soft border border-border px-2 py-0.5 text-ink font-medium tabular-nums">
                Allowance: {previewData.allowance.run_remaining}/{previewData.allowance.run_cap} run ·{" "}
                {previewData.allowance.daily_remaining}/{previewData.allowance.daily_cap} today
              </span>
            </div>
            <pre className="rounded-[10px] border border-border bg-soft p-3 text-[0.76rem] overflow-x-auto text-ink">
              {JSON.stringify(previewData.summary, null, 2)}
            </pre>
            {!previewData.eligible && (
              <div
                role="status"
                className="rounded-[9px] border border-amber/35 bg-amber/10 px-3 py-2 text-[0.8rem] text-ink"
              >
                Cloud request unavailable ({previewData.reason_code?.replaceAll("_", " ") || "disabled"}).
                Use local explanation instead — zero data will leave this laptop.
              </div>
            )}
            <div className="flex justify-end gap-2">
              <Button
                variant="default"
                size="sm"
                onClick={() => {
                  setPreviewOpen(false);
                  setPreviewData(null);
                }}
              >
                Explain locally
              </Button>
              {previewData.eligible && previewData.preview_token && (
                <Button
                  variant="primary"
                  size="sm"
                  disabled={geminiBusy}
                  onClick={() => void handleConfirmGeminiSend()}
                >
                  {geminiBusy ? "Sending…" : "Send synthetic summary"}
                </Button>
              )}
            </div>
          </div>
        )}
      </Modal>
    </div>
  );
}

export default function InvestigationPage() {
  return (
    <Suspense fallback={<TableSkeleton rows={5} />}>
      <InvestigationContent />
    </Suspense>
  );
}
