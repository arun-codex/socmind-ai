"use client";

import React, { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { Bell, CheckCheck, SlidersHorizontal } from "lucide-react";
import { api } from "@/lib/api";
import type { NotificationItem, NotificationPrefs } from "@/lib/types";
import { formatUtcTime, titleCase } from "@/lib/utils";
import { useSocStore } from "@/store/use-soc-store";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { useToast } from "@/components/ui/toast";

const SEV_STYLE: Record<string, string> = {
  critical: "bg-rose-500/15 text-rose-600 dark:text-rose-300 border-rose-500/30",
  high: "bg-orange-500/15 text-orange-600 dark:text-orange-300 border-orange-500/30",
  medium: "bg-amber-500/15 text-amber-600 dark:text-amber-300 border-amber-500/30",
  low: "bg-emerald-500/15 text-emerald-600 dark:text-emerald-300 border-emerald-500/30",
  info: "bg-blue-500/15 text-blue-600 dark:text-blue-300 border-blue-500/30",
};

export default function NotificationsPage() {
  const { notify } = useToast();
  const { dataMode } = useSocStore();

  const [items, setItems] = useState<NotificationItem[]>([]);
  const [unreadCount, setUnreadCount] = useState(0);
  const [severityFilter, setSeverityFilter] = useState("");
  const [unreadOnly, setUnreadOnly] = useState(false);
  const [loading, setLoading] = useState(true);
  const [prefs, setPrefs] = useState<NotificationPrefs>({
    min_severity: "medium",
    browser_push: false,
    sound_enabled: false,
    cooldown_seconds: 120,
  });

  const load = useCallback(async () => {
    try {
      const [notifs, p] = await Promise.all([
        api.listNotifications({
          data_mode: dataMode,
          severity: severityFilter || undefined,
          unread_only: unreadOnly || undefined,
        }),
        api.getNotificationPrefs(),
      ]);
      setItems(notifs.items);
      setUnreadCount(notifs.unread_count);
      setPrefs(p);
    } catch {
      notify("Could not load notifications", "error");
    } finally {
      setLoading(false);
    }
  }, [dataMode, notify, severityFilter, unreadOnly]);

  useEffect(() => {
    setLoading(true);
    load();
  }, [load]);

  async function markOne(id: string) {
    try {
      await api.markNotificationRead(id);
      setItems((prev) => prev.map((x) => (x.id === id ? { ...x, read: true } : x)));
      setUnreadCount((c) => Math.max(0, c - 1));
    } catch {
      notify("Failed to mark notification read", "error");
    }
  }

  async function markAll() {
    try {
      await api.markAllNotificationsRead(dataMode);
      setItems((prev) => prev.map((x) => ({ ...x, read: true })));
      setUnreadCount(0);
      notify("All notifications marked as read", "default");
    } catch {
      notify("Failed to mark all as read", "error");
    }
  }

  async function savePrefs(next: NotificationPrefs) {
    if (next.browser_push && typeof Notification !== "undefined" && Notification.permission === "default") {
      try {
        const perm = await Notification.requestPermission();
        if (perm !== "granted") {
          next = { ...next, browser_push: false };
          notify("Browser notification permission was not granted", "default");
        }
      } catch {
        next = { ...next, browser_push: false };
      }
    }
    try {
      const saved = await api.updateNotificationPrefs(next);
      setPrefs(saved);
      notify("Notification preferences saved", "default");
    } catch {
      notify("Could not save preferences", "error");
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <div className="flex items-center gap-2">
            <h1 className="text-lg font-semibold text-[var(--ink)]">Notification Center</h1>
            <span className="rounded-full bg-[var(--elevated)] px-2.5 py-0.5 text-xs font-medium text-[var(--ink)]">
              {unreadCount} unread · {titleCase(dataMode)} Mode
            </span>
          </div>
          <p className="mt-1 text-xs text-[var(--muted)]">
            Real-time alert escalations, source connectivity transitions, and AI/ML health advisories with cooldown deduplication.
          </p>
        </div>

        <Button variant="default" size="sm" onClick={markAll} disabled={unreadCount === 0}>
          <CheckCheck className="h-3.5 w-3.5" />
          Mark all as read
        </Button>
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        {/* Main Feed */}
        <Card className="lg:col-span-8">
          <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-2 pb-3">
            <CardTitle className="flex items-center gap-2 text-sm">
              <Bell className="h-4 w-4 text-[var(--primary)]" />
              Notification History
            </CardTitle>
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <select
                aria-label="Filter notification severity"
                value={severityFilter}
                onChange={(e) => setSeverityFilter(e.target.value)}
                className="rounded-lg border border-[var(--border)] bg-[var(--surface)] px-2.5 py-1 text-xs text-[var(--ink)]"
              >
                <option value="">All severities</option>
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
                <option value="info">Info</option>
              </select>
              <label className="flex cursor-pointer items-center gap-1.5 text-[var(--muted)]">
                <input
                  type="checkbox"
                  checked={unreadOnly}
                  onChange={(e) => setUnreadOnly(e.target.checked)}
                  className="accent-[var(--primary)]"
                />
                Unread only
              </label>
            </div>
          </CardHeader>
          <CardContent className="space-y-2">
            {loading ? (
              <p className="text-xs text-[var(--muted)]">Loading notifications…</p>
            ) : items.length === 0 ? (
              <div className="rounded-xl border border-dashed border-[var(--border)] p-8 text-center text-xs text-[var(--muted)]">
                No notifications match the current filters in {dataMode} mode.
              </div>
            ) : (
              items.map((n) => {
                const targetHref =
                  n.target_type === "alert"
                    ? "/alerts"
                    : n.target_type === "incident"
                    ? "/incidents"
                    : n.target_type === "source"
                    ? "/sources"
                    : "/monitoring";
                return (
                  <div
                    key={n.id}
                    className={`flex flex-col gap-2 rounded-xl border p-3.5 transition sm:flex-row sm:items-start sm:justify-between ${
                      n.read ? "border-[var(--border)] bg-[var(--surface)]" : "border-[var(--primary)]/40 bg-[var(--elevated)]"
                    }`}
                  >
                    <div className="min-w-0 space-y-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className={`rounded-full border px-2 py-0.5 text-[10px] font-semibold uppercase ${SEV_STYLE[n.severity] || SEV_STYLE.info}`}>
                          {n.severity}
                        </span>
                        <span className="text-xs font-semibold text-[var(--ink)]">{n.title}</span>
                        {!n.read && <span className="h-2 w-2 rounded-full bg-[var(--primary)]" aria-label="Unread" />}
                      </div>
                      <p className="text-xs text-[var(--muted)]">{n.summary}</p>
                      <div className="flex flex-wrap items-center gap-3 text-[11px] text-[var(--muted)]">
                        <span>{formatUtcTime(n.created_at)}</span>
                        <span>Type: {n.ntype}</span>
                        {n.target_id && (
                          <Link href={targetHref} className="text-[var(--primary)] hover:underline">
                            Open {n.target_type || "view"} →
                          </Link>
                        )}
                      </div>
                    </div>
                    {!n.read && (
                      <Button variant="ghost" size="sm" onClick={() => markOne(n.id)} className="shrink-0">
                        Mark read
                      </Button>
                    )}
                  </div>
                );
              })
            )}
          </CardContent>
        </Card>

        {/* Preferences */}
        <Card className="lg:col-span-4">
          <CardHeader className="pb-3">
            <CardTitle className="flex items-center gap-2 text-sm">
              <SlidersHorizontal className="h-4 w-4 text-[var(--primary)]" />
              Preferences & Cooldown
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-4 text-xs">
            <div>
              <label className="mb-1 block font-medium text-[var(--ink)]" htmlFor="min-sev">
                Minimum Notification Severity
              </label>
              <select
                id="min-sev"
                value={prefs.min_severity}
                onChange={(e) => savePrefs({ ...prefs, min_severity: e.target.value as NotificationPrefs["min_severity"] })}
                className="w-full rounded-lg border border-[var(--border)] bg-[var(--surface)] px-3 py-2 text-xs text-[var(--ink)]"
              >
                <option value="info">Info & above</option>
                <option value="low">Low & above</option>
                <option value="medium">Medium & above</option>
                <option value="high">High & Critical</option>
                <option value="critical">Critical only</option>
              </select>
            </div>

            <div>
              <label className="mb-1 block font-medium text-[var(--ink)]" htmlFor="cooldown-sec">
                Duplicate Suppression Cooldown (seconds)
              </label>
              <input
                id="cooldown-sec"
                type="number"
                min={0}
                max={3600}
                value={prefs.cooldown_seconds}
                onChange={(e) => setPrefs({ ...prefs, cooldown_seconds: Number(e.target.value) || 0 })}
                className="w-full rounded-lg border border-[var(--border)] bg-[var(--surface)] px-3 py-2 text-xs text-[var(--ink)]"
              />
            </div>

            <label className="flex cursor-pointer items-start gap-2.5 rounded-lg border border-[var(--border)] p-3">
              <input
                type="checkbox"
                checked={prefs.browser_push}
                onChange={(e) => savePrefs({ ...prefs, browser_push: e.target.checked })}
                className="mt-0.5 accent-[var(--primary)]"
              />
              <div>
                <div className="font-medium text-[var(--ink)]">Opt-in Browser Notifications</div>
                <div className="text-[11px] text-[var(--muted)]">
                  Avoids exposing raw IPs or account aliases on lock screens.
                </div>
              </div>
            </label>

            <label className="flex cursor-pointer items-start gap-2.5 rounded-lg border border-[var(--border)] p-3">
              <input
                type="checkbox"
                checked={prefs.sound_enabled}
                onChange={(e) => savePrefs({ ...prefs, sound_enabled: e.target.checked })}
                className="mt-0.5 accent-[var(--primary)]"
              />
              <div>
                <div className="font-medium text-[var(--ink)]">Audible Alert Chime</div>
                <div className="text-[11px] text-[var(--muted)]">Plays a subtle chime for new critical alerts.</div>
              </div>
            </label>

            <Button variant="primary" size="sm" className="w-full" onClick={() => savePrefs(prefs)}>
              Save Preferences
            </Button>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
