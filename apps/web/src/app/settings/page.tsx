"use client";

import React, { useEffect, useState } from "react";
import Link from "next/link";
import { Bot, Cpu, Monitor, Moon, Palette, ShieldCheck, Sun } from "lucide-react";
import { api } from "@/lib/api";
import type { CopilotStatus, MLStatus, NotificationPrefs } from "@/lib/types";
import { useTheme, type ThemePreference } from "@/components/theme-provider";
import { useSocStore } from "@/store/use-soc-store";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { useToast } from "@/components/ui/toast";

export default function SettingsPage() {
  const { preference, resolved, setPreference } = useTheme();
  const { dataMode, setDataMode } = useSocStore();
  const { notify } = useToast();

  const [ml, setMl] = useState<MLStatus | null>(null);
  const [ai, setAi] = useState<CopilotStatus | null>(null);
  const [prefs, setPrefs] = useState<NotificationPrefs | null>(null);

  useEffect(() => {
    api.getMlStatus().then(setMl).catch(() => {});
    api.getCopilotStatus().then(setAi).catch(() => {});
    api.getNotificationPrefs().then(setPrefs).catch(() => {});
  }, []);

  async function saveNotifPrefs(next: NotificationPrefs) {
    try {
      const saved = await api.updateNotificationPrefs(next);
      setPrefs(saved);
      notify("Settings updated", "default");
    } catch {
      notify("Could not update settings", "error");
    }
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-lg font-semibold text-[var(--ink)]">Workspace Settings</h1>
        <p className="mt-1 text-xs text-[var(--muted)]">
          Configure appearance, Demo vs Live operational mode, notification defaults, and inspect ML/AI runtime status.
        </p>
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader className="pb-3">
            <CardTitle className="flex items-center gap-2 text-sm">
              <Palette className="h-4 w-4 text-[var(--primary)]" />
              Appearance & Theme
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-3 text-xs">
            <p className="text-[var(--muted)]">
              Active resolved theme: <span className="font-medium text-[var(--ink)]">{resolved}</span>
            </p>
            <div className="grid grid-cols-3 gap-2">
              {(
                [
                  { id: "light", label: "Light", icon: Sun },
                  { id: "dark", label: "Dark", icon: Moon },
                  { id: "system", label: "System", icon: Monitor },
                ] as Array<{ id: ThemePreference; label: string; icon: React.ComponentType<{ className?: string }> }>
              ).map((item) => {
                const Icon = item.icon;
                const active = preference === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => {
                      setPreference(item.id);
                      notify(`Theme switched to ${item.label}`, "default");
                    }}
                    className={`flex items-center justify-center gap-2 rounded-xl border px-3 py-2.5 font-medium transition ${
                      active
                        ? "border-[var(--primary)] bg-[var(--primary)]/10 text-[var(--primary)]"
                        : "border-[var(--border)] text-[var(--muted)] hover:bg-[var(--elevated)]"
                    }`}
                  >
                    <Icon className="h-4 w-4" />
                    {item.label}
                  </button>
                );
              })}
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-3">
            <CardTitle className="flex items-center gap-2 text-sm">
              <ShieldCheck className="h-4 w-4 text-[var(--primary)]" />
              Operational Data Mode
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-3 text-xs">
            <p className="text-[var(--muted)]">
              Demo Mode isolates synthetic laboratory events and simulated GeoIP locations from authorized Live Mode telemetry.
            </p>
            <div className="grid grid-cols-2 gap-2">
              <Button
                variant={dataMode === "demo" ? "primary" : "default"}
                onClick={() => setDataMode("demo")}
              >
                Demo Mode (Synthetic)
              </Button>
              <Button
                variant={dataMode === "live" ? "primary" : "default"}
                onClick={() => setDataMode("live")}
              >
                Live Mode (Authorized)
              </Button>
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-3">
            <CardTitle className="flex items-center gap-2 text-sm">
              <Cpu className="h-4 w-4 text-[var(--primary)]" />
              ML Risk Scoring Runtime
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-2 text-xs">
            <div className="flex justify-between">
              <span className="text-[var(--muted)]">Scoring Mode</span>
              <span className="font-medium text-[var(--ink)]">{ml?.mode || "Checking…"}</span>
            </div>
            <div className="flex justify-between">
              <span className="text-[var(--muted)]">Artifact Status</span>
              <span className="font-medium text-[var(--ink)]">
                {ml?.available ? "Verified SHA-256" : ml?.reason || "Rules-only fallback"}
              </span>
            </div>
            <div className="flex justify-between">
              <span className="text-[var(--muted)]">Model Version</span>
              <span className="font-mono text-[var(--ink)]">{ml?.model_version || "rules-only"}</span>
            </div>
            <div className="pt-2">
              <Link href="/ml" className="text-[var(--primary)] hover:underline">
                View ML Evaluation & Confusion Matrix →
              </Link>
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-3">
            <CardTitle className="flex items-center gap-2 text-sm">
              <Bot className="h-4 w-4 text-[var(--primary)]" />
              AI Copilot Provider Status
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-2 text-xs">
            <div className="flex justify-between">
              <span className="text-[var(--muted)]">Provider Mode</span>
              <span className="font-medium text-[var(--ink)]">{ai?.provider || "deterministic"}</span>
            </div>
            <div className="flex justify-between">
              <span className="text-[var(--muted)]">External AI Data Sharing</span>
              <span className="font-medium text-[var(--ink)]">
                {ai?.allow_external_data ? "Enabled" : "Disabled (Local / Redacted)"}
              </span>
            </div>
            <p className="rounded-lg bg-[var(--elevated)] p-2.5 text-[11px] text-[var(--muted)]">
              {ai?.disclosure || "Deterministic rule-based Copilot mode active when external LLM providers are disabled."}
            </p>
            {prefs && (
              <div className="flex items-center justify-between pt-1">
                <span className="text-[var(--muted)]">Notification cooldown: {prefs.cooldown_seconds}s</span>
                <Button variant="default" size="sm" onClick={() => saveNotifPrefs({ ...prefs, sound_enabled: !prefs.sound_enabled })}>
                  Sound: {prefs.sound_enabled ? "On" : "Off"}
                </Button>
              </div>
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
