"use client";

import React, { useCallback, useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import { Globe2, Pause, Play, Radio, RotateCcw, Sparkles, Square } from "lucide-react";
import { api } from "@/lib/api";
import type { DemoSimulatorStatus } from "@/lib/types";
import { useSocStore } from "@/store/use-soc-store";
import { AnimatedCounter } from "@/components/ui/animated-counter";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { useToast } from "@/components/ui/toast";

export default function DemoPage() {
  const router = useRouter();
  const { notify } = useToast();
  const { setDataMode } = useSocStore();

  const [sim, setSim] = useState<DemoSimulatorStatus | null>(null);
  const [scenario, setScenario] = useState("success_after_failures");
  const [seed, setSeed] = useState(2026);
  const [freq, setFreq] = useState(2);
  const [duration, setDuration] = useState(25);
  const [region, setRegion] = useState("global");
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    try {
      const s = await api.getDemoStatus();
      setSim(s);
    } catch {
      // ignore
    }
  }, []);

  useEffect(() => {
    void load();
    const id = setInterval(() => void load(), 1500);
    return () => clearInterval(id);
  }, [load]);

  const handleStart = async () => {
    setBusy(true);
    try {
      setDataMode("demo");
      const res = await api.startDemo({
        scenario,
        seed,
        frequency_eps: freq,
        duration_seconds: duration,
        region,
      });
      setSim(res);
      notify("Demo simulation started (Demo Mode isolated)");
    } finally {
      setBusy(false);
    }
  };

  const handleGuidedViva = async () => {
    setBusy(true);
    try {
      setDataMode("demo");
      setScenario("high_volume");
      setFreq(4);
      setDuration(20);
      setSeed(2026);
      const res = await api.startDemo({
        scenario: "high_volume",
        seed: 2026,
        frequency_eps: 4,
        duration_seconds: 20,
        region: "global",
      });
      setSim(res);
      notify("Guided viva walkthrough launched — opening Live Monitoring");
      router.push("/monitoring");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-[1.6rem] sm:text-[1.9rem] font-semibold tracking-[-0.04em] text-ink">
            Demo & simulation control panel
          </h1>
          <p className="text-[0.875rem] text-muted mt-1">
            Generate reproducible synthetic security events strictly in Demo Mode for viva presentations.
          </p>
        </div>
        <Button variant="primary" onClick={handleGuidedViva} disabled={busy}>
          <Sparkles className="h-4 w-4" />
          One-click guided viva demo
        </Button>
      </div>

      <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
        <Card className="p-4 space-y-1">
          <div className="text-[0.76rem] text-muted">Simulator state</div>
          <div className="text-[1.35rem] font-semibold text-ink uppercase">
            {sim?.status || "stopped"}
          </div>
        </Card>
        <Card className="p-4 space-y-1">
          <div className="text-[0.76rem] text-muted">Events emitted</div>
          <div className="text-[1.35rem] font-semibold text-ink">
            <AnimatedCounter value={sim?.events_emitted ?? 0} />
          </div>
        </Card>
        <Card className="p-4 space-y-1">
          <div className="text-[0.76rem] text-muted">Alerts triggered</div>
          <div className="text-[1.35rem] font-semibold text-ink">
            <AnimatedCounter value={sim?.alerts_triggered ?? 0} />
          </div>
        </Card>
        <Card className="p-4 space-y-1">
          <div className="text-[0.76rem] text-muted">Remaining</div>
          <div className="text-[1.35rem] font-semibold text-ink tabular-nums">
            {sim?.remaining_seconds ?? 0}s
          </div>
        </Card>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>Simulation parameters</CardTitle>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
            <label className="block text-[0.85rem] font-medium text-ink">
              Scenario
              <select
                value={scenario}
                onChange={(e) => setScenario(e.target.value)}
                className="mt-1.5 w-full rounded-[9px] border border-border bg-surface px-3 py-2 text-[0.88rem]"
              >
                {(sim?.scenarios || []).map((sc) => (
                  <option key={sc.id} value={sc.id}>
                    {sc.label}
                  </option>
                ))}
              </select>
            </label>

            <label className="block text-[0.85rem] font-medium text-ink">
              Simulated geographic region
              <select
                value={region}
                onChange={(e) => setRegion(e.target.value)}
                className="mt-1.5 w-full rounded-[9px] border border-border bg-surface px-3 py-2 text-[0.88rem]"
              >
                <option value="global">Global (mixed simulated regions)</option>
                <option value="eu">Europe (DE, GB, NL)</option>
                <option value="apac">Asia-Pacific (IN, SG, JP)</option>
                <option value="na">North America (US, CA)</option>
              </select>
            </label>

            <label className="block text-[0.85rem] font-medium text-ink">
              Deterministic random seed
              <input
                type="number"
                min={1}
                max={9999999}
                value={seed}
                onChange={(e) => setSeed(Number(e.target.value) || 2026)}
                className="mt-1.5 w-full rounded-[9px] border border-border bg-surface px-3 py-2 text-[0.88rem]"
              />
            </label>

            <label className="block text-[0.85rem] font-medium text-ink">
              Event frequency ({freq} events/sec)
              <input
                type="range"
                min={1}
                max={15}
                step={1}
                value={freq}
                onChange={(e) => setFreq(Number(e.target.value))}
                className="mt-2.5 w-full"
              />
            </label>

            <label className="block text-[0.85rem] font-medium text-ink">
              Duration ({duration} seconds)
              <input
                type="range"
                min={5}
                max={120}
                step={5}
                value={duration}
                onChange={(e) => setDuration(Number(e.target.value))}
                className="mt-2.5 w-full"
              />
            </label>
          </div>

          <div className="flex flex-wrap gap-2.5 pt-2">
            <Button variant="primary" onClick={handleStart} disabled={busy || sim?.status === "running"}>
              <Play className="h-4 w-4" /> Start
            </Button>
            {sim?.status === "running" && (
              <Button variant="default" onClick={async () => setSim(await api.pauseDemo())}>
                <Pause className="h-4 w-4" /> Pause
              </Button>
            )}
            {sim?.status === "paused" && (
              <Button variant="default" onClick={async () => setSim(await api.resumeDemo())}>
                <Play className="h-4 w-4" /> Resume
              </Button>
            )}
            <Button variant="default" onClick={async () => setSim(await api.stopDemo())} disabled={sim?.status === "stopped"}>
              <Square className="h-4 w-4" /> Stop
            </Button>
            <Button
              variant="danger"
              onClick={async () => {
                const res = await api.resetDemo();
                setSim(res);
                notify("Synthetic stream data reset");
              }}
            >
              <RotateCcw className="h-4 w-4" /> Reset synthetic session
            </Button>
            <Button variant="ghost" onClick={() => router.push("/monitoring")}>
              <Radio className="h-4 w-4" /> View live stream
            </Button>
            <Button variant="ghost" onClick={() => router.push("/threat-map")}>
              <Globe2 className="h-4 w-4" /> View Threat Map
            </Button>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
