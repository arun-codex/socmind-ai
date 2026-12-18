"use client";

import React, { useEffect, useState } from "react";
import { KeyRound, LockKeyholeOpen, ShieldAlert, UsersRound } from "lucide-react";
import { api } from "@/lib/api";
import type { MLStatus } from "@/lib/types";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";

const RULES = [
  {
    id: "R1",
    title: "Repeated failures",
    points: "45 points",
    icon: KeyRound,
    trigger: "At least five failed logins for one account within any inclusive 120-second span.",
    nextCheck: "Check for password changes, mistyped passwords, or outdated saved credentials.",
  },
  {
    id: "R2",
    title: "Multiple accounts",
    points: "55 points",
    icon: UsersRound,
    trigger: "Failed logins against at least five distinct account aliases inside one 5-minute UTC window.",
    nextCheck: "Verify whether the source IP is a shared classroom gateway or scheduled script.",
  },
  {
    id: "R3",
    title: "Success after failures",
    points: "75 points",
    icon: LockKeyholeOpen,
    trigger: "An account that triggered R1 later signs in successfully strictly after its R1 threshold time.",
    nextCheck: "Compare against normal activity and seek independent confirmation before escalating.",
  },
];

export default function RulesPage() {
  const [mlStatus, setMlStatus] = useState<MLStatus | null>(null);

  useEffect(() => {
    api.getMlStatus().then(setMlStatus).catch(() => {});
  }, []);

  return (
    <>
      <div>
        <h1 className="text-[1.75rem] sm:text-[2.05rem] font-semibold tracking-[-0.045em] text-ink">
          Detection rules
        </h1>
        <p className="text-[0.89rem] text-muted mt-1">
          Transparent rule version v1 applied within fixed 5-minute UTC partitions (import, source IP, asset).
        </p>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-3 gap-5">
        {RULES.map((r) => {
          const Icon = r.icon;
          return (
            <Card key={r.id} className="p-5 flex flex-col justify-between gap-4">
              <div className="space-y-3">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2.5">
                    <span className="h-9 w-9 rounded-[10px] bg-pale text-primary grid place-items-center">
                      <Icon className="h-4 w-4" />
                    </span>
                    <h2 className="font-semibold text-[1rem] text-ink">
                      {r.id} · {r.title}
                    </h2>
                  </div>
                  <span className="text-[0.8rem] font-semibold text-primary bg-tint px-2.5 py-0.5 rounded-[7px]">
                    {r.points}
                  </span>
                </div>
                <p className="text-[0.875rem] text-secondary">{r.trigger}</p>
              </div>
              <div className="rounded-[10px] bg-soft border border-border p-3 text-[0.81rem] text-muted">
                <b className="text-ink block mb-0.5">Analyst&apos;s next check</b>
                {r.nextCheck}
              </div>
            </Card>
          );
        })}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <Card>
          <CardHeader>
            <CardTitle>Version 1 risk scoring formula</CardTitle>
          </CardHeader>
          <CardContent className="space-y-3 text-[0.875rem] text-secondary">
            <p>
              Every risk score is a review priority out of 100—not a probability of compromise.
              Groups matching at least one rule produce a single alert linking all events in that window.
            </p>
            <ul className="space-y-2 border-t border-border pt-3">
              <li className="flex justify-between">
                <span>Strongest rule match (R1=45, R2=55, R3=75)</span>
                <b className="text-ink">45 / 55 / 75</b>
              </li>
              <li className="flex justify-between">
                <span>Breadth bonus (both R1 and R2 matched)</span>
                <b className="text-ink">+10</b>
              </li>
              <li className="flex justify-between">
                <span>Sensitive asset (payroll marked critical)</span>
                <b className="text-ink">+10</b>
              </li>
              <li className="flex justify-between">
                <span>Volume bonus (10 or more failures in window)</span>
                <b className="text-ink">+5</b>
              </li>
              <li className="flex justify-between">
                <span>Optional ML adjustment (round half up 10 × score)</span>
                <b className="text-ink">+0 to 10</b>
              </li>
            </ul>
            <div className="rounded-[10px] bg-soft border border-border p-3 text-[0.82rem]">
              <b className="text-ink">Severity bands:</b> Critical 90–100 · High 70–89 · Medium 40–69 ·
              Low 20–39 · Informational 0–19.
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Known boundaries & ML fallback policy</CardTitle>
            <ShieldAlert className="h-5 w-5 text-muted" />
          </CardHeader>
          <CardContent className="space-y-3 text-[0.875rem] text-secondary">
            <div className="rounded-[10px] bg-soft border border-border p-3.5 space-y-1">
              <div className="font-semibold text-ink">
                Current runtime status: {mlStatus ? mlStatus.mode.replace("_", " ").toUpperCase() : "Checking…"}
              </div>
              <p className="text-[0.83rem] text-muted">
                {mlStatus?.reason ||
                  (mlStatus?.available
                    ? `Verified model ${mlStatus.model_version} (SHA-256 ${mlStatus.artifact_sha256?.slice(0, 12)}…) active.`
                    : "Rules-only mode active. No model scores are fabricated.")}
              </p>
            </div>
            <p>
              <b className="text-ink">Fixed window limitation:</b> Partitioning by fixed 5-minute UTC
              boundaries (e.g., 09:00:00–09:04:59) can split a rapid failure burst crossing 09:05:00
              into separate groups that individually remain below five failures.
            </p>
            <p>
              <b className="text-ink">MITRE ATT&amp;CK T1110:</b> Used solely as an investigation reference
              tag for repeated authentication failures.
            </p>
          </CardContent>
        </Card>
      </div>
    </>
  );
}
