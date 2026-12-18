"use client";

import React from "react";
import Link from "next/link";
import { KeyRound, LogOut, Shield, UserCheck } from "lucide-react";
import { useAuth } from "@/components/auth-provider";
import { formatUtcTime, titleCase } from "@/lib/utils";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";

export default function ProfilePage() {
  const { session, logout } = useAuth();

  if (!session) return null;

  const isAdmin = session.user.role === "admin";

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold text-[var(--ink)]">User Profile & Session</h1>
          <p className="mt-1 text-xs text-[var(--muted)]">
            Active operator identity, role-based access scope, and CSRF-protected HTTP-only session status.
          </p>
        </div>
        <Button variant="default" size="sm" onClick={logout}>
          <LogOut className="h-3.5 w-3.5" />
          Sign out
        </Button>
      </div>

      <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
        <Card>
          <CardHeader className="pb-3">
            <CardTitle className="flex items-center gap-2 text-sm">
              <UserCheck className="h-4 w-4 text-[var(--primary)]" />
              Account Identity
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-3 text-xs">
            <div className="flex justify-between">
              <span className="text-[var(--muted)]">Handle</span>
              <span className="font-mono font-medium text-[var(--ink)]">{session.user.handle}</span>
            </div>
            <div className="flex justify-between">
              <span className="text-[var(--muted)]">User ID</span>
              <span className="font-mono text-[var(--ink)]">{session.user.id}</span>
            </div>
            <div className="flex justify-between">
              <span className="text-[var(--muted)]">Role</span>
              <span className="rounded-full bg-[var(--primary)]/15 px-2.5 py-0.5 font-medium text-[var(--primary)]">
                {titleCase(session.user.role)}
              </span>
            </div>
            <div className="flex justify-between">
              <span className="text-[var(--muted)]">Account Status</span>
              <span className="font-medium text-emerald-500">{session.user.active ? "Active" : "Inactive"}</span>
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-3">
            <CardTitle className="flex items-center gap-2 text-sm">
              <KeyRound className="h-4 w-4 text-[var(--primary)]" />
              Session Security
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-3 text-xs">
            <div className="flex justify-between">
              <span className="text-[var(--muted)]">Session Expires (UTC)</span>
              <span className="font-mono text-[var(--ink)]">{formatUtcTime(session.expires_at)}</span>
            </div>
            <div className="flex justify-between">
              <span className="text-[var(--muted)]">Transport Binding</span>
              <span className="text-[var(--ink)]">HttpOnly Cookie + X-CSRF-Token</span>
            </div>
            <div className="rounded-lg bg-[var(--elevated)] p-3 text-[11px] text-[var(--muted)]">
              <div className="mb-1 flex items-center gap-1.5 font-medium text-[var(--ink)]">
                <Shield className="h-3.5 w-3.5 text-[var(--primary)]" />
                Role Permissions ({titleCase(session.user.role)})
              </div>
              {isAdmin ? (
                <p>
                  Full SOC Analyst investigation powers plus Administrator access: log source configuration, ingestion key rotation,
                  user management, asset criticality management, and full audit log export.
                </p>
              ) : (
                <p>
                  Analyst access: triage alerts, create and resolve incidents, upload CSV/JSON logs, use Demo Simulator, and query
                  SOCMind Copilot. Admin-only endpoints (/sources mutations, /users, /audit) are restricted.
                </p>
              )}
            </div>
            <div className="flex gap-2 pt-1">
              <Link href="/notifications" className="text-[var(--primary)] hover:underline">
                Notification Preferences →
              </Link>
              <Link href="/settings" className="text-[var(--primary)] hover:underline">
                Theme & Mode Settings →
              </Link>
            </div>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
