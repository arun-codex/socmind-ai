"use client";

import React, { useState } from "react";
import Link from "next/link";
import { CheckCircle2, KeyRound, LogOut, Save, Shield, ShieldCheck, UserCheck } from "lucide-react";
import { ApiError, api } from "@/lib/api";
import { useAuth } from "@/components/auth-provider";
import { formatUtcDateTime, formatUtcTime, titleCase } from "@/lib/utils";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { useToast } from "@/components/ui/toast";

export default function ProfilePage() {
  const { session, logout, refreshSession } = useAuth();
  const { notify } = useToast();
  const [fullName, setFullName] = useState(session?.user.full_name || "");
  const [saving, setSaving] = useState(false);

  if (!session) return null;
  const user = session.user;
  const isAdmin = user.role === "admin";
  const initials = (user.full_name || user.handle)
    .split(/\s+/)
    .map((p) => p[0])
    .join("")
    .slice(0, 2)
    .toUpperCase();

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    try {
      await api.updateProfile(fullName.trim());
      await refreshSession();
      notify("Profile updated.");
    } catch (err) {
      notify(err instanceof ApiError ? err.message : "Could not update profile.", "error");
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3.5">
          <div className="h-12 w-12 rounded-2xl bg-primary/15 border border-primary/30 grid place-items-center text-sm font-bold text-primary">
            {initials}
          </div>
          <div>
            <h1 className="text-lg font-semibold text-[var(--ink)]">
              {user.full_name || user.handle}
            </h1>
            <p className="text-xs text-[var(--muted)]">
              @{user.handle} · {titleCase(user.role)}
            </p>
          </div>
        </div>
        <div className="flex items-center gap-2">
          <Link href="/settings/security">
            <Button variant="default" size="sm">
              <ShieldCheck className="h-3.5 w-3.5" />
              Security settings
            </Button>
          </Link>
          <Button variant="default" size="sm" onClick={logout}>
            <LogOut className="h-3.5 w-3.5" />
            Sign out
          </Button>
        </div>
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
            <form onSubmit={handleSave} className="space-y-2 pb-3 border-b border-border">
              <label className="block font-medium text-ink">
                Full name
                <div className="mt-1 flex gap-2">
                  <input
                    type="text"
                    required
                    minLength={2}
                    maxLength={120}
                    value={fullName}
                    onChange={(e) => setFullName(e.target.value)}
                    placeholder="Enter your full name"
                    className="flex-1 rounded-[9px] border border-border bg-surface px-3 py-1.5 text-xs text-ink"
                  />
                  <Button type="submit" variant="primary" size="sm" disabled={saving}>
                    <Save className="h-3.5 w-3.5" />
                    {saving ? "Saving…" : "Save"}
                  </Button>
                </div>
              </label>
            </form>
            <div className="flex justify-between">
              <span className="text-[var(--muted)]">Username</span>
              <span className="font-mono font-medium text-[var(--ink)]">{user.handle}</span>
            </div>
            <div className="flex justify-between">
              <span className="text-[var(--muted)]">Email</span>
              <span className="font-mono text-[var(--ink)]">{user.email || "Not set"}</span>
            </div>
            <div className="flex justify-between">
              <span className="text-[var(--muted)]">Email Verification</span>
              <span className="inline-flex items-center gap-1 font-medium text-emerald-500">
                {user.email_verified_at ? (
                  <>
                    <CheckCircle2 className="h-3.5 w-3.5" />
                    Verified
                  </>
                ) : (
                  <span className="text-amber">Unverified</span>
                )}
              </span>
            </div>
            <div className="flex justify-between">
              <span className="text-[var(--muted)]">Two-Factor Auth</span>
              <span className={user.mfa_enabled ? "text-emerald-500 font-medium" : "text-muted"}>
                {user.mfa_enabled ? "Enabled (TOTP)" : "Not enabled"}
              </span>
            </div>
            <div className="flex justify-between">
              <span className="text-[var(--muted)]">Role</span>
              <span className="rounded-full bg-[var(--primary)]/15 px-2.5 py-0.5 font-medium text-[var(--primary)]">
                {titleCase(user.role)}
              </span>
            </div>
            <div className="flex justify-between">
              <span className="text-[var(--muted)]">Created</span>
              <span className="font-mono text-[var(--ink)]">
                {user.created_at ? formatUtcDateTime(user.created_at) : "—"}
              </span>
            </div>
            <div className="flex justify-between">
              <span className="text-[var(--muted)]">Last Login</span>
              <span className="font-mono text-[var(--ink)]">
                {user.last_login_at ? formatUtcDateTime(user.last_login_at) : "—"}
              </span>
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-3">
            <CardTitle className="flex items-center gap-2 text-sm">
              <KeyRound className="h-4 w-4 text-[var(--primary)]" />
              Session Security &amp; Permissions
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
                Role Permissions ({titleCase(user.role)})
              </div>
              {isAdmin ? (
                <p>
                  Full SOC Analyst investigation powers plus Administrator access: user management,
                  role assignment, session revocation, log source configuration, and audit logs.
                </p>
              ) : user.role === "viewer" ? (
                <p>
                  Read-only Viewer access to explicitly authorized dashboards and demo data. Cannot
                  modify alerts, incidents, log sources, or user accounts.
                </p>
              ) : (
                <p>
                  Analyst access: triage alerts, create and resolve incidents, upload CSV/JSON logs,
                  use Demo Simulator, and query SOCMind Copilot.
                </p>
              )}
            </div>
            <div className="flex flex-wrap gap-3 pt-1">
              <Link href="/settings/security" className="text-[var(--primary)] hover:underline">
                Password, 2FA &amp; Sessions →
              </Link>
              <Link href="/notifications" className="text-[var(--primary)] hover:underline">
                Notification Preferences →
              </Link>
            </div>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
