"use client";

import React, { useCallback, useEffect, useState } from "react";
import { KeyRound, Laptop, LogOut, ShieldCheck, Smartphone, Trash2 } from "lucide-react";
import { ApiError, api } from "@/lib/api";
import type { ActiveSessionItem } from "@/lib/types";
import { formatUtcDateTime } from "@/lib/utils";
import { useAuth } from "@/components/auth-provider";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { useToast } from "@/components/ui/toast";

export default function SecuritySettingsPage() {
  const { session, refreshSession, logout } = useAuth();
  const { notify } = useToast();

  // Change password state
  const [curPw, setCurPw] = useState("");
  const [newPw, setNewPw] = useState("");
  const [cfmPw, setCfmPw] = useState("");
  const [pwBusy, setPwBusy] = useState(false);

  // Active sessions state
  const [sessions, setSessions] = useState<ActiveSessionItem[]>([]);
  const [sessBusy, setSessBusy] = useState(false);

  // TOTP MFA state
  const [mfaPw, setMfaPw] = useState("");
  const [mfaSecret, setMfaSecret] = useState<string | null>(null);
  const [mfaUri, setMfaUri] = useState<string | null>(null);
  const [mfaCode, setMfaCode] = useState("");
  const [recoveryCodes, setRecoveryCodes] = useState<string[] | null>(null);
  const [mfaBusy, setMfaBusy] = useState(false);

  const loadSessions = useCallback(async () => {
    setSessBusy(true);
    try {
      const res = await api.listMySessions();
      setSessions(res.items);
    } catch {
      // handled gracefully
    } finally {
      setSessBusy(false);
    }
  }, []);

  useEffect(() => {
    if (session) {
      void loadSessions();
    }
  }, [session, loadSessions]);

  if (!session) return null;

  const handleChangePassword = async (e: React.FormEvent) => {
    e.preventDefault();
    if (newPw !== cfmPw) {
      notify("New passwords do not match.", "error");
      return;
    }
    setPwBusy(true);
    try {
      const res = await api.changePassword({
        current_password: curPw,
        new_password: newPw,
        confirm_password: cfmPw,
      });
      setCurPw("");
      setNewPw("");
      setCfmPw("");
      notify(`Password updated. Revoked ${res.other_sessions_revoked} other session(s).`);
      void loadSessions();
    } catch (err) {
      notify(err instanceof ApiError ? err.message : "Password change failed.", "error");
    } finally {
      setPwBusy(false);
    }
  };

  const handleRevoke = async (id: string, isCurrent: boolean) => {
    try {
      await api.revokeSession(id);
      if (isCurrent) {
        await logout();
        return;
      }
      notify("Session revoked.");
      void loadSessions();
    } catch (err) {
      notify(err instanceof ApiError ? err.message : "Failed to revoke session.", "error");
    }
  };

  const handleLogoutAll = async () => {
    try {
      await api.logoutAllSessions();
      await refreshSession();
      notify("Signed out of all devices.");
    } catch (err) {
      notify(err instanceof ApiError ? err.message : "Failed to sign out everywhere.", "error");
    }
  };

  const handleMfaStart = async (e: React.FormEvent) => {
    e.preventDefault();
    setMfaBusy(true);
    try {
      const res = await api.mfaSetup(mfaPw);
      setMfaSecret(res.secret);
      setMfaUri(res.otpauth_uri);
      setMfaPw("");
      notify("Authenticator secret generated. Add it to your app and confirm a 6-digit code.");
    } catch (err) {
      notify(err instanceof ApiError ? err.message : "Failed to start 2FA setup.", "error");
    } finally {
      setMfaBusy(false);
    }
  };

  const handleMfaConfirm = async (e: React.FormEvent) => {
    e.preventDefault();
    setMfaBusy(true);
    try {
      const res = await api.mfaConfirm(mfaCode.trim());
      setRecoveryCodes(res.recovery_codes);
      setMfaSecret(null);
      setMfaUri(null);
      setMfaCode("");
      await refreshSession();
      notify("Two-factor authentication enabled! Save your recovery codes.");
    } catch (err) {
      notify(err instanceof ApiError ? err.message : "Invalid code.", "error");
    } finally {
      setMfaBusy(false);
    }
  };

  const handleMfaDisable = async (e: React.FormEvent) => {
    e.preventDefault();
    setMfaBusy(true);
    try {
      await api.mfaDisable(mfaPw, mfaCode.trim());
      setMfaPw("");
      setMfaCode("");
      setRecoveryCodes(null);
      await refreshSession();
      notify("Two-factor authentication disabled.");
    } catch (err) {
      notify(err instanceof ApiError ? err.message : "Could not disable 2FA.", "error");
    } finally {
      setMfaBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-[1.6rem] font-semibold tracking-[-0.04em] text-ink">
          Security Settings
        </h1>
        <p className="text-xs text-muted mt-1">
          Manage your password, optional two-factor authentication (TOTP), and active device sessions.
        </p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <Card>
          <CardHeader className="pb-3">
            <CardTitle className="flex items-center gap-2 text-sm">
              <KeyRound className="h-4 w-4 text-primary" />
              Change Password
            </CardTitle>
          </CardHeader>
          <CardContent>
            <form onSubmit={handleChangePassword} className="space-y-3 text-xs">
              <label className="block font-medium text-ink">
                Current password
                <input
                  type="password"
                  required
                  value={curPw}
                  onChange={(e) => setCurPw(e.target.value)}
                  className="mt-1 w-full rounded-[9px] border border-border bg-surface px-3 py-2 text-ink"
                />
              </label>
              <label className="block font-medium text-ink">
                New password (min 12 chars, upper/lower/digit/symbol)
                <input
                  type="password"
                  required
                  minLength={12}
                  value={newPw}
                  onChange={(e) => setNewPw(e.target.value)}
                  className="mt-1 w-full rounded-[9px] border border-border bg-surface px-3 py-2 text-ink"
                />
              </label>
              <label className="block font-medium text-ink">
                Confirm new password
                <input
                  type="password"
                  required
                  minLength={12}
                  value={cfmPw}
                  onChange={(e) => setCfmPw(e.target.value)}
                  className="mt-1 w-full rounded-[9px] border border-border bg-surface px-3 py-2 text-ink"
                />
              </label>
              <Button type="submit" variant="primary" size="sm" disabled={pwBusy}>
                {pwBusy ? "Updating…" : "Update password"}
              </Button>
            </form>
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-3">
            <CardTitle className="flex items-center gap-2 text-sm">
              <Smartphone className="h-4 w-4 text-primary" />
              Two-Factor Authentication (Optional TOTP)
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-3 text-xs">
            <div className="flex items-center gap-2">
              <ShieldCheck className={`h-4 w-4 ${session.user.mfa_enabled ? "text-emerald-500" : "text-muted"}`} />
              <span className="font-medium text-ink">
                Status: {session.user.mfa_enabled ? "Enabled" : "Disabled (optional)"}
              </span>
            </div>

            {recoveryCodes && (
              <div className="rounded-lg border border-amber/40 bg-amber/10 p-3 space-y-2">
                <div className="font-semibold text-ink">Save these one-time recovery codes now:</div>
                <div className="grid grid-cols-2 gap-1.5 font-mono text-[11px] text-ink">
                  {recoveryCodes.map((c) => (
                    <span key={c} className="rounded bg-surface border border-border px-2 py-1 text-center">
                      {c}
                    </span>
                  ))}
                </div>
              </div>
            )}

            {session.user.mfa_enabled ? (
              <form onSubmit={handleMfaDisable} className="space-y-2.5 pt-1">
                <label className="block font-medium text-ink">
                  Confirm password
                  <input
                    type="password"
                    required
                    value={mfaPw}
                    onChange={(e) => setMfaPw(e.target.value)}
                    className="mt-1 w-full rounded-[9px] border border-border bg-surface px-3 py-2 text-ink"
                  />
                </label>
                <label className="block font-medium text-ink">
                  Authenticator or recovery code
                  <input
                    type="text"
                    required
                    value={mfaCode}
                    onChange={(e) => setMfaCode(e.target.value)}
                    placeholder="123456"
                    className="mt-1 w-full rounded-[9px] border border-border bg-surface px-3 py-2 font-mono text-ink"
                  />
                </label>
                <Button type="submit" variant="default" size="sm" disabled={mfaBusy}>
                  Disable 2FA
                </Button>
              </form>
            ) : mfaSecret ? (
              <form onSubmit={handleMfaConfirm} className="space-y-2.5">
                <div className="rounded-lg bg-soft border border-border p-3 space-y-1.5">
                  <div className="font-medium text-ink">Add this secret key to your authenticator app:</div>
                  <div className="font-mono text-[12px] break-all text-primary">{mfaSecret}</div>
                  {mfaUri && (
                    <div className="text-[10px] text-muted break-all">URI: {mfaUri}</div>
                  )}
                </div>
                <label className="block font-medium text-ink">
                  Enter 6-digit code to activate
                  <input
                    type="text"
                    required
                    maxLength={8}
                    value={mfaCode}
                    onChange={(e) => setMfaCode(e.target.value)}
                    placeholder="123456"
                    className="mt-1 w-full rounded-[9px] border border-border bg-surface px-3 py-2 font-mono text-ink"
                  />
                </label>
                <Button type="submit" variant="primary" size="sm" disabled={mfaBusy}>
                  Confirm &amp; enable 2FA
                </Button>
              </form>
            ) : (
              <form onSubmit={handleMfaStart} className="space-y-2.5 pt-1">
                <label className="block font-medium text-ink">
                  Re-enter your password to start setup
                  <input
                    type="password"
                    required
                    value={mfaPw}
                    onChange={(e) => setMfaPw(e.target.value)}
                    className="mt-1 w-full rounded-[9px] border border-border bg-surface px-3 py-2 text-ink"
                  />
                </label>
                <Button type="submit" variant="primary" size="sm" disabled={mfaBusy}>
                  Set up authenticator app
                </Button>
              </form>
            )}
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader className="flex flex-row items-center justify-between gap-2 pb-3">
          <CardTitle className="flex items-center gap-2 text-sm">
            <Laptop className="h-4 w-4 text-primary" />
            Active Sessions ({sessions.length})
          </CardTitle>
          <Button variant="default" size="sm" onClick={handleLogoutAll}>
            <LogOut className="h-3.5 w-3.5" />
            Sign out all devices
          </Button>
        </CardHeader>
        <CardContent>
          {sessBusy ? (
            <p className="text-xs text-muted">Loading sessions…</p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-border text-muted">
                  <tr>
                    <th className="py-2 pr-3 font-medium">IP Address</th>
                    <th className="py-2 pr-3 font-medium">Client</th>
                    <th className="py-2 pr-3 font-medium">Last Active (UTC)</th>
                    <th className="py-2 pr-3 font-medium">Expires (UTC)</th>
                    <th className="py-2 text-right font-medium">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border">
                  {sessions.map((s) => (
                    <tr key={s.id}>
                      <td className="py-2.5 pr-3 font-mono text-ink">
                        {s.ip_address || "—"}
                        {s.is_current && (
                          <span className="ml-2 rounded-full bg-primary/15 px-2 py-0.5 text-[10px] font-semibold text-primary">
                            Current
                          </span>
                        )}
                      </td>
                      <td className="py-2.5 pr-3 text-muted max-w-[260px] truncate" title={s.user_agent || ""}>
                        {s.user_agent || "Browser session"}
                      </td>
                      <td className="py-2.5 pr-3 font-mono text-muted">{formatUtcDateTime(s.last_activity_at)}</td>
                      <td className="py-2.5 pr-3 font-mono text-muted">{formatUtcDateTime(s.expires_at)}</td>
                      <td className="py-2.5 text-right">
                        <Button variant="ghost" size="sm" onClick={() => handleRevoke(s.id, s.is_current)}>
                          <Trash2 className="h-3.5 w-3.5" />
                          Revoke
                        </Button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
