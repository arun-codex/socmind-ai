"use client";

import React, { Suspense, useState } from "react";
import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { AlertCircle, CheckCircle2, KeyRound } from "lucide-react";
import { ApiError, api } from "@/lib/api";
import { BrandLogo } from "@/components/features/login-screen";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";

function ResetPasswordForm() {
  const params = useSearchParams();
  const initialToken = params.get("token") || "";
  const [token, setToken] = useState(initialToken);
  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [doneMsg, setDoneMsg] = useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (newPassword !== confirmPassword) {
      setError("Passwords do not match.");
      return;
    }
    setBusy(true);
    try {
      const res = await api.resetPassword({
        token: token.trim(),
        new_password: newPassword,
        confirm_password: confirmPassword,
      });
      setDoneMsg(res.message);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Reset failed.");
    } finally {
      setBusy(false);
    }
  };

  return doneMsg ? (
    <div className="rounded-[12px] border border-emerald-500/35 bg-emerald-500/10 p-4 space-y-3 text-[0.86rem] text-ink">
      <div className="flex items-center gap-2 font-semibold text-emerald-500">
        <CheckCircle2 className="h-4 w-4" />
        Password updated
      </div>
      <p className="text-secondary text-[0.83rem]">{doneMsg}</p>
      <Link href="/login" className="inline-block text-primary font-semibold hover:underline">
        Sign in with new password →
      </Link>
    </div>
  ) : (
    <form onSubmit={handleSubmit} className="space-y-4">
      {!initialToken && (
        <label className="block text-[0.85rem] font-medium text-ink">
          Reset token
          <input
            type="text"
            required
            value={token}
            onChange={(e) => setToken(e.target.value)}
            placeholder="Paste token from email"
            className="mt-1 w-full rounded-[10px] border border-border bg-surface px-3.5 py-2 text-[0.9rem] font-mono text-ink"
          />
        </label>
      )}
      <label className="block text-[0.85rem] font-medium text-ink">
        New password
        <input
          type="password"
          required
          minLength={12}
          maxLength={256}
          autoComplete="new-password"
          value={newPassword}
          onChange={(e) => setNewPassword(e.target.value)}
          placeholder="Min 12 chars, upper/lower/digit/symbol"
          className="mt-1 w-full rounded-[10px] border border-border bg-surface px-3.5 py-2 text-[0.92rem] text-ink"
        />
      </label>
      <label className="block text-[0.85rem] font-medium text-ink">
        Confirm new password
        <input
          type="password"
          required
          minLength={12}
          maxLength={256}
          autoComplete="new-password"
          value={confirmPassword}
          onChange={(e) => setConfirmPassword(e.target.value)}
          className="mt-1 w-full rounded-[10px] border border-border bg-surface px-3.5 py-2 text-[0.92rem] text-ink"
        />
      </label>
      {error && (
        <div role="alert" className="flex items-start gap-2 rounded-[10px] border border-danger/35 bg-danger/10 px-3.5 py-2.5 text-[0.84rem] text-danger">
          <AlertCircle className="h-4 w-4 shrink-0 mt-0.5" />
          <span>{error}</span>
        </div>
      )}
      <Button type="submit" variant="primary" size="lg" className="w-full" disabled={busy}>
        <KeyRound className="h-4 w-4" />
        {busy ? "Updating…" : "Update password"}
      </Button>
    </form>
  );
}

export default function ResetPasswordPage() {
  return (
    <div className="min-h-dvh bg-bg flex items-center justify-center p-4">
      <Card className="w-full max-w-[440px] p-6 sm:p-8 space-y-6 border-border shadow-lg">
        <div className="flex items-center gap-3.5">
          <BrandLogo className="h-10 w-10 shrink-0" />
          <div>
            <div className="text-[1.35rem] font-bold tracking-[-0.04em] text-ink">
              Choose new password
            </div>
            <p className="text-[0.8125rem] text-muted">Single-use reset link verification</p>
          </div>
        </div>
        <Suspense fallback={<p className="text-sm text-muted">Loading…</p>}>
          <ResetPasswordForm />
        </Suspense>
        <div className="text-center text-[0.82rem]">
          <Link href="/login" className="text-primary font-semibold hover:underline">
            ← Back to sign in
          </Link>
        </div>
      </Card>
    </div>
  );
}
