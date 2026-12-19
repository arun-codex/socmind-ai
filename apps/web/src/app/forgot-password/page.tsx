"use client";

import React, { useEffect, useState } from "react";
import Link from "next/link";
import { AlertCircle, CheckCircle2, Mail, ShieldCheck } from "lucide-react";
import { ApiError, api } from "@/lib/api";
import type { AuthConfig } from "@/lib/types";
import { BrandLogo } from "@/components/features/login-screen";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";

export default function ForgotPasswordPage() {
  const [config, setConfig] = useState<AuthConfig | null>(null);
  const [email, setEmail] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [sentMsg, setSentMsg] = useState<string | null>(null);

  useEffect(() => {
    api
      .getAuthConfig()
      .then(setConfig)
      .catch(() => {});
  }, []);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const res = await api.forgotPassword(email.trim().toLowerCase());
      setSentMsg(res.message);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Could not process password reset request.");
    } finally {
      setBusy(false);
    }
  };

  const smtpReady = config?.smtp?.configured ?? false;

  return (
    <div className="min-h-dvh bg-bg flex items-center justify-center p-4">
      <Card className="w-full max-w-[440px] p-6 sm:p-8 space-y-6 border-border shadow-lg">
        <div className="flex items-center gap-3.5">
          <BrandLogo className="h-10 w-10 shrink-0" />
          <div>
            <div className="text-[1.35rem] font-bold tracking-[-0.04em] text-ink">
              Reset password
            </div>
            <p className="text-[0.8125rem] text-muted">SOCMind AI account recovery</p>
          </div>
        </div>

        {config && !smtpReady ? (
          <div className="rounded-[12px] border border-amber/35 bg-amber/10 p-4 space-y-2 text-[0.85rem] text-ink">
            <div className="flex items-center gap-2 font-semibold">
              <ShieldCheck className="h-4 w-4 text-amber" />
              Email delivery is not configured
            </div>
            <p className="text-secondary text-[0.82rem]">
              Self-service email password reset is unavailable because SMTP is not configured on this server.
              Administrators can reset an account privately using the owner-operated recovery CLI on the server:
            </p>
            <code className="block rounded-lg bg-surface border border-border p-2.5 text-[0.76rem] font-mono break-all">
              python -m socmind_service.account_recovery --handle &lt;username&gt; --confirm-project &lt;API_INSTANCE_ID&gt;
            </code>
          </div>
        ) : sentMsg ? (
          <div className="rounded-[12px] border border-emerald-500/35 bg-emerald-500/10 p-4 space-y-2 text-[0.86rem] text-ink">
            <div className="flex items-center gap-2 font-semibold text-emerald-500">
              <CheckCircle2 className="h-4 w-4" />
              Request submitted
            </div>
            <p className="text-secondary text-[0.83rem]">{sentMsg}</p>
          </div>
        ) : (
          <form onSubmit={handleSubmit} className="space-y-4">
            <label className="block text-[0.875rem] font-medium text-ink">
              Account email address
              <input
                type="email"
                required
                maxLength={254}
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="you@domain.com"
                className="mt-1.5 w-full rounded-[10px] border border-border bg-surface px-3.5 py-2.5 text-[0.95rem] text-ink placeholder:text-muted"
              />
            </label>

            {error && (
              <div role="alert" className="flex items-start gap-2 rounded-[10px] border border-danger/35 bg-danger/10 px-3.5 py-2.5 text-[0.84rem] text-danger">
                <AlertCircle className="h-4 w-4 shrink-0 mt-0.5" />
                <span>{error}</span>
              </div>
            )}

            <Button type="submit" variant="primary" size="lg" className="w-full" disabled={busy}>
              <Mail className="h-4 w-4" />
              {busy ? "Sending…" : "Send reset link"}
            </Button>
          </form>
        )}

        <div className="text-center text-[0.82rem]">
          <Link href="/login" className="text-primary font-semibold hover:underline">
            ← Back to sign in
          </Link>
        </div>
      </Card>
    </div>
  );
}
