"use client";

import React, { useState } from "react";
import { AlertCircle, LockKeyhole, ShieldCheck } from "lucide-react";
import { ApiError } from "@/lib/api";
import { useAuth } from "@/components/auth-provider";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";

export function BrandLogo({ className = "h-9 w-9" }: { className?: string }) {
  return (
    <svg className={className} viewBox="0 0 40 44" aria-hidden="true">
      <path fill="#2563EB" d="M20 1 38 8v12q0 13-18 23Q2 33 2 20V8Z" />
      <path fill="#1D4ED8" d="M20 1v42Q2 33 2 20V8Z" />
      <path fill="#A5CAFF" d="M9 12.5 20 8l10 4-10 4-11 4Z" />
      <path fill="#FFFFFF" d="M9 20v-7.5L31 21v7.5Z" />
      <path fill="#DBEAFE" d="m31 28.5-11 7-9-6.6L21 25Z" />
    </svg>
  );
}

export function LoginScreen() {
  const { login, isOnline } = useAuth();
  const [handle, setHandle] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      await login(handle.trim(), password);
    } catch (err) {
      if (err instanceof ApiError) {
        setError(err.message);
      } else {
        setError("Unable to reach the authentication service.");
      }
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="min-h-dvh bg-bg flex items-center justify-center p-4">
      <Card className="w-full max-w-[420px] p-6 sm:p-8 space-y-6 border-border shadow-lg">
        <div className="flex items-center gap-3.5">
          <BrandLogo className="h-10 w-10 shrink-0" />
          <div>
            <div className="text-[1.35rem] font-bold tracking-[-0.04em] text-ink">
              SOCMind <span className="text-primary font-semibold">AI</span>
            </div>
            <p className="text-[0.8125rem] text-muted">
              Security operations, threat intelligence & AI triage
            </p>
          </div>
        </div>

        <form onSubmit={handleSubmit} className="space-y-4">
          <label className="block text-[0.875rem] font-medium text-ink">
            Staff handle
            <input
              type="text"
              autoComplete="username"
              required
              maxLength={64}
              value={handle}
              onChange={(e) => setHandle(e.target.value)}
              placeholder="Enter your staff handle"
              className="mt-1.5 w-full rounded-[10px] border border-border bg-surface px-3.5 py-2.5 text-[0.95rem] text-ink placeholder:text-muted"
            />
          </label>

          <label className="block text-[0.875rem] font-medium text-ink">
            Password
            <input
              type="password"
              autoComplete="current-password"
              required
              maxLength={256}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="Enter your password"
              className="mt-1.5 w-full rounded-[10px] border border-border bg-surface px-3.5 py-2.5 text-[0.95rem] text-ink placeholder:text-muted"
            />
          </label>

          {error && (
            <div
              role="alert"
              className="flex items-start gap-2 rounded-[10px] border border-danger/35 bg-danger/10 px-3.5 py-2.5 text-[0.85rem] text-danger"
            >
              <AlertCircle className="h-4 w-4 shrink-0 mt-0.5" />
              <span>{error}</span>
            </div>
          )}

          <Button
            type="submit"
            variant="primary"
            size="lg"
            className="w-full"
            disabled={busy || !isOnline}
          >
            <LockKeyhole className="h-4 w-4" />
            {busy ? "Authenticating…" : "Sign in to workspace"}
          </Button>
        </form>

        <div className="rounded-[12px] bg-soft border border-border p-3.5 space-y-1.5 text-[0.78rem] text-muted">
          <div className="flex items-center gap-1.5 font-semibold text-secondary">
            <ShieldCheck className="h-4 w-4 text-primary" />
            Protected teaching lab session
          </div>
          <p>
            Authentication uses Argon2id, HttpOnly SameSite=Strict session cookies, CSRF tokens,
            and login rate limiting (5 attempts/min). Seed accounts via your local environment setup.
          </p>
        </div>
      </Card>
    </div>
  );
}
