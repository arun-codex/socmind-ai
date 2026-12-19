"use client";

import React, { useEffect, useMemo, useState } from "react";
import Link from "next/link";
import { AlertCircle, CheckCircle2, Eye, EyeOff, ShieldCheck, UserPlus } from "lucide-react";
import { ApiError, api } from "@/lib/api";
import type { AuthConfig } from "@/lib/types";
import { BrandLogo } from "@/components/features/login-screen";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";

function computeStrength(pw: string) {
  let score = 0;
  if (pw.length >= 12) score++;
  if (/[a-z]/.test(pw)) score++;
  if (/[A-Z]/.test(pw)) score++;
  if (/[0-9]/.test(pw)) score++;
  if (/[^a-zA-Z0-9]/.test(pw)) score++;
  const labels = ["Very weak", "Weak", "Fair", "Good", "Strong", "Very strong"];
  return { score, label: labels[score] };
}

export default function RegisterPage() {
  const [config, setConfig] = useState<AuthConfig | null>(null);
  const [fullName, setFullName] = useState("");
  const [username, setUsername] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [acceptedTerms, setAcceptedTerms] = useState(false);
  const [showPw, setShowPw] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [successMsg, setSuccessMsg] = useState<string | null>(null);

  useEffect(() => {
    api
      .getAuthConfig()
      .then(setConfig)
      .catch(() => setConfig(null));
  }, []);

  const strength = useMemo(() => computeStrength(password), [password]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (password !== confirmPassword) {
      setError("Passwords do not match.");
      return;
    }
    if (!acceptedTerms) {
      setError("Please accept the terms and privacy notice.");
      return;
    }
    setBusy(true);
    try {
      const res = await api.register({
        full_name: fullName.trim(),
        username: username.trim().toLowerCase(),
        email: email.trim().toLowerCase(),
        password,
        confirm_password: confirmPassword,
        accepted_terms: acceptedTerms,
      });
      setSuccessMsg(res.message);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Registration failed. Please try again.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="min-h-dvh bg-bg flex items-center justify-center p-4">
      <Card className="w-full max-w-[460px] p-6 sm:p-8 space-y-6 border-border shadow-lg">
        <div className="flex items-center gap-3.5">
          <BrandLogo className="h-10 w-10 shrink-0" />
          <div>
            <div className="text-[1.35rem] font-bold tracking-[-0.04em] text-ink">
              SOCMind <span className="text-primary font-semibold">AI</span>
            </div>
            <p className="text-[0.8125rem] text-muted">Create a read-only viewer account</p>
          </div>
        </div>

        {config && !config.registration_enabled ? (
          <div className="rounded-[12px] border border-amber/35 bg-amber/10 p-4 space-y-2 text-[0.875rem] text-ink">
            <div className="flex items-center gap-2 font-semibold">
              <ShieldCheck className="h-4 w-4 text-amber" />
              Public registration is disabled
            </div>
            <p className="text-secondary text-[0.83rem]">
              New accounts are currently provisioned by an administrator. Contact your SOCMind AI
              administrator if you need access.
            </p>
            <Link href="/login" className="inline-block pt-1 text-primary font-semibold hover:underline">
              ← Return to sign in
            </Link>
          </div>
        ) : successMsg ? (
          <div className="rounded-[12px] border border-emerald-500/35 bg-emerald-500/10 p-4 space-y-3 text-[0.875rem] text-ink">
            <div className="flex items-center gap-2 font-semibold text-emerald-500">
              <CheckCircle2 className="h-4 w-4" />
              Registration received
            </div>
            <p className="text-secondary text-[0.84rem]">{successMsg}</p>
            <Link href="/login" className="inline-block text-primary font-semibold hover:underline">
              ← Return to sign in
            </Link>
          </div>
        ) : (
          <form onSubmit={handleSubmit} className="space-y-4">
            <label className="block text-[0.85rem] font-medium text-ink">
              Full name
              <input
                type="text"
                required
                minLength={2}
                maxLength={120}
                value={fullName}
                onChange={(e) => setFullName(e.target.value)}
                placeholder="Arun Singh"
                className="mt-1 w-full rounded-[10px] border border-border bg-surface px-3.5 py-2 text-[0.92rem] text-ink placeholder:text-muted"
              />
            </label>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <label className="block text-[0.85rem] font-medium text-ink">
                Username
                <input
                  type="text"
                  required
                  minLength={3}
                  maxLength={64}
                  autoCapitalize="none"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  placeholder="username"
                  className="mt-1 w-full rounded-[10px] border border-border bg-surface px-3.5 py-2 text-[0.92rem] text-ink placeholder:text-muted"
                />
              </label>
              <label className="block text-[0.85rem] font-medium text-ink">
                Email address
                <input
                  type="email"
                  required
                  maxLength={254}
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="you@domain.com"
                  className="mt-1 w-full rounded-[10px] border border-border bg-surface px-3.5 py-2 text-[0.92rem] text-ink placeholder:text-muted"
                />
              </label>
            </div>

            <label className="block text-[0.85rem] font-medium text-ink">
              Password
              <div className="relative mt-1">
                <input
                  type={showPw ? "text" : "password"}
                  required
                  minLength={12}
                  maxLength={256}
                  autoComplete="new-password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="Min 12 chars, upper/lower/digit/symbol"
                  className="w-full rounded-[10px] border border-border bg-surface pl-3.5 pr-11 py-2 text-[0.92rem] text-ink placeholder:text-muted"
                />
                <button
                  type="button"
                  aria-label={showPw ? "Hide password" : "Show password"}
                  onClick={() => setShowPw((v) => !v)}
                  className="absolute inset-y-0 right-1.5 my-auto h-8 w-8 rounded-[7px] grid place-items-center text-muted hover:text-ink"
                >
                  {showPw ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                </button>
              </div>
              {password.length > 0 && (
                <div className="mt-2 space-y-1">
                  <div className="h-1.5 w-full rounded-full bg-soft overflow-hidden">
                    <div
                      className={`h-full transition-all ${
                        strength.score <= 2 ? "bg-danger" : strength.score <= 3 ? "bg-amber" : "bg-emerald-500"
                      }`}
                      style={{ width: `${(strength.score / 5) * 100}%` }}
                    />
                  </div>
                  <p className="text-[0.75rem] text-muted">Strength: {strength.label}</p>
                </div>
              )}
            </label>

            <label className="block text-[0.85rem] font-medium text-ink">
              Confirm password
              <input
                type={showPw ? "text" : "password"}
                required
                minLength={12}
                maxLength={256}
                autoComplete="new-password"
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                className="mt-1 w-full rounded-[10px] border border-border bg-surface px-3.5 py-2 text-[0.92rem] text-ink"
              />
            </label>

            <label className="flex items-start gap-2.5 text-[0.8rem] text-secondary cursor-pointer">
              <input
                type="checkbox"
                checked={acceptedTerms}
                onChange={(e) => setAcceptedTerms(e.target.checked)}
                className="mt-0.5 h-4 w-4 rounded border-border accent-primary"
              />
              <span>
                I understand new accounts receive read-only <strong>Viewer</strong> access and may require
                administrator approval before signing in.
              </span>
            </label>

            {error && (
              <div role="alert" className="flex items-start gap-2 rounded-[10px] border border-danger/35 bg-danger/10 px-3.5 py-2.5 text-[0.84rem] text-danger">
                <AlertCircle className="h-4 w-4 shrink-0 mt-0.5" />
                <span>{error}</span>
              </div>
            )}

            <Button type="submit" variant="primary" size="lg" className="w-full" disabled={busy}>
              <UserPlus className="h-4 w-4" />
              {busy ? "Creating account…" : "Create account"}
            </Button>

            <p className="text-center text-[0.82rem] text-muted">
              Already have an account?{" "}
              <Link href="/login" className="font-semibold text-primary hover:underline">
                Sign in
              </Link>
            </p>
          </form>
        )}
      </Card>
    </div>
  );
}
