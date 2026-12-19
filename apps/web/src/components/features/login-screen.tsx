"use client";

import React, { useEffect, useRef, useState } from "react";
import { AlertCircle, Eye, EyeOff, LockKeyhole, ShieldCheck, WifiOff } from "lucide-react";
import { ApiError, api } from "@/lib/api";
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
  const { login, isOnline, authNotice, clearAuthNotice } = useAuth();
  const [handle, setHandle] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [errorKind, setErrorKind] = useState<"credentials" | "rate_limit" | "unavailable" | null>(null);
  const [retryRemaining, setRetryRemaining] = useState<number>(0);
  const [workspaceLabel, setWorkspaceLabel] = useState<string | null>(null);
  const [apiReachable, setApiReachable] = useState<boolean | null>(null);
  const [busy, setBusy] = useState(false);

  const submitLockRef = useRef(false);

  useEffect(() => {
    let cancelled = false;
    api
      .getHealth()
      .then((h) => {
        if (!cancelled) {
          setWorkspaceLabel(h.api_instance || h.service || "local-lab");
          setApiReachable(true);
        }
      })
      .catch(() => {
        if (!cancelled) {
          setApiReachable(false);
        }
      });
    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    if (retryRemaining <= 0) return;
    const t = setInterval(() => {
      setRetryRemaining((s) => (s > 1 ? s - 1 : 0));
    }, 1000);
    return () => clearInterval(t);
  }, [retryRemaining]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (submitLockRef.current || retryRemaining > 0 || !isOnline) return;
    submitLockRef.current = true;
    clearAuthNotice();
    setError(null);
    setErrorKind(null);
    setBusy(true);
    try {
      await login(handle.trim(), password);
    } catch (err) {
      if (err instanceof ApiError) {
        if (err.status === 429) {
          const waitSec = err.retryAfterSeconds ?? 60;
          setRetryRemaining(waitSec);
          setErrorKind("rate_limit");
          setError(`Too many sign-in attempts. Wait ${waitSec} seconds before retrying.`);
        } else if (err.status === 401) {
          setErrorKind("credentials");
          setError("Invalid staff handle or password. Check your entries and try again.");
        } else if (err.status >= 502 || err.status === 500) {
          setErrorKind("unavailable");
          setError("The authentication service is temporarily unavailable. Wait 30 seconds and retry.");
        } else {
          setErrorKind("unavailable");
          setError(err.message);
        }
      } else {
        setErrorKind("unavailable");
        setError("Unable to reach the authentication service. Confirm the local lab stack is running.");
      }
    } finally {
      submitLockRef.current = false;
      setBusy(false);
    }
  };

  return (
    <div className="min-h-dvh bg-bg flex items-center justify-center p-4">
      <Card className="w-full max-w-[432px] p-6 sm:p-8 space-y-6 border-border shadow-lg">
        <div className="space-y-3">
          <div className="flex items-center gap-3.5">
            <BrandLogo className="h-10 w-10 shrink-0" />
            <div className="min-w-0">
              <div className="text-[1.35rem] font-bold tracking-[-0.04em] text-ink">
                SOCMind <span className="text-primary font-semibold">AI</span>
              </div>
              <p className="text-[0.8125rem] text-muted">
                Security operations, threat intelligence &amp; AI triage
              </p>
            </div>
          </div>

          <div className="flex items-center justify-between gap-2 text-[0.75rem]">
            <span className="inline-flex items-center gap-1.5 rounded-full bg-soft border border-border px-2.5 py-0.5 font-medium text-secondary">
              <ShieldCheck className="h-3.5 w-3.5 text-primary" />
              {workspaceLabel ? `Teaching lab · ${workspaceLabel}` : "Local teaching lab"}
            </span>
            {apiReachable === false && (
              <span className="inline-flex items-center gap-1 rounded-full bg-danger/10 border border-danger/30 px-2 py-0.5 font-medium text-danger">
                API unavailable
              </span>
            )}
          </div>
        </div>

        {authNotice === "expired" && (
          <div
            role="status"
            className="rounded-[10px] border border-amber/35 bg-amber/10 px-3.5 py-2.5 text-[0.84rem] text-ink"
          >
            Your previous session expired. Sign in again to continue.
          </div>
        )}

        {!isOnline && (
          <div
            role="alert"
            className="flex items-center gap-2 rounded-[10px] border border-amber/35 bg-amber/10 px-3.5 py-2.5 text-[0.84rem] text-ink"
          >
            <WifiOff className="h-4 w-4 shrink-0 text-amber" />
            <span>Your browser is offline. Reconnect to reach the local workspace.</span>
          </div>
        )}

        <form onSubmit={handleSubmit} className="space-y-4">
          <label className="block text-[0.875rem] font-medium text-ink">
            Staff handle
            <input
              type="text"
              autoComplete="username"
              autoCapitalize="none"
              spellCheck={false}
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
            <div className="relative mt-1.5">
              <input
                type={showPassword ? "text" : "password"}
                autoComplete="current-password"
                required
                maxLength={256}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Enter your password"
                className="w-full rounded-[10px] border border-border bg-surface pl-3.5 pr-11 py-2.5 text-[0.95rem] text-ink placeholder:text-muted"
              />
              <button
                type="button"
                aria-label={showPassword ? "Hide password" : "Show password"}
                aria-pressed={showPassword}
                onClick={() => setShowPassword((v) => !v)}
                className="absolute inset-y-0 right-1.5 my-auto h-8 w-8 rounded-[7px] grid place-items-center text-muted hover:text-ink hover:bg-soft focus-visible:outline focus-visible:outline-2 focus-visible:outline-primary"
              >
                {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
              </button>
            </div>
          </label>

          {error && (
            <div
              role="alert"
              className={`flex items-start gap-2 rounded-[10px] border px-3.5 py-2.5 text-[0.85rem] ${
                errorKind === "rate_limit"
                  ? "border-amber/35 bg-amber/10 text-ink"
                  : "border-danger/35 bg-danger/10 text-danger"
              }`}
            >
              <AlertCircle className="h-4 w-4 shrink-0 mt-0.5" />
              <span>
                {errorKind === "rate_limit" && retryRemaining > 0
                  ? `Too many sign-in attempts. Wait ${retryRemaining}s and try again.`
                  : error}
              </span>
            </div>
          )}

          <Button
            type="submit"
            variant="primary"
            size="lg"
            className="w-full"
            disabled={busy || !isOnline || retryRemaining > 0}
          >
            <LockKeyhole className="h-4 w-4" />
            {busy
              ? "Authenticating…"
              : retryRemaining > 0
                ? `Wait ${retryRemaining}s to retry`
                : "Sign in to workspace"}
          </Button>
        </form>

        <div className="rounded-[12px] bg-soft border border-border p-3.5 space-y-1.5 text-[0.78rem] text-muted">
          <div className="flex items-center gap-1.5 font-semibold text-secondary">
            <ShieldCheck className="h-4 w-4 text-primary" />
            Protected teaching lab session
          </div>
          <p>
            Uses Argon2id password verification, HttpOnly SameSite=Strict session cookies, CSRF
            protection, and server-side rate limiting. Use the local recovery CLI if an account
            password needs resetting.
          </p>
        </div>
      </Card>
    </div>
  );
}
