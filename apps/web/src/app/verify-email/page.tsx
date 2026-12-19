"use client";

import React, { Suspense, useEffect, useState } from "react";
import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { AlertCircle, CheckCircle2, MailCheck } from "lucide-react";
import { ApiError, api } from "@/lib/api";
import { BrandLogo } from "@/components/features/login-screen";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";

function VerifyEmailInner() {
  const params = useSearchParams();
  const urlToken = params.get("token") || "";
  const [token, setToken] = useState(urlToken);
  const [status, setStatus] = useState<"idle" | "busy" | "success" | "error">(urlToken ? "busy" : "idle");
  const [message, setMessage] = useState<string>("");

  const submitVerify = async (t: string) => {
    setStatus("busy");
    try {
      const res = await api.verifyEmail(t.trim());
      setStatus("success");
      setMessage(res.message);
    } catch (err) {
      setStatus("error");
      setMessage(err instanceof ApiError ? err.message : "Verification failed.");
    }
  };

  useEffect(() => {
    if (urlToken) {
      void submitVerify(urlToken);
    }
  }, [urlToken]);

  if (status === "busy") {
    return <p className="text-sm text-muted">Verifying your email address…</p>;
  }
  if (status === "success") {
    return (
      <div className="rounded-[12px] border border-emerald-500/35 bg-emerald-500/10 p-4 space-y-3 text-[0.86rem] text-ink">
        <div className="flex items-center gap-2 font-semibold text-emerald-500">
          <CheckCircle2 className="h-4 w-4" />
          Email verified
        </div>
        <p className="text-secondary text-[0.83rem]">{message}</p>
        <Link href="/login" className="inline-block text-primary font-semibold hover:underline">
          Continue to sign in →
        </Link>
      </div>
    );
  }
  return (
    <form
      onSubmit={(e) => {
        e.preventDefault();
        void submitVerify(token);
      }}
      className="space-y-4"
    >
      {status === "error" && (
        <div role="alert" className="flex items-start gap-2 rounded-[10px] border border-danger/35 bg-danger/10 px-3.5 py-2.5 text-[0.84rem] text-danger">
          <AlertCircle className="h-4 w-4 shrink-0 mt-0.5" />
          <span>{message}</span>
        </div>
      )}
      <label className="block text-[0.85rem] font-medium text-ink">
        Verification token
        <input
          type="text"
          required
          value={token}
          onChange={(e) => setToken(e.target.value)}
          placeholder="Paste verification token"
          className="mt-1 w-full rounded-[10px] border border-border bg-surface px-3.5 py-2 text-[0.9rem] font-mono text-ink"
        />
      </label>
      <Button type="submit" variant="primary" size="lg" className="w-full">
        <MailCheck className="h-4 w-4" />
        Verify email address
      </Button>
    </form>
  );
}

export default function VerifyEmailPage() {
  return (
    <div className="min-h-dvh bg-bg flex items-center justify-center p-4">
      <Card className="w-full max-w-[440px] p-6 sm:p-8 space-y-6 border-border shadow-lg">
        <div className="flex items-center gap-3.5">
          <BrandLogo className="h-10 w-10 shrink-0" />
          <div>
            <div className="text-[1.35rem] font-bold tracking-[-0.04em] text-ink">
              Email verification
            </div>
            <p className="text-[0.8125rem] text-muted">Confirm your SOCMind AI email address</p>
          </div>
        </div>
        <Suspense fallback={<p className="text-sm text-muted">Loading…</p>}>
          <VerifyEmailInner />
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
