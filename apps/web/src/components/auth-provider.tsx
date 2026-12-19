"use client";

import React, { createContext, useCallback, useContext, useEffect, useState } from "react";
import { api, setCsrfToken } from "@/lib/api";
import type { SessionInfo } from "@/lib/types";
import { useSocStore } from "@/store/use-soc-store";

interface AuthContextValue {
  session: SessionInfo | null;
  loading: boolean;
  isOnline: boolean;
  authNotice: "expired" | null;
  clearAuthNotice: () => void;
  selectedImportId: string;
  setSelectedImportId: (id: string) => void;
  login: (handle: string, password: string, rememberMe?: boolean, totpCode?: string) => Promise<void>;
  logout: () => Promise<void>;
  refreshSession: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [session, setSession] = useState<SessionInfo | null>(null);
  const [loading, setLoading] = useState(true);
  const [isOnline, setIsOnline] = useState(true);
  const [authNotice, setAuthNotice] = useState<"expired" | null>(null);
  const [selectedImportId, setSelectedImportId] = useState<string>("");

  const refreshSession = useCallback(async () => {
    try {
      const res = await api.getSessionStatus();
      if (res.authenticated && res.session) {
        setSession(res.session);
        setAuthNotice(null);
      } else {
        setSession((prev) => {
          if (prev !== null) setAuthNotice("expired");
          return null;
        });
        setCsrfToken(null);
        useSocStore.getState().resetPrivateState();
      }
    } catch {
      setSession(null);
      setCsrfToken(null);
      useSocStore.getState().resetPrivateState();
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    setIsOnline(typeof navigator !== "undefined" ? navigator.onLine : true);
    const onOnline = () => setIsOnline(true);
    const onOffline = () => setIsOnline(false);
    window.addEventListener("online", onOnline);
    window.addEventListener("offline", onOffline);
    void refreshSession();
    return () => {
      window.removeEventListener("online", onOnline);
      window.removeEventListener("offline", onOffline);
    };
  }, [refreshSession]);

  const login = async (handle: string, password: string, rememberMe = false, totpCode?: string) => {
    const s = await api.login(handle, password, rememberMe, totpCode);
    setAuthNotice(null);
    setSession(s);
  };

  const logout = async () => {
    try {
      await api.logout();
    } finally {
      setSession(null);
      setAuthNotice(null);
      setSelectedImportId("");
      setCsrfToken(null);
      useSocStore.getState().resetPrivateState();
    }
  };

  return (
    <AuthContext.Provider
      value={{
        session,
        loading,
        isOnline,
        authNotice,
        clearAuthNotice: () => setAuthNotice(null),
        selectedImportId,
        setSelectedImportId,
        login,
        logout,
        refreshSession,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used inside AuthProvider");
  return ctx;
}
