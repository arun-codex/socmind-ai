"use client";

import React, { createContext, useCallback, useContext, useEffect, useState } from "react";
import { api, setCsrfToken } from "@/lib/api";
import type { SessionInfo } from "@/lib/types";

interface AuthContextValue {
  session: SessionInfo | null;
  loading: boolean;
  isOnline: boolean;
  selectedImportId: string;
  setSelectedImportId: (id: string) => void;
  login: (handle: string, password: string) => Promise<void>;
  logout: () => Promise<void>;
  refreshSession: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [session, setSession] = useState<SessionInfo | null>(null);
  const [loading, setLoading] = useState(true);
  const [isOnline, setIsOnline] = useState(true);
  const [selectedImportId, setSelectedImportId] = useState<string>("");

  const refreshSession = useCallback(async () => {
    try {
      const res = await api.getSessionStatus();
      if (res.authenticated && res.session) {
        setSession(res.session);
      } else {
        setSession(null);
        setCsrfToken(null);
      }
    } catch {
      setSession(null);
      setCsrfToken(null);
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

  const login = async (handle: string, password: string) => {
    const s = await api.login(handle, password);
    setSession(s);
  };

  const logout = async () => {
    try {
      await api.logout();
    } finally {
      setSession(null);
      setSelectedImportId("");
      setCsrfToken(null);
    }
  };

  return (
    <AuthContext.Provider
      value={{
        session,
        loading,
        isOnline,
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
