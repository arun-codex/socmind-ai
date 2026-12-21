"use client";

import React, { useEffect, useMemo, useState } from "react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import {
  Activity,
  Bell,
  Bot,
  CircleHelp,
  Command,
  FileSpreadsheet,
  FileText,
  FlaskConical,
  FolderKanban,
  Gauge,
  Globe2,
  HeartPulse,
  LayoutDashboard,
  LogOut,
  Logs,
  Monitor,
  Moon,
  PanelLeft,
  Play,
  Radio,
  ScanLine,
  Search,
  Server,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Sun,
  Upload,
  User as UserIcon,
  WifiOff,
} from "lucide-react";
import { useQuery } from "@tanstack/react-query";
import { canReadLiveInfra, findInfraPages } from "@/lib/classic-infra";
import { api } from "@/lib/api";
import type { Alert, MLStatus, NotificationItem } from "@/lib/types";
import { titleCase } from "@/lib/utils";
import { useAuth } from "@/components/auth-provider";
import { useTheme, type ThemePreference } from "@/components/theme-provider";
import { useSocStore } from "@/store/use-soc-store";
import { BrandLogo, LoginScreen } from "@/components/features/login-screen";
import { ImportDialog } from "@/components/features/import-dialog";
import { CopilotWorkspace } from "@/components/features/copilot-panel";
import { Button } from "@/components/ui/button";
import { Drawer, Modal } from "@/components/ui/dialog";
import { EmptyState } from "@/components/ui/empty-state";
import { Skeleton } from "@/components/ui/skeleton";

export function AppShell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const router = useRouter();
  const { session, loading, isOnline, logout, selectedImportId } = useAuth();
  const { preference, resolved, setPreference } = useTheme();
  const { dataMode, setDataMode, copilotOpen, openCopilot, closeCopilot } = useSocStore();

  const [compact, setCompact] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);
  const [cmdOpen, setCmdOpen] = useState(false);
  const [cmdQuery, setCmdQuery] = useState("");
  const [notifOpen, setNotifOpen] = useState(false);
  const [healthOpen, setHealthOpen] = useState(false);
  const [helpOpen, setHelpOpen] = useState(false);
  const [importOpen, setImportOpen] = useState(false);

  const [openAlerts, setOpenAlerts] = useState<Alert[]>([]);
  const [openAlertsTotal, setOpenAlertsTotal] = useState<number>(0);
  const [unreadNotifs, setUnreadNotifs] = useState(0);
  const [recentNotifs, setRecentNotifs] = useState<NotificationItem[]>([]);
  const [healthData, setHealthData] = useState<{
    status: string;
    api_instance?: string;
    ml: MLStatus;
    geoip?: { available: boolean; database_type: string; build_date_utc?: string | null };
    copilot?: { ai_enabled: boolean; provider: string; provider_label: string; allow_external_data: boolean };
  } | null>(null);

  useEffect(() => {
    if ("serviceWorker" in navigator) {
      navigator.serviceWorker.register("/sw.js").catch(() => {});
    }
  }, []);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setCmdOpen((o) => !o);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  useEffect(() => {
    setMobileOpen(false);
  }, [pathname]);

  useEffect(() => {
    if (!session) return;
    let cancelled = false;
    const loadShellData = async () => {
      try {
        const scopeImport = dataMode === "demo" ? selectedImportId || undefined : undefined;
        const [alertsRes, ovRes, notifRes, hlRes] = await Promise.all([
          api.listAlerts({
            import_id: scopeImport,
            data_mode: dataMode,
            limit: 100,
          }),
          api.getOverview({
            import_id: scopeImport,
            data_mode: dataMode,
          }),
          api.listNotifications({ data_mode: dataMode }),
          api.getHealth(),
        ]);
        if (!cancelled) {
          const openList = alertsRes.items.filter((a) => ["new", "investigating", "escalated"].includes(a.state));
          setOpenAlerts(openList);
          setOpenAlertsTotal(ovRes.open_alerts ?? openList.length);
          setUnreadNotifs(notifRes.unread_count);
          setRecentNotifs(notifRes.items.slice(0, 12));
          setHealthData(hlRes);
        }
      } catch {
        // Ignore transient shell refresh errors
      }
    };
    void loadShellData();
    return () => {
      cancelled = true;
    };
  }, [session, pathname, selectedImportId, dataMode]);

  const showLiveHealth = healthOpen && dataMode === "live" && canReadLiveInfra(session?.user.role);
  const health = useQuery({
    queryKey: ["classic-health", session?.user.id, "live"],
    queryFn: () => api.getInfraOverview("live"),
    enabled: showLiveHealth,
    refetchInterval: showLiveHealth ? 15_000 : false,
    staleTime: 0,
    gcTime: 0,
    retry: false,
  });

  const cmdActions = useMemo(
    () => [
      { label: "Go to Dashboard", hint: "/", action: () => router.push("/") },
      { label: "Go to Live Monitoring", hint: "/monitoring", action: () => router.push("/monitoring") },
      { label: "Go to Threat Map", hint: "/threat-map", action: () => router.push("/threat-map") },
      { label: "Go to AI Copilot", hint: "/copilot", action: () => router.push("/copilot") },
      { label: "Go to Alerts", hint: "/alerts", action: () => router.push("/alerts") },
      { label: "Go to Incidents", hint: "/incidents", action: () => router.push("/incidents") },
      { label: "Go to Demo Simulator", hint: "/demo", action: () => router.push("/demo") },
      { label: "Go to Log Sources", hint: "/sources", action: () => router.push("/sources") },
      { label: "Switch to Demo Mode", hint: "Synthetic", action: () => setDataMode("demo") },
      { label: "Switch to Live Mode", hint: "Authorized", action: () => setDataMode("live") },
      { label: "Import CSV / JSON logs", hint: "Upload", action: () => setImportOpen(true) },
      { label: "Open contextual AI Copilot", hint: "Sidebar", action: () => openCopilot({ type: "dashboard", label: "Workspace" }) },
    ],
    [router, setDataMode, openCopilot]
  );

  const filteredCmds = useMemo(() => {
    const q = cmdQuery.trim().toLowerCase();
    if (!q) return cmdActions;
    const matches = cmdActions.filter((c) => c.label.toLowerCase().includes(q) || c.hint.toLowerCase().includes(q));
    const infra = findInfraPages(q, dataMode, session?.user.role);
    return matches.concat(infra.map(({ label, href }) => ({
      label, hint: "Infrastructure", action: () => router.push(href),
    })));
  }, [cmdActions, cmdQuery, dataMode, session?.user.role, router]);

  const searchHits = useMemo(() => {
    const q = cmdQuery.trim().toLowerCase();
    if (!q) return openAlerts.slice(0, 5);
    return openAlerts
      .filter((a) =>
        [a.source_ip, a.asset_ref, a.severity, a.state, a.rule_ids.join(" "), String(a.risk)]
          .join(" ")
          .toLowerCase()
          .includes(q)
      )
      .slice(0, 10);
  }, [openAlerts, cmdQuery]);

  const PUBLIC_AUTH_ROUTES = ["/login", "/register", "/signup", "/forgot-password", "/reset-password", "/verify-email"];
  const isPublicAuthRoute = PUBLIC_AUTH_ROUTES.some((r) => pathname === r || pathname?.startsWith(`${r}/`));

  if (isPublicAuthRoute) {
    return <>{children}</>;
  }

  if (loading) {
    return (
      <div className="min-h-dvh bg-bg flex items-center justify-center p-6">
        <div className="w-full max-w-md space-y-4">
          <div className="flex items-center gap-3">
            <Skeleton className="h-10 w-10 rounded-xl" />
            <Skeleton className="h-6 w-44" />
          </div>
          <Skeleton className="h-36 w-full rounded-[14px]" />
        </div>
      </div>
    );
  }

  if (!session) {
    return <LoginScreen />;
  }

  const sections = [
    {
      title: "Overview",
      items: [
        { href: "/", label: "Dashboard", icon: LayoutDashboard },
        { href: "/monitoring", label: "Live Monitoring", icon: Radio },
        { href: "/threat-map", label: "Threat Map", icon: Globe2 },
      ],
    },
    {
      title: "Security Operations",
      items: [
        { href: "/investigation", label: "Investigation", icon: Activity },
        { href: "/alerts", label: "Alerts", icon: ShieldAlert, count: openAlertsTotal },
        { href: "/incidents", label: "Incidents", icon: FolderKanban },
        { href: "/events", label: "Event Explorer", icon: Logs },
        { href: "/sources", label: "Log Sources", icon: Server },
      ],
    },
    {
      title: "Intelligence",
      items: [
        { href: "/copilot", label: "AI Copilot", icon: Bot },
        { href: "/rules", label: "Detection Rules", icon: ScanLine },
        { href: "/ml", label: "ML Evaluation", icon: FlaskConical },
        { href: "/benchmarks", label: "Benchmarks", icon: Gauge },
      ],
    },
    {
      title: "Management",
      items: [
        { href: "/demo", label: "Demo Simulator", icon: Play },
        { href: "/imports", label: "Imports", icon: FileSpreadsheet },
        { href: "/reports", label: "Reports", icon: FileText },
        { href: "/notifications", label: "Notifications", icon: Bell, count: unreadNotifs || undefined },
        ...(session.user.role === "admin"
          ? [
              { href: "/admin", label: "Administration", icon: ShieldCheck },
              { href: "/admin/users", label: "User Management", icon: UserIcon },
              { href: "/admin/audit-logs", label: "Auth Audit Logs", icon: Logs },
            ]
          : []),
        { href: "/settings/security", label: "Security", icon: ShieldCheck },
        { href: "/settings", label: "Settings", icon: Settings },
      ],
    },
  ];

  const initials = session.user.handle.slice(0, 2).toUpperCase();
  const cycleTheme = () => {
    const order: ThemePreference[] = ["light", "dark", "system"];
    setPreference(order[(order.indexOf(preference) + 1) % order.length]);
  };
  const ThemeIcon = preference === "system" ? Monitor : resolved === "dark" ? Moon : Sun;

  return (
    <div className="min-h-dvh bg-bg text-ink">
      {mobileOpen && (
        <div
          className="fixed inset-0 z-30 bg-[#090e18]/50 backdrop-blur-[2px] lg:hidden"
          onClick={() => setMobileOpen(false)}
          aria-hidden="true"
        />
      )}

      {/* Sidebar */}
      <aside
        className={`fixed top-0 bottom-0 left-0 z-40 flex flex-col border-r border-border bg-surface transition-all duration-200 overflow-y-auto no-print ${
          compact ? "lg:w-[74px] lg:px-2" : "lg:w-[236px] lg:px-3"
        } w-[248px] px-3 pb-3 ${mobileOpen ? "translate-x-0" : "-translate-x-full lg:translate-x-0"}`}
      >
        <div
          className={`h-[64px] flex items-center gap-2.5 shrink-0 ${
            compact ? "lg:justify-center lg:px-0" : "px-2.5"
          }`}
        >
          <BrandLogo className="h-8 w-7 shrink-0" />
          <span
            className={`text-[1.2rem] font-bold tracking-[-0.04em] whitespace-nowrap ${
              compact ? "lg:hidden" : ""
            }`}
          >
            SOCMind <em className="not-italic text-primary font-semibold">AI</em>
          </span>
        </div>

        <nav className="flex flex-col gap-0.5" aria-label="Main navigation">
          {sections.map((sec, secIdx) => (
            <div key={sec.title} className={secIdx > 0 ? "mt-3.5" : "mt-1"}>
              <div
                className={`text-[0.69rem] uppercase tracking-[0.07em] text-muted font-semibold mb-1 mx-2.5 ${
                  compact ? "lg:text-[0px] lg:h-[1px] lg:bg-border lg:my-2 lg:mx-0" : ""
                }`}
              >
                {sec.title}
              </div>
              {sec.items.map((item) => {
                const active = item.href === "/" ? pathname === "/" : pathname.startsWith(item.href);
                const Icon = item.icon;
                return (
                  <Link
                    key={item.href}
                    href={item.href}
                    title={item.label}
                    aria-current={active ? "page" : undefined}
                    className={`flex items-center gap-2.5 rounded-[9px] px-2.5 min-h-[40px] text-[0.875rem] whitespace-nowrap transition-colors ${
                      compact ? "lg:justify-center lg:px-0" : ""
                    } ${
                      active
                        ? "bg-tint text-primary font-semibold"
                        : "text-secondary font-medium hover:bg-soft hover:text-ink"
                    }`}
                  >
                    <Icon className={`h-[18px] w-[18px] shrink-0 ${active ? "text-primary" : "text-muted"}`} />
                    <span className={compact ? "lg:hidden" : ""}>{item.label}</span>
                    {typeof item.count === "number" && item.count > 0 && (
                      <span
                        className={`ml-auto min-w-[20px] h-[20px] leading-[20px] rounded-[6px] text-center text-[0.72rem] px-1.5 bg-tint text-primary font-semibold tabular-nums ${
                          compact ? "lg:hidden" : ""
                        }`}
                      >
                        {item.count}
                      </span>
                    )}
                  </Link>
                );
              })}
            </div>
          ))}
        </nav>

        <div className="mt-auto pt-4 space-y-0.5 border-t border-border/70">
          <button
            type="button"
            onClick={() => setHelpOpen(true)}
            title="Help Center"
            className={`w-full flex items-center gap-2.5 rounded-[9px] px-2.5 min-h-[38px] text-[0.85rem] text-secondary font-medium hover:bg-soft hover:text-ink ${
              compact ? "lg:justify-center lg:px-0" : ""
            }`}
          >
            <CircleHelp className="h-[17px] w-[17px] text-muted shrink-0" />
            <span className={compact ? "lg:hidden" : ""}>Help Center</span>
          </button>

          <button
            type="button"
            onClick={() => setHealthOpen(true)}
            title="System Health"
            className={`w-full flex items-center gap-2.5 rounded-[9px] px-2.5 min-h-[38px] text-[0.85rem] text-secondary font-medium hover:bg-soft hover:text-ink ${
              compact ? "lg:justify-center lg:px-0" : ""
            }`}
          >
            <HeartPulse className="h-[17px] w-[17px] text-success shrink-0" />
            <span className={compact ? "lg:hidden" : ""}>System Health</span>
          </button>

          <button
            type="button"
            onClick={cycleTheme}
            title={`Theme: ${titleCase(preference)}`}
            className={`w-full flex items-center gap-2.5 rounded-[9px] px-2.5 min-h-[38px] text-[0.85rem] text-secondary font-medium hover:bg-soft hover:text-ink ${
              compact ? "lg:justify-center lg:px-0" : ""
            }`}
          >
            <ThemeIcon className="h-[17px] w-[17px] text-muted shrink-0" />
            <span className={compact ? "lg:hidden" : ""}>Theme: {titleCase(preference)}</span>
          </button>

          <Link
            href="/profile"
            className={`mt-1 w-full flex items-center gap-2.5 rounded-[9px] px-2 py-2 text-left hover:bg-soft transition-colors border-t border-border ${
              compact ? "lg:justify-center" : ""
            }`}
          >
            <span className="h-8 w-8 rounded-full grid place-items-center text-[0.78rem] font-semibold bg-tint text-primary border border-primary/25 shrink-0">
              {initials}
            </span>
            <span className={`min-w-0 flex-1 ${compact ? "lg:hidden" : ""}`}>
              <b className="block text-[0.84rem] text-ink truncate">{session.user.handle}</b>
              <small className="block text-[0.73rem] text-muted">{titleCase(session.user.role)}</small>
            </span>
            <UserIcon className={`h-4 w-4 text-muted shrink-0 ${compact ? "lg:hidden" : ""}`} />
          </Link>
        </div>
      </aside>

      {/* Main Content */}
      <div className={`transition-all duration-200 ${compact ? "lg:ml-[74px]" : "lg:ml-[236px]"}`}>
        {/* Glass Topbar */}
        <header className="sticky top-0 z-20 h-[60px] glass-panel border-b border-border px-3 sm:px-6 lg:px-8 flex items-center justify-between gap-2 no-print">
          <div className="flex items-center gap-2 min-w-0">
            <Button
              variant="ghost"
              size="icon"
              aria-label="Toggle sidebar"
              onClick={() => {
                if (window.innerWidth >= 1024) setCompact((c) => !c);
                else setMobileOpen((o) => !o);
              }}
            >
              <PanelLeft className="h-[18px] w-[18px]" />
            </Button>

            <div className="flex items-center gap-1.5 lg:hidden">
              <BrandLogo className="h-6 w-6" />
              <span className="font-bold text-[0.98rem] tracking-[-0.03em]">
                SOCMind <em className="not-italic text-primary">AI</em>
              </span>
            </div>

            <button
              type="button"
              onClick={() => setCmdOpen(true)}
              className="hidden sm:flex items-center gap-2 bg-soft/80 border border-border rounded-[9px] px-3 min-h-[36px] w-[220px] md:w-[310px] text-[0.83rem] text-muted hover:text-ink transition-colors"
            >
              <Search className="h-3.5 w-3.5 shrink-0" />
              <span className="truncate">Command palette & search…</span>
              <kbd className="ml-auto inline-flex items-center gap-0.5 text-[0.7rem] border border-border bg-surface text-muted px-1.5 py-0.5 rounded-[5px]">
                <Command className="h-2.5 w-2.5" />K
              </kbd>
            </button>
          </div>

          <div className="flex items-center gap-1.5 sm:gap-2">
            {/* Explicit Demo vs Live Mode Switcher */}
            <div
              className="inline-flex items-center rounded-[9px] border border-border bg-soft p-0.5 text-[0.76rem] font-semibold"
              role="group"
              aria-label="Data mode selector"
            >
              <button
                type="button"
                onClick={() => setDataMode("demo")}
                className={`px-2 sm:px-2.5 py-1 rounded-[7px] transition-colors ${
                  dataMode === "demo"
                    ? "bg-surface text-amber shadow-sm"
                    : "text-muted hover:text-ink"
                }`}
              >
                Demo
              </button>
              <button
                type="button"
                onClick={() => setDataMode("live")}
                className={`px-2 sm:px-2.5 py-1 rounded-[7px] transition-colors ${
                  dataMode === "live"
                    ? "bg-surface text-success shadow-sm"
                    : "text-muted hover:text-ink"
                }`}
              >
                Live
              </button>
            </div>

            <Button
              variant="ghost"
              size="icon"
              className="sm:hidden"
              onClick={() => setCmdOpen(true)}
              aria-label="Open command palette"
            >
              <Search className="h-[18px] w-[18px]" />
            </Button>

            <Button
              variant="ghost"
              size="icon"
              onClick={cycleTheme}
              title={`Theme: ${titleCase(preference)}`}
              aria-label="Toggle color theme"
            >
              <ThemeIcon className="h-[18px] w-[18px]" />
            </Button>

            <Button
              variant="ghost"
              size="icon"
              onClick={() => setNotifOpen(true)}
              aria-label="Open notifications"
              className="relative"
            >
              <Bell className="h-[18px] w-[18px]" />
              {unreadNotifs > 0 && (
                <span className="absolute right-1.5 top-1.5 h-2 w-2 rounded-full bg-danger ring-2 ring-surface" />
              )}
            </Button>

            <Button
              variant="default"
              size="sm"
              onClick={() =>
                copilotOpen
                  ? closeCopilot()
                  : openCopilot({ type: "dashboard", label: `${titleCase(dataMode)} workspace` })
              }
              className="hidden md:inline-flex"
            >
              <Sparkles className="h-3.5 w-3.5 text-primary" />
              Copilot
            </Button>

            <Button
              variant="primary"
              size="sm"
              onClick={() => setImportOpen(true)}
              disabled={!isOnline}
              className="hidden sm:inline-flex"
            >
              <Upload className="h-3.5 w-3.5" />
              Import
            </Button>
          </div>
        </header>

        {/* Offline Notice */}
        {!isOnline && (
          <div
            role="status"
            className="bg-amber/15 border-b border-border px-4 py-2 text-[0.83rem] text-ink flex items-center justify-center gap-2 no-print"
          >
            <WifiOff className="h-4 w-4 text-amber" />
            <span>You are offline. Write actions are disabled until reconnected.</span>
          </div>
        )}

        <main className="max-w-[1680px] mx-auto px-3 sm:px-6 lg:px-8 py-5 pb-12 space-y-5">
          {pathname.startsWith("/infrastructure/") ? (
            <React.Fragment key={`${session.user.id}:${dataMode}`}>
              {dataMode === "live" && !canReadLiveInfra(session.user.role) ? (
                <p role="status">Live infrastructure requires an analyst or administrator account.</p>
              ) : pathname === "/infrastructure/integrations" && dataMode === "demo" ? (
                <p role="status">Switch to Live to manage infrastructure integrations.</p>
              ) : children}
            </React.Fragment>
          ) : children}
        </main>
      </div>

      {/* Contextual Right-Side Copilot Drawer */}
      <Drawer open={copilotOpen} onClose={closeCopilot} title="SOCMind Copilot">
        <div className="h-[calc(100dvh-60px)]">
          <CopilotWorkspace compactDrawer onCloseDrawer={closeCopilot} />
        </div>
      </Drawer>

      {/* Global Command Palette */}
      <Modal open={cmdOpen} onClose={() => setCmdOpen(false)} title="Command palette">
        <div className="p-3.5 border-b border-border">
          <input
            type="search"
            autoFocus
            value={cmdQuery}
            onChange={(e) => setCmdQuery(e.target.value)}
            placeholder="Jump to page, switch mode, or search alerts (IP, asset, rule)…"
            className="w-full rounded-[9px] border border-border bg-soft px-3 py-2 text-[0.9rem] text-ink"
          />
        </div>
        <div className="max-h-[62dvh] overflow-y-auto divide-y divide-border">
          <div className="p-2 space-y-0.5">
            <div className="px-2.5 py-1 text-[0.7rem] font-semibold uppercase tracking-wider text-muted">
              Quick actions
            </div>
            {filteredCmds.map((c) => (
              <button
                key={c.label}
                type="button"
                onClick={() => {
                  setCmdOpen(false);
                  c.action();
                }}
                className="w-full flex items-center justify-between px-3 py-2 rounded-[8px] text-[0.86rem] text-ink hover:bg-soft transition-colors"
              >
                <span>{c.label}</span>
                <span className="text-[0.74rem] text-muted">{c.hint}</span>
              </button>
            ))}
          </div>

          {searchHits.length > 0 && (
            <div className="p-2 space-y-0.5">
              <div className="px-2.5 py-1 text-[0.7rem] font-semibold uppercase tracking-wider text-muted">
                Matching alerts ({dataMode} mode)
              </div>
              {searchHits.map((a) => (
                <button
                  key={a.id}
                  type="button"
                  onClick={() => {
                    setCmdOpen(false);
                    router.push(`/alerts?inspect=${a.id}`);
                  }}
                  className="w-full flex items-center justify-between px-3 py-2 rounded-[8px] text-[0.85rem] hover:bg-soft transition-colors text-left"
                >
                  <span className="font-medium text-ink truncate">
                    {a.source_ip} → {a.asset_ref} ({a.rule_ids.join(", ")})
                  </span>
                  <span className="text-[0.76rem] font-semibold text-primary shrink-0">
                    Risk {a.risk}
                  </span>
                </button>
              ))}
            </div>
          )}
        </div>
      </Modal>

      {/* Quick Notification Center Modal */}
      <Modal open={notifOpen} onClose={() => setNotifOpen(false)} title="Notifications">
        <div className="divide-y divide-border">
          {recentNotifs.length === 0 ? (
            <EmptyState
              icon={<Bell className="h-5 w-5" />}
              title="No notifications"
              description={`All caught up in ${titleCase(dataMode)} mode.`}
            />
          ) : (
            recentNotifs.map((n) => (
              <div key={n.id} className="px-5 py-3.5 flex items-start justify-between gap-3">
                <div className="min-w-0">
                  <div className="text-[0.88rem] font-semibold text-ink">{n.title}</div>
                  <p className="text-[0.79rem] text-muted">{n.summary}</p>
                </div>
                {!n.read && (
                  <button
                    type="button"
                    onClick={async () => {
                      await api.markNotificationRead(n.id);
                      setRecentNotifs((prev) => prev.map((x) => (x.id === n.id ? { ...x, read: true } : x)));
                      setUnreadNotifs((u) => Math.max(0, u - 1));
                    }}
                    className="text-[0.75rem] text-primary font-semibold shrink-0 hover:underline"
                  >
                    Mark read
                  </button>
                )}
              </div>
            ))
          )}
        </div>
        <div className="p-3 border-t border-border flex justify-between items-center bg-soft">
          <Link
            href="/notifications"
            onClick={() => setNotifOpen(false)}
            className="text-[0.82rem] font-semibold text-primary hover:underline"
          >
            Open notification center
          </Link>
          {unreadNotifs > 0 && (
            <Button
              size="sm"
              onClick={async () => {
                await api.markAllNotificationsRead(dataMode);
                setRecentNotifs((prev) => prev.map((x) => ({ ...x, read: true })));
                setUnreadNotifs(0);
              }}
            >
              Mark all read
            </Button>
          )}
        </div>
      </Modal>

      {/* System Health Modal */}
      <Modal open={healthOpen} onClose={() => setHealthOpen(false)} title="System health">
        <div className="p-5 space-y-3 text-[0.875rem]">
          <div className="flex justify-between">
            <span className="text-muted">API & Database</span>
            <b className="text-success">{healthData?.status === "ok" ? "Healthy" : "Checking…"}</b>
          </div>
          <div className="flex justify-between">
            <span className="text-muted">ML Scoring Mode</span>
            <b className="text-ink">{healthData?.ml.mode || "rules_only"}</b>
          </div>
          <div className="flex justify-between">
            <span className="text-muted">Copilot Provider</span>
            <b className="text-ink">{healthData?.copilot?.provider_label || "Rules explanation"}</b>
          </div>
          <div className="flex justify-between">
            <span className="text-muted">Local GeoIP MMDB</span>
            <b className="text-ink">
              {healthData?.geoip?.available
                ? `${healthData.geoip.database_type}`
                : "Offline fallback"}
            </b>
          </div>
          {session.user.role === "admin" && healthData?.api_instance && (
            <div className="flex justify-between">
              <span className="text-muted">API Instance</span>
              <b className="text-ink tabular-nums">{healthData.api_instance}</b>
            </div>
          )}
          <div className="flex justify-between">
            <span className="text-muted">Active Data Mode</span>
            <b className="text-ink">
              {showLiveHealth ? (
                <Link href="/infrastructure/command-center" onClick={() => setHealthOpen(false)}
                  title="Open Command Center" className="hover:underline">
                  Live · {health.isError ? "Unavailable" : health.data?.data_mode === "live"
                    ? `${health.data.by_status.online}/${health.data.total_assets} online` : "Checking…"}
                </Link>
              ) : titleCase(dataMode)}
            </b>
          </div>
          <div className="flex justify-between">
            <span className="text-muted">Signed-in User</span>
            <b className="text-ink">{session.user.handle} ({session.user.role})</b>
          </div>
          <div className="pt-2 border-t border-border flex justify-end">
            <Button
              variant="danger"
              size="sm"
              onClick={async () => {
                setHealthOpen(false);
                await logout();
              }}
            >
              <LogOut className="h-4 w-4" />
              Sign out
            </Button>
          </div>
        </div>
      </Modal>

      {/* Help Center Modal */}
      <Modal open={helpOpen} onClose={() => setHelpOpen(false)} title="Help Center">
        <div className="p-5 space-y-4 text-[0.875rem] text-secondary">
          <div>
            <h3 className="font-semibold text-ink">1. Batch vs Real-Time Demo</h3>
            <p className="mt-1">
              Use <b>Imports</b> to upload CSV/JSON files (like <code>demo.csv</code>), or open{" "}
              <b>Demo Simulator</b> to stream synthetic events live into <b>Live Monitoring</b> and{" "}
              <b>Threat Map</b>.
            </p>
          </div>
          <div>
            <h3 className="font-semibold text-ink">2. Investigating & Escalating</h3>
            <p className="mt-1">
              Click any alert to review its score breakdown and chronological events. Claim it, add
              append-only notes, ask <b>SOCMind Copilot</b>, or escalate into an incident.
            </p>
          </div>
          <div>
            <h3 className="font-semibold text-ink">3. Keyboard Shortcuts</h3>
            <p className="mt-1">
              Press <code>Ctrl K</code> / <code>⌘ K</code> for the global command palette, and{" "}
              <code>Esc</code> to close any modal or drawer.
            </p>
          </div>
        </div>
      </Modal>

      {/* Import Dialog */}
      <ImportDialog
        open={importOpen}
        onClose={() => setImportOpen(false)}
        onImportComplete={(id) => {
          setImportOpen(false);
          router.push(`/alerts?import_id=${id}`);
        }}
      />
    </div>
  );
}
