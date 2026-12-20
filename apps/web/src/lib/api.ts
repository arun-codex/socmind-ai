import type {
  AdminCopilotStatus,
  Alert,
  AlertState,
  ApiErrorPayload,
  AuditEntry,
  CopilotAskResponse,
  CopilotConversation,
  CopilotEvidenceRef,
  CopilotMessage,
  CopilotPreviewResponse,
  CopilotStatus,
  DataMode,
  DemoSimulatorStatus,
  EventRecord,
  ImportJob,
  Incident,
  IncidentState,
  LiveEventItem,
  LogSource,
  MLStatus,
  MonitoringStats,
  Note,
  NotificationItem,
  NotificationPrefs,
  OverviewMetrics,
  Paginated,
  RedactedReport,
  SessionInfo,
  SeverityLevel,
  ThreatMapData,
  User,
  UserRole,
} from "./types";

export class ApiError extends Error {
  status: number;
  code: string;
  requestId?: string;
  retryAfterSeconds?: number;
  rows?: Array<{ row?: number; field?: string; message: string }>;

  constructor(status: number, payload: ApiErrorPayload, retryAfterSeconds?: number) {
    super(payload.message || `Request failed (${status})`);
    this.status = status;
    this.code = payload.code || `HTTP_${status}`;
    this.requestId = payload.request_id;
    this.retryAfterSeconds = retryAfterSeconds ?? payload.retry_after_seconds;
    this.rows = payload.rows;
  }
}

let csrfTokenCache: string | null = null;

export function setCsrfToken(token: string | null) {
  csrfTokenCache = token;
}

export function getCsrfToken(): string | null {
  return csrfTokenCache;
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const method = (init.method || "GET").toUpperCase();
  const headers = new Headers(init.headers);

  if (method !== "GET" && method !== "HEAD" && csrfTokenCache && !headers.has("X-CSRF-Token")) {
    headers.set("X-CSRF-Token", csrfTokenCache);
  }
  if (!(init.body instanceof FormData) && init.body && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }

  const res = await fetch(`/api/v1${path}`, {
    ...init,
    headers,
    credentials: "include",
    cache: "no-store",
  });

  if (res.status === 204) {
    return undefined as T;
  }

  const contentType = res.headers.get("content-type") || "";
  const isJson = contentType.includes("application/json");
  const data = isJson ? await res.json() : null;

  if (!res.ok) {
    const retryHeader = res.headers.get("retry-after");
    const parsedRetry = retryHeader && /^\d+$/.test(retryHeader.trim()) ? Number(retryHeader.trim()) : undefined;
    const errPayload: ApiErrorPayload =
      data && typeof data === "object"
        ? data
        : { code: `HTTP_${res.status}`, message: res.statusText || "Unexpected server error" };
    throw new ApiError(res.status, errPayload, parsedRetry);
  }
  return data as T;
}

export const api = {
  // Session & Authentication v2
  getAuthConfig: () =>
    request<{
      registration_enabled: boolean;
      require_email_verification: boolean;
      require_admin_approval: boolean;
      remember_me_ttl_days: number;
      session_ttl_hours: number;
      mfa_available: boolean;
      smtp: { configured: boolean; enabled: boolean; reason?: string | null };
    }>("/auth/config"),
  login: async (handle: string, password: string, rememberMe = false, totpCode?: string): Promise<SessionInfo> => {
    const data = await request<SessionInfo>("/auth/login", {
      method: "POST",
      body: JSON.stringify({
        handle,
        password,
        remember_me: rememberMe,
        ...(totpCode ? { totp_code: totpCode } : {}),
      }),
    });
    setCsrfToken(data.csrf_token);
    return data;
  },
  register: (payload: {
    full_name: string;
    username: string;
    email: string;
    password: string;
    confirm_password: string;
    accepted_terms: boolean;
  }) =>
    request<{ user: User; pending_approval: boolean; email_verification_required: boolean; email_sent: boolean; message: string }>(
      "/auth/register",
      { method: "POST", body: JSON.stringify(payload) }
    ),
  verifyEmail: (token: string) =>
    request<{ verified: boolean; message: string }>("/auth/verify-email", {
      method: "POST",
      body: JSON.stringify({ token }),
    }),
  resendVerification: (email: string) =>
    request<{ message: string }>("/auth/resend-verification", {
      method: "POST",
      body: JSON.stringify({ email }),
    }),
  forgotPassword: (email: string) =>
    request<{ message: string }>("/auth/forgot-password", {
      method: "POST",
      body: JSON.stringify({ email }),
    }),
  resetPassword: (payload: { token: string; new_password: string; confirm_password: string }) =>
    request<{ reset: boolean; message: string }>("/auth/reset-password", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  changePassword: (payload: { current_password: string; new_password: string; confirm_password: string }) =>
    request<{ changed: boolean; other_sessions_revoked: number }>("/auth/change-password", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  updateProfile: (full_name: string) =>
    request<User>("/auth/profile", {
      method: "PATCH",
      body: JSON.stringify({ full_name }),
    }),
  listMySessions: () =>
    request<{
      items: Array<{
        id: string;
        ip_address: string | null;
        user_agent: string | null;
        remember_me: boolean;
        created_at: string;
        last_activity_at: string;
        expires_at: string;
        is_current: boolean;
      }>;
    }>("/auth/sessions"),
  revokeSession: (sessionId: string) =>
    request<void>(`/auth/sessions/${encodeURIComponent(sessionId)}`, { method: "DELETE" }),
  logoutAllSessions: async () => {
    const res = await request<{ sessions_revoked: number }>("/auth/logout-all", { method: "POST" });
    setCsrfToken(null);
    return res;
  },
  mfaSetup: (password: string) =>
    request<{ secret: string; otpauth_uri: string; issuer: string; digits: number; period_seconds: number }>(
      "/auth/mfa/setup",
      { method: "POST", body: JSON.stringify({ password }) }
    ),
  mfaConfirm: (code: string) =>
    request<{ mfa_enabled: boolean; recovery_codes: string[] }>("/auth/mfa/confirm", {
      method: "POST",
      body: JSON.stringify({ code }),
    }),
  mfaDisable: (password: string, code: string) =>
    request<{ mfa_enabled: boolean }>("/auth/mfa/disable", {
      method: "POST",
      body: JSON.stringify({ password, code }),
    }),
  mfaRegenerateCodes: (password: string) =>
    request<{ recovery_codes: string[] }>("/auth/mfa/recovery-codes", {
      method: "POST",
      body: JSON.stringify({ password }),
    }),
  getAdminUsersSummary: () =>
    request<{
      total_users: number;
      active_users: number;
      suspended_users: number;
      pending_registrations: number;
      verified_users: number;
      active_sessions: number;
      recent_logins_24h: number;
      failed_logins_24h: number;
    }>("/admin/users/summary"),
  getAdminUsers: (params: { search?: string; role?: UserRole; status?: "active" | "suspended" | "pending" } = {}) => {
    const qs = new URLSearchParams();
    if (params.search) qs.set("search", params.search);
    if (params.role) qs.set("role", params.role);
    if (params.status) qs.set("status", params.status);
    const q = qs.toString();
    return request<{ items: User[] }>(`/admin/users${q ? `?${q}` : ""}`);
  },
  createAdminUser: (payload: {
    full_name: string;
    username: string;
    email: string;
    password: string;
    role: UserRole;
    active: boolean;
    email_verified: boolean;
  }) => request<User>("/admin/users", { method: "POST", body: JSON.stringify(payload) }),
  approveAdminUser: (userId: string, role: UserRole) =>
    request<User>(`/admin/users/${encodeURIComponent(userId)}/approve`, {
      method: "POST",
      body: JSON.stringify({ role }),
    }),
  revokeAdminUserSessions: (userId: string) =>
    request<{ sessions_revoked: number }>(`/admin/users/${encodeURIComponent(userId)}/sessions`, { method: "DELETE" }),
  initiateAdminPasswordReset: (userId: string) =>
    request<{ sent: boolean }>(`/admin/users/${encodeURIComponent(userId)}/reset-password`, { method: "POST" }),
  getAdminAuditLogs: (params: { action_prefix?: string; outcome?: "success" | "failure"; limit?: number } = {}) => {
    const qs = new URLSearchParams();
    if (params.action_prefix) qs.set("action_prefix", params.action_prefix);
    if (params.outcome) qs.set("outcome", params.outcome);
    if (params.limit) qs.set("limit", String(params.limit));
    const q = qs.toString();
    return request<{ items: AuditEntry[] }>(`/admin/audit-logs${q ? `?${q}` : ""}`);
  },
  getSessionStatus: async (): Promise<{ authenticated: boolean; session?: SessionInfo }> => {
    const res = await request<{ authenticated: boolean; session?: SessionInfo }>("/session/status");
    if (res.authenticated && res.session) {
      setCsrfToken(res.session.csrf_token);
    } else {
      setCsrfToken(null);
    }
    return res;
  },
  getSession: async (): Promise<SessionInfo> => {
    const data = await request<SessionInfo>("/session");
    setCsrfToken(data.csrf_token);
    return data;
  },
  logout: async (): Promise<void> => {
    await request<void>("/auth/logout", { method: "POST" });
    setCsrfToken(null);
  },

  // Health & ML
  getHealth: () =>
    request<{
      status: string;
      service?: string;
      api_instance?: string;
      db_ready?: boolean;
      ml: MLStatus;
      geoip?: { available: boolean; database_type: string; build_date_utc?: string | null };
      copilot?: { ai_enabled: boolean; provider: string; provider_label: string; allow_external_data: boolean };
    }>("/health"),
  getMlStatus: () => request<MLStatus>("/ml/status"),

  // Phase 3.8 Gemini Copilot (consent preview, ask, admin status)
  previewCopilot: (
    body: {
      alert_id: string;
      alert_version: number;
      conversation_id?: string;
      intent: "explain_alert" | "why_score" | "next_check";
      language: "en" | "hinglish";
      level: "beginner" | "analyst";
    },
    signal?: AbortSignal
  ) => request<CopilotPreviewResponse>("/copilot/preview", { method: "POST", body: JSON.stringify(body), signal }),
  askCopilot: (
    body: {
      alert_id: string;
      alert_version: number;
      conversation_id?: string;
      intent: "explain_alert" | "why_score" | "next_check";
      language: "en" | "hinglish";
      level: "beginner" | "analyst";
      mode: "local" | "gemini";
      preview_token?: string | null;
      client_request_id: string;
    },
    signal?: AbortSignal
  ) => request<CopilotAskResponse>("/copilot/ask", { method: "POST", body: JSON.stringify(body), signal }),
  getAdminCopilotStatus: () => request<AdminCopilotStatus>("/admin/copilot/status"),

  // Users
  listUsers: (includeInactive = false, limit = 100) =>
    request<Paginated<User>>(`/users?limit=${limit}&include_inactive=${includeInactive}`),
  updateUser: (id: string, body: { role: UserRole; active: boolean }) =>
    request<User>(`/users/${id}`, { method: "PATCH", body: JSON.stringify(body) }),

  // Imports & Events
  uploadImport: async (file: File): Promise<{ status: number; job: ImportJob }> => {
    const form = new FormData();
    form.append("file", file);
    const headers = new Headers();
    if (csrfTokenCache) headers.set("X-CSRF-Token", csrfTokenCache);
    const res = await fetch("/api/v1/imports", {
      method: "POST",
      body: form,
      headers,
      credentials: "include",
      cache: "no-store",
    });
    const data = await res.json();
    if (!res.ok) {
      throw new ApiError(res.status, data);
    }
    return { status: res.status, job: data as ImportJob };
  },
  listImports: (limit = 50, cursor?: string) => {
    const qs = new URLSearchParams({ limit: String(limit) });
    if (cursor) qs.set("cursor", cursor);
    return request<Paginated<ImportJob>>(`/imports?${qs.toString()}`);
  },
  getImport: (id: string) => request<ImportJob>(`/imports/${id}`),
  listEvents: (params: { import_id?: string; outcome?: string; data_mode?: DataMode; limit?: number; cursor?: string }) => {
    const qs = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== "") qs.set(k, String(v));
    });
    return request<Paginated<EventRecord>>(`/events?${qs.toString()}`);
  },

  // Overview
  getOverview: (params: { import_id?: string; data_mode?: DataMode; from?: string; to?: string } = {}) => {
    const qs = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== "") qs.set(k, String(v));
    });
    const q = qs.toString();
    return request<OverviewMetrics>(`/overview${q ? `?${q}` : ""}`);
  },

  // Alerts
  listAlerts: (params: {
    import_id?: string;
    data_mode?: DataMode;
    from?: string;
    to?: string;
    state?: AlertState;
    severity?: SeverityLevel;
    owner_id?: string;
    rule_id?: string;
    limit?: number;
    cursor?: string;
  } = {}) => {
    const qs = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== "") qs.set(k, String(v));
    });
    return request<Paginated<Alert>>(`/alerts?${qs.toString()}`);
  },
  getAlert: (id: string) => request<Alert>(`/alerts/${id}`),
  patchAlert: (id: string, body: { version: number; state?: AlertState; owner_id?: string; disposition?: string }) =>
    request<Alert>(`/alerts/${id}`, { method: "PATCH", body: JSON.stringify(body) }),
  listAlertEvents: (id: string, limit = 100, cursor?: string) => {
    const qs = new URLSearchParams({ limit: String(limit) });
    if (cursor) qs.set("cursor", cursor);
    return request<Paginated<EventRecord>>(`/alerts/${id}/events?${qs.toString()}`);
  },
  listAlertNotes: (id: string, limit = 50, cursor?: string) => {
    const qs = new URLSearchParams({ limit: String(limit) });
    if (cursor) qs.set("cursor", cursor);
    return request<Paginated<Note>>(`/alerts/${id}/notes?${qs.toString()}`);
  },
  addAlertNote: (id: string, body: string) =>
    request<Note>(`/alerts/${id}/notes`, { method: "POST", body: JSON.stringify({ body }) }),

  // Incidents
  listIncidents: (params: { state?: IncidentState; data_mode?: DataMode; owner_id?: string; limit?: number; cursor?: string } = {}) => {
    const qs = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== "") qs.set(k, String(v));
    });
    return request<Paginated<Incident>>(`/incidents?${qs.toString()}`);
  },
  getIncident: (id: string) => request<Incident>(`/incidents/${id}`),
  createIncident: (body: { title: string; owner_id: string; alert_id: string; alert_version: number }) =>
    request<Incident>("/incidents", { method: "POST", body: JSON.stringify(body) }),
  patchIncident: (id: string, body: { version: number; state?: IncidentState; owner_id?: string; resolution?: string }) =>
    request<Incident>(`/incidents/${id}`, { method: "PATCH", body: JSON.stringify(body) }),
  linkAlertToIncident: (incidentId: string, body: { version: number; alert_id: string; alert_version: number }) =>
    request<Incident>(`/incidents/${incidentId}/alerts`, { method: "POST", body: JSON.stringify(body) }),
  listIncidentAlerts: (id: string, limit = 50) =>
    request<Paginated<Alert>>(`/incidents/${id}/alerts?limit=${limit}`),
  listIncidentNotes: (id: string, limit = 50) =>
    request<Paginated<Note>>(`/incidents/${id}/notes?limit=${limit}`),
  addIncidentNote: (id: string, body: string) =>
    request<Note>(`/incidents/${id}/notes`, { method: "POST", body: JSON.stringify({ body }) }),
  getIncidentReport: (id: string) => request<RedactedReport>(`/incidents/${id}/report`),

  // Audit
  listAudit: (limit = 50, cursor?: string) => {
    const qs = new URLSearchParams({ limit: String(limit) });
    if (cursor) qs.set("cursor", cursor);
    return request<Paginated<AuditEntry>>(`/audit?${qs.toString()}`);
  },

  // Phase 3: Log Sources
  listSources: (data_mode?: DataMode) =>
    request<{ items: LogSource[] }>(`/sources${data_mode ? `?data_mode=${data_mode}` : ""}`),
  createSource: (body: {
    name: string;
    source_type: LogSource["source_type"];
    data_mode: DataMode;
    enabled: boolean;
    config_json?: Record<string, unknown>;
  }) =>
    request<{ source: LogSource; ingestion_key_once: string; key_prefix: string }>("/sources", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  patchSource: (id: string, body: { name?: string; enabled?: boolean; status?: LogSource["status"]; config_json?: Record<string, unknown> }) =>
    request<LogSource>(`/sources/${id}`, { method: "PATCH", body: JSON.stringify(body) }),
  rotateSourceKey: (id: string) =>
    request<{ source_id: string; key_prefix: string; ingestion_key_once: string }>(`/sources/${id}/rotate-key`, {
      method: "POST",
    }),
  testSource: (id: string) =>
    request<{ ok: boolean; message: string; source: LogSource }>(`/sources/${id}/test`, { method: "POST" }),

  // Phase 3: Monitoring & Live Explorer
  getMonitoringStats: (params: { data_mode: DataMode; range?: string; from?: string; to?: string }) => {
    const qs = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== "") qs.set(k, String(v));
    });
    return request<MonitoringStats>(`/monitoring/stats?${qs.toString()}`);
  },
  listMonitoringEvents: (params: {
    data_mode: DataMode;
    severity?: string;
    category?: string;
    outcome?: string;
    asset_ref?: string;
    search?: string;
    limit?: number;
  }) => {
    const qs = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== "") qs.set(k, String(v));
    });
    return request<{ items: LiveEventItem[] }>(`/monitoring/events?${qs.toString()}`);
  },
  listQuarantine: (data_mode: DataMode) =>
    request<{ items: Array<{ id: string; error_code: string; error_message: string; raw_excerpt: string; created_at: string }> }>(
      `/monitoring/quarantine?data_mode=${data_mode}`
    ),

  // Phase 3 / 4.14: Threat Map & GeoIP
  getThreatMap: (params: {
    data_mode: DataMode;
    severity?: string;
    region?: string;
    category?: string;
    country?: string;
    asset?: string;
    source_ip?: string;
    from?: string;
    to?: string;
  }) => {
    const qs = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== "") qs.set(k, String(v));
    });
    return request<ThreatMapData>(`/threat-map?${qs.toString()}`);
  },

  // Phase 3: Demo Simulator
  getDemoStatus: () => request<DemoSimulatorStatus>("/demo/status"),
  startDemo: (body: { scenario: string; seed: number; frequency_eps: number; duration_seconds: number; region: string }) =>
    request<DemoSimulatorStatus>("/demo/start", { method: "POST", body: JSON.stringify(body) }),
  pauseDemo: () => request<DemoSimulatorStatus>("/demo/pause", { method: "POST" }),
  resumeDemo: () => request<DemoSimulatorStatus>("/demo/resume", { method: "POST" }),
  stopDemo: () => request<DemoSimulatorStatus>("/demo/stop", { method: "POST" }),
  resetDemo: () => request<DemoSimulatorStatus>("/demo/reset", { method: "POST" }),

  // Phase 3: AI Copilot
  getCopilotStatus: () => request<CopilotStatus>("/copilot/status"),
  listConversations: () => request<{ items: CopilotConversation[] }>("/copilot/conversations"),
  createConversation: (body: {
    title: string;
    mode: "beginner" | "analyst";
    language: "en" | "hi" | "hinglish";
    data_mode: DataMode;
    context_type?: "alert" | "incident" | "dashboard" | "rule";
    context_id?: string;
  }) => request<CopilotConversation>("/copilot/conversations", { method: "POST", body: JSON.stringify(body) }),
  getConversation: (id: string) =>
    request<{ conversation: CopilotConversation; messages: CopilotMessage[] }>(`/copilot/conversations/${id}`),
  deleteConversation: (id: string) =>
    request<void>(`/copilot/conversations/${id}`, { method: "DELETE" }),
  sendCopilotMessage: (id: string, question: string) =>
    request<CopilotMessage>(`/copilot/conversations/${id}/messages`, {
      method: "POST",
      body: JSON.stringify({ question }),
    }),
  streamCopilotMessage: async (
    id: string,
    question: string,
    onChunk: (text: string) => void,
    onDone: (meta: { id: string; provider: string; model_name: string | null; latency_ms: number | null; structured_json: Record<string, unknown> | null; evidence_refs: CopilotEvidenceRef[] }) => void,
    signal?: AbortSignal
  ): Promise<void> => {
    const headers = new Headers({ "Content-Type": "application/json" });
    if (csrfTokenCache) headers.set("X-CSRF-Token", csrfTokenCache);
    const res = await fetch(`/api/v1/copilot/conversations/${id}/stream`, {
      method: "POST",
      headers,
      body: JSON.stringify({ question }),
      credentials: "include",
      signal,
    });
    if (!res.ok || !res.body) {
      const errData = await res.json().catch(() => ({ code: `HTTP_${res.status}`, message: "Copilot request failed" }));
      throw new ApiError(res.status, errData);
    }
    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let buffer = "";
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      const blocks = buffer.split("\n\n");
      buffer = blocks.pop() || "";
      for (const block of blocks) {
        const lines = block.split("\n");
        let evtName = "message";
        let dataStr = "";
        for (const line of lines) {
          if (line.startsWith("event: ")) evtName = line.slice(7).trim();
          else if (line.startsWith("data: ")) dataStr = line.slice(6);
        }
        if (!dataStr) continue;
        const parsed = JSON.parse(dataStr);
        if (evtName === "chunk" && parsed.text) onChunk(parsed.text);
        if (evtName === "done") onDone(parsed);
      }
    }
  },
  submitCopilotFeedback: (messageId: string, rating: "helpful" | "unhelpful", comment?: string) =>
    request<{ id: string; rating: string }>(`/copilot/messages/${messageId}/feedback`, {
      method: "POST",
      body: JSON.stringify({ rating, comment }),
    }),

  // Phase 3: Notifications & Saved Filters
  listNotifications: (params: { data_mode: DataMode; severity?: string; unread_only?: boolean }) => {
    const qs = new URLSearchParams({ data_mode: params.data_mode });
    if (params.severity) qs.set("severity", params.severity);
    if (params.unread_only) qs.set("unread_only", "true");
    return request<{ unread_count: number; items: NotificationItem[] }>(`/notifications?${qs.toString()}`);
  },
  markNotificationRead: (id: string) =>
    request<{ id: string; read: boolean }>(`/notifications/${id}/read`, { method: "POST" }),
  markAllNotificationsRead: (data_mode: DataMode) =>
    request<{ marked: number }>(`/notifications/read-all?data_mode=${data_mode}`, { method: "POST" }),
  getNotificationPrefs: () => request<NotificationPrefs>("/notifications/preferences"),
  updateNotificationPrefs: (body: NotificationPrefs) =>
    request<NotificationPrefs>("/notifications/preferences", { method: "PUT", body: JSON.stringify(body) }),
  listSavedFilters: (scope: string) =>
    request<{ items: Array<{ id: string; scope: string; name: string; filter_json: Record<string, unknown> }> }>(
      `/saved-filters?scope=${encodeURIComponent(scope)}`
    ),
  createSavedFilter: (body: { scope: string; name: string; filter_json: Record<string, unknown> }) =>
    request<{ id: string; scope: string; name: string; filter_json: Record<string, unknown> }>("/saved-filters", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  deleteSavedFilter: (id: string) => request<void>(`/saved-filters/${id}`, { method: "DELETE" }),

  // Phase 4.0+: Unified Live Infrastructure Monitoring
  getInfraOverview: (data_mode: DataMode = "live") =>
    request<import("./types").InfraOverview>(`/infra/overview?data_mode=${data_mode}`),
  listInfraAssets: (params?: { asset_type?: import("./types").InfraAssetType; data_mode?: DataMode }) => {
    const qs = new URLSearchParams();
    if (params?.asset_type) qs.set("asset_type", params.asset_type);
    if (params?.data_mode) qs.set("data_mode", params.data_mode);
    return request<{ items: import("./types").InfraAsset[]; total: number }>(`/infra/assets?${qs.toString()}`);
  },
  createInfraAsset: (body: {
    name: string;
    asset_type: import("./types").InfraAssetType;
    target: string;
    environment?: "production" | "staging" | "personal" | "demo";
    data_mode?: DataMode;
    check_interval_seconds?: number;
  }) => request<import("./types").InfraAsset>("/infra/assets", { method: "POST", body: JSON.stringify(body) }),
  deleteInfraAsset: (id: string) =>
    request<{ deleted: boolean; id: string }>(`/infra/assets/${id}`, { method: "DELETE" }),
  listInfraCollectors: (mode?: DataMode) =>
    request<{ items: import("./types").InfraCollector[]; total: number }>(
      mode ? `/infra/collectors?data_mode=${mode}` : "/infra/collectors"
    ),
  createInfraCollector: (body: {
    name: string;
    collector_type: import("./types").InfraCollector["collector_type"];
    asset_id?: string | null;
  }) => request<import("./types").InfraCollector>("/infra/collectors", { method: "POST", body: JSON.stringify(body) }),
  revokeInfraCollector: (id: string) =>
    request<import("./types").InfraCollector>(`/infra/collectors/${id}/revoke`, { method: "POST" }),
  listInfraWebsites: (data_mode: DataMode = "live") =>
    request<{ items: import("./types").WebsiteItem[]; total: number }>(`/infra/websites?data_mode=${data_mode}`),
  runWebsiteCheck: (assetId: string) =>
    request<{
      asset_id: string;
      url: string;
      checked_at: string;
      is_up: boolean;
      status_code: number | null;
      response_time_ms: number | null;
      tls_days_remaining: number | null;
      error_message: string | null;
    }>(`/infra/websites/${assetId}/check`, { method: "POST" }),
  listHostHealth: (data_mode: DataMode = "live") => request<{
    items: Array<{id: string; name: string; status: string; last_seen_at: string | null;
      metrics: Record<string, {value: number; recorded_at: string}>}>
  }>("/infra/host-health?data_mode=" + data_mode),

  queryInfraMetrics: (params: { asset_id?: string; metric_name?: string; hours?: number; data_mode?: DataMode }) => {
    const qs = new URLSearchParams();
    if (params.asset_id) qs.set("asset_id", params.asset_id);
    if (params.metric_name) qs.set("metric_name", params.metric_name);
    if (params.hours) qs.set("hours", String(params.hours));
    if (params.data_mode) qs.set("data_mode", params.data_mode);
    return request<{ items: import("./types").InfraMetricPoint[]; total: number }>(`/infra/metrics?${qs.toString()}`);
  },
  listDockerContainers: (asset_id?: string, data_mode: DataMode = "live") => {
    const params = new URLSearchParams({ data_mode });
    if (asset_id) params.set("asset_id", asset_id);
    const qs = "?" + params.toString();
    return request<{ items: import("./types").DockerContainerItem[]; total: number }>(`/infra/docker/containers${qs}`);
  },
  listInfraIncidents: (status?: "open" | "resolved") => {
    const qs = status ? `?status=${status}` : "";
    return request<{ items: import("./types").InfraIncident[]; total: number }>(`/infra/incidents${qs}`);
  },
  resolveInfraIncident: (incidentId: string) =>
    request<{ id: string; status: string; resolved_at: string }>(`/infra/incidents/${incidentId}/resolve`, {
      method: "POST",
    }),
  getNetworkSummary: (data_mode: DataMode = "live") =>
    request<{
      data_mode: DataMode;
      asset_id: string | null;
      status: string;
      last_seen_at: string | null;
      wifi_info: {
        ssid?: string;
        interface?: string;
        bssid?: string;
        gateway?: string;
        subnet?: string;
        signal_dbm?: number;
        freq_mhz?: number;
        rx_bitrate_mbps?: number;
        tx_bitrate_mbps?: number;
        rx_bytes?: number;
        tx_bytes?: number;
        gateway_latency_ms?: number;
        packet_loss_pct?: number;
      } | null;
      capabilities: Record<string, boolean>;
      counts: {
        wifi_total: number;
        wifi_online: number;
        wifi_stale: number;
        wifi_known: number;
        wifi_unknown: number;
        virtual_excluded: number;
      };
      disclaimer: string;
    }>(`/infra/networks/summary?data_mode=${data_mode}`),
  listNetworkDevices: (asset_id?: string, data_mode: DataMode = "live", opts?: { exclude_virtual?: boolean; interface?: string }) => {
    const params = new URLSearchParams({ data_mode });
    if (asset_id) params.set("asset_id", asset_id);
    if (opts?.exclude_virtual) params.set("exclude_virtual", "true");
    if (opts?.interface) params.set("interface", opts.interface);
    const qs = "?" + params.toString();
    return request<{
      items: Array<{
        id: string;
        asset_id: string;
        mac_address: string;
        ip_address: string | null;
        ipv6_addresses?: string[];
        hostname: string | null;
        vendor: string | null;
        interface?: string | null;
        is_virtual?: boolean;
        status: string;
        is_known: boolean;
        first_seen_at: string;
        last_seen_at: string;
      }>;
      total: number;
    }>(`/infra/networks/devices${qs}`);
  },
  updateNetworkDevice: (deviceId: string, body: { hostname?: string; is_known?: boolean }) =>
    request<{ id: string; hostname: string | null; is_known: boolean }>(`/infra/networks/devices/${deviceId}`, {
      method: "PATCH",
      body: JSON.stringify(body),
    }),
  acknowledgeNetworkDevice: (deviceId: string) =>
    request<{ id: string; is_known: boolean }>(`/infra/networks/devices/${deviceId}/ack`, { method: "POST" }),
  getRouterStatus: (data_mode: DataMode = "live") =>
    request<{
      configured: boolean;
      authenticated: boolean;
      integration_mode?: "syslog" | "edge" | "hybrid";
      data_mode: DataMode;
      asset_id?: string;
      asset_name?: string;
      status: string;
      stale?: boolean;
      last_seen_at?: string | null;
      sources?: {
        syslog?: { status: string; last_received_at?: string | null; events_total?: number };
        polling?: { status: string; last_received_at?: string | null };
        local_wifi?: { status: string; last_received_at?: string | null; ssid?: string; interface?: string };
      };
      router_info: {
        model?: string | null;
        firmware?: string | null;
        uptime_seconds?: number | null;
        cpu_percent?: number | null;
        memory_percent?: number | null;
        wan_up?: boolean | null;
        wan_download_kbps?: number | null;
        wan_upload_kbps?: number | null;
        last_syslog_at?: string | null;
        last_polling_at?: string | null;
        syslog_event_count?: number;
        radios?: Record<string, Record<string, unknown>>;
        cellular?: Record<string, unknown>;
        source?: string;
        recorded_at?: string;
      } | null;
      disclaimer?: string;
    }>(`/infra/router/status?data_mode=${data_mode}`),
  updateRouterMode: (integration_mode: "syslog" | "edge" | "hybrid", asset_id?: string) =>
    request<{ asset_id: string; integration_mode: string }>("/infra/router/mode", {
      method: "PATCH",
      body: JSON.stringify({ integration_mode, asset_id }),
    }),
  getRouterCapabilities: (data_mode: DataMode = "live") =>
    request<{ data_mode: DataMode; capabilities: Record<string, boolean>; source: string | null }>(
      `/infra/router/capabilities?data_mode=${data_mode}`
    ),
  getRouterEvents: (data_mode: DataMode = "live") =>
    request<{
      items: Array<{
        id: string;
        incident_type: string;
        severity: string;
        title: string;
        summary: string;
        status: string;
        category: string;
        event_category?: string;
        source?: string;
        occurrences?: number;
        original_timestamp?: string;
        last_event_at?: string;
        opened_at: string;
        resolved_at: string | null;
      }>;
      total: number;
    }>(`/infra/router/events?data_mode=${data_mode}`),
  listEndpointEvents: (asset_id?: string, data_mode: DataMode = "live") => {
    const params = new URLSearchParams({ data_mode });
    if (asset_id) params.set("asset_id", asset_id);
    const qs = "?" + params.toString();
    return request<{
      items: Array<{
        id: string;
        asset_id: string;
        event_type: string;
        severity: string;
        summary: string;
        source_ip: string | null;
        username: string | null;
        recorded_at: string;
      }>;
      total: number;
    }>(`/infra/endpoints/events${qs}`);
  },
  getGitHubStatus: () =>
    request<{
      token_configured: boolean;
      webhook_secret_configured: boolean;
      api_base: string;
      read_only: boolean;
    }>("/infra/github/status"),
  listGitHubRepos: (data_mode: DataMode = "live") =>
    request<{
      items: Array<{
        asset_id: string;
        name: string;
        repo_full_name: string;
        status: string;
        last_seen_at: string | null;
        state: {
          default_branch: string | null;
          last_commit_sha: string | null;
          last_commit_msg: string | null;
          last_commit_at: string | null;
          open_prs_count: number | null;
          last_workflow_name: string | null;
          last_workflow_status: string | null;
          last_workflow_conclusion: string | null;
          security_alerts_count: number | null;
          security_alerts_available: boolean;
          last_synced_at: string | null;
        } | null;
      }>;
      total: number;
    }>(`/infra/github/repos?data_mode=${data_mode}`),
  syncGitHubRepo: (assetId: string) =>
    request<{ synced: boolean; repo: string; security_alerts_available: boolean; last_synced_at: string }>(
      `/infra/github/repos/${assetId}/sync`,
      { method: "POST" }
    ),
  getMetricSeries: (params: {
    asset_id: string;
    metric_name: string;
    hours?: number;
    bucket_minutes?: number;
    data_mode?: DataMode;
  }) => {
    const qs = new URLSearchParams({
      asset_id: params.asset_id,
      metric_name: params.metric_name,
      hours: String(params.hours ?? 24),
      bucket_minutes: String(params.bucket_minutes ?? 5),
      data_mode: params.data_mode ?? "live",
    });
    return request<{
      asset_id: string;
      metric_name: string;
      unit: string;
      points: Array<{ timestamp: string; avg: number; min: number; max: number; samples: number }>;
    }>(`/infra/metrics/series?${qs.toString()}`);
  },
  listWebsiteChecks: (assetId: string, hours = 24) =>
    request<{
      asset_id: string;
      items: Array<{
        checked_at: string;
        is_up: boolean;
        status_code: number | null;
        response_time_ms: number | null;
        tls_days_remaining: number | null;
        error_message: string | null;
      }>;
      total: number;
    }>(`/infra/websites/${assetId}/checks?hours=${hours}`),
  getInfraTimeline: (data_mode: DataMode = "live", limit = 40) =>
    request<{
      items: Array<{
        id: string;
        kind: string;
        severity: string;
        title: string;
        summary: string;
        asset_name: string;
        asset_type: string;
        status: string;
        timestamp: string;
      }>;
      total: number;
      data_mode: DataMode;
    }>(`/infra/timeline?data_mode=${data_mode}&limit=${limit}`),

  // Phase 6.0: Network Access Control (NAC)
  nacOverview: (data_mode: DataMode = "live", assetId?: string) => {
    const qs = new URLSearchParams({ data_mode });
    if (assetId) qs.set("asset_id", assetId);
    return request<{
      asset: { id: string; name: string; asset_type: string; data_mode: DataMode } | null;
      auto_block_enabled: boolean;
      capabilities: Array<{
        capability_key: string;
        label: string;
        status: "supported" | "unsupported" | "pending_discovery";
        evidence_note: string | null;
        verified_at: string | null;
      }>;
      devices: Array<{
        id: string;
        mac_address: string;
        ip_address: string | null;
        hostname: string | null;
        vendor: string | null;
        status: string;
        is_known: boolean;
        first_seen_at: string;
        last_seen_at: string;
        protected: boolean;
        protection_reason: string | null;
        access_state: "allowed" | "blocked" | "paused" | "quarantined" | "scheduled";
        paused_until: string | null;
        bandwidth_limit_kbps: number | null;
        rx_bytes: number | null;
        tx_bytes: number | null;
      }>;
      commands: Array<{
        id: string;
        device_id: string;
        mac_address: string;
        action: string;
        status: string;
        expires_at: string;
        verification_note: string | null;
        created_at: string;
      }>;
    }>(`/nac/overview?${qs.toString()}`);
  },
  nacSetProtection: (deviceId: string, body: { protected: boolean; reason?: string }) =>
    request<{ device_id: string; protected: boolean; protection_reason: string | null }>(
      `/nac/devices/${encodeURIComponent(deviceId)}/protection`,
      { method: "PATCH", body: JSON.stringify(body) }
    ),
  nacQueueCommand: (body: {
    asset_id: string;
    device_id: string;
    action: "block" | "unblock" | "pause" | "resume" | "quarantine" | "unquarantine" | "schedule" | "bandwidth_limit";
    confirm: boolean;
    duration_minutes?: number;
    bandwidth_limit_kbps?: number;
  }) => request<{ id: string; status: string }>("/nac/commands", { method: "POST", body: JSON.stringify(body) }),
  nacRollbackCommand: (commandId: string) =>
    request<{ id: string; status: string }>(`/nac/commands/${encodeURIComponent(commandId)}/rollback`, {
      method: "POST",
    }),

  // Phase 6.2: GitHub Security Intelligence
  ghIntelOverview: (data_mode: DataMode = "live") =>
    request<{
      data_mode: DataMode;
      token_configured: boolean;
      webhook_secret_configured: boolean;
      kpis: {
        total_repos: number;
        open_security_alerts: number;
        critical_alerts: number;
        high_alerts: number;
        failed_workflows_7d: number;
        severity_breakdown: Record<string, number>;
      };
      repos: Array<{
        asset_id: string;
        name: string;
        repo_full_name: string;
        enabled: boolean;
        visibility: string | null;
        auth_status: string;
        rate_limit_remaining: number | null;
        last_error: string | null;
        last_synced_at: string | null;
        default_branch: string | null;
        last_commit_sha: string | null;
        open_prs_count: number | null;
        last_workflow_conclusion: string | null;
        security_alerts_open: number;
      }>;
    }>(`/github/intel/overview?data_mode=${data_mode}`),
  ghIntelCapabilities: () =>
    request<{
      auth: { pat_configured: boolean; webhook_secret_configured: boolean; api_base: string };
      capabilities: Array<{
        source: string;
        label: string;
        public: boolean;
        pat: boolean;
        github_app: boolean;
        note: string;
      }>;
    }>("/github/intel/capabilities"),
  ghIntelEvents: (params: { data_mode?: DataMode; repo?: string; category?: string; severity?: string; q?: string }) => {
    const qs = new URLSearchParams({ data_mode: params.data_mode || "live" });
    if (params.repo) qs.set("repo", params.repo);
    if (params.category) qs.set("category", params.category);
    if (params.severity) qs.set("severity", params.severity);
    if (params.q) qs.set("q", params.q);
    return request<{
      items: Array<{
        id: string;
        repo_full_name: string;
        category: string;
        event_type: string;
        severity: string;
        kind: string;
        actor_login: string | null;
        summary: string;
        source_url: string | null;
        occurred_at: string;
      }>;
    }>(`/github/intel/events?${qs.toString()}`);
  },
  ghIntelAlerts: (params: { data_mode?: DataMode; repo?: string; alert_source?: string; severity?: string }) => {
    const qs = new URLSearchParams({ data_mode: params.data_mode || "live" });
    if (params.repo) qs.set("repo", params.repo);
    if (params.alert_source) qs.set("alert_source", params.alert_source);
    if (params.severity) qs.set("severity", params.severity);
    return request<{
      items: Array<{
        id: string;
        repo_full_name: string;
        alert_source: string;
        external_number: number;
        severity: string;
        state: string;
        title: string;
        rule_or_package: string | null;
        source_url: string | null;
        detected_at: string;
        updated_at: string;
      }>;
    }>(`/github/intel/alerts?${qs.toString()}`);
  },
  ghIntelEnrollRepo: (body: { repo_full_name: string; display_name?: string; data_mode: DataMode }) =>
    request<{ asset_id: string; repo_full_name: string }>("/github/intel/repos", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  ghIntelCheckRepo: (assetId: string) =>
    request<{
      asset_id: string;
      repo_full_name: string;
      visibility: string | null;
      auth_status: string;
      rate_limit_remaining: number | null;
      last_error: string | null;
    }>(`/github/intel/repos/${encodeURIComponent(assetId)}/check`),
  ghIntelRemoveRepo: (assetId: string) =>
    request<{ removed: boolean; repo_full_name: string }>(`/github/intel/repos/${encodeURIComponent(assetId)}`, {
      method: "DELETE",
    }),

  // Phase 6.3: GitHub Management (gated read/write)
  ghMgmtStatus: () =>
    request<{
      readonly_token_configured: boolean;
      mgmt_token_configured: boolean;
      github_app_configured: boolean;
      default_write_branch_policy: string;
      branch_protection_bypass_allowed: boolean;
      sensitive_actions: string[];
      irreversible_actions: string[];
    }>("/github/mgmt/status"),
  ghMgmtOperations: (repo?: string) => {
    const qs = repo ? `?repo=${encodeURIComponent(repo)}` : "";
    return request<{
      items: Array<{
        id: string;
        repo_full_name: string;
        action: string;
        target_ref: string | null;
        sensitive: boolean;
        requires_owner_approval: boolean;
        owner_approved: boolean;
        reversible: boolean;
        nonce: string;
        expires_at: string;
        diff_preview: string | null;
        expected_impact: string;
        status: string;
        verification_note: string | null;
        created_at: string;
      }>;
    }>(`/github/mgmt/operations${qs}`);
  },
  ghMgmtPlan: (body: {
    repo_full_name: string;
    action: string;
    target_ref?: string;
    diff_preview?: string;
  }) =>
    request<{ id: string; status: string; nonce: string; sensitive: boolean }>("/github/mgmt/operations/plan", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  ghMgmtCancel: (opId: string) =>
    request<{ id: string; status: string }>(`/github/mgmt/operations/${encodeURIComponent(opId)}/cancel`, {
      method: "POST",
    }),

  // Phase 6.3 Account-Wide GitHub Discovery & Bulk Controls
  ghAccountOverview: (data_mode: DataMode = "live", q?: string) => {
    const qs = new URLSearchParams({ data_mode });
    if (q) qs.set("q", q);
    return request<{
      totals: {
        total: number;
        excluded: number;
        read_only: number;
        archived: number;
        forks: number;
        templates: number;
        production: number;
      };
      repositories: Array<{
        asset_id: string;
        repo_full_name: string;
        visibility: string | null;
        auth_status: string;
        excluded: boolean;
        read_only: boolean;
        is_archived: boolean;
        is_fork: boolean;
        is_template: boolean;
        is_production: boolean;
        health_score: number;
        open_alerts: number;
      }>;
      timeline: Array<{
        id: string;
        repo_full_name: string;
        event_type: string;
        severity: string;
        summary: string;
        occurred_at: string;
      }>;
    }>(`/github/account/overview?${qs.toString()}`);
  },
  ghAccountDiscover: (accountLogin: string, data_mode: DataMode = "live") =>
    request<{
      account_login: string;
      discovered: number;
      created: number;
      updated: number;
      archived: number;
      forks: number;
      templates: number;
    }>(`/github/account/${encodeURIComponent(accountLogin)}/discover?data_mode=${data_mode}`, { method: "POST" }),
  ghRepoControl: (assetId: string, body: { excluded?: boolean; read_only?: boolean; is_production?: boolean }) =>
    request<{ asset_id: string; excluded: boolean; read_only: boolean; is_production: boolean }>(
      `/github/account/repos/${encodeURIComponent(assetId)}/control`,
      { method: "PATCH", body: JSON.stringify(body) }
    ),
  ghBulkPlan: (body: { asset_ids: string[]; action: string; dry_run: boolean }) =>
    request<{
      dry_run: boolean;
      planned_count: number;
      skipped_count: number;
      planned: Array<{ repo: string; action: string; sensitive: boolean }>;
      skipped: Array<{ repo?: string; reason: string }>;
    }>("/github/account/bulk/plan", { method: "POST", body: JSON.stringify(body) }),
};
