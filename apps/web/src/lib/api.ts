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
  // Session
  login: async (handle: string, password: string): Promise<SessionInfo> => {
    const data = await request<SessionInfo>("/session/login", {
      method: "POST",
      body: JSON.stringify({ handle, password }),
    });
    setCsrfToken(data.csrf_token);
    return data;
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
    await request<void>("/session/logout", { method: "POST" });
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

  // Phase 3: Threat Map & GeoIP
  getThreatMap: (params: { data_mode: DataMode; severity?: string; region?: string; from?: string; to?: string }) => {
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
};
