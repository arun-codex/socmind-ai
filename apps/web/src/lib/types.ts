export type UserRole = "viewer" | "analyst" | "admin";
export type DataMode = "demo" | "live";
export type SeverityLevel = "critical" | "high" | "medium" | "low" | "informational";
export type AlertState = "new" | "investigating" | "escalated" | "resolved" | "false_positive";
export type IncidentState = "open" | "investigating" | "closed";
export type ImportState = "queued" | "running" | "complete" | "failed";
export type SourceStatus = "connected" | "connecting" | "disconnected" | "degraded" | "disabled" | "error";

export interface User {
  id: string;
  handle: string;
  full_name?: string | null;
  email?: string | null;
  role: UserRole;
  active: boolean;
  pending_approval?: boolean;
  email_verified_at?: string | null;
  created_at?: string | null;
  last_login_at?: string | null;
  mfa_enabled?: boolean;
}

export interface AuthConfig {
  registration_enabled: boolean;
  require_email_verification: boolean;
  require_admin_approval: boolean;
  remember_me_ttl_days: number;
  session_ttl_hours: number;
  mfa_available: boolean;
  smtp: { configured: boolean; enabled: boolean; reason?: string | null };
}

export interface ActiveSessionItem {
  id: string;
  ip_address: string | null;
  user_agent: string | null;
  remember_me: boolean;
  created_at: string;
  last_activity_at: string;
  expires_at: string;
  is_current: boolean;
}

export interface AdminUsersSummary {
  total_users: number;
  active_users: number;
  suspended_users: number;
  pending_registrations: number;
  verified_users: number;
  active_sessions: number;
  recent_logins_24h: number;
  failed_logins_24h: number;
}

export interface SessionInfo {
  user: User;
  csrf_token: string;
  expires_at: string;
}

export interface ImportJob {
  id: string;
  state: ImportState;
  accepted: number;
  attempts: number;
  error_code: string | null;
}

export interface EventRecord {
  event_ref: string;
  occurred_at: string;
  source_ip: string;
  user_ref: string;
  asset_ref: string;
  outcome: "failure" | "success";
}

export interface LiveEventItem {
  id: string;
  event_ref: string;
  occurred_at: string;
  ingested_at: string;
  source_ip: string;
  dest_ip?: string | null;
  src_port?: number | null;
  dst_port?: number | null;
  protocol?: string | null;
  category: string;
  action: string;
  outcome: "failure" | "success";
  user_ref: string;
  asset_ref: string;
  hostname_alias?: string | null;
  severity: string;
  country_code?: string | null;
  rule_refs?: string[];
  source_name?: string;
  data_mode: DataMode;
}

export interface ScoreBreakdown {
  strongest_rule: string;
  strongest_points: number;
  breadth_bonus: number;
  asset_bonus: number;
  volume_bonus: number;
  ml_adjustment: number;
}

export interface AlertFacts {
  edge_intelligence?: boolean;
  edge_title?: string;
  edge_asset_name?: string;
  source_label?: string;
  edge_evidence?: Record<string, unknown>;
  edge_observed_at?: string;
  mitre_reason?: string;
  failure_count?: number;
  success_count?: number;
  total_events?: number;
  distinct_failed_accounts?: number;
  max_account_failures?: number;
  window_span_seconds?: number;
  shortest_failure_gap_seconds?: number;
  success_delay_seconds?: number;
  first_event_at?: string;
  last_event_at?: string;
  r1_threshold_accounts?: string[];
  mitre_attack?: string[];
  score_breakdown?: ScoreBreakdown;
  ml_status?: "rules_only" | "applied" | "fallback";
  ml_reason?: string;
  batch_group_count?: number;
}

export interface Alert {
  id: string;
  import_id: string | null;
  source_id?: string | null;
  data_mode?: DataMode;
  country_code?: string | null;
  window_start: string;
  source_ip: string;
  asset_ref: string;
  rule_ids: string[];
  rule_version: string;
  rule_points: number;
  risk: number;
  severity: SeverityLevel;
  model_version: string | null;
  model_score: number | null;
  facts: AlertFacts;
  state: AlertState;
  owner_id: string | null;
  incident_id: string | null;
  version: number;
  disposition: string | null;
}

export interface Note {
  id: string;
  author_id: string;
  body: string;
  created_at: string;
}

export interface Incident {
  id: string;
  title: string;
  owner_id: string;
  state: IncidentState;
  version: number;
  resolution: string | null;
  created_at: string;
}

export interface TimelineBucket {
  timestamp: string;
  failure: number;
  success: number;
  total: number;
}

export interface OverviewMetrics {
  total_alerts: number;
  open_alerts?: number;
  open_high_critical: number;
  open_critical?: number;
  open_incidents: number;
  closed_incidents?: number;
  by_severity: Record<SeverityLevel, number>;
  timeline: TimelineBucket[];
  top_open_alert?: Alert | null;
}

export interface RedactedReport {
  case_ref: string;
  generated_at: string;
  state: IncidentState;
  alert_count: number;
  alerts: Array<{
    window_start: string;
    rule_ids: string[];
    severity: SeverityLevel;
    risk: number;
    state: AlertState;
  }>;
}

export interface AuditEntry {
  id: string;
  actor_id: string | null;
  action: string;
  target_type: string;
  target_id: string;
  occurred_at: string;
  request_id: string;
  outcome: string;
  change_summary: Record<string, unknown>;
}

export interface MLStatus {
  mode: "rules_only" | "hybrid" | "fallback";
  configured: boolean;
  available: boolean;
  model_version: string | null;
  feature_version: string;
  artifact_sha256?: string;
  reason: string | null;
}

export interface LogSource {
  id: string;
  name: string;
  source_type: "csv_json" | "ingest_api" | "app_auth" | "linux_auth" | "web_access" | "firewall" | "synthetic";
  data_mode: DataMode;
  enabled: boolean;
  status: SourceStatus;
  config_json: Record<string, unknown>;
  created_at: string;
  updated_at: string;
  health: {
    last_event_at: string | null;
    last_heartbeat_at: string | null;
    events_received: number;
    parsing_errors: number;
    avg_latency_ms: number;
    last_error: string | null;
  };
}

export interface MonitoringStats {
  data_mode: DataMode;
  range: string;
  kpis: {
    events_per_second: number;
    events_last_1m: number;
    events_last_1h: number;
    events_today: number;
    active_alerts: number;
    critical_alerts: number;
    active_incidents: number;
    connected_sources: number;
    total_sources: number;
    failed_ingestion: number;
    avg_latency_ms: number;
  };
  charts: {
    timeline: TimelineBucket[];
    by_severity: Record<string, number>;
    by_source: Array<{ name: string; count: number }>;
    by_category: Array<{ name: string; count: number }>;
    by_asset: Array<{ asset_ref: string; total: number; failures: number }>;
    by_rule: Array<{ rule: string; count: number }>;
  };
}

export interface ThreatMapMarker {
  alert_id: string;
  source_ip: string;
  asset_ref: string;
  category?: string;
  severity: SeverityLevel;
  risk: number;
  state: AlertState;
  rule_ids: string[];
  incident_id?: string | null;
  disposition?: string | null;
  window_start: string;
  latitude: number;
  longitude: number;
  city: string | null;
  country_code: string | null;
  country_name: string | null;
  region: string | null;
  is_private?: boolean;
  is_simulated: boolean;
  provider: string;
  confidence?: "simulated" | "city" | "country" | "unavailable";
  facts?: Record<string, unknown>;
  remediation?: string;
}

export interface ThreatMapFeedItem extends Omit<ThreatMapMarker, "latitude" | "longitude"> {
  latitude?: number | null;
  longitude?: number | null;
}

export interface ThreatMapData {
  data_mode: DataMode;
  updated_at?: string;
  geoip_status?: {
    available: boolean;
    database_type: string;
    disclaimer: string;
  };
  summary: {
    total_alerts?: number;
    geolocated_alerts: number;
    countries_represented: number;
    critical_threats?: number;
    high_threats?: number;
    active_critical_alerts: number;
    unique_source_ips: number;
    monitored_assets?: number;
    unlocated_events: number;
  };
  markers: ThreatMapMarker[];
  unlocated_feed?: ThreatMapFeedItem[];
  destination_assets?: Array<{
    asset_ref: string;
    latitude: number;
    longitude: number;
    city: string;
    country: string;
    alerts: number;
    is_simulated: boolean;
  }>;
  arcs: Array<{
    id: string;
    from: [number, number];
    to: [number, number];
    severity: SeverityLevel;
    asset_ref: string;
    is_simulated: boolean;
  }>;
  countries: Array<{
    country_code: string;
    country_name: string;
    alerts: number;
    critical: number;
    max_risk: number;
  }>;
  by_asset: Array<{ asset_ref: string; count: number }>;
  by_category?: Array<{ category: string; count: number }>;
  by_severity: Record<string, number>;
  history?: Array<{ bucket: string; count: number }>;
  recent_critical?: ThreatMapFeedItem[];
}

export interface CopilotStatus {
  ai_enabled: boolean;
  provider: string;
  provider_label?: string;
  model: string;
  allow_external_data: boolean;
  max_concurrency?: number;
  geoip?: {
    available: boolean;
    database_type: string;
  };
  disclosure: string;
}

export interface CopilotEvidenceRef {
  ref_type: "alert" | "event" | "incident" | "rule";
  ref_id: string;
  label: string;
}

export interface CopilotMessage {
  id: string;
  role: "user" | "assistant";
  content_markdown: string;
  structured_json: Record<string, unknown> | null;
  provider: string;
  model_name: string | null;
  latency_ms: number | null;
  created_at: string;
  evidence_refs: CopilotEvidenceRef[];
}

export interface CopilotConversation {
  id: string;
  title: string;
  mode: "beginner" | "analyst";
  language: "en" | "hi" | "hinglish";
  data_mode: DataMode;
  context_type: string | null;
  context_id: string | null;
  updated_at?: string;
}

export interface NotificationItem {
  id: string;
  ntype: string;
  severity: string;
  title: string;
  summary: string;
  target_type: string | null;
  target_id: string | null;
  read: boolean;
  created_at: string;
}

export interface NotificationPrefs {
  min_severity: "info" | "low" | "medium" | "high" | "critical";
  browser_push: boolean;
  sound_enabled: boolean;
  cooldown_seconds: number;
}

export interface DemoSimulatorStatus {
  status: "stopped" | "running" | "paused";
  scenario: string;
  seed: number;
  frequency_eps: number;
  duration_seconds: number;
  region: string;
  events_emitted: number;
  alerts_triggered: number;
  started_at: string | null;
  remaining_seconds: number;
  scenarios: Array<{ id: string; label: string; description: string }>;
}

export interface Paginated<T> {
  items: T[];
  next_cursor: string | null;
}

export interface ApiErrorPayload {
  code: string;
  message: string;
  request_id?: string;
  retry_after_seconds?: number;
  rows?: Array<{ row?: number; field?: string; message: string }>;
}

export interface GeminiAllowance {
  run_cap: number;
  run_used: number;
  run_remaining: number;
  daily_cap: number;
  daily_used: number;
  daily_remaining: number;
}

export interface CopilotPreviewResponse {
  request_id: string;
  eligible: boolean;
  reason_code: string | null;
  requested_provider: "gemini" | "deterministic";
  model: string;
  data_scope: string;
  alert_id: string;
  alert_version: number;
  summary: {
    intent: "explain_alert" | "why_score" | "next_check";
    language: "en" | "hinglish";
    level: "beginner" | "analyst";
    allowed_checks: string[];
    facts: {
      F1: { failures: number; failed_accounts: number; group_failure_span_s: number };
      F2: { success_after_r1: boolean; seconds_from_first_matching_r1_to_success: number | null };
      F3: { rules: string[] };
      F4: { base: number; breadth: number; critical_asset: number; volume: number; score: number };
    };
  };
  preview_token: string | null;
  expires_at: string | null;
  allowance: GeminiAllowance;
  disclosure: string;
}

export interface CopilotAskResponse {
  request_id: string;
  outcome: "local" | "gemini_checked" | "local_fallback" | "abstained";
  requested_provider: string;
  served_by: string;
  label: string;
  reason_code: string | null;
  alert_id: string;
  alert_version: number;
  local_explanation: {
    observation: string;
    why_score: string;
    uncertainty: string;
    next_step: string;
    recommended_check: string;
    local_question: string;
    score_equation: string;
    intent: string;
    score_mode: string;
  };
  gemini_suggestion: {
    focus: string;
    check: string;
    check_meaning: string;
    evidence_refs: string[];
    question: string;
    assessment: string;
    model_reported: string | null;
    usage: { input_tokens?: number; output_tokens?: number; total_tokens?: number } | null;
    local_fallback_question: string;
  } | null;
  evidence_links: Array<{ ref_type: string; ref_id: string; label: string }>;
  model_configured: string;
  model_reported: string | null;
  attempted: boolean;
  latency_ms: number;
  usage: { input_tokens?: number; output_tokens?: number; total_tokens?: number } | null;
  allowance: GeminiAllowance;
}

export interface AdminCopilotStatus {
  ai_enabled: boolean;
  ai_provider: string;
  gemini_enabled: boolean;
  allow_external_data: boolean;
  data_scope: string;
  model_configured: string;
  api_revision: string;
  key_present: boolean;
  available_to_test: boolean;
  unavailable_reason: string | null;
  in_flight: number;
  allowance: GeminiAllowance;
  last_success_at: string | null;
  last_outcome: string | null;
  last_latency_ms: number | null;
  last_model_reported: string | null;
  recent_errors: Array<{ at_utc: string; code: string; category: string }>;
}

// Phase 4.0+: Unified Live Infrastructure Monitoring
export type InfraAssetType = "website" | "vm" | "docker_host" | "router" | "endpoint" | "github_repo";
export type InfraStatus = "online" | "degraded" | "offline" | "unknown";

export interface InfraAsset {
  id: string;
  name: string;
  asset_type: InfraAssetType;
  target: string;
  environment: "production" | "staging" | "personal" | "demo";
  data_mode: DataMode;
  enabled: boolean;
  check_interval_seconds: number;
  status: InfraStatus;
  last_seen_at: string | null;
  metadata_json: Record<string, unknown>;
  created_at: string;
  updated_at: string;
}

export interface InfraOverview {
  data_mode: DataMode;
  total_assets: number;
  by_type: Record<string, number>;
  by_status: Record<InfraStatus, number>;
  collectors_total: number;
  collectors_healthy: number;
  open_incidents: number;
  gemini_external_telemetry_allowed: boolean;
  updated_at: string;
}

export interface InfraCollector {
  id: string;
  name: string;
  collector_type: "vm" | "docker" | "website_probe" | "network" | "endpoint" | "github";
  asset_id: string | null;
  token_prefix: string;
  version: string | null;
  active: boolean;
  stale: boolean;
  last_heartbeat_at: string | null;
  last_ip: string | null;
  capabilities_json: Record<string, unknown>;
  created_at: string;
  revoked_at: string | null;
  token?: string;
}

export interface WebsiteItem extends InfraAsset {
  uptime_24h_percent: number | null;
  avg_response_time_ms_24h: number | null;
  checks_24h_count: number;
  analytics_available: boolean;
  analytics_note: string;
  latest_check: {
    checked_at: string;
    is_up: boolean;
    status_code: number | null;
    response_time_ms: number | null;
    tls_expiry_at: string | null;
    tls_days_remaining: number | null;
    error_message: string | null;
  } | null;
}

export interface InfraMetricPoint {
  id: string;
  asset_id: string;
  metric_name: string;
  metric_value: number;
  unit: string;
  labels: Record<string, unknown>;
  recorded_at: string;
}

export interface DockerContainerItem {
  asset_id: string;
  container_id: string;
  container_name: string;
  image: string;
  state: string;
  health_status: string;
  cpu_percent: number | null;
  memory_mb: number | null;
  memory_limit_mb: number | null;
  restart_count: number;
  uptime_seconds: number | null;
  recorded_at: string;
}

export interface InfraIncident {
  id: string;
  asset_id: string;
  incident_type: string;
  severity: string;
  title: string;
  summary: string;
  status: "open" | "resolved";
  opened_at: string;
  resolved_at: string | null;
  metadata_json: Record<string, unknown>;
}
