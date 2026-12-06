import type { CSSProperties, FormEvent, ReactNode } from "react";
import { lazy, Suspense, useEffect, useMemo, useRef, useState } from "react";
import {
  Activity, AlertTriangle, ArrowUpRight, Bell, CalendarClock, CheckCircle2, Clock, Cpu, Download,
  ChevronDown, ChevronRight, CircleDot, ClipboardCheck, Database, Eye, FileText, Fingerprint,
  GitCompareArrows, Globe2, KeyRound, Layers3, ListChecks, LockKeyhole, LogOut, Pencil, Play, Plus,
  Printer, Radar, RefreshCw, RotateCcw, ScanLine, Search, Send, Server, Settings2, ShieldAlert, ShieldCheck,
  CreditCard, Trash2, Upload, Workflow, FileSearch, XCircle, Zap,
} from "lucide-react";

const CyberScene = lazy(() => import("./components/CyberScene"));

type View = "overview" | "assets" | "assessments" | "jobs" | "findings" | "remediations" | "controls" | "audit" | "security" | "secrets" | "diagnostics" | "credentials" | "plans";
type Finding = {
  code: string; title: string; severity: string; description: string;
  recommendation: string; category?: string; confidence?: number;
};
type RiskExplanation = {
  model?: string; unique_findings?: number;
  drivers?: { code: string; severity: string; weighted_points: number }[];
};
type Assessment = {
  id: string; asset_id?: string | null; target: string; status: string;
  score: number; risk_level: string; findings: Finding[];
  evidence: { risk_explanation?: RiskExplanation; [key: string]: unknown };
  created_at: string;
};
type Overview = {
  assessment_count: number; findings_count: number; high_risk_count: number;
  authorized_domains: string[]; asset_count: number; active_asset_count: number;
  open_remediation_count: number;
  severity_counts?: { critical: number; high: number; medium: number; low: number; info: number };
  pending_job_count?: number;
  dead_letter_job_count?: number;
  expiring_authorization_count?: number;
};
type AssessmentJob = {
  id: string; asset_id?: string | null; target: string; status: string;
  available_at: string; attempts: number; max_attempts: number; manual_retries: number;
  worker_id?: string | null; lease_expires_at?: string | null;
  started_at?: string | null; completed_at?: string | null;
  assessment_id?: string | null; last_error?: string | null;
  created_at: string; updated_at: string;
};
type DriftFinding = { code: string; title: string; severity: string; category: string };
type AssetDrift = {
  asset_id: string; hostname: string; has_baseline: boolean;
  latest_assessment_id?: string | null; latest_created_at?: string | null;
  latest_score?: number | null; latest_risk_level?: string | null;
  previous_assessment_id?: string | null; previous_created_at?: string | null;
  previous_score?: number | null; previous_risk_level?: string | null;
  score_delta: number; new_findings: DriftFinding[]; resolved_findings: DriftFinding[];
  persisting_count: number;
};
type Asset = {
  id: string; hostname: string; name: string; owner: string; environment: string;
  criticality: number; authorization_expires_at: string;
  authorization_reference: string; status: string; tags: string[];
  created_at: string; updated_at: string;
};
type Remediation = {
  id: string; assessment_id: string; asset_id?: string | null; finding_code: string;
  title: string; severity: string; assignee: string; status: string;
  due_at?: string | null; notes: string; created_at: string; updated_at: string;
};
type AuditEvent = {
  id: string; sequence_no?: number | null; event_type: string; subject: string; result: string; details: string;
  previous_hash?: string | null; event_hash?: string | null; created_at: string;
};
type Control = {
  id: string; family: string; title: string; description: string;
  mapped_findings: string[]; matched_findings: string[];
  operational: string; status: string;
};
type SecurityEventDetails = {
  rule_id?: string; severity?: string; source_ip?: string; path?: string; method?: string;
  user_agent?: string; request_id?: string; observed_at?: string;
  failure_count?: number; window_seconds?: number;
};
type SecuritySummary = {
  total_events: number;
  last_24h_events: number;
  by_severity: { critical: number; high: number; medium: number; low: number };
  by_rule: { rule_id: string; count: number }[];
  top_sources: { source_ip: string; count: number }[];
};
type SystemDiagnostics = {
  service: string;
  version: string;
  environment: string;
  process_role: string;
  timestamp: string;
  database: {
    status: string;
    dialect: string;
    latency_ms: number;
    migration_current?: string | null;
    migration_head?: string | null;
    migrations_synced: boolean;
  };
  rate_limiter: {
    status: string;
    backend: string;
    window_seconds: number;
    max_pending_jobs: number;
  };
  webhook: {
    configured: boolean;
    dns_pinned: boolean;
    tls_minimum: string;
  };
  credentials: {
    total: number;
    active: number;
    expiring_within_14d: number;
  };
  jobs: Record<string, number>;
  governance: {
    authorized_domains_count: number;
    authorized_domains: string[];
    expired_active_assets: number;
    overdue_remediations: number;
    request_timeout_seconds: number;
    max_assessment_records: number;
  };
  audit_chain: {
    integrity_valid: boolean;
    verification_status: string;
    total_events: number;
    sealed_events: number;
  };
};
type LiveAlert = {
  id: string;
  severity: "critical" | "high" | "medium" | "info";
  title: string;
  detail: string;
  targetView: View;
};
type SecurityEvent = {
  id: string; event_type: string; severity: string; source_ip: string;
  details: SecurityEventDetails; sequence_no?: number | null;
  event_hash?: string | null; created_at: string;
};
type AuditIntegrity = {
  integrity_valid: boolean; verification_status: string; total_events: number; sealed_events: number;
  legacy_unsealed_events: number; verified_until?: string | null;
  errors: string[]; assurance_note: string;
};
type SecretScan = {
  findings: Finding[]; finding_count: number; input_bytes: number;
  source_persisted: boolean; redaction_policy: string;
};
type ApiIdentity = { credential_id: string; role: string; credential_source: string; permissions: string[] };
type ApiCredential = {
  id: string; label: string; role: string; key_prefix: string; expires_at?: string | null;
  revoked_at?: string | null; created_by: string; created_at: string; last_used_at?: string | null;
};
type CreatedCredential = { credential: ApiCredential; secret: string };
type BulkImportOutcome = {
  created_count: number;
  skipped_count: number;
  rejected_count: number;
  skipped: { row: number; hostname: string; reason: string }[];
  rejected: { row: number; hostname: string; reason: string }[];
};
type PublicPlan = {
  code: string;
  name: string;
  status: "active" | "preview";
  price: { amount_cents: number | null; currency: string; interval: string; display: string };
  default_for_new_workspaces?: boolean;
  purchasable: boolean;
  checkout_enabled: boolean;
  feature_codes?: string[];
  limits?: Record<string, unknown>;
  limits_enforced?: boolean;
  limit_enforcement_status?: string;
  capacity_preview?: Record<string, number> | null;
  planned_for?: string;
  notice?: string;
};
type PublicPlanCatalog = {
  catalog_version: number;
  launch_mode: string;
  default_plan_code: string;
  billing_enabled: boolean;
  checkout_enabled: boolean;
  usage_limits_enforced: boolean;
  workspace_type: "personal" | "company" | null;
  feature_catalog?: {
    code: string;
    name: string;
    category: string;
    description: string;
    status: "available";
  }[];
  plans: PublicPlan[];
  notice: string;
};

const API_BASE = (import.meta.env.VITE_API_BASE_URL ?? "").replace(/\/+$/, "");
const viewLabels: Record<View, string> = {
  overview: "Command center", assets: "Asset inventory", assessments: "Assessment reports",
  jobs: "Job queue", findings: "Security findings",
  remediations: "Remediation queue", controls: "Control coverage",
  audit: "Audit integrity", security: "Threat monitor", secrets: "Secret hygiene",
  diagnostics: "System health", credentials: "API access control",
  plans: "Plans & access",
};
const navGroups = [
  { label: "OPERATIONS", items: [
    { id: "overview" as View, label: "Command center", icon: Radar },
    { id: "assets" as View, label: "Asset inventory", icon: Server },
    { id: "assessments" as View, label: "Reports & evidence", icon: FileText },
    { id: "jobs" as View, label: "Job queue", icon: Clock },
    { id: "findings" as View, label: "Findings", icon: ShieldAlert },
    { id: "security" as View, label: "Threat monitor", icon: Activity },
    { id: "remediations" as View, label: "Remediation", icon: ListChecks },
    { id: "secrets" as View, label: "Secret hygiene", icon: Fingerprint },
  ]},
  { label: "GOVERNANCE", items: [
    { id: "controls" as View, label: "Control coverage", icon: Layers3 },
    { id: "audit" as View, label: "Audit integrity", icon: ClipboardCheck },
  ]},
  { label: "ADMINISTRATION", items: [
    { id: "diagnostics" as View, label: "System health", icon: Cpu },
    { id: "credentials" as View, label: "API access control", icon: KeyRound },
  ]},
  { label: "ACCOUNT", items: [
    { id: "plans" as View, label: "Plans & access", icon: CreditCard },
  ]},
];
const viewPermissions: Record<View, string> = {
  overview: "dashboard.read", assets: "asset.read", assessments: "assessment.read",
  jobs: "job.read", findings: "assessment.read",
  remediations: "remediation.read", controls: "controls.read", audit: "audit.read", security: "audit.read",
  secrets: "secrets.scan", diagnostics: "system.read", credentials: "credential.manage", plans: "plans.read",
};

function localDateTimeAfterDays(days: number) {
  const date = new Date(Date.now() + days * 86_400_000);
  date.setMinutes(date.getMinutes() - date.getTimezoneOffset());
  return date.toISOString().slice(0, 16);
}
function dateLabel(value?: string | null) {
  if (!value) return "Not scheduled";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? "Unknown" : date.toLocaleDateString(undefined, { month: "short", day: "numeric", year: "numeric" });
}
function dateTimeLabel(value?: string | null) {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? "Unknown" : date.toLocaleString();
}
function severityClass(value: string) {
  const current = (value || "").toLowerCase();
  return ["critical", "high", "medium", "low"].includes(current) ? current : "info";
}
function shortHash(value?: string | null) {
  return value ? value.slice(0, 14) + "…" : "Not sealed";
}
function isAuthorizationExpired(value: string) {
  return new Date(value).getTime() <= Date.now();
}
function isAuthorizationExpiringSoon(value: string, days = 14) {
  const remaining = new Date(value).getTime() - Date.now();
  return remaining > 0 && remaining <= days * 86_400_000;
}
function toLocalDateTimeInput(value?: string | null) {
  if (!value) return "";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "";
  date.setMinutes(date.getMinutes() - date.getTimezoneOffset());
  return date.toISOString().slice(0, 16);
}
function createIdempotencyKey() {
  if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
    return "sentinel-" + crypto.randomUUID();
  }
  return "sentinel-" + Date.now().toString(36) + "-" + Math.random().toString(36).slice(2, 12);
}
function formatApiErrorDetail(detail: unknown, status: number): string {
  if (typeof detail === "string" && detail.trim()) return detail;
  if (Array.isArray(detail)) {
    const messages = detail
      .map((item) => {
        if (typeof item === "string") return item;
        if (item && typeof item === "object" && "msg" in item && typeof item.msg === "string") {
          const loc = "loc" in item && Array.isArray(item.loc)
            ? item.loc.filter((part: unknown) => part !== "body").join(".")
            : "";
          return loc ? `${loc}: ${item.msg}` : item.msg;
        }
        return "";
      })
      .filter(Boolean);
    if (messages.length) return messages.join("; ");
  }
  return "Request failed (" + status + ").";
}
function toRequiredIsoDate(value: string, label: string): string {
  const parsed = new Date(value);
  if (!value || Number.isNaN(parsed.getTime())) {
    throw new Error(label + " must be a valid date and time.");
  }
  return parsed.toISOString();
}

function parseCsvLine(line: string): string[] {
  const cells: string[] = [];
  let current = "";
  let inQuotes = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (inQuotes) {
      if (ch === '"') {
        if (line[i + 1] === '"') {
          current += '"';
          i += 1;
        } else {
          inQuotes = false;
        }
      } else {
        current += ch;
      }
    } else if (ch === '"') {
      inQuotes = true;
    } else if (ch === ",") {
      cells.push(current.trim());
      current = "";
    } else {
      current += ch;
    }
  }
  cells.push(current.trim());
  return cells;
}

function parseBulkAssetInput(raw: string): Record<string, unknown>[] {
  const trimmed = raw.trim();
  if (!trimmed) return [];
  if (trimmed.startsWith("[") || trimmed.startsWith("{")) {
    const parsed: unknown = JSON.parse(trimmed);
    if (Array.isArray(parsed)) return parsed as Record<string, unknown>[];
    if (parsed && typeof parsed === "object" && Array.isArray((parsed as { assets?: unknown[] }).assets)) {
      return (parsed as { assets: Record<string, unknown>[] }).assets;
    }
    throw new Error("JSON import must be an array of asset objects or an object containing an assets array.");
  }
  const lines = trimmed.split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
  if (lines.length < 2) {
    throw new Error("CSV import requires a header row followed by at least one asset row.");
  }
  const headers = parseCsvLine(lines[0]).map((h) => h.toLowerCase().replace(/[\s-]+/g, "_"));
  const defaultExpiry = new Date(Date.now() + 90 * 86400000).toISOString();
  return lines.slice(1).map((line) => {
    const values = parseCsvLine(line);
    const row: Record<string, string> = {};
    headers.forEach((key, idx) => { row[key] = values[idx] ?? ""; });
    const rawTags = row.tags || "";
    const tags = rawTags.split(/[;|]/).map((t) => t.trim()).filter(Boolean);
    const crit = Number(row.criticality || "1.0");
    return {
      hostname: row.hostname || "",
      name: row.name || row.hostname || "",
      owner: row.owner || "",
      environment: (row.environment || "production").toLowerCase(),
      criticality: Number.isFinite(crit) ? crit : 1.0,
      authorization_expires_at: row.authorization_expires_at || defaultExpiry,
      authorization_reference: row.authorization_reference || "IMPORT-90D",
      tags,
    };
  });
}

export default function App() {
  const [planCatalog, setPlanCatalog] = useState<PublicPlanCatalog | null>(null);
  const [plansLoading, setPlansLoading] = useState(true);
  const [plansError, setPlansError] = useState("");
  const [apiKey, setApiKey] = useState("");
  const [connected, setConnected] = useState(false);
  const [busy, setBusy] = useState(false);
  const [view, setView] = useState<View>("overview");
  const [identity, setIdentity] = useState<ApiIdentity | null>(null);
  const [credentials, setCredentials] = useState<ApiCredential[]>([]);
  const [createdCredential, setCreatedCredential] = useState<CreatedCredential | null>(null);
  const [credentialDraft, setCredentialDraft] = useState({ label: "Service integration", role: "analyst", expires_at: localDateTimeAfterDays(90) });
  const [toast, setToast] = useState("Connect the API to load live security telemetry.");
  const [toastKind, setToastKind] = useState<"info" | "success" | "error">("info");
  const [overview, setOverview] = useState<Overview | null>(null);
  const [assets, setAssets] = useState<Asset[]>([]);
  const [editingAssetId, setEditingAssetId] = useState<string | null>(null);
  const [assetEditDraft, setAssetEditDraft] = useState({
    name: "", owner: "", environment: "production", criticality: "1.0",
    authorization_expires_at: "", authorization_reference: "", status: "active", tags: "",
  });
  const [selectedAssessmentId, setSelectedAssessmentId] = useState<string | null>(null);
  const [jobs, setJobs] = useState<AssessmentJob[]>([]);
  const [jobAssetId, setJobAssetId] = useState("");
  const [jobScheduledFor, setJobScheduledFor] = useState("");
  const [jobAutoPoll, setJobAutoPoll] = useState(true);
  const [activeDrift, setActiveDrift] = useState<AssetDrift | null>(null);
  const [editingTaskId, setEditingTaskId] = useState<string | null>(null);
  const [taskDraft, setTaskDraft] = useState({ assignee: "", due_at: "", notes: "" });
  const [remediationStatusFilter, setRemediationStatusFilter] = useState("all");
  const [auditTypeFilter, setAuditTypeFilter] = useState("");
  const [securitySeverityFilter, setSecuritySeverityFilter] = useState("all");
  const [securitySummary, setSecuritySummary] = useState<SecuritySummary | null>(null);
  const [diagnostics, setDiagnostics] = useState<SystemDiagnostics | null>(null);
  const [metricsText, setMetricsText] = useState<string>("");
  const [showMetrics, setShowMetrics] = useState(false);
  const [showImportForm, setShowImportForm] = useState(false);
  const [importText, setImportText] = useState("");
  const [importResult, setImportResult] = useState<BulkImportOutcome | null>(null);
  const [bulkJobEnv, setBulkJobEnv] = useState("");
  const [selectedTaskIds, setSelectedTaskIds] = useState<string[]>([]);
  const [showAlertsMenu, setShowAlertsMenu] = useState(false);
  const [dismissedAlertIds, setDismissedAlertIds] = useState<string[]>([]);
  const [lastRefreshedAt, setLastRefreshedAt] = useState<string | null>(null);
  const searchInputRef = useRef<HTMLInputElement | null>(null);
  const secretFileInputRef = useRef<HTMLInputElement | null>(null);
  const importFileInputRef = useRef<HTMLInputElement | null>(null);
  const [assessments, setAssessments] = useState<Assessment[]>([]);
  const [remediations, setRemediations] = useState<Remediation[]>([]);
  const [auditEvents, setAuditEvents] = useState<AuditEvent[]>([]);
  const [securityEvents, setSecurityEvents] = useState<SecurityEvent[]>([]);
  const [auditIntegrity, setAuditIntegrity] = useState<AuditIntegrity | null>(null);
  const [controls, setControls] = useState<Control[]>([]);
  const [search, setSearch] = useState("");
  const [severityFilter, setSeverityFilter] = useState("all");
  const [showAssetForm, setShowAssetForm] = useState(false);
  const [assessmentTarget, setAssessmentTarget] = useState("");
  const [secretText, setSecretText] = useState("");
  const [secretResult, setSecretResult] = useState<SecretScan | null>(null);
  const [assetDraft, setAssetDraft] = useState({
    hostname: "", name: "", owner: "", environment: "production",
    criticality: "1.0", authorization_expires_at: localDateTimeAfterDays(90),
    authorization_reference: "", tags: "internet-facing",
  });

  useEffect(() => {
    const controller = new AbortController();
    fetch(API_BASE + "/api/v1/plans", { signal: controller.signal, headers: { Accept: "application/json" } })
      .then(async (response) => {
        if (!response.ok) throw new Error("Plan catalogue is temporarily unavailable.");
        return response.json() as Promise<PublicPlanCatalog>;
      })
      .then((catalog) => {
        if (!controller.signal.aborted) setPlanCatalog(catalog);
      })
      .catch((error: unknown) => {
        if (!controller.signal.aborted) {
          setPlansError(error instanceof Error ? error.message : "Could not load the plan catalogue.");
        }
      })
      .finally(() => {
        if (!controller.signal.aborted) setPlansLoading(false);
      });
    return () => controller.abort();
  }, []);

  function clearSessionState() {
    setConnected(false);
    setIdentity(null);
    setOverview(null);
    setAssets([]);
    setEditingAssetId(null);
    setSelectedAssessmentId(null);
    setJobs([]);
    setActiveDrift(null);
    setEditingTaskId(null);
    setAssessments([]);
    setRemediations([]);
    setAuditEvents([]);
    setSecurityEvents([]);
    setSecuritySummary(null);
    setDiagnostics(null);
    setMetricsText("");
    setShowMetrics(false);
    setShowImportForm(false);
    setImportResult(null);
    setSelectedTaskIds([]);
    setAuditIntegrity(null);
    setControls([]);
    setCredentials([]);
    setCreatedCredential(null);
    setSecretResult(null);
    setSecuritySeverityFilter("all");
    setRemediationStatusFilter("all");
    setAuditTypeFilter("");
    setShowAlertsMenu(false);
    setDismissedAlertIds([]);
    setLastRefreshedAt(null);
  }

  function disconnect() {
    setApiKey("");
    clearSessionState();
    setView("overview");
    notify("Session disconnected. API key and telemetry were cleared from memory.", "info");
  }

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        setToast("");
        setActiveDrift(null);
        setEditingTaskId(null);
        setEditingAssetId(null);
        setShowAssetForm(false);
        setShowAlertsMenu(false);
        return;
      }
      if (event.key === "/" && !event.metaKey && !event.ctrlKey && !event.altKey) {
        const target = event.target as HTMLElement | null;
        const tag = target?.tagName;
        if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || target?.isContentEditable) return;
        if (searchInputRef.current) {
          event.preventDefault();
          searchInputRef.current.focus();
        }
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  const hasInFlightJobs = jobs.some((job) => ["queued", "running", "cancel_requested"].includes(job.status));
  useEffect(() => {
    if (!connected || view !== "jobs" || !jobAutoPoll || !hasInFlightJobs) return;
    const timer = window.setInterval(() => {
      api<AssessmentJob[]>("/api/v1/assessment-jobs?limit=100")
        .then((nextJobs) => setJobs(nextJobs))
        .catch(() => {});
    }, 5000);
    return () => window.clearInterval(timer);
  }, [connected, view, jobAutoPoll, hasInFlightJobs]);

  async function api<T>(path: string, init: RequestInit = {}): Promise<T> {
    const headers = new Headers(init.headers);
    headers.set("X-API-Key", apiKey.trim());
    if (init.body && !headers.has("Content-Type")) headers.set("Content-Type", "application/json");
    const response = await fetch(API_BASE + path, { ...init, headers });
    const payload = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(formatApiErrorDetail(payload.detail, response.status));
    return payload as T;
  }

  function notify(message: string, kind: "info" | "success" | "error" = "info") {
    setToast(message);
    setToastKind(kind);
  }

  async function loadCredentials() {
    setCredentials(await api<ApiCredential[]>("/api/v1/credentials"));
  }

  async function loadJobs() {
    setJobs(await api<AssessmentJob[]>("/api/v1/assessment-jobs?limit=100"));
  }

  async function loadSecurityEvents(severity = securitySeverityFilter) {
    const query = severity === "all" ? "?limit=100" : "?limit=100&severity=" + encodeURIComponent(severity);
    const [events, summary] = await Promise.all([
      api<SecurityEvent[]>("/api/v1/security/events" + query),
      api<SecuritySummary>("/api/v1/security/summary"),
    ]);
    setSecurityEvents(events);
    setSecuritySummary(summary);
  }

  async function loadAuditEvents(typeFilter = auditTypeFilter, subjectFilter = search) {
    const params = new URLSearchParams({ limit: "100" });
    if (typeFilter.trim()) params.set("event_type", typeFilter.trim());
    if (subjectFilter.trim()) params.set("subject", subjectFilter.trim());
    setAuditEvents(await api<AuditEvent[]>("/api/v1/audit?" + params.toString()));
  }

  async function loadDiagnostics() {
    setDiagnostics(await api<SystemDiagnostics>("/api/v1/system/diagnostics"));
  }

  async function refreshData(identityOverride?: ApiIdentity) {
    const principal = identityOverride ?? identity;
    if (!principal) throw new Error("API identity was not loaded.");
    const results = await Promise.all([
      api<Overview>("/api/v1/overview"),
      api<Asset[]>("/api/v1/assets"),
      api<Assessment[]>("/api/v1/assessments?limit=100"),
      api<Remediation[]>("/api/v1/remediations"),
      api<{ controls: Control[] }>("/api/v1/controls"),
    ]);
    setOverview(results[0]); setAssets(results[1]); setAssessments(results[2]);
    setRemediations(results[3]); setControls(results[4].controls);
    if (results[2].length && (!selectedAssessmentId || !results[2].some((item) => item.id === selectedAssessmentId))) {
      setSelectedAssessmentId(results[2][0].id);
    }
    if (principal.role === "admin" || principal.permissions.includes("job.read")) {
      await loadJobs();
    } else {
      setJobs([]);
    }
    if (principal.role === "admin" || principal.permissions.includes("system.read")) {
      await loadDiagnostics();
    } else {
      setDiagnostics(null);
    }
    if (principal.role === "admin" || principal.permissions.includes("audit.read")) {
      const severityQuery = securitySeverityFilter === "all"
        ? "?limit=100"
        : "?limit=100&severity=" + encodeURIComponent(securitySeverityFilter);
      const [events, integrity, security, summary] = await Promise.all([
        api<AuditEvent[]>("/api/v1/audit?limit=100"),
        api<AuditIntegrity>("/api/v1/audit/integrity"),
        api<SecurityEvent[]>("/api/v1/security/events" + severityQuery),
        api<SecuritySummary>("/api/v1/security/summary"),
      ]);
      setAuditEvents(events); setAuditIntegrity(integrity);
      setSecurityEvents(security); setSecuritySummary(summary);
    } else {
      setAuditEvents([]); setAuditIntegrity(null);
      setSecurityEvents([]); setSecuritySummary(null);
    }
    if (principal.role === "admin" || principal.permissions.includes("credential.manage")) {
      await loadCredentials();
    } else {
      setCredentials([]);
      setCreatedCredential(null);
    }
    setLastRefreshedAt(new Date().toISOString());
  }

  async function triggerDownload(path: string, filename: string, label: string) {
    await runAction(async () => {
      const response = await fetch(API_BASE + path, {
        headers: { "X-API-Key": apiKey.trim() },
      });
      if (!response.ok) {
        const payload = await response.json().catch(() => ({}));
        throw new Error(formatApiErrorDetail(payload.detail, response.status));
      }
      const blob = await response.blob();
      const objectUrl = window.URL.createObjectURL(blob);
      const anchor = document.createElement("a");
      anchor.href = objectUrl;
      anchor.download = filename;
      document.body.appendChild(anchor);
      anchor.click();
      anchor.remove();
      window.setTimeout(() => window.URL.revokeObjectURL(objectUrl), 1000);
      notify(label + " export generated and recorded in the audit journal.", "success");
    });
  }

  async function downloadExport(dataset: string) {
    await triggerDownload("/api/v1/exports/" + dataset + ".csv", "sentinel-" + dataset + ".csv", dataset.toUpperCase() + " CSV");
  }

  async function downloadSarif(assessmentId?: string) {
    if (assessmentId) {
      await triggerDownload(
        "/api/v1/assessments/" + assessmentId + "/sarif",
        "sentinel-assessment-" + assessmentId.slice(0, 12) + ".sarif.json",
        "SARIF 2.1.0",
      );
      return;
    }
    await triggerDownload("/api/v1/exports/findings.sarif", "sentinel-findings.sarif.json", "SARIF 2.1.0");
  }

  async function connect() {
    if (apiKey.trim().length < 32) {
      notify("Enter a valid SENTINEL API key (minimum 32 characters).", "error");
      return;
    }
    setBusy(true);
    setCreatedCredential(null);
    try {
      const principal = await api<ApiIdentity>("/api/v1/me");
      setIdentity(principal);
      await refreshData(principal);
      setConnected(true);
      setView("overview");
      notify("Authenticated as " + principal.role.replace("_", " ") + ". Role-authorized live data loaded.", "success");
    } catch (error) {
      clearSessionState();
      notify(error instanceof Error ? error.message : "Could not connect to the API.", "error");
    } finally {
      setBusy(false);
    }
  }

  async function runAction(action: () => Promise<void>) {
    setBusy(true);
    try { await action(); }
    catch (error) { notify(error instanceof Error ? error.message : "The operation failed.", "error"); }
    finally { setBusy(false); }
  }

  async function registerAsset(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    await runAction(async () => {
      await api<Asset>("/api/v1/assets", {
        method: "POST",
        body: JSON.stringify({
          ...assetDraft,
          criticality: Number(assetDraft.criticality),
          authorization_expires_at: toRequiredIsoDate(
            assetDraft.authorization_expires_at,
            "Authorization expiry",
          ),
          tags: assetDraft.tags.split(",").map((tag) => tag.trim()).filter(Boolean),
        }),
      });
      await refreshData();
      setShowAssetForm(false);
      setAssetDraft({
        hostname: "", name: "", owner: "", environment: "production",
        criticality: "1.0", authorization_expires_at: localDateTimeAfterDays(90),
        authorization_reference: "", tags: "internet-facing",
      });
      notify("Asset registered. Its authorization expiry is now enforced by the assessment API.", "success");
    });
  }

  async function assessAsset(asset: Asset) {
    await runAction(async () => {
      const result = await api<Assessment>("/api/v1/assets/" + asset.id + "/assessments", { method: "POST" });
      await refreshData();
      setView("findings");
      notify("Assessment finished for " + result.target + ": " + result.risk_level.toUpperCase() + " risk.", "success");
    });
  }

  async function assessDomain(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!assessmentTarget.trim()) return;
    await runAction(async () => {
      const result = await api<Assessment>("/api/v1/assessments", {
        method: "POST", body: JSON.stringify({ domain: assessmentTarget.trim() }),
      });
      await refreshData();
      setAssessmentTarget("");
      setView("findings");
      notify("Assessment finished for " + result.target + ".", "success");
    });
  }

  async function createRemediation(assessmentId: string, findingCode: string) {
    await runAction(async () => {
      await api<Remediation>("/api/v1/remediations", {
        method: "POST", body: JSON.stringify({ assessment_id: assessmentId, finding_code: findingCode }),
      });
      await refreshData();
      setView("remediations");
      notify("Remediation task created from the recorded finding.", "success");
    });
  }

  async function downloadAssessmentReport(assessmentId: string, format: "md" | "json") {
    const ext = format === "md" ? "md" : "json";
    await triggerDownload(
      "/api/v1/assessments/" + assessmentId + "/report." + ext,
      "sentinel-report-" + assessmentId.slice(0, 12) + "." + ext,
      format === "md" ? "Markdown Briefing" : "JSON Report",
    );
  }

  function startEditingAsset(asset: Asset) {
    setEditingAssetId(asset.id);
    setShowAssetForm(false);
    setAssetEditDraft({
      name: asset.name,
      owner: asset.owner,
      environment: asset.environment,
      criticality: String(asset.criticality),
      authorization_expires_at: toLocalDateTimeInput(asset.authorization_expires_at),
      authorization_reference: asset.authorization_reference,
      status: asset.status,
      tags: (asset.tags || []).join(", "),
    });
    setView("assets");
  }

  async function saveAssetEdit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!editingAssetId) return;
    await runAction(async () => {
      const target = assets.find((item) => item.id === editingAssetId);
      const payload: Record<string, unknown> = {
        name: assetEditDraft.name.trim(),
        owner: assetEditDraft.owner.trim(),
        environment: assetEditDraft.environment,
        criticality: Number(assetEditDraft.criticality),
        authorization_reference: assetEditDraft.authorization_reference.trim(),
        status: assetEditDraft.status,
        tags: assetEditDraft.tags.split(",").map((tag) => tag.trim()).filter(Boolean),
      };
      const originalLocal = target ? toLocalDateTimeInput(target.authorization_expires_at) : "";
      if (assetEditDraft.authorization_expires_at && assetEditDraft.authorization_expires_at !== originalLocal) {
        payload.authorization_expires_at = toRequiredIsoDate(
          assetEditDraft.authorization_expires_at,
          "Authorization expiry",
        );
      }
      const updated = await api<Asset>("/api/v1/assets/" + editingAssetId, {
        method: "PATCH",
        body: JSON.stringify(payload),
      });
      setEditingAssetId(null);
      await refreshData();
      notify("Updated asset authorization record for " + updated.hostname + ".", "success");
    });
  }

  async function deleteAsset(asset: Asset) {
    if (!window.confirm("Remove " + asset.hostname + " from the inventory? Historical assessments and audit records are preserved.")) return;
    await runAction(async () => {
      await api("/api/v1/assets/" + asset.id, { method: "DELETE" });
      if (editingAssetId === asset.id) setEditingAssetId(null);
      if (activeDrift?.asset_id === asset.id) setActiveDrift(null);
      await refreshData();
      notify("Removed " + asset.hostname + " while preserving historical evidence.", "success");
    });
  }

  async function deleteRemediation(task: Remediation) {
    if (!window.confirm("Delete remediation task for " + task.finding_code + "? This action is logged in the audit journal.")) return;
    await runAction(async () => {
      await api("/api/v1/remediations/" + task.id, { method: "DELETE" });
      if (editingTaskId === task.id) setEditingTaskId(null);
      await refreshData();
      notify("Deleted remediation task " + task.finding_code + ".", "success");
    });
  }

  async function runNextQueuedJob() {
    await runAction(async () => {
      const outcome = await api<{ processed: boolean; job: AssessmentJob | null }>(
        "/api/v1/assessment-jobs/run-next",
        { method: "POST" },
      );
      await refreshData();
      if (outcome.processed && outcome.job) {
        notify("Processed job " + outcome.job.id.slice(0, 8) + " for " + outcome.job.target + " (" + outcome.job.status + ").", "success");
      } else {
        notify("No due queued jobs are ready to execute right now.", "info");
      }
    });
  }

  async function sendTestWebhook() {
    await runAction(async () => {
      const res = await api<{ delivered: boolean; detail: string }>("/api/v1/security/webhook/test", { method: "POST" });
      await refreshData();
      notify(res.detail, res.delivered ? "success" : "error");
    });
  }

  async function handleSecretFile(file: File | null | undefined) {
    if (!file) return;
    if (file.size > 262_144) {
      notify("Selected file exceeds the 256 KB secret hygiene scan limit.", "error");
      return;
    }
    try {
      const text = await file.text();
      setSecretText(text);
      notify("Loaded " + file.name + " (" + file.size.toLocaleString() + " bytes) locally. Click SCAN AND REDACT to inspect.", "info");
    } catch {
      notify("Unable to read the selected file as UTF-8 text.", "error");
    }
  }

  function openAssessmentInspector(assessmentId: string) {
    setSelectedAssessmentId(assessmentId);
    setView("assessments");
  }

  async function downloadPortfolioReport() {
    await triggerDownload(
      "/api/v1/exports/portfolio.md",
      "sentinel-portfolio-briefing.md",
      "Executive Portfolio Briefing",
    );
  }

  function downloadCsvTemplate() {
    const exp = new Date(Date.now() + 90 * 86400000).toISOString();
    const csv = [
      "hostname,name,owner,environment,criticality,authorization_expires_at,authorization_reference,tags",
      `portal.example.com,Customer Portal,Platform Security,production,1.5,${exp},CHANGE-SEC-1001,internet-facing;tier-1`,
      `api.example.com,Public API Gateway,Core SRE,staging,1.0,${exp},CHANGE-SEC-1002,api;gateway`,
    ].join("\n") + "\n";
    const blob = new Blob([csv], { type: "text/csv;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = "sentinel-assets-template.csv";
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  }

  async function handleImportFile(file: File | null | undefined) {
    if (!file) return;
    if (file.size > 512_000) {
      notify("Import file exceeds 500 KB.", "error");
      return;
    }
    try {
      setImportText(await file.text());
      setImportResult(null);
      notify("Loaded " + file.name + ". Review and click IMPORT ASSETS.", "info");
    } catch {
      notify("Unable to read the selected import file.", "error");
    }
  }

  async function submitBulkImport(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    await runAction(async () => {
      const parsedRows = parseBulkAssetInput(importText);
      if (!parsedRows.length) throw new Error("Paste or load at least one asset row before importing.");
      if (parsedRows.length > 100) throw new Error("Bulk import supports up to 100 rows per batch.");
      const outcome = await api<BulkImportOutcome>("/api/v1/assets/bulk-import", {
        method: "POST",
        body: JSON.stringify({ assets: parsedRows }),
      });
      setImportResult(outcome);
      await refreshData();
      notify(
        `Bulk import finished: ${outcome.created_count} created, ${outcome.skipped_count} skipped, ${outcome.rejected_count} rejected.`,
        outcome.created_count > 0 ? "success" : "info",
      );
    });
  }

  async function enqueueAllActiveJobs() {
    await runAction(async () => {
      const outcome = await api<{
        queued_count: number;
        skipped_in_flight_count: number;
        skipped_unauthorized_count: number;
        skipped_capacity_count: number;
      }>("/api/v1/assessment-jobs/enqueue-all", {
        method: "POST",
        body: JSON.stringify(bulkJobEnv ? { environment: bulkJobEnv } : {}),
      });
      await refreshData();
      notify(
        `Fleet queue complete: ${outcome.queued_count} queued (${outcome.skipped_in_flight_count} already in flight, ${outcome.skipped_unauthorized_count} expired/out-of-scope).`,
        outcome.queued_count > 0 ? "success" : "info",
      );
    });
  }

  async function bulkCreateRemediations(assessmentId: string, minSeverity = "info") {
    await runAction(async () => {
      const outcome = await api<{ created_count: number; skipped_existing_count: number }>(
        "/api/v1/remediations/bulk",
        {
          method: "POST",
          body: JSON.stringify({ assessment_id: assessmentId, min_severity: minSeverity }),
        },
      );
      await refreshData();
      notify(
        `Created ${outcome.created_count} remediation task(s) (${outcome.skipped_existing_count} already tracked).`,
        outcome.created_count > 0 ? "success" : "info",
      );
    });
  }

  function toggleTaskSelection(taskId: string) {
    setSelectedTaskIds((prev) => (prev.includes(taskId) ? prev.filter((id) => id !== taskId) : [...prev, taskId]));
  }

  async function bulkUpdateRemediationStatus(nextStatus: string) {
    if (!selectedTaskIds.length) return;
    await runAction(async () => {
      const outcome = await api<{ updated_count: number; status: string }>("/api/v1/remediations/bulk", {
        method: "PATCH",
        body: JSON.stringify({ task_ids: selectedTaskIds, status: nextStatus }),
      });
      setSelectedTaskIds([]);
      await refreshData();
      notify(`Updated ${outcome.updated_count} task(s) to ${nextStatus.replace("_", " ")}.`, "success");
    });
  }

  async function rotateCredential(credential: ApiCredential) {
    const isSelf = identity?.credential_source === "database" && credential.id === identity.credential_id;
    const promptMsg = isSelf
      ? `Rotate your active session key "${credential.label}" with zero-downtime overlap? A fresh replacement key will be issued while your current key stays active until you revoke it.`
      : `Rotate "${credential.label}"? A new secret will be issued immediately and the previous secret will be revoked.`;
    if (!window.confirm(promptMsg)) return;
    await runAction(async () => {
      const rotated = await api<{
        credential: ApiCredential;
        secret: string;
        previous_revoked: boolean;
      }>("/api/v1/credentials/" + credential.id + "/rotate", {
        method: "POST",
        body: JSON.stringify({ revoke_previous: !isSelf }),
      });
      setCreatedCredential({ credential: rotated.credential, secret: rotated.secret });
      await loadCredentials();
      notify(
        rotated.previous_revoked
          ? `Rotated ${credential.label} and revoked the prior key. Copy the new secret now.`
          : `Issued overlapping replacement key for ${credential.label}. Switch callers and revoke the old key when ready.`,
        "success",
      );
    });
  }

  async function loadPrometheusMetrics() {
    await runAction(async () => {
      const response = await fetch(API_BASE + "/api/v1/metrics", {
        headers: { "X-API-Key": apiKey.trim(), Accept: "text/plain" },
      });
      if (!response.ok) throw new Error("Failed to load Prometheus metrics (" + response.status + ").");
      setMetricsText(await response.text());
      setShowMetrics(true);
    });
  }

  async function downloadPrometheusMetrics() {
    await triggerDownload("/api/v1/metrics", "sentinel-metrics.prom", "Prometheus Metrics");
  }

  async function updateAssetStatus(asset: Asset, nextStatus: string) {
    await runAction(async () => {
      await api<Asset>("/api/v1/assets/" + asset.id, {
        method: "PATCH",
        body: JSON.stringify({ status: nextStatus }),
      });
      await refreshData();
      notify(asset.hostname + " status updated to " + nextStatus + ".", "success");
    });
  }

  async function inspectAssetDrift(asset: Asset) {
    await runAction(async () => {
      const drift = await api<AssetDrift>("/api/v1/assets/" + asset.id + "/drift");
      setActiveDrift(drift);
      setView("assets");
    });
  }

  async function enqueueAssessmentJobForAsset(assetId: string, scheduledFor?: string) {
    await runAction(async () => {
      const body: Record<string, string> = { asset_id: assetId };
      if (scheduledFor) {
        body.scheduled_for = toRequiredIsoDate(scheduledFor, "Scheduled run time");
      }
      const queued = await api<AssessmentJob>("/api/v1/assessment-jobs", {
        method: "POST",
        headers: { "Idempotency-Key": createIdempotencyKey() },
        body: JSON.stringify(body),
      });
      await refreshData();
      setJobScheduledFor("");
      setView("jobs");
      notify("Background assessment queued for " + queued.target + " (Job " + queued.id.slice(0, 8) + ").", "success");
    });
  }

  async function submitJobForm(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!jobAssetId) return;
    await enqueueAssessmentJobForAsset(jobAssetId, jobScheduledFor || undefined);
  }

  async function cancelJob(job: AssessmentJob) {
    await runAction(async () => {
      const updated = await api<AssessmentJob>("/api/v1/assessment-jobs/" + job.id + "/cancel", { method: "POST" });
      await refreshData();
      notify("Job " + job.id.slice(0, 8) + " moved to " + updated.status.replace("_", " ") + ".", "success");
    });
  }

  async function retryJob(job: AssessmentJob) {
    await runAction(async () => {
      await api<AssessmentJob>("/api/v1/assessment-jobs/" + job.id + "/retry", { method: "POST" });
      await refreshData();
      notify("Job " + job.id.slice(0, 8) + " re-queued for execution.", "success");
    });
  }

  function startEditingTask(task: Remediation) {
    setEditingTaskId(task.id);
    setTaskDraft({
      assignee: task.assignee || "",
      due_at: toLocalDateTimeInput(task.due_at),
      notes: task.notes || "",
    });
  }

  async function saveRemediationDetails(task: Remediation) {
    await runAction(async () => {
      await api<Remediation>("/api/v1/remediations/" + task.id, {
        method: "PATCH",
        body: JSON.stringify({
          assignee: taskDraft.assignee.trim(),
          due_at: taskDraft.due_at ? toRequiredIsoDate(taskDraft.due_at, "Due date") : null,
          notes: taskDraft.notes,
        }),
      });
      setEditingTaskId(null);
      await refreshData();
      notify("Updated details for " + task.finding_code + ".", "success");
    });
  }

  async function updateRemediation(task: Remediation, nextStatus: string) {
    await runAction(async () => {
      await api<Remediation>("/api/v1/remediations/" + task.id, {
        method: "PATCH", body: JSON.stringify({ status: nextStatus }),
      });
      await refreshData();
      notify("Task " + task.finding_code + " moved to " + nextStatus.replace("_", " ") + ".", "success");
    });
  }

  async function scanSecrets(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!secretText.trim()) return;
    await runAction(async () => {
      const result = await api<SecretScan>("/api/v1/secrets/scan", {
        method: "POST", body: JSON.stringify({ content: secretText }),
      });
      setSecretResult(result); await refreshData();
      notify("Secret hygiene review complete. Submitted source text was not persisted.", "success");
    });
  }

  async function createCredential(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    await runAction(async () => {
      const created = await api<CreatedCredential>("/api/v1/credentials", {
        method: "POST", body: JSON.stringify({
          label: credentialDraft.label, role: credentialDraft.role,
          expires_at: toRequiredIsoDate(credentialDraft.expires_at, "Credential expiry"),
        }),
      });
      setCreatedCredential(created); setCredentialDraft({ label: "Service integration", role: "analyst", expires_at: localDateTimeAfterDays(90) });
      await loadCredentials();
      notify("API credential created. Copy the secret now; it will not be shown again.", "success");
    });
  }

  async function revokeCredential(credential: ApiCredential) {
    if (!window.confirm("Revoke " + credential.label + "? New requests using this credential will be rejected.")) return;
    await runAction(async () => {
      await api("/api/v1/credentials/" + credential.id + "/revoke", { method: "POST" });
      await loadCredentials(); notify("Credential revoked. Subsequent requests will be denied.", "success");
    });
  }

  async function copyCreatedSecret() {
    if (!createdCredential) return;
    try {
      await navigator.clipboard.writeText(createdCredential.secret);
      notify("New API secret copied to clipboard. Store it in your secret manager.", "success");
    } catch {
      notify("Clipboard copy was blocked by the browser. Copy the secret manually.", "error");
    }
  }

  const allFindings = useMemo(() => assessments.flatMap((assessment) =>
    (assessment.findings || []).map((finding) => ({
      ...finding,
      assessmentId: assessment.id,
      target: assessment.target,
      createdAt: assessment.created_at,
      assetId: assessment.asset_id,
    })),
  ), [assessments]);

  const visibleFindings = allFindings.filter((finding) =>
    (severityFilter === "all" || severityClass(finding.severity) === severityFilter) &&
    (finding.title + " " + finding.code + " " + finding.target).toLowerCase().includes(search.toLowerCase()),
  );
  const visibleAssets = assets.filter((asset) =>
    (asset.hostname + " " + asset.name + " " + asset.owner + " " + asset.environment + " " + (asset.tags || []).join(" "))
      .toLowerCase().includes(search.toLowerCase()),
  );
  const visibleRemediations = remediations.filter((task) =>
    (remediationStatusFilter === "all" || task.status === remediationStatusFilter) &&
    (severityFilter === "all" || severityClass(task.severity) === severityFilter) &&
    (task.finding_code + " " + task.title + " " + (task.assignee || "") + " " + (task.notes || ""))
      .toLowerCase().includes(search.toLowerCase()),
  );
  const selectedAssessment = assessments.find((item) => item.id === selectedAssessmentId) ?? assessments[0] ?? null;
  const resolvedCount = remediations.filter((task) => task.status === "resolved").length;
  const activeCount = overview?.active_asset_count ?? assets.filter((asset) => asset.status === "active").length;
  const roleInitials = (identity?.role ?? "SA").slice(0, 2).toUpperCase();
  const latest = assessments[0];
  const environmentLabel = assets.some((asset) => asset.environment === "production") ? "PRODUCTION SCOPE" : "LOCAL WORKSPACE";
  const can = (permission: string) => identity?.role === "admin" || Boolean(identity?.permissions.includes(permission));
  const visibleNavGroups = navGroups.map((group) => ({ ...group, items: group.items.filter((item) => item.id === "plans" || can(viewPermissions[item.id])) })).filter((group) => group.items.length > 0);

  const liveAlerts = useMemo<LiveAlert[]>(() => {
    if (!connected) return [];
    const items: LiveAlert[] = [];
    if (auditIntegrity && !auditIntegrity.integrity_valid && auditIntegrity.verification_status !== "empty") {
      items.push({
        id: "audit-" + auditIntegrity.verification_status,
        severity: "critical",
        title: "Audit hash-chain needs review",
        detail: auditIntegrity.errors.length + " integrity error(s) detected in the journal.",
        targetView: "audit",
      });
    }
    const expiredAssets = assets.filter((asset) => asset.status === "active" && isAuthorizationExpired(asset.authorization_expires_at));
    if (expiredAssets.length) {
      items.push({
        id: "expired-assets-" + expiredAssets.length,
        severity: "high",
        title: expiredAssets.length + " active asset authorization(s) expired",
        detail: expiredAssets.slice(0, 2).map((a) => a.hostname).join(", ") + " cannot be assessed until renewed.",
        targetView: "assets",
      });
    }
    const expiringAssets = assets.filter((asset) => asset.status === "active" && isAuthorizationExpiringSoon(asset.authorization_expires_at));
    if (expiringAssets.length) {
      items.push({
        id: "expiring-assets-" + expiringAssets.length,
        severity: "medium",
        title: expiringAssets.length + " authorization(s) expiring within 14 days",
        detail: expiringAssets.slice(0, 2).map((a) => a.hostname).join(", "),
        targetView: "assets",
      });
    }
    const nowMs = Date.now();
    const overdueTasks = remediations.filter((task) => ["open", "in_progress"].includes(task.status) && task.due_at && new Date(task.due_at).getTime() < nowMs);
    if (overdueTasks.length) {
      items.push({
        id: "overdue-tasks-" + overdueTasks.length,
        severity: "high",
        title: overdueTasks.length + " overdue remediation task(s)",
        detail: overdueTasks.slice(0, 2).map((t) => t.finding_code).join(", "),
        targetView: "remediations",
      });
    }
    const dlqJobs = jobs.filter((job) => job.status === "dead_letter" || job.status === "failed");
    if (dlqJobs.length) {
      items.push({
        id: "failed-jobs-" + dlqJobs.length,
        severity: "medium",
        title: dlqJobs.length + " failed or dead-letter job(s)",
        detail: "Review job errors and retry eligible targets in the queue.",
        targetView: "jobs",
      });
    }
    const severeSignals = securityEvents.filter((ev) => ev.severity === "critical" || ev.severity === "high");
    if (severeSignals.length) {
      items.push({
        id: "sec-signals-" + severeSignals[0].id,
        severity: severeSignals.some((ev) => ev.severity === "critical") ? "critical" : "high",
        title: severeSignals.length + " high/critical intrusion signal(s)",
        detail: "Latest from " + severeSignals[0].source_ip + " (" + (severeSignals[0].details.rule_id ?? severeSignals[0].event_type) + ").",
        targetView: "security",
      });
    }
    return items.filter((item) => !dismissedAlertIds.includes(item.id));
  }, [connected, auditIntegrity, assets, remediations, jobs, securityEvents, dismissedAlertIds]);

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand-lockup">
          <div className="brand-emblem"><ShieldCheck size={22} strokeWidth={1.8} /></div>
          <div className="brand-copy"><strong>SENTINEL<span> / </span>0.7.0</strong><small>SECURITY OPERATIONS PLATFORM</small></div>
        </div>
        <div className="workspace-chip"><span className="live-dot" /> PRIVATE SECURITY WORKSPACE <ChevronDown size={13} /></div>
        <div className="sidebar-scroll">
          {visibleNavGroups.map((group) => (
            <div className="nav-group" key={group.label}>
              <div className="nav-group-label">{group.label}</div>
              {group.items.map((item) => {
                const Icon = item.icon;
                return (
                  <button key={item.id} className={"nav-item " + (view === item.id ? "active" : "")} onClick={() => { setView(item.id); setSearch(""); setShowAlertsMenu(false); if (item.id === "credentials") runAction(loadCredentials); if (item.id === "jobs") runAction(loadJobs); if (item.id === "diagnostics") runAction(loadDiagnostics); }}>
                    <Icon size={16} strokeWidth={1.8} /><span>{item.label}</span>
                    {item.id === "remediations" && remediations.some((task) => ["open", "in_progress"].includes(task.status)) && <i className="nav-indicator" />}
                    {item.id === "jobs" && hasInFlightJobs && <i className="nav-indicator" />}
                  </button>
                );
              })}
            </div>
          ))}
        </div>
        <div className="sidebar-bottom">
          <div className="sidebar-security-card">
            <div className="security-card-top"><LockKeyhole size={14} /><span>AUTHORIZATION GATE</span><i /></div>
            <p>Assessments are restricted to explicitly allowlisted hostnames with active asset authorization.</p>
            <div className="security-card-state"><CheckCircle2 size={12} /> ENFORCED BY API</div>
          </div>
          <div className="profile-row"><div className="profile-avatar">{roleInitials}</div><div className="profile-copy"><b>{identity ? identity.role.replace("_", " ").replace(/\b\w/g, (letter) => letter.toUpperCase()) : "Security Operator"}</b><span>{identity ? identity.credential_source + " credential · " + identity.credential_id.slice(0, 12) : "API identity not connected"}</span></div><Settings2 size={15} /></div>
        </div>
      </aside>

      <main className="main-area">
        <header className="topbar">
          <div className="breadcrumb"><span>Workspace</span><ChevronRight size={13} /><b>{viewLabels[view]}</b></div>
          <div className="topbar-actions">
            <div className={"connection-pill " + (connected ? "online" : "offline")}><span />{connected ? "API CONNECTED" : "API DISCONNECTED"}</div>
            <div className="topbar-divider" />
            <button className="top-icon-button" aria-label="Refresh" onClick={() => connected && runAction(refreshData)} disabled={!connected || busy}><RefreshCw size={15} className={busy ? "spin" : ""} /></button>
            <div className="alerts-menu-anchor">
              <button className="top-icon-button" aria-label="Operational alerts" onClick={() => setShowAlertsMenu(!showAlertsMenu)}>
                <Bell size={15} />
                {liveAlerts.length > 0 && <span className="alert-count-badge">{liveAlerts.length}</span>}
              </button>
              {showAlertsMenu && (
                <div className="alerts-popover" role="dialog" aria-label="Live operational alerts">
                  <div className="alerts-popover-head">
                    <b>OPERATIONAL ALERTS ({liveAlerts.length})</b>
                    {liveAlerts.length > 0 && <button className="link-button" onClick={() => setDismissedAlertIds((prev) => [...prev, ...liveAlerts.map((a) => a.id)])}>MARK READ</button>}
                  </div>
                  {!connected ? (
                    <p className="alerts-empty">Connect an API credential to monitor live security, authorization and queue alerts.</p>
                  ) : liveAlerts.length ? (
                    <div className="alerts-list">
                      {liveAlerts.map((alert) => (
                        <button key={alert.id} className="alert-item" onClick={() => { setView(alert.targetView); setShowAlertsMenu(false); }}>
                          <span className={"severity-chip " + alert.severity}>{alert.severity}</span>
                          <div><b>{alert.title}</b><small>{alert.detail}</small></div>
                          <ArrowUpRight size={13} />
                        </button>
                      ))}
                    </div>
                  ) : (
                    <p className="alerts-empty">All monitored operational signals look healthy.</p>
                  )}
                </div>
              )}
            </div>
            <div className="top-profile">{roleInitials}</div>
          </div>
        </header>

        <div className="page-content">
          <section className="page-hero command-hero">
            <div className="hero-copy">
              <div className="eyebrow"><span className="eyebrow-square" /> SENTINEL SECURITY OPERATIONS CENTER <span className="eyebrow-rule" /></div>
              <h1>{viewLabels[view]}<em>.</em></h1>
              <p>Authorized visibility. Evidence-driven risk. Accountable remediation.</p>
              <div className="hero-capabilities">
                <span><ShieldCheck size={12} /> AUTHORIZATION FIRST</span>
                <span><Activity size={12} /> EVIDENCE-LED OPERATIONS</span>
                <span><Fingerprint size={12} /> AUDITABLE ACTIONS</span>
              </div>
            </div>
            <div className="hero-scene-wrap">
              <Suspense fallback={<div className="three-cyber-scene scene-loading" aria-hidden="true"><div className="scene-loading-core" /></div>}>
                <CyberScene compact status={connected ? "API SESSION VERIFIED" : "AUTHENTICATION REQUIRED"} />
              </Suspense>
              <div className="hero-scene-corner hero-scene-corner-tl">CORE / 3D</div>
              <div className="hero-scene-corner hero-scene-corner-br">SECURE CONTROL PLANE</div>
            </div>
            <div className="hero-right">
              <div className="environment-tag"><CircleDot size={11} /> {environmentLabel}</div>
              <div className="hero-time"><span>LAST DATA REFRESH</span><b>{connected && lastRefreshedAt ? dateTimeLabel(lastRefreshedAt) : "AWAITING API CONNECTION"}</b></div>
              <div className="hero-health-list">
                <div><span>IDENTITY GATE</span><b className={connected ? "state-online" : "state-locked"}>{connected ? "VERIFIED" : "LOCKED"}</b></div>
                <div><span>SCOPE GATE</span><b className="state-online">ENFORCED</b></div>
                <div><span>DATA CHANNEL</span><b className={connected ? "state-online" : "state-locked"}>{connected ? "CONNECTED" : "WAITING"}</b></div>
              </div>
            </div>
          </section>

          <section className="connect-strip">
            <div className="connect-symbol"><KeyRound size={17} /></div>
            <div className="connect-text"><b>{connected ? "SENTINEL API session active" : "Connect the SENTINEL control plane"}</b><span>{connected ? "The API key remains in component memory and is never saved to browser storage." : "Authenticate with your local API key to load live inventory, assessments and governance data."}</span></div>
            <input aria-label="API key" type="password" autoComplete="off" value={apiKey} onChange={(event) => setApiKey(event.target.value)} onKeyDown={(event) => event.key === "Enter" && connect()} placeholder="SENTINEL_API_KEY" />
            <button className="button-connect" onClick={connect} disabled={busy}>{busy ? <RefreshCw className="spin" size={14} /> : <ArrowUpRight size={14} />}{connected ? "RECONNECT" : "CONNECT API"}</button>
            {connected && <button className="button-disconnect" type="button" onClick={disconnect} disabled={busy}><LogOut size={13} /> DISCONNECT</button>}
          </section>

          {toast && <div className={"toast-line " + toastKind}><span className="toast-icon">{toastKind === "error" ? <AlertTriangle size={14} /> : toastKind === "success" ? <CheckCircle2 size={14} /> : <Activity size={14} />}</span>{toast}<button onClick={() => setToast("")}>×</button></div>}

          {!connected ? (
            <>
              <section className="disconnected-panel auth-state-panel">
                <div className="auth-state-icon"><LockKeyhole size={28} /></div>
                <div className="auth-state-copy">
                  <div className="eyebrow"><span className="eyebrow-square" /> CONTROL PLANE · AUTHENTICATION REQUIRED</div>
                  <h2>Live security telemetry is protected.</h2>
                  <p>Connect your SENTINEL API credential to reveal real assets, assessments, findings, remediation activity and audit evidence. Until then, protected data remains hidden—no demo numbers, synthetic events or fabricated scan results.</p>
                  <div className="disconnected-actions"><span><LockKeyhole size={13} /> API KEY REQUIRED</span><span><Database size={13} /> DATABASE-BACKED DATA</span><span><ShieldCheck size={13} /> SCOPE ENFORCED</span></div>
                </div>
                <div className="auth-state-rail">
                  <div><span>AUTHENTICATION</span><b>NOT CONNECTED</b></div>
                  <div><span>AUTHORIZED SCOPE</span><b>SERVER ENFORCED</b></div>
                  <div><span>TELEMETRY SOURCE</span><b>LIVE API ONLY</b></div>
                </div>
              </section>
              <PublicPlans catalog={planCatalog} loading={plansLoading} error={plansError} />
            </>
          ) : (
            <>
              {view === "plans" && <PublicPlans catalog={planCatalog} loading={plansLoading} error={plansError} />}
              {view === "overview" && (
                <>
                  <section className="metric-grid">
                    <Metric icon={<Server size={17} />} label="REGISTERED ASSETS" value={overview?.asset_count ?? 0} foot={String(activeCount) + " active" + ((overview?.expiring_authorization_count ?? 0) > 0 ? " · " + overview?.expiring_authorization_count + " expiring soon" : " in inventory")} tone="cyan" />
                    <Metric icon={<Radar size={17} />} label="ASSESSMENTS" value={overview?.assessment_count ?? 0} foot={String(overview?.pending_job_count ?? 0) + " queued · " + String(overview?.dead_letter_job_count ?? 0) + " DLQ"} tone="blue" />
                    <Metric icon={<ShieldAlert size={17} />} label="HIGH-RISK REVIEWS" value={overview?.high_risk_count ?? 0} foot={String(overview?.findings_count ?? allFindings.length) + " total findings recorded"} tone="amber" />
                    <Metric icon={<ListChecks size={17} />} label="OPEN REMEDIATIONS" value={overview?.open_remediation_count ?? 0} foot={String(resolvedCount) + " tasks resolved"} tone="green" />
                  </section>
                  {overview?.severity_counts && (overview.findings_count > 0) && (
                    <section className="panel severity-strip-panel">
                      <div className="severity-strip-head">
                        <span>FINDING SEVERITY DISTRIBUTION</span>
                        <div className="severity-strip-legend">
                          {(["critical", "high", "medium", "low", "info"] as const).map((lvl) => (
                            <span key={lvl} className={"sev-legend-item " + lvl}>
                              <i /> {lvl.toUpperCase()} <b>{overview.severity_counts?.[lvl] ?? 0}</b>
                            </span>
                          ))}
                        </div>
                      </div>
                      <div className="severity-bar" role="img" aria-label="Findings severity distribution">
                        {(["critical", "high", "medium", "low", "info"] as const).map((lvl) => {
                          const count = overview.severity_counts?.[lvl] ?? 0;
                          if (!count) return null;
                          const pct = (count / Math.max(1, overview.findings_count)) * 100;
                          return <div key={lvl} className={"severity-bar-seg " + lvl} style={{ width: pct.toFixed(2) + "%" }} title={lvl.toUpperCase() + ": " + count} />;
                        })}
                      </div>
                    </section>
                  )}
                  <section className="overview-grid">
                    <div className="panel scan-panel">
                      <PanelHeading eyebrow="SAFE ASSESSMENT ENGINE" title="Run a domain review" icon={<ScanLine size={15} />} />
                      <p className="panel-intro">For ad-hoc checks, the target must belong to the configured authorized DNS scope. Managed assets should be assessed from the Asset Inventory to apply their authorization expiry and criticality profile.</p>
                      {can("assessment.run") && <form className="quick-scan-form" onSubmit={assessDomain}>
                        <label htmlFor="quick-target">AUTHORIZED HOSTNAME</label>
                        <div className="inline-input"><Globe2 size={15} /><input id="quick-target" value={assessmentTarget} onChange={(event) => setAssessmentTarget(event.target.value)} placeholder="app.example.com" /><button disabled={busy || !assessmentTarget.trim()}><ScanLine size={14} /> ASSESS</button></div>
                      </form>}
                      <div className="scope-list"><LockKeyhole size={13} /><span>CONFIGURED SCOPE</span><b>{overview?.authorized_domains.join(" · ") || "No domains configured"}</b></div>
                      <div className="scan-guards"><span><CheckCircle2 size={12} /> DNS PINNING</span><span><CheckCircle2 size={12} /> TLS VERIFY</span><span><CheckCircle2 size={12} /> NO REDIRECTS</span><span><CheckCircle2 size={12} /> HEADER-ONLY</span></div>
                    </div>
                    <div className="panel exposure-panel">
                      <PanelHeading eyebrow="LATEST RISK SNAPSHOT" title="Exposure posture" icon={<Activity size={15} />} />
                      {latest ? (
                        <>
                          <div className="risk-main"><div className={"risk-gauge " + severityClass(latest.risk_level)} style={{ "--risk": String(latest.score) + "%" } as CSSProperties}><div><b>{latest.score}</b><small>/100</small></div></div><div className="risk-summary"><span>OVERALL ASSESSMENT</span><strong className={severityClass(latest.risk_level)}>{latest.risk_level.toUpperCase()}</strong><b>{latest.target}</b><small>{dateTimeLabel(latest.created_at)}</small></div></div>
                          <div className="risk-explanation"><span>SCORING MODEL</span><b>{latest.evidence?.risk_explanation?.model ?? "Explainable risk v2"}</b><span>UNIQUE FINDINGS</span><b>{latest.evidence?.risk_explanation?.unique_findings ?? latest.findings.length}</b></div>
                          {(latest.evidence?.risk_explanation?.drivers?.length ?? 0) > 0 && (
                            <div className="risk-drivers">
                              <span className="risk-drivers-title">TOP RISK DRIVERS</span>
                              {latest.evidence.risk_explanation?.drivers?.slice(0, 3).map((driver) => (
                                <div className="risk-driver-row" key={driver.code}>
                                  <code>{driver.code}</code>
                                  <span className={"severity-chip " + severityClass(driver.severity)}>{driver.severity}</span>
                                  <b>+{driver.weighted_points}</b>
                                </div>
                              ))}
                            </div>
                          )}
                          <button className="link-button inspect-latest-btn" onClick={() => openAssessmentInspector(latest.id)}>INSPECT FULL EVIDENCE <ArrowUpRight size={13} /></button>
                        </>
                      ) : <EmptyState icon={<Radar size={23} />} title="No assessment history" text="Register an asset and run its first authorized posture review." />}
                    </div>
                  </section>
                  <section className="panel">
                    <div className="section-title-row"><PanelHeading eyebrow="ASSET GOVERNANCE" title="Recently registered assets" icon={<Server size={15} />} /><button className="link-button" onClick={() => setView("assets")}>VIEW INVENTORY <ArrowUpRight size={13} /></button></div>
                    {assets.length ? <AssetTable rows={assets.slice(0, 5)} onAssess={assessAsset} onQueue={can("job.enqueue") ? (asset) => enqueueAssessmentJobForAsset(asset.id) : undefined} onDrift={inspectAssetDrift} busy={busy || !can("assessment.run")} queueBusy={busy || !can("job.enqueue")} /> : <EmptyState icon={<Database size={22} />} title="Your inventory is empty" text="Add an authorized domain with an owner and an expiry-dated authorization record." action={can("asset.write") ? <button className="button-small" onClick={() => { setView("assets"); setShowAssetForm(true); }}><Plus size={13} /> REGISTER FIRST ASSET</button> : undefined} />}
                  </section>
                  <section className="bottom-grid">
                    <div className="panel"><PanelHeading eyebrow="PRIORITY QUEUE" title="Open remediation" icon={<ClipboardCheck size={15} />} />{remediations.filter((task) => ["open", "in_progress"].includes(task.status)).slice(0, 4).map((task) => <RemediationMini key={task.id} task={task} />)}{!remediations.some((task) => ["open", "in_progress"].includes(task.status)) && <EmptyState title="No open tasks" text="Create a task from a security finding to start tracking remediation." />}</div>
                    <div className="panel"><PanelHeading eyebrow="AUDIT ASSURANCE" title="Evidence integrity" icon={<Fingerprint size={15} />} />{can("audit.read") ? (<><div className={"integrity-summary " + (auditIntegrity?.integrity_valid ? "good" : "bad")}><div>{auditIntegrity?.integrity_valid ? <ShieldCheck size={23} /> : <AlertTriangle size={23} />}</div><strong>{auditIntegrity?.verification_status === "verified" ? "CHAIN VERIFIED" : auditIntegrity?.verification_status === "incomplete_legacy" ? "LEGACY EVENTS — INCOMPLETE" : auditIntegrity?.verification_status === "empty" ? "NO AUDIT EVENTS" : "CHAIN NEEDS REVIEW"}</strong><b>{auditIntegrity?.sealed_events ?? 0} sealed events</b></div><p className="integrity-copy">{auditIntegrity?.legacy_unsealed_events ?? 0} legacy events pre-date hash chaining. Hash chaining is tamper-evident, not immutable storage.</p><button className="link-button" onClick={() => setView("audit")}>INSPECT AUDIT <ArrowUpRight size={13} /></button></>) : (<EmptyState icon={<LockKeyhole size={22} />} title="Audit access restricted" text="Your current API credential does not include audit.read permission." />)}</div>
                  </section>
                </>
              )}

              {view === "assets" && (
                <section className="panel page-panel">
                  <div className="section-title-row"><PanelHeading eyebrow="AUTHORIZED ASSET REGISTER" title="Inventory and authorization" icon={<Server size={15} />} /><div className="header-actions">{can("export.read") && <button className="link-button" onClick={() => downloadExport("assets")} disabled={busy}><Download size={13} /> EXPORT CSV</button>}{can("asset.write") && <><button className="table-action" onClick={() => { setShowImportForm(!showImportForm); setShowAssetForm(false); setEditingAssetId(null); }}><Upload size={13} /> {showImportForm ? "CLOSE IMPORT" : "BULK IMPORT"}</button><button className="button-small" onClick={() => { setShowAssetForm(!showAssetForm); setShowImportForm(false); setEditingAssetId(null); }}><Plus size={14} /> {showAssetForm ? "CLOSE FORM" : "REGISTER ASSET"}</button></>}</div></div>
                  <div className="page-toolbar"><div className="search-box"><Search size={14} /><input ref={searchInputRef} value={search} onChange={(event) => setSearch(event.target.value)} placeholder="Search hostname, owner or environment (press /)" /></div><span className="data-count">{visibleAssets.length} ASSETS</span></div>
                  {can("asset.write") && showImportForm && (
                    <form className="asset-form" onSubmit={submitBulkImport}>
                      <div className="form-heading">
                        <div><span>BULK CSV / JSON IMPORTER</span><b>Register up to 100 authorized hostnames per batch</b></div>
                        <div className="header-actions">
                          <input ref={importFileInputRef} type="file" hidden accept=".csv,.json,.txt" onChange={(event) => { handleImportFile(event.target.files?.[0]); event.currentTarget.value = ""; }} />
                          <button type="button" className="table-action" onClick={() => importFileInputRef.current?.click()} disabled={busy}><Upload size={12} /> LOAD FILE</button>
                          <button type="button" className="link-button" onClick={downloadCsvTemplate}><Download size={12} /> CSV TEMPLATE</button>
                        </div>
                      </div>
                      <label className="field-label">CSV (HEADER ROW REQUIRED) OR JSON ARRAY · SEMICOLON-SEPARATED TAGS
                        <textarea className="secret-input" rows={5} value={importText} onChange={(event) => setImportText(event.target.value)} placeholder={"hostname,name,owner,environment,criticality,authorization_reference,tags\nportal.example.com,Customer Portal,Platform Security,production,1.5,CHG-1001,tier-1;public"} />
                      </label>
                      <div className="form-footer">
                        <p>Each hostname is validated individually against the server-side scope allowlist; existing hostnames are skipped without failing valid rows.</p>
                        <button className="button-connect" type="submit" disabled={busy || !importText.trim()}><Upload size={14} /> IMPORT ASSETS</button>
                      </div>
                      {importResult && (
                        <div className="import-result-box">
                          <div className="import-result-summary">
                            <span className="diag-pill ok">{importResult.created_count} CREATED</span>
                            <span className="diag-pill muted">{importResult.skipped_count} SKIPPED</span>
                            <span className={"diag-pill " + (importResult.rejected_count > 0 ? "warn" : "muted")}>{importResult.rejected_count} REJECTED</span>
                          </div>
                          {importResult.rejected.length > 0 && (
                            <div className="import-issues">
                              {importResult.rejected.map((item) => <small key={"rej-" + item.row}>Row {item.row} (<code>{item.hostname || "—"}</code>): {item.reason}</small>)}
                            </div>
                          )}
                          {importResult.skipped.length > 0 && (
                            <div className="import-issues muted">
                              {importResult.skipped.map((item) => <small key={"skip-" + item.row}>Row {item.row} (<code>{item.hostname}</code>): {item.reason}</small>)}
                            </div>
                          )}
                        </div>
                      )}
                    </form>
                  )}
                  {can("asset.write") && showAssetForm && <form className="asset-form" onSubmit={registerAsset}>
                    <div className="form-heading"><div><span>NEW AUTHORIZED ASSET</span><b>Register a managed hostname</b></div><span className="form-secure"><LockKeyhole size={12} /> SCOPE CHECKED</span></div>
                    <div className="form-grid">
                      <Field label="HOSTNAME" value={assetDraft.hostname} onChange={(v) => setAssetDraft({ ...assetDraft, hostname: v })} placeholder="portal.example.com" required />
                      <Field label="ASSET NAME" value={assetDraft.name} onChange={(v) => setAssetDraft({ ...assetDraft, name: v })} placeholder="Customer portal" required />
                      <Field label="RESPONSIBLE OWNER" value={assetDraft.owner} onChange={(v) => setAssetDraft({ ...assetDraft, owner: v })} placeholder="Platform Security" required />
                      <label className="field-label">ENVIRONMENT<select value={assetDraft.environment} onChange={(event) => setAssetDraft({ ...assetDraft, environment: event.target.value })}><option value="production">Production</option><option value="staging">Staging</option><option value="development">Development</option><option value="lab">Lab</option></select></label>
                      <label className="field-label">ASSET CRITICALITY<select value={assetDraft.criticality} onChange={(event) => setAssetDraft({ ...assetDraft, criticality: event.target.value })}><option value="0.5">0.5 · Low</option><option value="0.8">0.8 · Moderate</option><option value="1.0">1.0 · Standard</option><option value="1.2">1.2 · High</option><option value="1.5">1.5 · Critical</option></select></label>
                      <label className="field-label">AUTHORIZATION EXPIRES<input type="datetime-local" value={assetDraft.authorization_expires_at} onChange={(event) => setAssetDraft({ ...assetDraft, authorization_expires_at: event.target.value })} required /></label>
                      <Field label="APPROVAL / CHANGE REFERENCE" value={assetDraft.authorization_reference} onChange={(v) => setAssetDraft({ ...assetDraft, authorization_reference: v })} placeholder="CHANGE-SEC-2048" required />
                      <Field label="TAGS · COMMA SEPARATED" value={assetDraft.tags} onChange={(v) => setAssetDraft({ ...assetDraft, tags: v })} placeholder="internet-facing, tier-1" />
                    </div>
                    <div className="form-footer"><p>Only domains inside the server-side allowlist can be registered. Expired authorization blocks the asset assessment endpoint.</p><button className="button-connect" disabled={busy}><ShieldCheck size={14} /> SAVE AUTHORIZATION RECORD</button></div>
                  </form>}
                  {can("asset.write") && editingAssetId && (
                    <form className="asset-form" onSubmit={saveAssetEdit}>
                      <div className="form-heading">
                        <div><span>EDIT &amp; RENEW AUTHORIZATION</span><b>{assets.find((a) => a.id === editingAssetId)?.hostname ?? "Managed asset"}</b></div>
                        <button type="button" className="link-button" onClick={() => setEditingAssetId(null)}>CLOSE</button>
                      </div>
                      <div className="form-grid">
                        <Field label="ASSET NAME" value={assetEditDraft.name} onChange={(v) => setAssetEditDraft({ ...assetEditDraft, name: v })} required />
                        <Field label="RESPONSIBLE OWNER" value={assetEditDraft.owner} onChange={(v) => setAssetEditDraft({ ...assetEditDraft, owner: v })} required />
                        <label className="field-label">ENVIRONMENT<select value={assetEditDraft.environment} onChange={(event) => setAssetEditDraft({ ...assetEditDraft, environment: event.target.value })}><option value="production">Production</option><option value="staging">Staging</option><option value="development">Development</option><option value="lab">Lab</option></select></label>
                        <label className="field-label">ASSET CRITICALITY<select value={assetEditDraft.criticality} onChange={(event) => setAssetEditDraft({ ...assetEditDraft, criticality: event.target.value })}><option value="0.5">0.5 · Low</option><option value="0.8">0.8 · Moderate</option><option value="1.0">1.0 · Standard</option><option value="1.2">1.2 · High</option><option value="1.5">1.5 · Critical</option></select></label>
                        <label className="field-label">AUTHORIZATION EXPIRES<input type="datetime-local" value={assetEditDraft.authorization_expires_at} onChange={(event) => setAssetEditDraft({ ...assetEditDraft, authorization_expires_at: event.target.value })} required /></label>
                        <Field label="APPROVAL / CHANGE REFERENCE" value={assetEditDraft.authorization_reference} onChange={(v) => setAssetEditDraft({ ...assetEditDraft, authorization_reference: v })} required />
                        <label className="field-label">STATUS<select value={assetEditDraft.status} onChange={(event) => setAssetEditDraft({ ...assetEditDraft, status: event.target.value })}><option value="active">Active</option><option value="paused">Paused</option><option value="inactive">Inactive</option></select></label>
                        <Field label="TAGS · COMMA SEPARATED" value={assetEditDraft.tags} onChange={(v) => setAssetEditDraft({ ...assetEditDraft, tags: v })} placeholder="internet-facing, tier-1" />
                      </div>
                      <div className="form-footer">
                        <button type="button" className="link-button" onClick={() => setAssetEditDraft({ ...assetEditDraft, authorization_expires_at: localDateTimeAfterDays(90) })}>+90 DAYS QUICK RENEW</button>
                        <button className="button-connect" type="submit" disabled={busy}><CheckCircle2 size={14} /> UPDATE ASSET RECORD</button>
                      </div>
                    </form>
                  )}
                  {activeDrift && (
                    <div className="drift-panel">
                      <div className="section-title-row">
                        <div className="drift-title"><GitCompareArrows size={15} /><div><span>POSTURE DRIFT ANALYSIS</span><b>{activeDrift.hostname}</b></div></div>
                        <button className="link-button" onClick={() => setActiveDrift(null)}>CLOSE</button>
                      </div>
                      {activeDrift.has_baseline ? (
                        <>
                          <div className="audit-metrics">
                            <SummaryTile label="PREVIOUS SCORE" value={activeDrift.previous_score ?? 0} />
                            <SummaryTile label="LATEST SCORE" value={activeDrift.latest_score ?? 0} />
                            <SummaryTile label="NEW FINDINGS" value={activeDrift.new_findings.length} />
                            <SummaryTile label="RESOLVED" value={activeDrift.resolved_findings.length} />
                          </div>
                          <div className="drift-delta-line">
                            <span className={"drift-delta-chip " + (activeDrift.score_delta > 0 ? "worse" : activeDrift.score_delta < 0 ? "better" : "flat")}>
                              Score delta: {activeDrift.score_delta > 0 ? "+" : ""}{activeDrift.score_delta}
                            </span>
                            <small>{activeDrift.persisting_count} persisting · {dateTimeLabel(activeDrift.previous_created_at)} → {dateTimeLabel(activeDrift.latest_created_at)}</small>
                          </div>
                          <div className="drift-columns">
                            <div>
                              <b>New findings ({activeDrift.new_findings.length})</b>
                              {activeDrift.new_findings.length ? activeDrift.new_findings.map((item) => <div className="drift-item" key={item.code}><code>{item.code}</code><span className={"severity-chip " + severityClass(item.severity)}>{item.severity}</span></div>) : <small>No regressions detected.</small>}
                            </div>
                            <div>
                              <b>Resolved findings ({activeDrift.resolved_findings.length})</b>
                              {activeDrift.resolved_findings.length ? activeDrift.resolved_findings.map((item) => <div className="drift-item resolved" key={item.code}><code>{item.code}</code><span className={"severity-chip " + severityClass(item.severity)}>{item.severity}</span></div>) : <small>No findings resolved since last review.</small>}
                            </div>
                          </div>
                        </>
                      ) : (
                        <p className="panel-intro">At least two retained assessments are required for posture drift comparison. Latest score: {activeDrift.latest_score ?? "none yet"}.</p>
                      )}
                    </div>
                  )}
                  {visibleAssets.length ? <AssetTable rows={visibleAssets} onAssess={assessAsset} onQueue={can("job.enqueue") ? (asset) => enqueueAssessmentJobForAsset(asset.id) : undefined} onDrift={inspectAssetDrift} onEdit={can("asset.write") ? startEditingAsset : undefined} onDelete={can("asset.write") ? deleteAsset : undefined} onStatusChange={can("asset.write") ? updateAssetStatus : undefined} busy={busy || !can("assessment.run")} queueBusy={busy || !can("job.enqueue")} /> : <EmptyState icon={<Database size={23} />} title="No matching assets" text="Register an authorized hostname to create its ownership and approval record." />}
                </section>
              )}

              {view === "assessments" && (
                <section className="panel page-panel">
                  <div className="section-title-row">
                    <PanelHeading eyebrow="TELEMETRY & EXECUTIVE BRIEFINGS" title="Assessment reports and evidence" icon={<FileText size={15} />} />
                    <div className="header-actions">
                      {can("export.read") && <><button className="button-small" onClick={downloadPortfolioReport} disabled={busy}><FileText size={13} /> PORTFOLIO BRIEFING (.MD)</button><button className="link-button" onClick={() => downloadExport("assessments")} disabled={busy}><Download size={13} /> EXPORT CSV</button></>}
                      <span className="data-count">{assessments.length} RETAINED REVIEWS</span>
                    </div>
                  </div>
                  {assessments.length > 1 && <RiskTrendChart assessments={assessments} onSelect={(id) => setSelectedAssessmentId(id)} selectedId={selectedAssessment?.id ?? null} />}
                  {assessments.length ? (
                    <>
                      <div className="table-wrap">
                        <table className="data-table">
                          <thead><tr><th>TARGET</th><th>OBSERVED</th><th>SCORE</th><th>RISK</th><th>FINDINGS</th><th>TLS</th><th>IP</th><th /></tr></thead>
                          <tbody>
                            {assessments.map((item) => {
                              const tls = (item.evidence?.tls ?? {}) as Record<string, unknown>;
                              const web = (item.evidence?.web ?? {}) as Record<string, unknown>;
                              const isSelected = selectedAssessment?.id === item.id;
                              return (
                                <tr key={item.id} className={isSelected ? "row-selected" : ""}>
                                  <td><b>{item.target}</b><br /><code>{item.id.slice(0, 12)}</code></td>
                                  <td>{dateTimeLabel(item.created_at)}</td>
                                  <td><b>{item.score}</b>/100</td>
                                  <td><span className={"severity-chip " + severityClass(item.risk_level)}>{item.risk_level}</span></td>
                                  <td>{(item.findings || []).length}</td>
                                  <td><code>{String(tls.protocol ?? "—")}</code></td>
                                  <td><code>{String(web.connected_address ?? "—")}</code></td>
                                  <td>
                                    <div className="table-action-group">
                                      <button className="table-action" onClick={() => setSelectedAssessmentId(item.id)}><Eye size={12} /> {isSelected ? "OPEN" : "INSPECT"}</button>
                                      {can("export.read") && <button className="table-action" disabled={busy} onClick={() => downloadAssessmentReport(item.id, "md")}><Download size={12} /> MD</button>}
                                    </div>
                                  </td>
                                </tr>
                              );
                            })}
                          </tbody>
                        </table>
                      </div>
                      {selectedAssessment && <AssessmentEvidencePanel assessment={selectedAssessment} canExport={can("export.read")} canCreateTasks={can("remediation.write")} busy={busy} onExportMd={() => downloadAssessmentReport(selectedAssessment.id, "md")} onExportJson={() => downloadAssessmentReport(selectedAssessment.id, "json")} onExportSarif={() => downloadSarif(selectedAssessment.id)} onBulkCreateTasks={() => bulkCreateRemediations(selectedAssessment.id)} />}
                    </>
                  ) : <EmptyState icon={<FileText size={23} />} title="No assessment reports yet" text="Run an assessment from the Command center or Asset inventory to inspect TLS certificates, DNS posture and sanitized HTTP headers." />}
                </section>
              )}

              {view === "jobs" && can("job.read") && (
                <section className="panel page-panel">
                  <div className="section-title-row">
                    <PanelHeading eyebrow="DURABLE ASYNC EXECUTION" title="Assessment job queue" icon={<Clock size={15} />} />
                    <div className="header-actions">
                      <label className="poll-toggle"><input type="checkbox" checked={jobAutoPoll} onChange={(event) => setJobAutoPoll(event.target.checked)} /> AUTO-POLL (5s)</label>
                      {can("job.manage") && <button className="button-small" onClick={runNextQueuedJob} disabled={busy || !jobs.some((j) => j.status === "queued")}><Zap size={13} /> PROCESS NEXT JOB</button>}
                      <button className="link-button" onClick={() => runAction(loadJobs)} disabled={busy}><RefreshCw size={13} /> REFRESH QUEUE</button>
                    </div>
                  </div>
                  <p className="panel-intro">Queue passive posture assessments asynchronously with automatic idempotency keys, worker lease tracking, retry backoff, and cancellation controls.</p>
                  <div className="remediation-summary">
                    <SummaryTile label="QUEUED" value={jobs.filter((job) => job.status === "queued").length} />
                    <SummaryTile label="RUNNING" value={jobs.filter((job) => ["running", "cancel_requested"].includes(job.status)).length} />
                    <SummaryTile label="SUCCEEDED" value={jobs.filter((job) => job.status === "succeeded").length} />
                    <SummaryTile label="FAILED / DLQ" value={jobs.filter((job) => ["failed", "dead_letter"].includes(job.status)).length} />
                  </div>
                  {can("job.enqueue") && (
                    <form className="job-enqueue-form" onSubmit={submitJobForm}>
                      <label className="field-label">AUTHORIZED ASSET
                        <select value={jobAssetId} onChange={(event) => setJobAssetId(event.target.value)} required>
                          <option value="">Select an active asset…</option>
                          {assets.filter((asset) => asset.status === "active" && !isAuthorizationExpired(asset.authorization_expires_at)).map((asset) => (
                            <option key={asset.id} value={asset.id}>{asset.hostname} ({asset.name})</option>
                          ))}
                        </select>
                      </label>
                      <label className="field-label">SCHEDULED FOR (OPTIONAL)
                        <input type="datetime-local" value={jobScheduledFor} onChange={(event) => setJobScheduledFor(event.target.value)} />
                      </label>
                      <button className="button-connect" type="submit" disabled={busy || !jobAssetId}><Play size={13} /> ENQUEUE JOB</button>
                    </form>
                  )}
                  {can("job.enqueue") && (
                    <div className="fleet-enqueue-bar">
                      <div>
                        <b>FLEET BATCH ENQUEUE</b>
                        <small>Queue all active, authorized assets in one step (automatically skips assets with an in-flight job).</small>
                      </div>
                      <div className="header-actions">
                        <select className="toolbar-select" aria-label="Fleet queue environment filter" value={bulkJobEnv} onChange={(event) => setBulkJobEnv(event.target.value)} disabled={busy}>
                          <option value="">All environments</option>
                          <option value="production">Production only</option>
                          <option value="staging">Staging only</option>
                          <option value="development">Development only</option>
                          <option value="lab">Lab only</option>
                        </select>
                        <button type="button" className="button-small" onClick={enqueueAllActiveJobs} disabled={busy || activeCount === 0}><Layers3 size={13} /> QUEUE ALL ACTIVE</button>
                      </div>
                    </div>
                  )}
                  {jobs.length ? (
                    <div className="table-wrap"><table className="data-table"><thead><tr><th>TARGET / JOB</th><th>STATUS</th><th>ATTEMPTS</th><th>SCHEDULED</th><th>COMPLETED</th><th>LAST ERROR</th><th /></tr></thead><tbody>{jobs.map((job) => {
                      const canCancel = can("job.manage") && ["queued", "running"].includes(job.status);
                      const canRetry = can("job.manage") && ["failed", "dead_letter"].includes(job.status);
                      return (
                        <tr key={job.id}>
                          <td><b>{job.target}</b><br /><code>{job.id.slice(0, 12)}</code></td>
                          <td><span className={"job-status-chip " + job.status}>{job.status.replace("_", " ").toUpperCase()}</span></td>
                          <td>{job.attempts} / {job.max_attempts}{job.manual_retries > 0 ? " (+" + job.manual_retries + ")" : ""}</td>
                          <td>{dateTimeLabel(job.available_at)}</td>
                          <td>{dateTimeLabel(job.completed_at)}</td>
                          <td><small className="job-error-text">{job.last_error || "—"}</small></td>
                          <td>
                            <div className="table-action-group">
                              {canCancel && <button className="table-action" disabled={busy} onClick={() => cancelJob(job)}><XCircle size={12} /> CANCEL</button>}
                              {canRetry && <button className="table-action" disabled={busy} onClick={() => retryJob(job)}><RotateCcw size={12} /> RETRY</button>}
                              {job.assessment_id && <button className="table-action" disabled={busy} onClick={() => openAssessmentInspector(job.assessment_id!)}><Eye size={12} /> REPORT</button>}
                              {job.assessment_id && can("export.read") && <button className="table-action" disabled={busy} onClick={() => downloadSarif(job.assessment_id || undefined)}><Download size={12} /> SARIF</button>}
                            </div>
                          </td>
                        </tr>
                      );
                    })}</tbody></table></div>
                  ) : <EmptyState icon={<Clock size={23} />} title="No queued assessment jobs" text="Enqueue an authorized asset above to schedule a durable background posture review." />}
                </section>
              )}

              {view === "findings" && (
                <section className="panel page-panel">
                  <div className="section-title-row"><PanelHeading eyebrow="EVIDENCE & RISK" title="Findings register" icon={<ShieldAlert size={15} />} /><div className="header-actions">{can("remediation.write") && latest && (latest.findings?.length ?? 0) > 0 && <button className="button-small" onClick={() => bulkCreateRemediations(latest.id, severityFilter === "all" ? "info" : severityFilter)} disabled={busy}><Plus size={13} /> TRACK ALL LATEST</button>}{can("export.read") && <><button className="link-button" onClick={() => downloadSarif()} disabled={busy}><Download size={13} /> EXPORT SARIF</button><button className="link-button" onClick={() => downloadExport("findings")} disabled={busy}><Download size={13} /> EXPORT CSV</button></>}<span className="data-count">{visibleFindings.length} MATCHING FINDINGS</span></div></div>
                  <div className="page-toolbar"><div className="search-box"><Search size={14} /><input ref={searchInputRef} value={search} onChange={(event) => setSearch(event.target.value)} placeholder="Search code, target or finding (press /)" /></div><select className="toolbar-select" value={severityFilter} onChange={(event) => setSeverityFilter(event.target.value)}><option value="all">All severities</option><option value="critical">Critical</option><option value="high">High</option><option value="medium">Medium</option><option value="low">Low</option><option value="info">Informational</option></select></div>
                  {visibleFindings.length ? <div className="finding-list">{visibleFindings.map((finding, index) => {
                    const exists = remediations.some((task) => task.assessment_id === finding.assessmentId && task.finding_code === finding.code);
                    return <div className="finding-card" key={finding.assessmentId + finding.code + index}><div className={"finding-severity " + severityClass(finding.severity)}><AlertTriangle size={15} /></div><div className="finding-body"><div className="finding-meta"><code>{finding.code}</code><span>{finding.category ?? "security"}</span><span>{dateLabel(finding.createdAt)}</span></div><b>{finding.title}</b><p>{finding.description}</p><div className="finding-remediation"><b>RECOMMENDATION</b><span>{finding.recommendation}</span></div><small>{finding.target} · Confidence {Math.round((finding.confidence ?? 1) * 100)}%</small></div><div className="finding-actions"><span className={"severity-chip " + severityClass(finding.severity)}>{finding.severity}</span><button className="button-small" disabled={!can("remediation.write") || busy || exists} onClick={() => createRemediation(finding.assessmentId, finding.code)}><Plus size={13} /> {exists ? "TASK EXISTS" : "CREATE TASK"}</button><button className="table-action" type="button" onClick={() => openAssessmentInspector(finding.assessmentId)}><Eye size={12} /> EVIDENCE</button></div></div>;
                  })}</div> : <EmptyState icon={<ShieldCheck size={23} />} title="No findings match this view" text="Run an authorized assessment or adjust the search and severity filter." />}
                </section>
              )}

              {view === "remediations" && (
                <section className="panel page-panel">
                  <div className="section-title-row"><PanelHeading eyebrow="REMEDIATION LIFECYCLE" title="Action and ownership queue" icon={<Workflow size={15} />} /><div className="header-actions">{can("export.read") && <button className="link-button" onClick={() => downloadExport("remediations")} disabled={busy}><Download size={13} /> EXPORT CSV</button>}<span className="data-count">{visibleRemediations.length} / {remediations.length} TASKS</span></div></div>
                  <div className="remediation-summary"><SummaryTile label="OPEN" value={remediations.filter((task) => task.status === "open").length} /><SummaryTile label="IN PROGRESS" value={remediations.filter((task) => task.status === "in_progress").length} /><SummaryTile label="RESOLVED" value={resolvedCount} /><SummaryTile label="OVERDUE" value={remediations.filter((task) => ["open", "in_progress"].includes(task.status) && task.due_at && new Date(task.due_at).getTime() < Date.now()).length} /></div>
                  <div className="page-toolbar">
                    <div className="search-box"><Search size={14} /><input ref={searchInputRef} value={search} onChange={(event) => setSearch(event.target.value)} placeholder="Search code, title, assignee or notes (press /)" /></div>
                    <select className="toolbar-select" aria-label="Filter remediation status" value={remediationStatusFilter} onChange={(event) => setRemediationStatusFilter(event.target.value)}><option value="all">All statuses</option><option value="open">Open</option><option value="in_progress">In progress</option><option value="resolved">Resolved</option><option value="accepted">Accepted</option></select>
                    <select className="toolbar-select" aria-label="Filter remediation severity" value={severityFilter} onChange={(event) => setSeverityFilter(event.target.value)}><option value="all">All severities</option><option value="critical">Critical</option><option value="high">High</option><option value="medium">Medium</option><option value="low">Low</option></select>
                  </div>
                  {can("remediation.write") && visibleRemediations.length > 0 && (
                    <div className="bulk-task-bar">
                      <label className="poll-toggle">
                        <input
                          type="checkbox"
                          checked={visibleRemediations.every((t) => selectedTaskIds.includes(t.id))}
                          onChange={(event) => {
                            if (event.target.checked) {
                              setSelectedTaskIds(Array.from(new Set([...selectedTaskIds, ...visibleRemediations.map((t) => t.id)])));
                            } else {
                              const vis = new Set(visibleRemediations.map((t) => t.id));
                              setSelectedTaskIds((prev) => prev.filter((id) => !vis.has(id)));
                            }
                          }}
                        />
                        {selectedTaskIds.length ? `${selectedTaskIds.length} SELECTED` : "SELECT VISIBLE"}
                      </label>
                      {selectedTaskIds.length > 0 && (
                        <div className="header-actions">
                          <button type="button" className="table-action" disabled={busy} onClick={() => bulkUpdateRemediationStatus("in_progress")}>→ IN PROGRESS</button>
                          <button type="button" className="table-action" disabled={busy} onClick={() => bulkUpdateRemediationStatus("resolved")}>→ RESOLVED</button>
                          <button type="button" className="table-action" disabled={busy} onClick={() => bulkUpdateRemediationStatus("accepted")}>→ ACCEPTED</button>
                          <button type="button" className="link-button" disabled={busy} onClick={() => setSelectedTaskIds([])}>CLEAR</button>
                        </div>
                      )}
                    </div>
                  )}
                  {visibleRemediations.length ? <div className="task-list">{visibleRemediations.map((task) => {
                    const overdue = ["open", "in_progress"].includes(task.status) && Boolean(task.due_at && new Date(task.due_at).getTime() < Date.now());
                    return (
                      <div className={"task-card-wrap " + (overdue ? "task-overdue" : "")} key={task.id}>
                        <div className="task-row">
                          {can("remediation.write") && (
                            <input
                              type="checkbox"
                              className="task-checkbox"
                              aria-label={"Select task " + task.finding_code}
                              checked={selectedTaskIds.includes(task.id)}
                              onChange={() => toggleTaskSelection(task.id)}
                            />
                          )}
                          <div className={"task-severity " + severityClass(task.severity)}><ClipboardCheck size={16} /></div>
                          <div className="task-main">
                            <div className="task-chip-row"><code>{task.finding_code}</code><span className={"severity-chip " + severityClass(task.severity)}>{task.severity}</span>{overdue && <span className="overdue-badge">OVERDUE</span>}</div>
                            <b>{task.title}</b>
                            <p>{task.assignee || "Unassigned"} · Due {dateLabel(task.due_at)} · Task {task.id.slice(0, 8)}</p>
                            {task.notes && editingTaskId !== task.id && <small className="task-notes-preview">{task.notes}</small>}
                          </div>
                          <div className="task-controls">
                            {can("remediation.write") && <button className="table-action" type="button" disabled={busy} onClick={() => editingTaskId === task.id ? setEditingTaskId(null) : startEditingTask(task)}><Pencil size={12} /> {editingTaskId === task.id ? "CLOSE" : "EDIT"}</button>}
                            <select className="task-status" value={task.status} onChange={(event) => updateRemediation(task, event.target.value)} disabled={!can("remediation.write") || busy}><option value="open">Open</option><option value="in_progress">In progress</option><option value="resolved">Resolved</option><option value="accepted">Accepted</option></select>
                            {can("remediation.write") && <button className="table-action danger" type="button" aria-label={"Delete task " + task.finding_code} disabled={busy} onClick={() => deleteRemediation(task)}><Trash2 size={12} /></button>}
                          </div>
                        </div>
                        {editingTaskId === task.id && can("remediation.write") && (
                          <div className="task-edit-drawer">
                            <label className="field-label">ASSIGNEE<input value={taskDraft.assignee} onChange={(event) => setTaskDraft({ ...taskDraft, assignee: event.target.value })} placeholder="Platform Security" maxLength={120} /></label>
                            <label className="field-label">DUE DATE (LEAVE EMPTY TO CLEAR)<input type="datetime-local" value={taskDraft.due_at} onChange={(event) => setTaskDraft({ ...taskDraft, due_at: event.target.value })} /></label>
                            <label className="field-label task-notes-field">REMEDIATION NOTES<textarea rows={2} value={taskDraft.notes} onChange={(event) => setTaskDraft({ ...taskDraft, notes: event.target.value })} placeholder="Ticket reference, rollout plan or verification evidence…" maxLength={4000} /></label>
                            <div className="task-edit-actions">
                              <button className="link-button" type="button" onClick={() => setTaskDraft({ ...taskDraft, due_at: "" })} disabled={busy || !taskDraft.due_at}>CLEAR DUE DATE</button>
                              <button className="button-small" type="button" onClick={() => saveRemediationDetails(task)} disabled={busy}><CheckCircle2 size={13} /> SAVE DETAILS</button>
                            </div>
                          </div>
                        )}
                      </div>
                    );
                  })}</div> : <EmptyState icon={<ListChecks size={23} />} title={remediations.length ? "No tasks match these filters" : "The remediation queue is empty"} text={remediations.length ? "Adjust the status, severity or search filter above." : "Open the Findings view and create tasks from findings you want to assign and track."} />}
                </section>
              )}

              {view === "controls" && (
                <section className="panel page-panel">
                  <div className="section-title-row"><PanelHeading eyebrow="OPERATIONAL CONTROL MAP" title="Security control coverage" icon={<Layers3 size={15} />} /><span className="neutral-chip">SENTINEL BASELINE · NOT A CERTIFICATION</span></div>
                  <p className="panel-intro">A framework-neutral operational map links recorded findings to security control themes. “Not observed” means no mapped finding appeared in the retained assessments; it is not proof that a control is effective.</p>
                  <div className="control-grid">{controls.map((control) => <div className="control-card" key={control.id}><div className="control-card-top"><code>{control.id}</code><span className={"control-state " + control.status}>{control.status === "attention" ? "ATTENTION" : "NOT OBSERVED"}</span></div><small>{control.family}</small><b>{control.title}</b><p>{control.description}</p><div className="control-footer"><span>{control.matched_findings.length} mapped findings</span><span>{control.operational}</span></div>{control.matched_findings.length > 0 && <div className="control-matches">{control.matched_findings.map((code) => <code key={code}>{code}</code>)}</div>}</div>)}</div>
                </section>
              )}

              {view === "audit" && can("audit.read") && (
                <section className="panel page-panel">
                  <div className="section-title-row"><PanelHeading eyebrow="TAMPER-EVIDENT TRACEABILITY" title="Audit chain and event journal" icon={<Fingerprint size={15} />} /><div className="header-actions">{can("export.read") && <button className="link-button" onClick={() => downloadExport("audit")} disabled={busy}><Download size={13} /> EXPORT CSV</button>}<button className="link-button" onClick={() => runAction(refreshData)} disabled={busy}><RefreshCw size={13} /> VERIFY AGAIN</button></div></div>
                  <div className="audit-banner">
                    <div className={"audit-seal " + (auditIntegrity?.integrity_valid ? "verified" : "warning")}>{auditIntegrity?.integrity_valid ? <ShieldCheck size={26} /> : <AlertTriangle size={26} />}</div>
                    <div className="audit-banner-copy"><span>CHAIN VERIFICATION RESULT</span><b>{auditIntegrity?.integrity_valid ? "NO HASH-CHAIN MISMATCH DETECTED" : "AUDIT CHAIN REQUIRES REVIEW"}</b><small>{auditIntegrity?.assurance_note}</small></div>
                  </div>
                  <div className="audit-metrics"><SummaryTile label="TOTAL EVENTS" value={auditIntegrity?.total_events ?? 0} /><SummaryTile label="SEALED EVENTS" value={auditIntegrity?.sealed_events ?? 0} /><SummaryTile label="LEGACY UNSEALED" value={auditIntegrity?.legacy_unsealed_events ?? 0} /><SummaryTile label="INTEGRITY ERRORS" value={auditIntegrity?.errors.length ?? 0} /></div>
                  <form className="page-toolbar" onSubmit={(event) => { event.preventDefault(); runAction(() => loadAuditEvents()); }}>
                    <div className="search-box"><Search size={14} /><input ref={searchInputRef} value={search} onChange={(event) => setSearch(event.target.value)} placeholder="Filter by subject / hostname / IP (press /)" /></div>
                    <select className="toolbar-select" aria-label="Filter audit event prefix" value={auditTypeFilter} onChange={(event) => { const next = event.target.value; setAuditTypeFilter(next); runAction(() => loadAuditEvents(next, search)); }}>
                      <option value="">All event prefixes</option>
                      <option value="asset.">asset.*</option>
                      <option value="assessment.">assessment.*</option>
                      <option value="assessment.job.">assessment.job.*</option>
                      <option value="remediation.">remediation.*</option>
                      <option value="security.">security.*</option>
                      <option value="api_credential.">api_credential.*</option>
                      <option value="data.">data.*</option>
                      <option value="secrets.">secrets.*</option>
                      <option value="webhook.">webhook.*</option>
                    </select>
                    <button className="button-small" type="submit" disabled={busy}>FILTER</button>
                    {(auditTypeFilter || search) && <button className="link-button" type="button" disabled={busy} onClick={() => { setAuditTypeFilter(""); setSearch(""); runAction(() => loadAuditEvents("", "")); }}>RESET</button>}
                  </form>
                  {auditIntegrity?.errors.map((error, index) => <div className="audit-error" key={index + "-" + error}><AlertTriangle size={13} />{error}</div>)}
                  {auditEvents.length ? <div className="audit-event-list">{auditEvents.map((event) => <div className="audit-event" key={event.id}><div className="event-mark"><Activity size={14} /></div><div className="event-body"><b>#{event.sequence_no ?? "LEGACY"} · {event.event_type}</b><span>{event.subject || "System event"} · {event.details}</span><small>{dateTimeLabel(event.created_at)}</small></div><div className="event-hash"><span>{shortHash(event.event_hash)}</span><small>{event.event_hash ? "HASH SEALED" : "LEGACY RECORD"}</small></div></div>)}</div> : <EmptyState icon={<Fingerprint size={22} />} title="No audit events match this filter" text="Clear the event type prefix or subject query to inspect recent sealed records." />}
                </section>
              )}

              {view === "security" && can("audit.read") && (
                <section className="panel page-panel">
                  <div className="section-title-row">
                    <PanelHeading eyebrow="RUNTIME INTRUSION MONITOR" title="Security event stream" icon={<Radar size={15} />} />
                    <div className="header-actions">
                      <select className="toolbar-select" aria-label="Filter security event severity" value={securitySeverityFilter} onChange={(event) => { const next = event.target.value; setSecuritySeverityFilter(next); runAction(() => loadSecurityEvents(next)); }} disabled={busy}>
                        <option value="all">All severities</option>
                        <option value="critical">Critical</option>
                        <option value="high">High</option>
                        <option value="medium">Medium</option>
                        <option value="low">Low</option>
                      </select>
                      {can("credential.manage") && diagnostics?.webhook.configured && <button className="button-small" onClick={sendTestWebhook} disabled={busy}><Send size={12} /> TEST WEBHOOK</button>}
                      {can("export.read") && <button className="link-button" onClick={() => downloadExport("security")} disabled={busy}><Download size={13} /> EXPORT CSV</button>}
                      <span className="data-count">{securityEvents.length} RECENT SIGNALS</span>
                      <button className="link-button" onClick={() => runAction(() => loadSecurityEvents())} disabled={busy}><RefreshCw size={13} /> REFRESH EVENTS</button>
                    </div>
                  </div>
                  <p className="panel-intro">Defensive telemetry from requests reaching this SENTINEL deployment: decoy-path probes, API authentication failures, brute-force thresholds and rate-limit signals. Entries are drawn from the hash-linked audit journal. Source IPs identify network endpoints, not verified people.</p>
                  <div className="audit-metrics">
                    <SummaryTile label="RETAINED SIGNALS" value={securitySummary?.total_events ?? securityEvents.length} />
                    <SummaryTile label="LAST 24 HOURS" value={securitySummary?.last_24h_events ?? 0} />
                    <SummaryTile label="CRITICAL / HIGH" value={(securitySummary?.by_severity.critical ?? 0) + (securitySummary?.by_severity.high ?? 0)} />
                    <SummaryTile label="MEDIUM / LOW" value={(securitySummary?.by_severity.medium ?? 0) + (securitySummary?.by_severity.low ?? 0)} />
                  </div>
                  {securitySummary && (securitySummary.by_rule.length > 0 || securitySummary.top_sources.length > 0) && (
                    <div className="summary-split-grid">
                      <div className="summary-subcard">
                        <b>RULE DISTRIBUTION</b>
                        {securitySummary.by_rule.map((entry) => {
                          const maxCount = Math.max(1, securitySummary.by_rule[0]?.count ?? 1);
                          return (
                            <div className="summary-bar-row" key={entry.rule_id}>
                              <code>{entry.rule_id}</code>
                              <div className="summary-bar-track"><i style={{ width: Math.round((entry.count / maxCount) * 100) + "%" }} /></div>
                              <span>{entry.count}</span>
                            </div>
                          );
                        })}
                      </div>
                      <div className="summary-subcard">
                        <b>TOP SOURCE ENDPOINTS</b>
                        {securitySummary.top_sources.map((entry) => {
                          const maxCount = Math.max(1, securitySummary.top_sources[0]?.count ?? 1);
                          return (
                            <div className="summary-bar-row" key={entry.source_ip}>
                              <code>{entry.source_ip}</code>
                              <div className="summary-bar-track"><i style={{ width: Math.round((entry.count / maxCount) * 100) + "%" }} /></div>
                              <span>{entry.count}</span>
                            </div>
                          );
                        })}
                      </div>
                    </div>
                  )}
                  {securityEvents.length ? (
                    <div className="audit-event-list">
                      {securityEvents.map((event) => (
                        <div className="audit-event" key={event.id}>
                          <div className={"finding-severity " + severityClass(event.severity)}><ShieldAlert size={15} /></div>
                          <div className="event-body">
                            <b>{(event.details.rule_id ?? event.event_type).replace(/_/g, " ")}</b>
                            <span>{event.details.path ?? "API request"} · {event.details.method ?? "—"} · {event.source_ip}</span>
                            <small>{dateTimeLabel(event.created_at)} · Request {event.details.request_id ?? "—"}</small>
                            {event.details.failure_count !== undefined && <small>{event.details.failure_count} failed authentications in {event.details.window_seconds ?? "configured"} seconds</small>}
                          </div>
                          <div className="event-hash">
                            <span className={"severity-chip " + severityClass(event.severity)}>{event.severity}</span>
                            <small>{event.sequence_no ? "EVENT #" + event.sequence_no : shortHash(event.event_hash)}</small>
                          </div>
                        </div>
                      ))}
                    </div>
                  ) : <EmptyState icon={<ShieldCheck size={23} />} title="No intrusion signals recorded" text="SENTINEL will list decoy-path probes, failed API authentication and rate-limit signals here when they occur. An empty list does not prove the deployment has never been probed." />}
                </section>
              )}

              {view === "secrets" && can("secrets.scan") && (
                <section className="panel page-panel">
                  <div className="section-title-row"><PanelHeading eyebrow="CREDENTIAL HYGIENE" title="Redacting secret pattern review" icon={<Fingerprint size={15} />} /><span className="neutral-chip">NO SOURCE RETENTION</span></div>
                  <p className="panel-intro">Paste or drop a local text file (up to 256 KB) such as a configuration excerpt, `.env.example`, or code fragment. The API checks 12 high-signal credential patterns (GitHub classic &amp; fine-grained, AWS access &amp; STS, Slack, Stripe live, Google API, SendGrid, npm, PyPI, Supabase PAT, and PEM private keys), returns SHA-256 fingerprints with line numbers only, and never stores submitted text.</p>
                  <form onSubmit={scanSecrets} onDragOver={(event) => event.preventDefault()} onDrop={(event) => { event.preventDefault(); handleSecretFile(event.dataTransfer.files?.[0]); }}>
                    <input ref={secretFileInputRef} type="file" hidden accept=".txt,.env,.yaml,.yml,.json,.toml,.ini,.cfg,.conf,.py,.js,.ts,.tsx,.sh,.md,.pem,.key" onChange={(event) => { handleSecretFile(event.target.files?.[0]); event.currentTarget.value = ""; }} />
                    <div className="secret-upload-bar">
                      <span>Load a local snippet (read in browser memory before scanning) or drag &amp; drop onto the editor below.</span>
                      <div className="header-actions">
                        <button type="button" className="table-action" onClick={() => secretFileInputRef.current?.click()} disabled={busy}><Upload size={12} /> LOAD LOCAL FILE</button>
                        {secretText && <button type="button" className="link-button" onClick={() => { setSecretText(""); setSecretResult(null); }} disabled={busy}>CLEAR</button>}
                      </div>
                    </div>
                    <label className="field-label">TEXT TO REVIEW · MAXIMUM 256 KB<textarea className="secret-input" value={secretText} onChange={(event) => setSecretText(event.target.value)} rows={8} maxLength={262144} placeholder={"# Paste or drop a small configuration or code excerpt\nAPI_TOKEN=..."} /></label>
                    <div className="secret-actions"><span>{new TextEncoder().encode(secretText).length.toLocaleString()} bytes · API payload is not retained</span><button className="button-connect" disabled={busy || !secretText.trim()}><FileSearch size={14} /> SCAN AND REDACT</button></div>
                  </form>
                  {secretResult && <div className="secret-results"><div className="secret-result-head"><b>{secretResult.finding_count} potential credential patterns</b><span>{secretResult.input_bytes.toLocaleString()} bytes examined · persisted: {String(secretResult.source_persisted)}</span></div><p>{secretResult.redaction_policy}</p>{secretResult.findings.length ? secretResult.findings.map((finding, index) => <div className="finding-card" key={finding.code + index}><div className={"finding-severity " + severityClass(finding.severity)}><KeyRound size={15} /></div><div className="finding-body"><b>{finding.title}</b><p>{finding.description}</p><div className="finding-remediation"><b>REMEDIATION</b><span>{finding.recommendation}</span></div><small>{String((finding as Finding & { evidence?: string }).evidence ?? "[REDACTED]")}</small></div><span className={"severity-chip " + severityClass(finding.severity)}>{finding.severity}</span></div>) : <EmptyState icon={<ShieldCheck size={22} />} title="No supported patterns detected" text="This result does not prove the source is free of secrets; the pattern catalog is intentionally limited." />}</div>}
                </section>
              )}

              {view === "diagnostics" && can("system.read") && (
                <section className="panel page-panel">
                  <div className="section-title-row">
                    <PanelHeading eyebrow="LIVE SUBSYSTEM TELEMETRY" title="System health and diagnostics" icon={<Cpu size={15} />} />
                    <div className="header-actions">
                      {can("credential.manage") && (
                        <button className="button-small" onClick={sendTestWebhook} disabled={busy || !diagnostics?.webhook.configured}>
                          <Send size={12} /> SEND TEST WEBHOOK
                        </button>
                      )}
                      <button className="link-button" onClick={() => runAction(loadDiagnostics)} disabled={busy}><RefreshCw size={13} /> REFRESH</button>
                    </div>
                  </div>
                  <p className="panel-intro">Non-sensitive runtime diagnostics reported directly by the active SENTINEL API control plane: database latency, Alembic schema alignment, rate-limiter backend, outbound DNS-pinned alert webhook readiness, credential hygiene and authorization scope.</p>
                  {diagnostics ? (
                    <>
                      <div className="audit-metrics">
                        <SummaryTile label="DB LATENCY (MS)" value={Math.round(diagnostics.database.latency_ms * 100) / 100} />
                        <SummaryTile label="ACTIVE KEYS" value={diagnostics.credentials.active} />
                        <SummaryTile label="EXPIRED ASSETS" value={diagnostics.governance.expired_active_assets} />
                        <SummaryTile label="OVERDUE TASKS" value={diagnostics.governance.overdue_remediations} />
                      </div>
                      <div className="diagnostics-grid">
                        <article className="diag-card">
                          <div className="diag-card-head"><b>DATABASE &amp; SCHEMA</b><span className={"diag-pill " + (diagnostics.database.migrations_synced ? "ok" : "warn")}>{diagnostics.database.migrations_synced ? "SYNCED" : "CHECK"}</span></div>
                          <dl className="diag-list">
                            <div><dt>Status</dt><dd>{diagnostics.database.status.toUpperCase()}</dd></div>
                            <div><dt>Dialect</dt><dd><code>{diagnostics.database.dialect}</code></dd></div>
                            <div><dt>Probe latency</dt><dd>{diagnostics.database.latency_ms.toFixed(2)} ms</dd></div>
                            <div><dt>Revision</dt><dd><code>{diagnostics.database.migration_current ?? "untracked"}</code></dd></div>
                            <div><dt>Head</dt><dd><code>{diagnostics.database.migration_head ?? "unknown"}</code></dd></div>
                          </dl>
                        </article>
                        <article className="diag-card">
                          <div className="diag-card-head"><b>CONTROL PLANE &amp; RATE LIMITER</b><span className="diag-pill ok">{diagnostics.rate_limiter.status.toUpperCase()}</span></div>
                          <dl className="diag-list">
                            <div><dt>Service</dt><dd>{diagnostics.service} v{diagnostics.version}</dd></div>
                            <div><dt>Environment</dt><dd>{diagnostics.environment} · {diagnostics.process_role}</dd></div>
                            <div><dt>Limiter backend</dt><dd><code>{diagnostics.rate_limiter.backend}</code></dd></div>
                            <div><dt>Window / Queue cap</dt><dd>{diagnostics.rate_limiter.window_seconds}s · {diagnostics.rate_limiter.max_pending_jobs} max</dd></div>
                            <div><dt>Snapshot time</dt><dd>{dateTimeLabel(diagnostics.timestamp)}</dd></div>
                          </dl>
                        </article>
                        <article className="diag-card">
                          <div className="diag-card-head"><b>ALERT WEBHOOK PIPELINE</b><span className={"diag-pill " + (diagnostics.webhook.configured ? "ok" : "muted")}>{diagnostics.webhook.configured ? "CONFIGURED" : "UNCONFIGURED"}</span></div>
                          <dl className="diag-list">
                            <div><dt>Signing &amp; URL</dt><dd>{diagnostics.webhook.configured ? "HMAC-SHA256 active" : "Not set in env"}</dd></div>
                            <div><dt>DNS pinning</dt><dd>{diagnostics.webhook.dns_pinned ? "Enabled (anti-SSRF)" : "Off"}</dd></div>
                            <div><dt>Minimum TLS</dt><dd><code>{diagnostics.webhook.tls_minimum}</code></dd></div>
                            <div><dt>Audit chain</dt><dd>{diagnostics.audit_chain.integrity_valid ? "Verified (" + diagnostics.audit_chain.sealed_events + " sealed)" : diagnostics.audit_chain.verification_status}</dd></div>
                            <div><dt>Keys expiring ≤14d</dt><dd>{diagnostics.credentials.expiring_within_14d} of {diagnostics.credentials.total}</dd></div>
                          </dl>
                        </article>
                        <article className="diag-card">
                          <div className="diag-card-head"><b>GOVERNANCE &amp; SCOPE ALLOWLIST</b><span className="diag-pill ok">{diagnostics.governance.authorized_domains_count} PATTERNS</span></div>
                          <dl className="diag-list">
                            <div><dt>Probe timeout</dt><dd>{diagnostics.governance.request_timeout_seconds}s</dd></div>
                            <div><dt>Retention cap</dt><dd>{diagnostics.governance.max_assessment_records.toLocaleString()} assessments</dd></div>
                            <div><dt>Job states</dt><dd>{Object.keys(diagnostics.jobs).length ? Object.entries(diagnostics.jobs).map(([k, v]) => k + ": " + v).join(" · ") : "No jobs yet"}</dd></div>
                          </dl>
                          {diagnostics.governance.authorized_domains.length > 0 && (
                            <div className="scope-chip-list">
                              {diagnostics.governance.authorized_domains.map((domain) => <code key={domain}>{domain}</code>)}
                            </div>
                          )}
                        </article>
                      </div>
                      <div className="metrics-panel">
                        <div className="diag-card-head">
                          <b>PROMETHEUS / OPENMETRICS EXPOSITION (<code>/api/v1/metrics</code>)</b>
                          <div className="header-actions">
                            <button type="button" className="table-action" onClick={() => showMetrics ? setShowMetrics(false) : loadPrometheusMetrics()} disabled={busy}><Activity size={12} /> {showMetrics ? "HIDE SNAPSHOT" : "LOAD LIVE METRICS"}</button>
                            <button type="button" className="table-action" onClick={downloadPrometheusMetrics} disabled={busy}><Download size={12} /> .PROM</button>
                          </div>
                        </div>
                        {showMetrics && metricsText ? (
                          <pre className="metrics-code">{metricsText}</pre>
                        ) : (
                          <small className="metrics-hint">Scrape <code>GET /api/v1/metrics</code> with an <code>auditor</code>, <code>analyst</code> or <code>admin</code> API key from Prometheus, Grafana Agent, or Datadog.</small>
                        )}
                      </div>
                    </>
                  ) : <EmptyState icon={<Cpu size={23} />} title="Diagnostics unavailable" text="Click Refresh to load live runtime telemetry from the API server." />}
                </section>
              )}

              {view === "credentials" && can("credential.manage") && (
                <section className="panel page-panel credential-page">
                  <div className="section-title-row"><PanelHeading eyebrow="SERVICE IDENTITY ADMINISTRATION" title="API access and credential inventory" icon={<KeyRound size={15} />} /><span className="neutral-chip">ADMIN ONLY · HASHES NEVER DISPLAYED</span></div>
                  <p className="panel-intro">Create scoped service credentials for integrations and automation. Each key is shown once, stored as a SHA-256 digest, and checked for expiry or revocation on each API request. Keep the bootstrap admin key in a separate secret manager.</p>
                  {createdCredential && <div className="credential-secret-panel">
                    <div className="credential-secret-title"><ShieldCheck size={17} /><div><b>New credential created</b><span>Copy this secret now. It cannot be retrieved after this panel is cleared.</span></div></div>
                    <div className="credential-secret-value"><code>{createdCredential.secret}</code><button className="button-small" onClick={copyCreatedSecret}><ClipboardCheck size={13} /> COPY SECRET</button></div>
                    <div className="credential-secret-meta">{createdCredential.credential.label} · {createdCredential.credential.role} · Expires {dateTimeLabel(createdCredential.credential.expires_at)}</div>
                    <button className="link-button" onClick={() => setCreatedCredential(null)}>CLEAR ONE-TIME SECRET</button>
                  </div>}
                  <form className="credential-create-form" onSubmit={createCredential}>
                    <div className="form-heading"><div><span>NEW SERVICE CREDENTIAL</span><b>Issue a least-privilege API key</b></div><span className="form-secure"><LockKeyhole size={12} /> HASH-ONLY STORAGE</span></div>
                    <div className="credential-form-grid">
                      <label className="field-label">CREDENTIAL LABEL<input value={credentialDraft.label} onChange={(event) => setCredentialDraft({ ...credentialDraft, label: event.target.value })} required minLength={2} maxLength={80} /></label>
                      <label className="field-label">ROLE<select value={credentialDraft.role} onChange={(event) => setCredentialDraft({ ...credentialDraft, role: event.target.value })}><option value="analyst">Analyst</option><option value="asset_manager">Asset manager</option><option value="auditor">Auditor</option><option value="read_only">Read only</option><option value="admin">Administrator</option></select></label>
                      <label className="field-label">EXPIRES AT<input type="datetime-local" value={credentialDraft.expires_at} onChange={(event) => setCredentialDraft({ ...credentialDraft, expires_at: event.target.value })} required /></label>
                    </div>
                    <div className="form-footer"><p>Maximum lifetime: 365 days. Default: 90 days. Keep one independent admin credential for recovery.</p><button className="button-connect" disabled={busy || credentialDraft.label.trim().length < 2}><Plus size={14} /> CREATE API CREDENTIAL</button></div>
                  </form>
                  <div className="credential-inventory-heading"><div><span>MANAGED CREDENTIALS</span><b>{credentials.length} records</b></div><button className="link-button" onClick={() => runAction(loadCredentials)} disabled={busy}><RefreshCw size={13} /> REFRESH</button></div>
                  {credentials.length ? <div className="table-wrap"><table className="data-table credential-table">
                    <thead><tr><th>LABEL / PREFIX</th><th>ROLE</th><th>CREATED</th><th>LAST USED</th><th>EXPIRES</th><th>STATUS</th><th>ACTION</th></tr></thead>
                    <tbody>{credentials.map((credential) => {
                      const expired = Boolean(credential.expires_at && new Date(credential.expires_at).getTime() <= Date.now());
                      const active = !credential.revoked_at && !expired;
                      return <tr key={credential.id}>
                        <td><b>{credential.label}</b><br /><code>{credential.key_prefix}…</code></td><td><span className="env-chip">{credential.role.replace("_", " ")}</span></td>
                        <td>{dateTimeLabel(credential.created_at)}</td><td>{dateTimeLabel(credential.last_used_at)}</td><td>{dateTimeLabel(credential.expires_at)}</td>
                        <td><span className={"credential-state " + (active ? "active" : "inactive")}>{credential.revoked_at ? "REVOKED" : expired ? "EXPIRED" : "ACTIVE"}</span></td>
                        <td>
                          <div className="table-action-group">
                            <button className="table-action" disabled={busy || Boolean(credential.revoked_at)} onClick={() => rotateCredential(credential)}><RotateCcw size={12} /> ROTATE</button>
                            <button className="table-action danger" disabled={busy || !active || credential.id === identity?.credential_id} onClick={() => revokeCredential(credential)}>REVOKE</button>
                          </div>
                        </td>
                      </tr>;
                    })}</tbody>
                  </table></div> : <EmptyState icon={<KeyRound size={22} />} title="No managed credentials" text="Create a scoped service key for an integration, analyst or audit workflow." /> }
                </section>
              )}
            </>
          )}
          <footer className="app-footer"><span><ShieldCheck size={13} /> SENTINEL <b>0.7.0</b></span><span>DEFENSIVE SECURITY OPERATIONS · AUTHORIZATION FIRST</span><span><LockKeyhole size={12} /> SAFE MODE</span></footer>
        </div>
      </main>
    </div>
  );
}

 
function PublicPlans({ catalog, loading, error }: { catalog: PublicPlanCatalog | null; loading: boolean; error: string }) {
  return (
    <section className="plans-section" aria-labelledby="plans-heading">
      <div className="plans-heading">
        <div>
          <div className="eyebrow"><span className="eyebrow-square" /> FREE-FIRST SAAS · EARLY ACCESS</div>
          <h2 id="plans-heading">Every shipped security module. Free during launch.</h2>
          <p>Personal and Company workspaces get every currently shipped core security module at no charge. No subscription-based feature gates or usage quotas are active. Future plan prices are proposals only.</p>
        </div>
        <div className="plans-billing-state"><span className="live-dot" /> FREE LAUNCH · PAYMENTS OFF</div>
      </div>
      {loading && <div className="plans-status">Loading the live plan catalogue…</div>}
      {error && <div className="plans-status plans-error">{error}</div>}
      {catalog && (
        <>
          <div className="plans-grid">
            {catalog.plans.map((plan) => {
              return (
                <article className={"plan-card " + (plan.code === catalog.default_plan_code ? "plan-card-featured" : "")} key={plan.code}>
                  <div className="plan-card-top">
                    <span className={"plan-status " + (plan.status === "active" ? "active" : "preview")}>{plan.status === "active" ? "AVAILABLE NOW" : "FUTURE PREVIEW"}</span>
                    {plan.default_for_new_workspaces && <span className="plan-default">DEFAULT</span>}
                  </div>
                  <h3>{plan.name}</h3>
                  <div className="plan-price">{plan.price.display}</div>
                  <p className="plan-description">{plan.notice ?? plan.planned_for}</p>
                  {plan.code === "free_early_access" && (
                    <div className="plan-limits">
                      <div><b>Feature access</b><span>All shipped security modules included for Personal and Company workspaces.</span></div>
                      <div><b>Subscription quotas</b><span>No plan-based asset or assessment caps are enforced during Free Early Access.</span></div>
                      <small>Authorized scope, abuse protection and infrastructure safety controls remain active for every account.</small>
                    </div>
                  )}
                  {plan.capacity_preview && (
                    <div className="plan-limits">
                      <div><b>Planned capacity</b><span>{plan.capacity_preview.max_assets.toLocaleString()} assets · {plan.capacity_preview.assessments_per_month.toLocaleString()} assessments/mo</span></div>
                      <div><b>Workspace</b><span>{plan.capacity_preview.max_members} human seats · {plan.capacity_preview.max_machine_identities} machine identities</span></div>
                    </div>
                  )}
                  <div className="plan-card-footer">
                    <span>{plan.code === "free_early_access" ? (plan.feature_codes?.length ?? 0) + " core modules included" : plan.planned_for}</span>
                    <span className="plan-no-checkout">{plan.purchasable || plan.checkout_enabled ? "PURCHASE AVAILABLE" : "NO CHECKOUT"}</span>
                  </div>
                </article>
              );
            })}
          </div>
          {catalog.feature_catalog?.length ? (
            <section className="launch-feature-catalog" aria-labelledby="launch-feature-heading">
              <div className="launch-feature-heading">
                <div className="eyebrow"><span className="eyebrow-square" /> INCLUDED IN FREE EARLY ACCESS</div>
                <h3 id="launch-feature-heading">The current SENTINEL toolkit, available to everyone.</h3>
                <p>These are implemented product capabilities, not roadmap promises. Platform safety controls apply equally to every workspace.</p>
              </div>
              <div className="launch-feature-grid">
                {catalog.feature_catalog
                  .filter((feature) => feature.status === "available" && catalog.plans.find((plan) => plan.code === catalog.default_plan_code)?.feature_codes?.includes(feature.code))
                  .map((feature) => (
                    <article className="launch-feature-item" key={feature.code}>
                      <span className="launch-feature-icon"><CheckCircle2 size={14} /></span>
                      <div><b>{feature.name}</b><small>{feature.description}</small></div>
                    </article>
                  ))}
              </div>
            </section>
  
          ) : (
            <div className="plans-status">
              Detailed feature descriptions are not available from this API version yet.
              Free Early Access remains the default and checkout stays disabled.
            </div>
          )}
          <p className="plans-footnote">{catalog.notice} Plan catalogue v{catalog.catalog_version}. All plan details are supplied by the live SENTINEL API.</p>
        </>
      )}
    </section>
  );
}

function PanelHeading({ eyebrow, title, icon }: { eyebrow: string; title: string; icon: ReactNode }) {
  return <div className="panel-heading"><div className="panel-icon">{icon}</div><div><span>{eyebrow}</span><h2>{title}</h2></div></div>;
}
function Metric({ icon, label, value, foot, tone }: { icon: ReactNode; label: string; value: string | number; foot: string; tone: string }) {
  return <div className={"metric-card " + tone}><div className="metric-card-top"><div>{icon}</div><span>LIVE DATA</span></div><label>{label}</label><strong>{value}</strong><small>{foot}</small><i /></div>;
}
function EmptyState({ icon, title, text, action }: { icon?: ReactNode; title: string; text: string; action?: ReactNode }) {
  return <div className="empty-state">{icon && <div className="empty-icon">{icon}</div>}<b>{title}</b><p>{text}</p>{action}</div>;
}
function AssetTable({
  rows, onAssess, onQueue, onDrift, onEdit, onDelete, onStatusChange, busy, queueBusy = false,
}: {
  rows: Asset[];
  onAssess: (asset: Asset) => void;
  onQueue?: (asset: Asset) => void;
  onDrift?: (asset: Asset) => void;
  onEdit?: (asset: Asset) => void;
  onDelete?: (asset: Asset) => void;
  onStatusChange?: (asset: Asset, nextStatus: string) => void;
  busy: boolean;
  queueBusy?: boolean;
}) {
  return <div className="table-wrap"><table className="data-table"><thead><tr><th>ASSET</th><th>ENVIRONMENT</th><th>OWNER</th><th>CRITICALITY</th><th>AUTHORIZATION</th><th>STATUS</th><th /></tr></thead><tbody>{rows.map((asset) => {
    const expired = isAuthorizationExpired(asset.authorization_expires_at);
    const expiringSoon = !expired && asset.status === "active" && isAuthorizationExpiringSoon(asset.authorization_expires_at);
    const actionable = asset.status === "active" && !expired;
    return <tr key={asset.id}><td><div className="asset-name"><span><Globe2 size={14} /></span><div><b>{asset.name}</b><small>{asset.hostname}</small></div></div></td><td><span className="env-chip">{asset.environment}</span></td><td>{asset.owner}</td><td><span className="criticality-value">{asset.criticality.toFixed(1)}×</span></td><td><div className="auth-date"><CalendarClock size={12} /><span>{dateLabel(asset.authorization_expires_at)}</span>{expiringSoon && <span className="auth-expiring-badge">SOON</span>}</div><small className="auth-ref">{asset.authorization_reference}</small></td><td>{onStatusChange && !expired ? <select className="asset-status-select" aria-label={"Status for " + asset.hostname} value={asset.status} onChange={(event) => onStatusChange(asset, event.target.value)} disabled={busy}><option value="active">active</option><option value="paused">paused</option><option value="inactive">inactive</option></select> : <span className={"asset-status " + (expired ? "inactive" : asset.status)}><i />{expired ? "expired" : asset.status}</span>}</td><td><div className="table-action-group"><button className="table-action" onClick={() => onAssess(asset)} disabled={busy || !actionable}><ScanLine size={13} /> ASSESS</button>{onQueue && <button className="table-action" onClick={() => onQueue(asset)} disabled={queueBusy || !actionable}><Clock size={12} /> QUEUE</button>}{onDrift && <button className="table-action" onClick={() => onDrift(asset)} disabled={busy}><GitCompareArrows size={12} /> DRIFT</button>}{onEdit && <button className="table-action" aria-label={"Edit " + asset.hostname} onClick={() => onEdit(asset)} disabled={busy}><Pencil size={12} /> EDIT</button>}{onDelete && <button className="table-action danger" aria-label={"Delete " + asset.hostname} onClick={() => onDelete(asset)} disabled={busy}><Trash2 size={12} /></button>}</div></td></tr>;
  })}</tbody></table></div>;
}
function RiskTrendChart({ assessments, selectedId, onSelect }: { assessments: Assessment[]; selectedId: string | null; onSelect: (id: string) => void }) {
  const ordered = [...assessments].slice(0, 20).reverse();
  const width = 680;
  const height = 148;
  const padX = 28;
  const padY = 18;
  const plotW = width - padX * 2;
  const plotH = height - padY * 2;
  const points = ordered.map((item, idx) => {
    const x = ordered.length === 1 ? padX + plotW / 2 : padX + (idx / (ordered.length - 1)) * plotW;
    const clamped = Math.max(0, Math.min(100, item.score));
    const y = padY + plotH - (clamped / 100) * plotH;
    return { item, x, y };
  });
  const linePath = points.map((p, idx) => (idx === 0 ? "M" : "L") + p.x.toFixed(1) + "," + p.y.toFixed(1)).join(" ");
  const areaPath = linePath + ` L${points[points.length - 1].x.toFixed(1)},${(padY + plotH).toFixed(1)} L${points[0].x.toFixed(1)},${(padY + plotH).toFixed(1)} Z`;
  return (
    <div className="trend-card">
      <div className="trend-head">
        <span>RISK SCORE TREND · LAST {ordered.length} ASSESSMENTS (LOWER IS SAFER)</span>
        <small>Click any data point to open its evidence</small>
      </div>
      <svg className="trend-svg" viewBox={`0 0 ${width} ${height}`} role="img" aria-label="Assessment risk score trend chart">
        {[0, 25, 50, 75, 100].map((tick) => {
          const y = padY + plotH - (tick / 100) * plotH;
          return <g key={tick}><line x1={padX} x2={width - padX} y1={y} y2={y} className="trend-grid-line" /><text x={4} y={y + 3} className="trend-axis-label">{tick}</text></g>;
        })}
        <path d={areaPath} className="trend-area" />
        <path d={linePath} className="trend-line" />
        {points.map(({ item, x, y }) => {
          const active = item.id === selectedId;
          return (
            <circle key={item.id} cx={x} cy={y} r={active ? 6 : 4} className={"trend-dot " + severityClass(item.risk_level) + (active ? " active" : "")} onClick={() => onSelect(item.id)}>
              <title>{item.target} · {item.score}/100 ({item.risk_level}) · {dateTimeLabel(item.created_at)}</title>
            </circle>
          );
        })}
      </svg>
    </div>
  );
}
function AssessmentEvidencePanel({
  assessment, canExport, canCreateTasks, busy, onExportMd, onExportJson, onExportSarif, onBulkCreateTasks,
}: {
  assessment: Assessment;
  canExport: boolean;
  canCreateTasks: boolean;
  busy: boolean;
  onExportMd: () => void;
  onExportJson: () => void;
  onExportSarif: () => void;
  onBulkCreateTasks: () => void;
}) {
  const tls = (assessment.evidence?.tls ?? {}) as Record<string, unknown>;
  const web = (assessment.evidence?.web ?? {}) as Record<string, unknown>;
  const dns = (assessment.evidence?.dns ?? {}) as Record<string, unknown>;
  const riskExp = (assessment.evidence?.risk_explanation ?? {}) as Record<string, unknown>;
  const drivers = Array.isArray(riskExp.drivers) ? (riskExp.drivers as { code: string; severity: string; weighted_points: number; confidence?: number }[]) : [];
  const observedHeaders = (web.observed_headers ?? {}) as Record<string, string>;
  const headerEntries = Object.entries(observedHeaders);
  return (
    <div className="evidence-panel printable-report">
      <div className="section-title-row">
        <div>
          <span className="evidence-eyebrow">EVIDENCE INSPECTOR · {assessment.id}</span>
          <h3 className="evidence-title">{assessment.target} · Score {assessment.score}/100 <span className={"severity-chip " + severityClass(assessment.risk_level)}>{assessment.risk_level}</span></h3>
        </div>
        <div className="header-actions no-print">
          {canCreateTasks && (assessment.findings?.length ?? 0) > 0 && (
            <button className="table-action" onClick={onBulkCreateTasks} disabled={busy}><Plus size={12} /> TRACK ALL FINDINGS</button>
          )}
          <button className="table-action" type="button" onClick={() => window.print()}><Printer size={12} /> PRINT / PDF</button>
          {canExport && (
            <>
              <button className="button-small" onClick={onExportMd} disabled={busy}><Download size={12} /> MARKDOWN (.MD)</button>
              <button className="table-action" onClick={onExportJson} disabled={busy}><Download size={12} /> JSON</button>
              <button className="table-action" onClick={onExportSarif} disabled={busy}><Download size={12} /> SARIF 2.1.0</button>
            </>
          )}
        </div>
      </div>
      <div className="diagnostics-grid">
        <article className="diag-card">
          <div className="diag-card-head"><b>TLS &amp; CERTIFICATE</b><span className={"diag-pill " + (tls.error ? "warn" : "ok")}>{String(tls.protocol ?? (tls.error ? "ERROR" : "UNKNOWN"))}</span></div>
          <dl className="diag-list">
            <div><dt>Cipher suite</dt><dd><code>{String(tls.cipher ?? "—")}{tls.cipher_bits ? ` (${tls.cipher_bits}-bit)` : ""}</code></dd></div>
            <div><dt>Subject CN</dt><dd><code>{String(tls.subject_cn ?? "—")}</code></dd></div>
            <div><dt>Issuer CN</dt><dd><code>{String(tls.issuer_cn ?? "—")}</code></dd></div>
            <div><dt>SAN entries</dt><dd>{tls.san_count !== undefined && tls.san_count !== null ? String(tls.san_count) : "—"}</dd></div>
            <div><dt>Days remaining</dt><dd>{tls.certificate_days_remaining !== undefined && tls.certificate_days_remaining !== null ? String(tls.certificate_days_remaining) + " days" : "—"}</dd></div>
            <div><dt>Expires</dt><dd>{tls.certificate_expires_at ? dateTimeLabel(String(tls.certificate_expires_at)) : "—"}</dd></div>
          </dl>
        </article>
        <article className="diag-card">
          <div className="diag-card-head"><b>HTTP TRANSPORT &amp; DNS MATRIX</b><span className={"diag-pill " + (web.status_code ? "ok" : "muted")}>{String(web.http_version ?? "HTTP")} {String(web.status_code ?? "—")}</span></div>
          <dl className="diag-list">
            <div><dt>Connected IP</dt><dd><code>{String(web.connected_address ?? "—")}</code></dd></div>
            <div><dt>Set-Cookie count</dt><dd>{web.cookie_count !== undefined && web.cookie_count !== null ? String(web.cookie_count) : "0"}</dd></div>
            <div><dt>SPF</dt><dd>{dns.spf === true ? `Present (${String(dns.spf_record_count ?? 1)})` : dns.spf === false ? "Missing" : "—"}</dd></div>
            <div><dt>DMARC</dt><dd>{dns.dmarc === true ? `Present (${String(dns.dmarc_policy ?? "policy set")})` : dns.dmarc === false ? "Missing" : "—"}</dd></div>
            <div><dt>CAA / MX</dt><dd>{dns.caa === true ? `CAA (${String(dns.caa_source ?? "set")})` : dns.caa === false ? "No CAA" : "—"} · {dns.mx === true ? "MX ok" : dns.mx === false ? "No MX" : "—"}</dd></div>
            <div><dt>MTA-STS / TLS-RPT</dt><dd>{dns.mta_sts === true ? "MTA-STS ok" : dns.mta_sts === false ? "No MTA-STS" : "—"} · {dns.tls_rpt === true ? "TLS-RPT ok" : dns.tls_rpt === false ? "No TLS-RPT" : "—"}</dd></div>
          </dl>
        </article>
      </div>
      <div className="evidence-headers-box">
        <b>RISK SCORE EXPLAINABILITY &amp; TOP DRIVERS</b>
        <div className="risk-model-meta">
          <span>Model: <code>{String(riskExp.model ?? "sentinel-exponential-v2")}</code></span>
          {riskExp.raw_weighted_points !== undefined && <span>Weighted points: <b>{String(riskExp.raw_weighted_points)}</b></span>}
          {riskExp.asset_criticality_multiplier !== undefined && <span>Criticality: <b>{String(riskExp.asset_criticality_multiplier)}×</b></span>}
          {riskExp.unique_findings !== undefined && <span>Unique findings: <b>{String(riskExp.unique_findings)}</b></span>}
        </div>
        {drivers.length ? (
          <div className="drivers-list">
            {drivers.map((drv) => {
              const maxPts = Math.max(1, drivers[0]?.weighted_points ?? 1);
              return (
                <div className="summary-bar-row" key={drv.code}>
                  <code>{drv.code}</code>
                  <div className="summary-bar-track"><i style={{ width: Math.round((drv.weighted_points / maxPts) * 100) + "%" }} /></div>
                  <span>{drv.weighted_points} pts</span>
                </div>
              );
            })}
          </div>
        ) : <p className="panel-intro">No weighted risk drivers recorded for this snapshot.</p>}
      </div>
      <div className="evidence-headers-box">
        <b>SANITIZED OBSERVED HTTP HEADERS ({headerEntries.length})</b>
        {headerEntries.length ? (
          <div className="table-wrap">
            <table className="data-table compact-table">
              <thead><tr><th>HEADER</th><th>OBSERVED VALUE (ALLOWLISTED)</th></tr></thead>
              <tbody>{headerEntries.map(([name, val]) => <tr key={name}><td><code>{name}</code></td><td><code className="header-val-code">{val}</code></td></tr>)}</tbody>
            </table>
          </div>
        ) : <p className="panel-intro">No allowlisted security headers were recorded in this snapshot (cookie values and credentials are never stored).</p>}
      </div>
    </div>
  );
}
function Field({ label, value, onChange, placeholder, required = false }: { label: string; value: string; onChange: (value: string) => void; placeholder?: string; required?: boolean }) {
  return <label className="field-label">{label}<input value={value} onChange={(event) => onChange(event.target.value)} placeholder={placeholder} required={required} /></label>;
}
function SummaryTile({ label, value }: { label: string; value: number }) {
  return <div className="summary-tile"><span>{label}</span><b>{value}</b></div>;
}
function RemediationMini({ task }: { task: Remediation }) {
  return <div className="mini-task"><div className={"mini-dot " + severityClass(task.severity)} /><div><b>{task.finding_code}</b><span>{task.title}</span></div><small>{task.status.replace("_", " ")}</small></div>;
}