import {
  localApplyAllFixes,
  localApproveLease,
  localContainTelemetry,
  localGenerateMarkdownReport,
  localGetAudit,
  localGetOverview,
  localListJitLeases,
  localListScenarios,
  localListTelemetry,
  localRemediateFinding,
  localRequestJitAccess,
  localRevokeLease,
  localScanCustom,
  localSimulateTelemetry,
} from "./localEngine";

export const CONFIGURED_API_BASE = process.env.NEXT_PUBLIC_API_URL?.replace(/\/$/, "") || "";
export const API_BASE = CONFIGURED_API_BASE || "http://127.0.0.1:8000";

export interface ScenarioSummary {
  scenario_id: string;
  name: string;
  description: string;
  framework: string;
  readiness_score: number;
  certification_status: "READY" | "CONDITIONAL" | "BLOCKED";
  findings_count: number;
}

export interface BaselineFinding {
  finding_id: string;
  control_id: string;
  framework_ref: string;
  category: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
  provider: string;
  resource_id: string;
  resource_name: string;
  title: string;
  detail: string;
  remediation_summary: string;
  remediable: boolean;
}

export interface BaselineAssessment {
  scenario_id: string;
  scenario_name: string;
  readiness_score: number;
  certification_status: "READY" | "CONDITIONAL" | "BLOCKED";
  total_controls_evaluated: number;
  passed_controls: number;
  failed_controls: number;
  estimated_manual_review_hours_saved: number;
  severity_counts: Record<string, number>;
  findings: BaselineFinding[];
}

export interface GraphNode {
  id: string;
  label: string;
  node_type: "identity" | "federation" | "role" | "policy" | "network" | "kms" | "asset";
  provider: string;
  risk_level: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
  metadata: Record<string, unknown>;
}

export interface GraphEdge {
  source: string;
  target: string;
  relation: string;
  risky: boolean;
}

export interface AttackPath {
  path_id: string;
  entry_node: string;
  target_crown_jewel: string;
  hops: string[];
  hop_labels: string[];
  risk_score: number;
  summary: string;
}

export interface AttackGraphResult {
  nodes: GraphNode[];
  edges: GraphEdge[];
  attack_paths: AttackPath[];
  blast_radius_percentage: number;
}

export interface TelemetryAnomaly {
  event: {
    event_id: string;
    timestamp: string;
    actor: string;
    provider: string;
    action: string;
    source_ip: string;
    geo_country: string;
    hour_utc: number;
    travel_kmh: number;
    assume_role_depth: number;
    api_calls_per_min: number;
    failed_mfa_count: number;
    kms_decrypt_count: number;
  };
  is_anomaly: boolean;
  anomaly_score: number;
  risk_severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
  explanation: string[];
  recommended_containment: string;
  contained: boolean;
}

export interface ScenarioOverview {
  snapshot: {
    scenario_id: string;
    name: string;
    description: string;
    framework: string;
  };
  assessment: BaselineAssessment;
  graph: AttackGraphResult;
  anomalies: TelemetryAnomaly[];
}

export interface RemediationSuggestion {
  finding_id: string;
  control_id: string;
  explanation: string;
  before_snippet: string;
  after_snippet: string;
  terraform_patch: string;
  opa_verified: boolean;
  verification_note: string;
  score_after_fix: number;
}

export interface JITLease {
  lease_id: string;
  requester: string;
  role_id: string;
  provider: string;
  ticket_id: string;
  justification: string;
  status: "PENDING" | "ACTIVE" | "REVOKED" | "DENIED" | "EXPIRED";
  conditional_access_checks: Record<string, boolean>;
  denial_reason?: string | null;
  created_at: string;
  expires_at?: string | null;
  revoked_at?: string | null;
  ephemeral_token_preview?: string | null;
}

export interface AuditEntry {
  seq: number;
  timestamp: string;
  actor: string;
  action: string;
  target: string;
  outcome: string;
  details: Record<string, unknown>;
  prev_hash: string;
  entry_hash: string;
}

let useStandaloneSandbox: boolean | null = null;

export function isStandaloneMode(): boolean {
  return useStandaloneSandbox === true;
}

async function dispatchLocal(path: string, init?: RequestInit): Promise<unknown> {
  const method = (init?.method || "GET").toUpperCase();
  const body = init?.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : {};

  if (path === "/api/scenarios") return localListScenarios();

  const overviewMatch = path.match(/^\/api\/scenarios\/([^/]+)\/overview$/);
  if (overviewMatch) return localGetOverview(overviewMatch[1]);

  if (path === "/api/scan/custom" && method === "POST") {
    return localScanCustom(String(body.name || "Custom Scan"), String(body.raw_json || ""));
  }

  const applyAllMatch = path.match(/^\/api\/remediate\/([^/]+)\/apply-all$/);
  if (applyAllMatch && method === "POST") return localApplyAllFixes(applyAllMatch[1]);

  const remMatch = path.match(/^\/api\/remediate\/([^/]+)\/([^/]+)$/);
  if (remMatch && method === "POST") return localRemediateFinding(remMatch[1], remMatch[2]);

  if (path === "/api/jit/leases") return localListJitLeases();
  if (path === "/api/jit/request" && method === "POST") {
    return localRequestJitAccess(body as Parameters<typeof localRequestJitAccess>[0]);
  }
  const approveMatch = path.match(/^\/api\/jit\/([^/]+)\/approve$/);
  if (approveMatch && method === "POST") {
    return localApproveLease(
      approveMatch[1],
      (body.ttl_override_seconds as number | null | undefined) ?? null
    );
  }
  const revokeMatch = path.match(/^\/api\/jit\/([^/]+)\/revoke$/);
  if (revokeMatch && method === "POST") return localRevokeLease(revokeMatch[1]);

  if (path === "/api/audit") return localGetAudit();
  if (path === "/api/telemetry") return localListTelemetry();
  if (path === "/api/telemetry/simulate" && method === "POST") {
    return localSimulateTelemetry(body as { mode: string; actor: string; provider: string });
  }
  const containMatch = path.match(/^\/api\/telemetry\/([^/]+)\/contain$/);
  if (containMatch && method === "POST") return localContainTelemetry(containMatch[1]);

  throw new Error(`Unsupported endpoint in sandbox mode: ${method} ${path}`);
}

function shouldTryRemoteBackend(): boolean {
  if (CONFIGURED_API_BASE) return true;
  if (typeof window === "undefined") return false;
  return window.location.hostname === "localhost" || window.location.hostname === "127.0.0.1";
}

export async function apiFetch<T>(path: string, init?: RequestInit): Promise<T> {
  if (useStandaloneSandbox !== true && shouldTryRemoteBackend()) {
    try {
      const res = await fetch(`${API_BASE}${path}`, {
        ...init,
        headers: {
          "Content-Type": "application/json",
          ...(init?.headers || {}),
        },
        cache: "no-store",
      });
      if (!res.ok) {
        const text = await res.text();
        throw new Error(text || `Request failed with status ${res.status}`);
      }
      useStandaloneSandbox = false;
      return (await res.json()) as T;
    } catch (err) {
      // Only fall back on network errors; surface validation errors from a live backend
      if (err instanceof TypeError || !CONFIGURED_API_BASE) {
        useStandaloneSandbox = true;
      } else {
        throw err;
      }
    }
  } else {
    useStandaloneSandbox = true;
  }

  return (await dispatchLocal(path, init)) as T;
}

export async function downloadReportMarkdown(scenarioId: string): Promise<void> {
  let content = "";
  if (useStandaloneSandbox !== true && shouldTryRemoteBackend()) {
    try {
      const res = await fetch(`${API_BASE}/api/scenarios/${scenarioId}/report`);
      if (res.ok) {
        content = await res.text();
      }
    } catch {
      // fallback to local report generator
    }
  }
  if (!content) {
    content = localGenerateMarkdownReport(scenarioId);
  }
  const blob = new Blob([content], { type: "text/markdown;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `StratumIAM-${scenarioId}-report.md`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}
