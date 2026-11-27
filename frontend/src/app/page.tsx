"use client";

import React, { useCallback, useEffect, useState } from "react";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Clock,
  Download,
  FileCode2,
  KeyRound,
  Lock,
  Network,
  Play,
  RefreshCw,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Upload,
  XCircle,
} from "lucide-react";
import { AttackGraphView } from "@/components/AttackGraphView";
import {
  API_BASE,
  AuditEntry,
  BaselineFinding,
  JITLease,
  RemediationSuggestion,
  ScenarioOverview,
  ScenarioSummary,
  TelemetryAnomaly,
  apiFetch,
} from "@/lib/api";

type TabId = "cspm" | "graph" | "jit" | "ai_siem" | "upload";

const SAMPLE_IAM_JSON = `{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": "*",
      "Resource": "*"
    }
  ]
}`;

const SAMPLE_TF_JSON = `{
  "planned_values": {
    "root_module": {
      "resources": [
        {
          "type": "aws_security_group",
          "name": "legacy_erp_db_sg",
          "values": {
            "ingress": [{ "from_port": 5432, "cidr_blocks": ["0.0.0.0/0"] }]
          }
        },
        {
          "type": "aws_s3_bucket",
          "name": "erp_finance_exports",
          "values": {
            "bucket": "prod-erp-finance-exports",
            "acl": "public-read"
          }
        }
      ]
    }
  }
}`;

export default function AegisDashboardPage() {
  const [scenarios, setScenarios] = useState<ScenarioSummary[]>([]);
  const [selectedScenarioId, setSelectedScenarioId] = useState<string>("healthcare_migration");
  const [overview, setOverview] = useState<ScenarioOverview | null>(null);
  const [activeTab, setActiveTab] = useState<TabId>("cspm");
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);

  // Remediation Drawer State
  const [remediation, setRemediation] = useState<RemediationSuggestion | null>(null);
  const [remediatingId, setRemediatingId] = useState<string | null>(null);
  const [hardenedBanner, setHardenedBanner] = useState<{
    before: number;
    after: number;
    status: string;
  } | null>(null);

  // JIT PAM & Audit State
  const [leases, setLeases] = useState<JITLease[]>([]);
  const [auditEntries, setAuditEntries] = useState<AuditEntry[]>([]);
  const [auditValid, setAuditValid] = useState<boolean>(true);
  const [nowMs, setNowMs] = useState<number>(Date.now());
  const [jitForm, setJitForm] = useState({
    requester: "priya.sre@corp-health.org",
    role_id: "AWS-CloudOps-BreakGlass-Role",
    provider: "AWS",
    duration_minutes: 15,
    ticket_id: "CHG-7042",
    justification: "Rotate production KMS CMK policy for baseline compliance",
    mfa_verified: true,
    device_compliant: true,
    source_ip_trusted: true,
  });

  // Telemetry & Custom Upload State
  const [anomalies, setAnomalies] = useState<TelemetryAnomaly[]>([]);
  const [customName, setCustomName] = useState("PR-412 Terraform Security Gate");
  const [customJson, setCustomJson] = useState(SAMPLE_TF_JSON);

  const loadScenario = useCallback(async (sid: string) => {
    setLoading(true);
    setError(null);
    setHardenedBanner(null);
    try {
      const [scenList, ov, leaseList, auditData] = await Promise.all([
        apiFetch<ScenarioSummary[]>("/api/scenarios"),
        apiFetch<ScenarioOverview>(`/api/scenarios/${sid}/overview`),
        apiFetch<JITLease[]>("/api/jit/leases"),
        apiFetch<{ chain_verification: { valid: boolean }; entries: AuditEntry[] }>("/api/audit"),
      ]);
      setScenarios(scenList);
      setOverview(ov);
      setAnomalies(ov.anomalies);
      setLeases(leaseList);
      setAuditEntries(auditData.entries);
      setAuditValid(auditData.chain_verification.valid);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to connect to AegisIAM backend");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadScenario(selectedScenarioId);
  }, [selectedScenarioId, loadScenario]);

  // Live 1s ticker for JIT countdowns + auto-refresh when lease expires
  useEffect(() => {
    const timer = setInterval(() => setNowMs(Date.now()), 1000);
    return () => clearInterval(timer);
  }, []);

  const refreshJitAndAudit = async () => {
    const [leaseList, auditData] = await Promise.all([
      apiFetch<JITLease[]>("/api/jit/leases"),
      apiFetch<{ chain_verification: { valid: boolean }; entries: AuditEntry[] }>("/api/audit"),
    ]);
    setLeases(leaseList);
    setAuditEntries(auditData.entries);
    setAuditValid(auditData.chain_verification.valid);
  };

  const handleAiFix = async (finding: BaselineFinding) => {
    if (!overview) return;
    setRemediatingId(finding.finding_id);
    try {
      const res = await apiFetch<RemediationSuggestion>(
        `/api/remediate/${overview.assessment.scenario_id}/${finding.finding_id}`,
        { method: "POST" }
      );
      setRemediation(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to generate remediation");
    } finally {
      setRemediatingId(null);
    }
  };

  const handleSimulateFullHardening = async () => {
    if (!overview) return;
    try {
      const res = await apiFetch<{
        before_score: number;
        after_score: number;
        after_status: string;
        hardened_assessment: ScenarioOverview["assessment"];
        hardened_graph: ScenarioOverview["graph"];
      }>(`/api/remediate/${overview.assessment.scenario_id}/apply-all`, { method: "POST" });
      setHardenedBanner({
        before: res.before_score,
        after: res.after_score,
        status: res.after_status,
      });
      setOverview({
        ...overview,
        assessment: res.hardened_assessment,
        graph: res.hardened_graph,
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : "Hardening simulation failed");
    }
  };

  const handleJitSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    await apiFetch<JITLease>("/api/jit/request", {
      method: "POST",
      body: JSON.stringify(jitForm),
    });
    await refreshJitAndAudit();
  };

  const handleApproveLease = async (leaseId: string, ttlSeconds?: number) => {
    await apiFetch<JITLease>(`/api/jit/${leaseId}/approve`, {
      method: "POST",
      body: JSON.stringify({
        approver: "secops-lead@enterprise.com",
        ttl_override_seconds: ttlSeconds ?? null,
      }),
    });
    await refreshJitAndAudit();
    if (ttlSeconds) {
      setTimeout(() => {
        refreshJitAndAudit().catch(() => undefined);
      }, (ttlSeconds + 2) * 1000);
    }
  };

  const handleRevokeLease = async (leaseId: string) => {
    await apiFetch<JITLease>(`/api/jit/${leaseId}/revoke`, { method: "POST" });
    await refreshJitAndAudit();
  };

  const handleSimulateTelemetry = async (mode: "attack" | "normal") => {
    await apiFetch<TelemetryAnomaly>("/api/telemetry/simulate", {
      method: "POST",
      body: JSON.stringify({
        mode,
        actor: mode === "attack" ? "alex.vendor@partner-sec.io" : "priya.sre@corp-health.org",
        provider: mode === "attack" ? "AWS" : "AZURE",
      }),
    });
    const list = await apiFetch<TelemetryAnomaly[]>("/api/telemetry");
    setAnomalies(list);
  };

  const handleContainEvent = async (eventId: string) => {
    await apiFetch(`/api/telemetry/${eventId}/contain`, { method: "POST" });
    const list = await apiFetch<TelemetryAnomaly[]>("/api/telemetry");
    setAnomalies(list);
    await refreshJitAndAudit();
  };

  const handleCustomScan = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    try {
      const res = await apiFetch<{ scenario_id: string }>("/api/scan/custom", {
        method: "POST",
        body: JSON.stringify({ name: customName, raw_json: customJson }),
      });
      setSelectedScenarioId(res.scenario_id);
      setActiveTab("cspm");
      await loadScenario(res.scenario_id);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Invalid JSON payload");
    }
  };

  const assessment = overview?.assessment;
  const graph = overview?.graph;
  const activeAnomaliesCount = anomalies.filter((a) => a.is_anomaly && !a.contained).length;

  return (
    <div className="min-h-screen bg-[#070b14] text-slate-100">
      {/* Top Navigation */}
      <header className="sticky top-0 z-30 border-b border-slate-800/80 bg-[#070b14]/90 backdrop-blur-md">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-4 px-5 py-3.5">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-gradient-to-br from-cyan-500 to-blue-600 shadow-lg shadow-cyan-500/20">
              <ShieldCheck className="h-5 w-5 text-white" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h1 className="text-lg font-bold tracking-tight text-white">AegisIAM</h1>
                <span className="rounded-full border border-cyan-500/40 bg-cyan-500/10 px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wider text-cyan-300">
                  Live Enterprise Sandbox
                </span>
              </div>
              <p className="text-xs text-slate-400">
                Multi-Cloud IAM Automation · Minimum Security Baselines · AI Security Copilot
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <select
              value={selectedScenarioId}
              onChange={(e) => setSelectedScenarioId(e.target.value)}
              className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs font-medium text-slate-200 focus:border-cyan-500 focus:outline-none"
            >
              {scenarios.map((s) => (
                <option key={s.scenario_id} value={s.scenario_id}>
                  {s.name} ({s.readiness_score}%)
                </option>
              ))}
            </select>

            <button
              onClick={handleSimulateFullHardening}
              disabled={!overview}
              className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-3 py-2 text-xs font-semibold text-white transition hover:bg-emerald-500 disabled:opacity-50"
            >
              <Sparkles className="h-3.5 w-3.5" />
              Simulate Full Hardening
            </button>

            <a
              href={`${API_BASE}/api/scenarios/${selectedScenarioId}/report`}
              download={`aegisiam-${selectedScenarioId}-report.md`}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs font-medium text-slate-200 transition hover:border-slate-500"
            >
              <Download className="h-3.5 w-3.5 text-cyan-400" />
              Infosec Report (.md)
            </a>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-7xl space-y-6 px-5 py-6">
        {error && (
          <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-sm text-rose-200">
            {error} — Ensure the FastAPI backend is running at <code className="font-mono">{API_BASE}</code>.
          </div>
        )}

        {hardenedBanner && (
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-emerald-500/40 bg-emerald-500/10 px-4 py-3 text-xs text-emerald-200">
            <div>
              <span className="font-semibold text-emerald-300">
                Zero-Trust Baseline Hardening Simulated:
              </span>{" "}
              Readiness improved from <strong>{hardenedBanner.before}%</strong> to{" "}
              <strong>{hardenedBanner.after}% ({hardenedBanner.status})</strong>. All standing admins
              converted to JIT PAM and SAML/KMS/Network baselines enforced.
            </div>
            <button
              onClick={() => loadScenario(selectedScenarioId)}
              className="inline-flex items-center gap-1 rounded border border-emerald-400/40 px-2.5 py-1 text-emerald-200 hover:bg-emerald-500/20"
            >
              <RefreshCw className="h-3 w-3" /> Reset Scenario
            </button>
          </div>
        )}

        {/* KPI Cards */}
        {assessment && graph && (
          <section className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
            <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
              <div className="flex items-center justify-between text-xs text-slate-400">
                <span>Infosec Baseline Readiness</span>
                <Shield className="h-4 w-4 text-cyan-400" />
              </div>
              <div className="mt-2 flex items-baseline gap-2.5">
                <span className="text-3xl font-bold text-white">{assessment.readiness_score}%</span>
                <span
                  className={`rounded-full px-2 py-0.5 text-[10px] font-bold ${
                    assessment.certification_status === "READY"
                      ? "bg-emerald-500/20 text-emerald-300"
                      : assessment.certification_status === "CONDITIONAL"
                      ? "bg-amber-500/20 text-amber-300"
                      : "bg-rose-500/20 text-rose-300"
                  }`}
                >
                  {assessment.certification_status}
                </span>
              </div>
              <p className="mt-1 text-xs text-slate-400">
                {assessment.passed_controls}/{assessment.total_controls_evaluated} OPA controls passing
              </p>
            </div>

            <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
              <div className="flex items-center justify-between text-xs text-slate-400">
                <span>Crown-Jewel Blast Radius</span>
                <Network className="h-4 w-4 text-rose-400" />
              </div>
              <div className="mt-2 text-3xl font-bold text-white">{graph.blast_radius_percentage}%</div>
              <p className="mt-1 text-xs text-slate-400">
                {graph.attack_paths.length} transitive attack paths detected
              </p>
            </div>

            <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
              <div className="flex items-center justify-between text-xs text-slate-400">
                <span>Infosec Review Time Saved</span>
                <Clock className="h-4 w-4 text-emerald-400" />
              </div>
              <div className="mt-2 text-3xl font-bold text-white">
                ~{assessment.estimated_manual_review_hours_saved}h
              </div>
              <p className="mt-1 text-xs text-slate-400">
                Automated pre-certification vs. manual review
              </p>
            </div>

            <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
              <div className="flex items-center justify-between text-xs text-slate-400">
                <span>Active ML Threat Anomalies</span>
                <Activity className="h-4 w-4 text-amber-400" />
              </div>
              <div className="mt-2 text-3xl font-bold text-white">{activeAnomaliesCount}</div>
              <p className="mt-1 text-xs text-slate-400">
                Isolation Forest scoring CloudTrail & Entra logs
              </p>
            </div>
          </section>
        )}

        {/* Navigation Tabs */}
        <nav className="flex flex-wrap gap-2 border-b border-slate-800 pb-3">
          {[
            { id: "cspm", label: "Baseline CSPM & AI Fixes", icon: ShieldAlert },
            { id: "graph", label: "IAM Attack-Path Graph", icon: Network },
            { id: "jit", label: "JIT PAM & Audit Chain", icon: KeyRound },
            { id: "ai_siem", label: "AI Security Analytics (SIEM)", icon: Activity },
            { id: "upload", label: "Scan Terraform / IAM JSON", icon: Upload },
          ].map((tab) => {
            const Icon = tab.icon;
            const active = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                onClick={() => setActiveTab(tab.id as TabId)}
                className={`inline-flex items-center gap-2 rounded-lg px-3.5 py-2 text-xs font-semibold transition ${
                  active
                    ? "bg-cyan-500/20 text-cyan-200 ring-1 ring-cyan-500/50"
                    : "bg-slate-900/60 text-slate-400 hover:bg-slate-800 hover:text-slate-200"
                }`}
              >
                <Icon className="h-3.5 w-3.5" />
                {tab.label}
              </button>
            );
          })}
        </nav>

        {loading && !overview ? (
          <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-10 text-center text-sm text-slate-400">
            Running OPA Minimum Security Baselines & Graph Analyzer...
          </div>
        ) : (
          <>
            {/* TAB 1: CSPM BASELINE FINDINGS */}
            {activeTab === "cspm" && assessment && (
              <section className="space-y-4">
                <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-4">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <h2 className="text-base font-semibold text-white">
                        {overview?.snapshot.name}
                      </h2>
                      <p className="text-xs text-slate-400">{overview?.snapshot.description}</p>
                    </div>
                    <span className="rounded-md border border-slate-700 bg-slate-950 px-2.5 py-1 font-mono text-[11px] text-cyan-300">
                      {overview?.snapshot.framework}
                    </span>
                  </div>
                </div>

                {assessment.findings.length === 0 ? (
                  <div className="flex items-center gap-3 rounded-xl border border-emerald-500/30 bg-emerald-500/10 p-6 text-emerald-200">
                    <CheckCircle2 className="h-6 w-6 text-emerald-400" />
                    <div>
                      <div className="font-semibold">All Minimum Security Baseline Controls Passed</div>
                      <div className="text-xs text-emerald-300/80">
                        Environment meets certification criteria for go-live.
                      </div>
                    </div>
                  </div>
                ) : (
                  <div className="space-y-3">
                    {assessment.findings.map((f) => (
                      <div
                        key={f.finding_id}
                        className="flex flex-col justify-between gap-4 rounded-xl border border-slate-800 bg-slate-900/60 p-4 md:flex-row md:items-center"
                      >
                        <div className="space-y-1.5">
                          <div className="flex flex-wrap items-center gap-2">
                            <span
                              className={`rounded px-2 py-0.5 text-[10px] font-bold ${
                                f.severity === "CRITICAL"
                                  ? "bg-rose-500/20 text-rose-300"
                                  : f.severity === "HIGH"
                                  ? "bg-orange-500/20 text-orange-300"
                                  : "bg-amber-500/20 text-amber-300"
                              }`}
                            >
                              {f.severity}
                            </span>
                            <span className="font-mono text-xs text-cyan-300">{f.control_id}</span>
                            <span className="rounded bg-slate-800 px-2 py-0.5 text-[10px] text-slate-300">
                              {f.provider} · {f.category}
                            </span>
                            <span className="text-[11px] text-slate-400">{f.framework_ref}</span>
                          </div>
                          <h3 className="text-sm font-semibold text-white">
                            {f.title}{" "}
                            <span className="font-mono text-xs font-normal text-slate-400">
                              ({f.resource_name})
                            </span>
                          </h3>
                          <p className="text-xs text-slate-300">{f.detail}</p>
                        </div>

                        <button
                          onClick={() => handleAiFix(f)}
                          disabled={remediatingId === f.finding_id}
                          className="shrink-0 inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/40 bg-cyan-500/15 px-3.5 py-2 text-xs font-semibold text-cyan-200 transition hover:bg-cyan-500/25"
                        >
                          <Sparkles className="h-3.5 w-3.5" />
                          {remediatingId === f.finding_id ? "Verifying OPA..." : "AI Fix + OPA Verify"}
                        </button>
                      </div>
                    ))}
                  </div>
                )}
              </section>
            )}

            {/* TAB 2: ATTACK GRAPH */}
            {activeTab === "graph" && graph && (
              <section className="rounded-xl border border-slate-800 bg-slate-900/50 p-5">
                <AttackGraphView graph={graph} />
              </section>
            )}

            {/* TAB 3: JIT PAM & IMMUTABLE AUDIT CHAIN */}
            {activeTab === "jit" && (
              <section className="grid grid-cols-1 gap-6 lg:grid-cols-12">
                <form
                  onSubmit={handleJitSubmit}
                  className="space-y-4 rounded-xl border border-slate-800 bg-slate-900/60 p-5 lg:col-span-5"
                >
                  <div className="flex items-center gap-2">
                    <Lock className="h-4 w-4 text-cyan-400" />
                    <h3 className="text-sm font-semibold text-white">
                      Request Ephemeral JIT Privileged Access
                    </h3>
                  </div>

                  <div className="grid grid-cols-2 gap-3 text-xs">
                    <label className="space-y-1">
                      <span className="text-slate-400">Principal / Identity</span>
                      <input
                        value={jitForm.requester}
                        onChange={(e) => setJitForm({ ...jitForm, requester: e.target.value })}
                        className="w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-2 text-slate-200"
                      />
                    </label>
                    <label className="space-y-1">
                      <span className="text-slate-400">Provider</span>
                      <select
                        value={jitForm.provider}
                        onChange={(e) => setJitForm({ ...jitForm, provider: e.target.value })}
                        className="w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-2 text-slate-200"
                      >
                        <option value="AWS">AWS STS</option>
                        <option value="AZURE">Azure Entra PIM</option>
                        <option value="SAP_CLOUD">SAP Cloud IAM</option>
                        <option value="GCP">GCP IAM</option>
                      </select>
                    </label>
                  </div>

                  <div className="grid grid-cols-2 gap-3 text-xs">
                    <label className="space-y-1">
                      <span className="text-slate-400">Target Privileged Role</span>
                      <input
                        value={jitForm.role_id}
                        onChange={(e) => setJitForm({ ...jitForm, role_id: e.target.value })}
                        className="w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-2 text-slate-200"
                      />
                    </label>
                    <label className="space-y-1">
                      <span className="text-slate-400">Ticket ID</span>
                      <input
                        value={jitForm.ticket_id}
                        onChange={(e) => setJitForm({ ...jitForm, ticket_id: e.target.value })}
                        className="w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-2 text-slate-200"
                      />
                    </label>
                  </div>

                  <label className="block space-y-1 text-xs">
                    <span className="text-slate-400">Business Justification</span>
                    <input
                      value={jitForm.justification}
                      onChange={(e) => setJitForm({ ...jitForm, justification: e.target.value })}
                      className="w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-2 text-slate-200"
                    />
                  </label>

                  <div className="space-y-2 rounded-lg border border-slate-800 bg-slate-950/70 p-3 text-xs">
                    <div className="font-semibold text-slate-300">
                      Zero-Trust Conditional Access Simulation
                    </div>
                    {[
                      { key: "mfa_verified", label: "FIDO2 / MFA Verified" },
                      { key: "device_compliant", label: "Intune / EDR Device Compliant" },
                      { key: "source_ip_trusted", label: "Corporate VPN / Trusted IP" },
                    ].map((chk) => (
                      <label key={chk.key} className="flex items-center gap-2 text-slate-300">
                        <input
                          type="checkbox"
                          checked={jitForm[chk.key as keyof typeof jitForm] as boolean}
                          onChange={(e) =>
                            setJitForm({ ...jitForm, [chk.key]: e.target.checked })
                          }
                          className="rounded border-slate-600"
                        />
                        {chk.label}
                      </label>
                    ))}
                  </div>

                  <button
                    type="submit"
                    className="w-full rounded-lg bg-cyan-600 py-2.5 text-xs font-semibold text-white transition hover:bg-cyan-500"
                  >
                    Submit Conditional Access & JIT Request
                  </button>
                </form>

                <div className="space-y-4 lg:col-span-7">
                  <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5">
                    <div className="mb-3 flex items-center justify-between">
                      <h3 className="text-sm font-semibold text-white">Active & Historical JIT Leases</h3>
                      <button
                        onClick={refreshJitAndAudit}
                        className="text-xs text-cyan-400 hover:underline"
                      >
                        Refresh
                      </button>
                    </div>
                    <div className="space-y-2.5">
                      {leases.map((lease) => {
                        const remainingSec =
                          lease.status === "ACTIVE" && lease.expires_at
                            ? Math.max(0, Math.floor((Date.parse(lease.expires_at) - nowMs) / 1000))
                            : null;
                        return (
                          <div
                            key={lease.lease_id}
                            className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-800 bg-slate-950/70 p-3 text-xs"
                          >
                            <div className="space-y-1">
                              <div className="flex items-center gap-2">
                                <span className="font-mono font-semibold text-cyan-300">
                                  {lease.lease_id}
                                </span>
                                <span
                                  className={`rounded px-1.5 py-0.5 text-[10px] font-bold ${
                                    lease.status === "ACTIVE"
                                      ? "bg-emerald-500/20 text-emerald-300"
                                      : lease.status === "PENDING"
                                      ? "bg-amber-500/20 text-amber-300"
                                      : lease.status === "DENIED"
                                      ? "bg-rose-500/20 text-rose-300"
                                      : "bg-slate-700 text-slate-300"
                                  }`}
                                >
                                  {lease.status}
                                </span>
                                <span className="text-slate-400">{lease.ticket_id}</span>
                              </div>
                              <div className="font-medium text-white">
                                {lease.requester} → <span className="text-cyan-200">{lease.role_id}</span>
                              </div>
                              {lease.ephemeral_token_preview && (
                                <div className="font-mono text-[11px] text-emerald-300">
                                  Token: {lease.ephemeral_token_preview}
                                  {remainingSec !== null && ` · Auto-revoke in ${remainingSec}s`}
                                </div>
                              )}
                              {lease.denial_reason && (
                                <div className="text-rose-300">{lease.denial_reason}</div>
                              )}
                            </div>

                            <div className="flex gap-2">
                              {lease.status === "PENDING" && (
                                <>
                                  <button
                                    onClick={() => handleApproveLease(lease.lease_id, 30)}
                                    className="rounded bg-emerald-600 px-2.5 py-1.5 font-semibold text-white hover:bg-emerald-500"
                                  >
                                    Approve (30s Demo TTL)
                                  </button>
                                  <button
                                    onClick={() => handleRevokeLease(lease.lease_id)}
                                    className="rounded border border-slate-700 px-2.5 py-1.5 text-slate-300 hover:bg-slate-800"
                                  >
                                    Deny
                                  </button>
                                </>
                              )}
                              {lease.status === "ACTIVE" && (
                                <button
                                  onClick={() => handleRevokeLease(lease.lease_id)}
                                  className="rounded bg-rose-600 px-2.5 py-1.5 font-semibold text-white hover:bg-rose-500"
                                >
                                  Revoke Now
                                </button>
                              )}
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  </div>

                  {/* Tamper-Evident Audit Chain */}
                  <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5">
                    <div className="mb-3 flex items-center justify-between">
                      <h3 className="text-sm font-semibold text-white">
                        SHA-256 Hash-Chained Immutable Audit Log
                      </h3>
                      <span
                        className={`rounded-full px-2.5 py-0.5 text-[10px] font-bold ${
                          auditValid
                            ? "bg-emerald-500/20 text-emerald-300"
                            : "bg-rose-500/20 text-rose-300"
                        }`}
                      >
                        {auditValid ? "CHAIN INTEGRITY VERIFIED" : "CHAIN TAMPERED"}
                      </span>
                    </div>
                    <div className="max-h-56 space-y-2 overflow-y-auto pr-1 text-xs">
                      {auditEntries.map((entry) => (
                        <div
                          key={entry.seq}
                          className="rounded border border-slate-800 bg-slate-950/80 px-3 py-2 font-mono text-[11px]"
                        >
                          <div className="flex justify-between text-slate-300">
                            <span>
                              #{entry.seq} [{entry.action}] {entry.actor} → {entry.target}
                            </span>
                            <span className="text-cyan-400">{entry.outcome}</span>
                          </div>
                          <div className="mt-1 truncate text-[10px] text-slate-500">
                            hash: {entry.entry_hash}
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>
                </div>
              </section>
            )}

            {/* TAB 4: FRONTIER AI SIEM ANOMALY ANALYTICS */}
            {activeTab === "ai_siem" && (
              <section className="space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-800 bg-slate-900/60 p-4">
                  <div>
                    <h3 className="text-sm font-semibold text-white">
                      Isolation Forest ML Security Analytics (CloudTrail + Entra ID + GCP Audit)
                    </h3>
                    <p className="text-xs text-slate-400">
                      Detects impossible travel, deep AssumeRole chains, MFA fatigue, and bulk KMS decryption.
                    </p>
                  </div>
                  <div className="flex gap-2">
                    <button
                      onClick={() => handleSimulateTelemetry("attack")}
                      className="inline-flex items-center gap-1.5 rounded-lg bg-rose-600 px-3 py-2 text-xs font-semibold text-white hover:bg-rose-500"
                    >
                      <Play className="h-3.5 w-3.5" /> Simulate Credential Compromise
                    </button>
                    <button
                      onClick={() => handleSimulateTelemetry("normal")}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs font-medium text-slate-200 hover:bg-slate-800"
                    >
                      Simulate Normal Sign-In
                    </button>
                  </div>
                </div>

                <div className="space-y-3">
                  {anomalies.map((item) => (
                    <div
                      key={item.event.event_id}
                      className={`rounded-xl border p-4 ${
                        item.is_anomaly && !item.contained
                          ? "border-rose-500/40 bg-rose-950/15"
                          : "border-slate-800 bg-slate-900/60"
                      }`}
                    >
                      <div className="flex flex-wrap items-start justify-between gap-4">
                        <div className="space-y-1.5">
                          <div className="flex flex-wrap items-center gap-2 text-xs">
                            <span
                              className={`rounded px-2 py-0.5 text-[10px] font-bold ${
                                item.contained
                                  ? "bg-emerald-500/20 text-emerald-300"
                                  : item.is_anomaly
                                  ? "bg-rose-500/20 text-rose-300"
                                  : "bg-slate-700 text-slate-300"
                              }`}
                            >
                              {item.contained
                                ? "CONTAINED"
                                : item.is_anomaly
                                ? `ANOMALY · SCORE ${item.anomaly_score}`
                                : `BASELINE · SCORE ${item.anomaly_score}`}
                            </span>
                            <span className="font-mono text-cyan-300">{item.event.actor}</span>
                            <span className="text-slate-400">
                              {item.event.provider} · {item.event.source_ip} ({item.event.geo_country})
                            </span>
                          </div>
                          <div className="font-mono text-xs text-slate-200">{item.event.action}</div>
                          <ul className="list-disc pl-4 text-xs text-slate-300">
                            {item.explanation.map((exp, idx) => (
                              <li key={idx}>{exp}</li>
                            ))}
                          </ul>
                        </div>

                        {item.is_anomaly && !item.contained && (
                          <button
                            onClick={() => handleContainEvent(item.event.event_id)}
                            className="shrink-0 inline-flex items-center gap-1.5 rounded-lg bg-rose-600 px-3 py-2 text-xs font-semibold text-white hover:bg-rose-500"
                          >
                            <AlertTriangle className="h-3.5 w-3.5" />
                            Contain Session & Revoke STS
                          </button>
                        )}
                      </div>
                    </div>
                  ))}
                </div>
              </section>
            )}

            {/* TAB 5: CUSTOM TERRAFORM / IAM SCANNER */}
            {activeTab === "upload" && (
              <section className="rounded-xl border border-slate-800 bg-slate-900/60 p-5">
                <form onSubmit={handleCustomScan} className="space-y-4">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <h3 className="text-sm font-semibold text-white">
                        Pre-Merge Terraform Plan / AWS IAM Policy Scanner
                      </h3>
                      <p className="text-xs text-slate-400">
                        Paste raw AWS IAM Policy JSON or `terraform show -json` output to evaluate OPA Minimum Security Baselines & Attack Paths.
                      </p>
                    </div>
                    <div className="flex gap-2">
                      <button
                        type="button"
                        onClick={() => setCustomJson(SAMPLE_IAM_JSON)}
                        className="rounded border border-slate-700 px-2.5 py-1 text-xs text-slate-300 hover:bg-slate-800"
                      >
                        Load Wildcard IAM Sample
                      </button>
                      <button
                        type="button"
                        onClick={() => setCustomJson(SAMPLE_TF_JSON)}
                        className="rounded border border-slate-700 px-2.5 py-1 text-xs text-slate-300 hover:bg-slate-800"
                      >
                        Load Terraform Plan Sample
                      </button>
                    </div>
                  </div>

                  <input
                    value={customName}
                    onChange={(e) => setCustomName(e.target.value)}
                    placeholder="Environment or PR Name"
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-200"
                  />

                  <textarea
                    rows={12}
                    value={customJson}
                    onChange={(e) => setCustomJson(e.target.value)}
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 p-3 font-mono text-xs text-cyan-200"
                  />

                  <button
                    type="submit"
                    className="inline-flex items-center gap-2 rounded-lg bg-cyan-600 px-4 py-2.5 text-xs font-semibold text-white hover:bg-cyan-500"
                  >
                    <FileCode2 className="h-4 w-4" />
                    Evaluate Against Minimum Security Baselines
                  </button>
                </form>
              </section>
            )}
          </>
        )}
      </main>

      {/* AI Remediation + OPA Verification Modal */}
      {remediation && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-sm">
          <div className="max-h-[90vh] w-full max-w-3xl overflow-y-auto rounded-2xl border border-slate-700 bg-[#0c1324] p-6 shadow-2xl">
            <div className="flex items-start justify-between gap-4">
              <div>
                <div className="flex items-center gap-2">
                  <span className="font-mono text-xs text-cyan-300">{remediation.control_id}</span>
                  <span
                    className={`rounded-full px-2.5 py-0.5 text-[10px] font-bold ${
                      remediation.opa_verified
                        ? "bg-emerald-500/20 text-emerald-300"
                        : "bg-amber-500/20 text-amber-300"
                    }`}
                  >
                    {remediation.opa_verified ? "OPA BASELINE VERIFIED" : "MANUAL REVIEW"}
                  </span>
                </div>
                <h3 className="mt-1 text-base font-semibold text-white">
                  Guardrailed Least-Privilege Remediation
                </h3>
              </div>
              <button
                onClick={() => setRemediation(null)}
                className="text-slate-400 hover:text-white"
              >
                <XCircle className="h-5 w-5" />
              </button>
            </div>

            <p className="mt-3 text-xs text-slate-300">{remediation.explanation}</p>
            <div className="mt-2 rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-xs text-emerald-200">
              {remediation.verification_note}
            </div>

            <div className="mt-4 grid grid-cols-1 gap-3 md:grid-cols-2">
              <div>
                <div className="mb-1 text-[11px] font-semibold text-rose-300">Before (Vulnerable)</div>
                <pre className="max-h-48 overflow-auto rounded-lg border border-rose-500/20 bg-slate-950 p-3 font-mono text-[11px] text-rose-200">
                  {remediation.before_snippet}
                </pre>
              </div>
              <div>
                <div className="mb-1 text-[11px] font-semibold text-emerald-300">
                  After (Least-Privilege)
                </div>
                <pre className="max-h-48 overflow-auto rounded-lg border border-emerald-500/20 bg-slate-950 p-3 font-mono text-[11px] text-emerald-200">
                  {remediation.after_snippet}
                </pre>
              </div>
            </div>

            <div className="mt-4">
              <div className="mb-1 text-[11px] font-semibold text-cyan-300">
                Ready-to-Apply Terraform HCL Patch
              </div>
              <pre className="max-h-48 overflow-auto rounded-lg border border-slate-700 bg-slate-950 p-3 font-mono text-[11px] text-cyan-200">
                {remediation.terraform_patch}
              </pre>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
