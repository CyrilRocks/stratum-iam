from __future__ import annotations

import copy
import os
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel

from app.data.scenarios import get_demo_scenarios, get_demo_telemetry
from app.engine.ai_analytics import SecurityAnomalyDetector, generate_opa_verified_remediation
from app.engine.baseline import evaluate_baseline
from app.engine.graph import build_attack_graph
from app.engine.importer import parse_raw_payload_to_snapshot
from app.engine.jit_pam import JITPAMManager
from app.engine.reporter import generate_markdown_report
from app.models import (
    CloudEnvironmentSnapshot,
    CloudProvider,
    JITAccessRequestInput,
    TelemetryEvent,
)

DB_PATH = Path(os.getenv("STRATUM_DB_PATH", str(Path(__file__).resolve().parent.parent / "stratum_iam.db")))

app = FastAPI(
    title="StratumIAM API",
    description="Autonomous Multi-Cloud IAM, Minimum Security Baseline CSPM & AI Security Platform",
    version="1.0.0",
)

cors_origins = [o.strip() for o in os.getenv("CORS_ORIGINS", "*").split(",") if o.strip()]
app.add_middleware(
    CORSMiddleware,
    allow_origins=cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

SCENARIOS: dict[str, CloudEnvironmentSnapshot] = get_demo_scenarios()
TELEMETRY: list[TelemetryEvent] = get_demo_telemetry()
DETECTOR = SecurityAnomalyDetector()
JIT_MANAGER = JITPAMManager(db_path=DB_PATH)


class CustomScanRequest(BaseModel):
    name: str = "Custom Uploaded Scan"
    raw_json: str


class ApproveLeaseRequest(BaseModel):
    approver: str = "secops-lead@enterprise.com"
    ttl_override_seconds: int | None = None


class SimulateTelemetryRequest(BaseModel):
    mode: str = "attack"  # "attack" | "normal"
    actor: str = "alex.vendor@partner-sec.io"
    provider: CloudProvider = CloudProvider.AWS


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok", "service": "stratum-iam"}


@app.get("/api/scenarios")
async def list_scenarios() -> list[dict[str, object]]:
    result = []
    for sid, snap in SCENARIOS.items():
        assessment = evaluate_baseline(snap)
        result.append(
            {
                "scenario_id": sid,
                "name": snap.name,
                "description": snap.description,
                "framework": snap.framework,
                "readiness_score": assessment.readiness_score,
                "certification_status": assessment.certification_status,
                "findings_count": len(assessment.findings),
            }
        )
    return result


@app.get("/api/scenarios/{scenario_id}/overview")
async def get_scenario_overview(scenario_id: str) -> dict[str, object]:
    snap = SCENARIOS.get(scenario_id)
    if not snap:
        raise HTTPException(status_code=404, detail=f"Scenario '{scenario_id}' not found")
    assessment = evaluate_baseline(snap)
    graph = build_attack_graph(snap)
    anomalies = [DETECTOR.evaluate_event(e) for e in TELEMETRY]
    return {
        "snapshot": snap,
        "assessment": assessment,
        "graph": graph,
        "anomalies": anomalies,
    }


@app.post("/api/scan/custom")
async def scan_custom_payload(req: CustomScanRequest) -> dict[str, object]:
    try:
        snap = parse_raw_payload_to_snapshot(req.raw_json, name=req.name)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    SCENARIOS[snap.scenario_id] = snap
    assessment = evaluate_baseline(snap)
    graph = build_attack_graph(snap)
    return {
        "scenario_id": snap.scenario_id,
        "snapshot": snap,
        "assessment": assessment,
        "graph": graph,
    }


@app.post("/api/remediate/{scenario_id}/apply-all")
async def simulate_apply_all_fixes(scenario_id: str) -> dict[str, object]:
    snap = SCENARIOS.get(scenario_id)
    if not snap:
        raise HTTPException(status_code=404, detail=f"Scenario '{scenario_id}' not found")

    before = evaluate_baseline(snap)
    hardened = copy.deepcopy(snap)
    for pol in hardened.iam_policies:
        for stmt in pol.statements:
            stmt.actions = ["s3:GetObject", "s3:ListBucket"]
            stmt.resources = [f"arn:aws:s3:::{scenario_id}-scoped/*"]
            stmt.conditions = {"Bool": {"aws:SecureTransport": "true"}}
    for ident in hardened.identities:
        ident.mfa_enabled = True
        ident.conditional_access_enforced = True
        ident.standing_admin = False
        ident.access_keys_age_days = 0
    for fed in hardened.federations:
        fed.require_signed_assertions = True
        fed.short_lived_tokens = True
        fed.external_id_enforced = True
    for net in hardened.network_rules:
        net.cidr = "10.20.0.0/16"
        net.ports = [443]
        net.waf_attached = True
        net.private_link_enabled = True
    for asset in hardened.data_assets:
        asset.public_access = False
        asset.cmk_encrypted = True
        asset.kms_key_id = asset.kms_key_id or f"kms-cmk-{asset.id}"
        asset.logging_enabled = True

    after = evaluate_baseline(hardened)
    after_graph = build_attack_graph(hardened)
    return {
        "before_score": before.readiness_score,
        "before_status": before.certification_status,
        "after_score": after.readiness_score,
        "after_status": after.certification_status,
        "before_findings": len(before.findings),
        "after_findings": len(after.findings),
        "after_blast_radius": after_graph.blast_radius_percentage,
        "hardened_snapshot": hardened,
        "hardened_assessment": after,
        "hardened_graph": after_graph,
    }


@app.post("/api/remediate/{scenario_id}/{finding_id}")
async def remediate_finding(scenario_id: str, finding_id: str) -> object:
    snap = SCENARIOS.get(scenario_id)
    if not snap:
        raise HTTPException(status_code=404, detail=f"Scenario '{scenario_id}' not found")
    assessment = evaluate_baseline(snap)
    finding = next((f for f in assessment.findings if f.finding_id == finding_id), None)
    if not finding:
        raise HTTPException(status_code=404, detail=f"Finding '{finding_id}' not found")
    return generate_opa_verified_remediation(snap, finding)


@app.get("/api/jit/leases")
async def list_jit_leases() -> list[object]:
    return JIT_MANAGER.list_leases()


@app.post("/api/jit/request")
async def request_jit_access(req: JITAccessRequestInput) -> object:
    return JIT_MANAGER.request_access(req)


@app.post("/api/jit/{lease_id}/approve")
async def approve_jit_access(lease_id: str, body: ApproveLeaseRequest | None = None) -> object:
    payload = body or ApproveLeaseRequest()
    try:
        return JIT_MANAGER.approve_lease(
            lease_id,
            approver=payload.approver,
            ttl_override_seconds=payload.ttl_override_seconds,
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/jit/{lease_id}/revoke")
async def revoke_jit_access(lease_id: str) -> object:
    try:
        return JIT_MANAGER.revoke_lease(lease_id)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.get("/api/audit")
async def get_audit_trail() -> dict[str, object]:
    return {
        "chain_verification": JIT_MANAGER.verify_audit_chain(),
        "entries": JIT_MANAGER.list_audit_logs(),
    }


@app.get("/api/telemetry")
async def get_telemetry_anomalies() -> list[object]:
    return [DETECTOR.evaluate_event(e) for e in TELEMETRY]


@app.post("/api/telemetry/simulate")
async def simulate_telemetry(req: SimulateTelemetryRequest) -> object:
    idx = len(TELEMETRY) + 1001
    if req.mode == "attack":
        ev = TelemetryEvent(
            event_id=f"evt-{idx}",
            timestamp="2026-11-28T01:42:00Z",
            actor=req.actor,
            provider=req.provider,
            action="STS:AssumeRole -> IAM:PutRolePolicy -> KMS:Decrypt",
            source_ip="194.26.135.91",
            geo_country="NL",
            hour_utc=1,
            travel_kmh=5400.0,
            assume_role_depth=4,
            api_calls_per_min=340,
            failed_mfa_count=4,
            kms_decrypt_count=120,
        )
    else:
        ev = TelemetryEvent(
            event_id=f"evt-{idx}",
            timestamp="2026-11-28T11:15:00Z",
            actor=req.actor,
            provider=req.provider,
            action="EntraID:ReadDirectory",
            source_ip="103.21.44.18",
            geo_country="IN",
            hour_utc=11,
            travel_kmh=8.0,
            assume_role_depth=1,
            api_calls_per_min=16,
            failed_mfa_count=0,
            kms_decrypt_count=2,
        )
    TELEMETRY.insert(0, ev)
    return DETECTOR.evaluate_event(ev)


@app.post("/api/telemetry/{event_id}/contain")
async def contain_anomalous_session(event_id: str) -> dict[str, object]:
    ev = next((e for e in TELEMETRY if e.event_id == event_id), None)
    if not ev:
        raise HTTPException(status_code=404, detail=f"Telemetry event '{event_id}' not found")
    DETECTOR.contain_event(event_id)
    JIT_MANAGER._append_audit(
        "stratum-soar-responder",
        "SESSION_CONTAINED_AND_REVOKED",
        ev.actor,
        "CONTAINED",
        {"event_id": event_id, "source_ip": ev.source_ip, "provider": ev.provider.value},
    )
    return {"contained": True, "event_id": event_id, "result": DETECTOR.evaluate_event(ev)}


@app.get("/api/scenarios/{scenario_id}/report", response_class=PlainTextResponse)
async def export_report(scenario_id: str) -> str:
    snap = SCENARIOS.get(scenario_id)
    if not snap:
        raise HTTPException(status_code=404, detail=f"Scenario '{scenario_id}' not found")
    assessment = evaluate_baseline(snap)
    graph = build_attack_graph(snap)
    anomalies = [DETECTOR.evaluate_event(e) for e in TELEMETRY]
    return generate_markdown_report(snap, assessment, graph, anomalies)
