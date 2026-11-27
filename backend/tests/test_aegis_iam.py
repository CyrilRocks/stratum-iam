from __future__ import annotations

import inspect
import json
import sys
import time
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.data.scenarios import get_demo_scenarios, get_demo_telemetry  # noqa: E402
from app.engine.ai_analytics import SecurityAnomalyDetector, generate_opa_verified_remediation  # noqa: E402
from app.engine.baseline import evaluate_baseline  # noqa: E402
from app.engine.graph import build_attack_graph  # noqa: E402
from app.engine.importer import parse_raw_payload_to_snapshot  # noqa: E402
from app.engine.jit_pam import JITPAMManager  # noqa: E402
from app.main import (  # noqa: E402
    CustomScanRequest,
    app,
    export_report,
    get_scenario_overview,
    list_scenarios,
    scan_custom_payload,
    simulate_apply_all_fixes,
)
from app.models import CloudProvider, JITAccessRequestInput  # noqa: E402


def _call_route(fn, *args, **kwargs):
    """Invoke a FastAPI route function whether defined sync or async (via coroutine drive)."""
    res = fn(*args, **kwargs)
    if inspect.iscoroutine(res):
        try:
            res.send(None)
        except StopIteration as stop:
            return stop.value
    return res


def test_baseline_and_attack_graph_healthcare() -> None:
    snap = get_demo_scenarios()["healthcare_migration"]
    assessment = evaluate_baseline(snap)
    assert assessment.certification_status == "BLOCKED"
    assert assessment.severity_counts["CRITICAL"] >= 3
    assert assessment.readiness_score < 60.0

    graph = build_attack_graph(snap)
    assert len(graph.nodes) >= 10
    assert len(graph.attack_paths) >= 1
    assert graph.blast_radius_percentage > 0.0


def test_opa_verified_remediation_improves_score() -> None:
    snap = get_demo_scenarios()["healthcare_migration"]
    assessment = evaluate_baseline(snap)
    critical_finding = next(f for f in assessment.findings if f.control_id == "MSB-IAM-001")
    remediation = generate_opa_verified_remediation(snap, critical_finding)
    assert remediation.opa_verified is True
    assert remediation.score_after_fix > assessment.readiness_score
    assert "aws_iam_policy" in remediation.terraform_patch


def test_jit_pam_conditional_access_and_ttl_expiry() -> None:
    mgr = JITPAMManager(db_path=":memory:")

    denied = mgr.request_access(
        JITAccessRequestInput(
            requester="alex@corp.io",
            role_id="AWS-CloudOps-BreakGlass-Role",
            provider=CloudProvider.AWS,
            duration_minutes=15,
            ticket_id="INC-9001",
            justification="Emergency check",
            mfa_verified=True,
            device_compliant=False,
            source_ip_trusted=True,
        )
    )
    assert denied.status == "DENIED"
    assert denied.denial_reason is not None

    pending = mgr.request_access(
        JITAccessRequestInput(
            requester="priya@corp.io",
            role_id="AWS-CloudOps-BreakGlass-Role",
            provider=CloudProvider.AWS,
            duration_minutes=15,
            ticket_id="INC-9002",
            justification="Rotate KMS key policy",
            mfa_verified=True,
            device_compliant=True,
            source_ip_trusted=True,
        )
    )
    assert pending.status == "PENDING"
    active = mgr.approve_lease(pending.lease_id, ttl_override_seconds=1)
    assert active.status == "ACTIVE"
    assert active.ephemeral_token_preview is not None

    time.sleep(1.15)
    leases = mgr.list_leases()
    updated = next(l for l in leases if l.lease_id == pending.lease_id)
    assert updated.status == "EXPIRED"
    assert mgr.verify_audit_chain()["valid"] is True


def test_ml_anomaly_detector_flags_attack_and_passes_normal() -> None:
    detector = SecurityAnomalyDetector()
    events = {e.event_id: e for e in get_demo_telemetry()}

    normal_res = detector.evaluate_event(events["evt-1001"])
    attack_res = detector.evaluate_event(events["evt-1004"])

    assert normal_res.is_anomaly is False
    assert attack_res.is_anomaly is True
    assert attack_res.anomaly_score >= 75.0
    assert any("travel" in reason.lower() for reason in attack_res.explanation)


def test_raw_iam_policy_importer_and_api_routes() -> None:
    raw_iam = json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
        }
    )
    snap = parse_raw_payload_to_snapshot(raw_iam, name="Uploaded Test")
    assessment = evaluate_baseline(snap)
    assert any(f.control_id == "MSB-IAM-001" for f in assessment.findings)

    route_paths = {getattr(r, "path", "") for r in app.routes}
    assert "/api/scenarios" in route_paths
    assert "/api/jit/request" in route_paths
    assert "/api/telemetry/simulate" in route_paths

    scenarios = _call_route(list_scenarios)
    assert len(scenarios) >= 3

    overview = _call_route(get_scenario_overview, "sap_papm_cert")
    assert overview["assessment"].scenario_id == "sap_papm_cert"

    apply_all = _call_route(simulate_apply_all_fixes, "healthcare_migration")
    assert apply_all["after_score"] > apply_all["before_score"]
    assert apply_all["after_status"] == "READY"

    custom = _call_route(scan_custom_payload, CustomScanRequest(name="CI IAM", raw_json=raw_iam))
    assert custom["assessment"].certification_status == "BLOCKED"

    report_md = _call_route(export_report, "sap_papm_cert")
    assert "Infosec Minimum Security Baseline" in report_md
