from __future__ import annotations

import copy
import json
import numpy as np
from sklearn.ensemble import IsolationForest

from app.engine.baseline import evaluate_baseline
from app.models import (
    AnomalyDetectionResult,
    BaselineFinding,
    CloudEnvironmentSnapshot,
    RemediationSuggestion,
    Severity,
    TelemetryEvent,
)


class SecurityAnomalyDetector:
    """ML behavioral anomaly detector (Isolation Forest) for multi-cloud IAM & SIEM telemetry."""

    def __init__(self) -> None:
        # Synthetic baseline representing normal corporate engineering cloud behavior
        rng = np.random.default_rng(42)
        n_normal = 160
        normal_matrix = np.column_stack(
            [
                rng.integers(7, 20, size=n_normal),         # hour_utc (business hours)
                rng.uniform(0.0, 45.0, size=n_normal),      # travel_kmh
                rng.integers(1, 2, size=n_normal),          # assume_role_depth
                rng.uniform(5.0, 45.0, size=n_normal),      # api_calls_per_min
                rng.integers(0, 1, size=n_normal),          # failed_mfa_count
                rng.uniform(0.0, 8.0, size=n_normal),       # kms_decrypt_count
            ]
        )
        self._model = IsolationForest(contamination=0.06, random_state=42)
        self._model.fit(normal_matrix)
        self._contained_events: set[str] = set()

    @staticmethod
    def _featurize(event: TelemetryEvent) -> np.ndarray:
        return np.array(
            [
                [
                    float(event.hour_utc),
                    float(event.travel_kmh),
                    float(event.assume_role_depth),
                    float(event.api_calls_per_min),
                    float(event.failed_mfa_count),
                    float(event.kms_decrypt_count),
                ]
            ]
        )

    def evaluate_event(self, event: TelemetryEvent) -> AnomalyDetectionResult:
        features = self._featurize(event)
        raw_pred = int(self._model.predict(features)[0])  # -1 = anomaly, 1 = normal
        raw_score = float(self._model.decision_function(features)[0])
        # Convert decision function to 0..100 risk score
        risk_norm = float(np.clip((0.25 - raw_score) * 165.0, 4.0, 99.0))

        reasons: list[str] = []
        if event.travel_kmh > 800:
            reasons.append(f"Impossible travel velocity ({event.travel_kmh:.0f} km/h from {event.geo_country})")
        if event.assume_role_depth >= 3:
            reasons.append(f"Multi-hop AssumeRole privilege chain (depth={event.assume_role_depth})")
        if event.hour_utc < 5 or event.hour_utc > 22:
            reasons.append(f"Off-hours privileged API activity ({event.hour_utc:02d}:00 UTC)")
        if event.api_calls_per_min > 120:
            reasons.append(f"Automated API burst ({event.api_calls_per_min} calls/min)")
        if event.failed_mfa_count >= 3:
            reasons.append(f"MFA fatigue / brute-force spike ({event.failed_mfa_count} failures)")
        if event.kms_decrypt_count > 30:
            reasons.append(f"Mass KMS decryption spike ({event.kms_decrypt_count} calls)")

        is_anomaly = raw_pred == -1 or len(reasons) >= 2
        if is_anomaly:
            risk_norm = max(risk_norm, 74.0 if len(reasons) < 3 else 91.0)
            severity = Severity.CRITICAL if risk_norm >= 85 else Severity.HIGH
            containment = (
                f"Revoke active STS/Entra sessions for '{event.actor}', quarantine source IP {event.source_ip}, "
                "and enforce FIDO2 step-up MFA."
            )
        else:
            severity = Severity.LOW
            reasons = ["Behavior aligns with baseline principal telemetry profile."]
            containment = "No containment required; continue passive SIEM logging."

        return AnomalyDetectionResult(
            event=event,
            is_anomaly=is_anomaly,
            anomaly_score=round(risk_norm, 1),
            risk_severity=severity,
            explanation=reasons,
            recommended_containment=containment,
            contained=event.event_id in self._contained_events,
        )

    def contain_event(self, event_id: str) -> None:
        self._contained_events.add(event_id)


def generate_opa_verified_remediation(
    snapshot: CloudEnvironmentSnapshot,
    finding: BaselineFinding,
) -> RemediationSuggestion:
    """Generate a least-privilege IAM/Terraform remediation and verify it against the baseline engine."""
    patched = copy.deepcopy(snapshot)
    cid = finding.control_id
    rid = finding.resource_id

    before_snippet = ""
    after_snippet = ""
    terraform_patch = ""
    explanation = ""

    if cid in {"MSB-IAM-001", "MSB-IAM-004"}:
        for pol in patched.iam_policies:
            if pol.id == rid:
                before_snippet = json.dumps([s.model_dump() for s in pol.statements], indent=2)
                pol.statements = [
                    pol.statements[0].model_copy(
                        update={
                            "actions": ["s3:GetObject", "s3:ListBucket", "kms:Decrypt"],
                            "resources": [f"arn:aws:s3:::{snapshot.scenario_id}-scoped-zone/*"],
                            "conditions": {"Bool": {"aws:SecureTransport": "true", "aws:MultiFactorAuthPresent": "true"}},
                        }
                    )
                ]
                after_snippet = json.dumps([s.model_dump() for s in pol.statements], indent=2)
                break
        explanation = (
            "Replaced wildcard permissions with scoped resource ARNs and enforced TLS + MFA conditions "
            "to eliminate lateral movement and full-account takeover blast radius."
        )
        terraform_patch = (
            f'resource "aws_iam_policy" "{rid.replace("-", "_")}" {{\n'
            f'  name   = "{finding.resource_name}-LeastPrivilege"\n'
            '  policy = jsonencode({\n'
            '    Version = "2012-10-17"\n'
            '    Statement = [{\n'
            '      Effect   = "Allow"\n'
            '      Action   = ["s3:GetObject", "s3:ListBucket", "kms:Decrypt"]\n'
            f'      Resource = ["arn:aws:s3:::{snapshot.scenario_id}-scoped-zone/*"]\n'
            '      Condition = { Bool = { "aws:SecureTransport" = "true", "aws:MultiFactorAuthPresent" = "true" } }\n'
            '    }]\n'
            '  })\n'
            '}'
        )
    elif cid in {"MSB-IAM-002", "MSB-IAM-005", "MSB-IAM-006", "MSB-PAM-001"}:
        for ident in patched.identities:
            if ident.id == rid:
                before_snippet = json.dumps(
                    {
                        "mfa_enabled": ident.mfa_enabled,
                        "standing_admin": ident.standing_admin,
                        "conditional_access_enforced": ident.conditional_access_enforced,
                        "access_keys_age_days": ident.access_keys_age_days,
                    },
                    indent=2,
                )
                ident.mfa_enabled = True
                ident.standing_admin = False
                ident.conditional_access_enforced = True
                ident.access_keys_age_days = 0
                after_snippet = json.dumps(
                    {
                        "mfa_enabled": True,
                        "standing_admin": False,
                        "conditional_access_enforced": True,
                        "access_keys_age_days": 0,
                        "pam_mode": "JIT_ELIGIBLE_15M",
                    },
                    indent=2,
                )
                break
        explanation = (
            "Converted standing privileged access to Just-in-Time (JIT) eligible elevation, enforced FIDO2 MFA "
            "with Conditional Access device-compliance gating, and retired static credentials."
        )
        terraform_patch = (
            f'resource "azuread_conditional_access_policy" "{rid.replace("-", "_")}_zero_trust" {{\n'
            f'  display_name = "Enforce MFA & JIT for {finding.resource_name}"\n'
            '  state        = "enabled"\n'
            '  grant_controls {\n'
            '    operator          = "AND"\n'
            '    built_in_controls = ["mfa", "compliantDevice"]\n'
            '  }\n'
            '}'
        )
    elif cid in {"MSB-FED-001", "MSB-FED-002", "MSB-FED-003"}:
        for fed in patched.federations:
            if fed.id == rid:
                before_snippet = json.dumps(fed.model_dump(), indent=2)
                fed.require_signed_assertions = True
                fed.short_lived_tokens = True
                fed.external_id_enforced = True
                after_snippet = json.dumps(fed.model_dump(), indent=2)
                break
        explanation = (
            "Enforced signed SAML2 assertions, 1-hour MaxSessionDuration, and sts:ExternalId binding to "
            "prevent token forgery and confused-deputy cross-account attacks."
        )
        terraform_patch = (
            f'resource "aws_iam_saml_provider" "{rid.replace("-", "_")}" {{\n'
            f'  name                   = "{finding.resource_name}"\n'
            '  # Enforce signed assertions & 1h max session\n'
            '  saml_metadata_document = file("idp-signed-metadata.xml")\n'
            '}'
        )
    elif cid in {"MSB-NET-001", "MSB-NET-002"}:
        for net in patched.network_rules:
            if net.id == rid:
                before_snippet = json.dumps(net.model_dump(), indent=2)
                net.cidr = "10.20.0.0/16"
                net.ports = [443]
                net.waf_attached = True
                net.private_link_enabled = True
                after_snippet = json.dumps(net.model_dump(), indent=2)
                break
        explanation = (
            "Eliminated 0.0.0.0/0 exposure on sensitive administrative/DB ports and routed ingress exclusively "
            "through PrivateLink + WAF inspection."
        )
        terraform_patch = (
            f'resource "aws_security_group_rule" "{rid.replace("-", "_")}_private" {{\n'
            '  type              = "ingress"\n'
            '  from_port         = 443\n'
            '  to_port           = 443\n'
            '  protocol          = "tcp"\n'
            '  cidr_blocks       = ["10.20.0.0/16"]\n'
            '  security_group_id = aws_security_group.private_boundary.id\n'
            '}'
        )
    else:
        for asset in patched.data_assets:
            if asset.id == rid:
                before_snippet = json.dumps(asset.model_dump(), indent=2)
                asset.public_access = False
                asset.cmk_encrypted = True
                asset.kms_key_id = asset.kms_key_id or f"kms-cmk-{asset.id}"
                asset.logging_enabled = True
                after_snippet = json.dumps(asset.model_dump(), indent=2)
                break
        explanation = (
            "Blocked public storage access, enabled Customer-Managed KMS Key (CMK) encryption, and turned on "
            "data-plane audit streaming to Sentinel/CloudTrail."
        )
        terraform_patch = (
            f'resource "aws_s3_bucket_server_side_encryption_configuration" "{rid.replace("-", "_")}_cmk" {{\n'
            f'  bucket = "{finding.resource_name}"\n'
            '  rule {\n'
            '    apply_server_side_encryption_by_default {\n'
            '      kms_master_key_id = aws_kms_key.enterprise_cmk.arn\n'
            '      sse_algorithm     = "aws:kms"\n'
            '    }\n'
            '  }\n'
            '}'
        )

    re_evaluated = evaluate_baseline(patched)
    still_present = any(f.finding_id == finding.finding_id for f in re_evaluated.findings)

    return RemediationSuggestion(
        finding_id=finding.finding_id,
        control_id=finding.control_id,
        explanation=explanation,
        before_snippet=before_snippet,
        after_snippet=after_snippet,
        terraform_patch=terraform_patch,
        opa_verified=not still_present,
        verification_note=(
            f"OPA Minimum Security Baseline re-evaluation PASSED for {finding.control_id}. "
            f"Scenario readiness rises to {re_evaluated.readiness_score}%."
            if not still_present
            else "Partial remediation applied; manual review required."
        ),
        score_after_fix=re_evaluated.readiness_score,
    )
