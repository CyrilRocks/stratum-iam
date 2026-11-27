from __future__ import annotations

from app.models import (
    BaselineAssessmentResult,
    BaselineFinding,
    CloudEnvironmentSnapshot,
    CloudProvider,
    Severity,
)

SEVERITY_PENALTY = {
    Severity.CRITICAL: 16.0,
    Severity.HIGH: 9.0,
    Severity.MEDIUM: 4.5,
    Severity.LOW: 2.0,
}

SENSITIVE_PORTS = {22, 3389, 5432, 3306, 1433, 6379, 27017}


def evaluate_baseline(snapshot: CloudEnvironmentSnapshot) -> BaselineAssessmentResult:
    """Evaluate a multi-cloud environment against OPA-aligned Minimum Security Baselines."""
    findings: list[BaselineFinding] = []
    checks_run = 0

    def add_finding(
        control_id: str,
        framework_ref: str,
        category: str,
        severity: Severity,
        provider,
        resource_id: str,
        resource_name: str,
        title: str,
        detail: str,
        remediation_summary: str,
    ) -> None:
        findings.append(
            BaselineFinding(
                finding_id=f"{control_id}-{resource_id}",
                control_id=control_id,
                framework_ref=framework_ref,
                category=category,  # type: ignore[arg-type]
                severity=severity,
                provider=provider,
                resource_id=resource_id,
                resource_name=resource_name,
                title=title,
                detail=detail,
                remediation_summary=remediation_summary,
                remediable=True,
            )
        )

    # 1. IAM Policy Checks
    for policy in snapshot.iam_policies:
        checks_run += 2
        for stmt in policy.statements:
            if stmt.effect != "Allow":
                continue
            wildcard_action = any(a == "*" or a.endswith(":*") for a in stmt.actions)
            wildcard_resource = "*" in stmt.resources
            if "*" in stmt.actions and wildcard_resource:
                add_finding(
                    control_id="MSB-IAM-001",
                    framework_ref="CIS AWS 1.16 / Zero Trust",
                    category="IAM",
                    severity=Severity.CRITICAL,
                    provider=policy.provider,
                    resource_id=policy.id,
                    resource_name=policy.name,
                    title="Wildcard Admin Privileges (*:*) Detected",
                    detail=f"Policy '{policy.name}' allows Action '*' on Resource '*' for {', '.join(policy.attached_to) or 'unattached'}.",
                    remediation_summary="Scope policy actions to exact APIs and restrict Resource ARNs to specific prefixes.",
                )
            elif wildcard_action or wildcard_resource:
                add_finding(
                    control_id="MSB-IAM-004",
                    framework_ref="CIS IAM Least Privilege",
                    category="IAM",
                    severity=Severity.HIGH,
                    provider=policy.provider,
                    resource_id=policy.id,
                    resource_name=policy.name,
                    title="Over-Permissive Wildcard Scope in Policy",
                    detail=f"Policy '{policy.name}' combines broad actions ({stmt.actions}) or wildcard resources ({stmt.resources}).",
                    remediation_summary="Replace service wildcards and Resource '*' with scoped ARN patterns and Condition keys.",
                )

    # 2. Identity, MFA, Conditional Access, PAM & Key Rotation Checks
    for identity in snapshot.identities:
        checks_run += 4
        if identity.is_human and not identity.mfa_enabled:
            add_finding(
                control_id="MSB-IAM-002",
                framework_ref="Entra ID Conditional Access / CIS 1.10",
                category="IAM",
                severity=Severity.HIGH,
                provider=identity.provider,
                resource_id=identity.id,
                resource_name=identity.name,
                title="Human Identity Missing MFA Enforcement",
                detail=f"Human principal '{identity.name}' ({identity.kind}) lacks hardware/phishing-resistant MFA.",
                remediation_summary="Enforce Conditional Access requiring FIDO2/MFA on all interactive sessions.",
            )
        if identity.standing_admin:
            add_finding(
                control_id="MSB-PAM-001",
                framework_ref="Zero Trust PAM / Azure PIM",
                category="PAM",
                severity=Severity.HIGH,
                provider=identity.provider,
                resource_id=identity.id,
                resource_name=identity.name,
                title="Standing Privileged Access Enabled (No JIT)",
                detail=f"Principal '{identity.name}' holds permanent privileged access instead of Just-in-Time elevation.",
                remediation_summary="Convert standing role assignment to eligible JIT lease with 15-60 min TTL and approval workflow.",
            )
        if not identity.conditional_access_enforced and identity.kind in {"human_user", "external_contractor", "iam_role"}:
            add_finding(
                control_id="MSB-IAM-005",
                framework_ref="Zero Trust Session Control",
                category="IAM",
                severity=Severity.MEDIUM,
                provider=identity.provider,
                resource_id=identity.id,
                resource_name=identity.name,
                title="Missing Conditional Access / Device Trust Gate",
                detail=f"Principal '{identity.name}' can authenticate without managed-device or trusted-IP evaluation.",
                remediation_summary="Attach Conditional Access policy requiring compliant device posture and trusted network range.",
            )
        if identity.access_keys_age_days > 90:
            add_finding(
                control_id="MSB-IAM-006",
                framework_ref="CIS 1.14 Credential Hygiene",
                category="IAM",
                severity=Severity.HIGH,
                provider=identity.provider,
                resource_id=identity.id,
                resource_name=identity.name,
                title=f"Stale Static Access Keys ({identity.access_keys_age_days} Days Old)",
                detail=f"Principal '{identity.name}' uses static credentials older than the 90-day rotation threshold.",
                remediation_summary="Migrate to short-lived OIDC/STS federation and revoke static keys immediately.",
            )

    # 3. Federation / SAML / OIDC Trust Checks
    for fed in snapshot.federations:
        checks_run += 3
        if fed.protocol == "SAML2" and not fed.require_signed_assertions:
            add_finding(
                control_id="MSB-FED-001",
                framework_ref="NIST 800-63C / SAML Security",
                category="Federation",
                severity=Severity.CRITICAL,
                provider=CloudProvider.HYBRID_AD,
                resource_id=fed.id,
                resource_name=fed.name,
                title="Unsigned SAML Assertions Permitted",
                detail=f"Federation '{fed.name}' allows unsigned SAML assertions, enabling XML signature wrapping / impersonation.",
                remediation_summary="Require WantAssertionsSigned=true and validate IdP X.509 signing certificate.",
            )
        if not fed.short_lived_tokens:
            add_finding(
                control_id="MSB-FED-002",
                framework_ref="Zero Trust Session TTL",
                category="Federation",
                severity=Severity.MEDIUM,
                provider=CloudProvider.HYBRID_AD,
                resource_id=fed.id,
                resource_name=fed.name,
                title="Long-Lived Federation Session Tokens",
                detail=f"Federation '{fed.name}' issues sessions exceeding 1 hour MaxSessionDuration.",
                remediation_summary="Restrict STS/OIDC MaxSessionDuration to <= 3600s for privileged roles.",
            )
        if not fed.external_id_enforced:
            add_finding(
                control_id="MSB-FED-003",
                framework_ref="AWS Confused Deputy Protection",
                category="Federation",
                severity=Severity.MEDIUM,
                provider=CloudProvider.AWS,
                resource_id=fed.id,
                resource_name=fed.name,
                title="Missing ExternalId / Audience Binding",
                detail=f"Federation '{fed.name}' does not enforce sts:ExternalId or strict OIDC sub claim.",
                remediation_summary="Add StringEquals condition on sts:ExternalId or repository-scoped OIDC sub claim.",
            )

    # 4. Network / Firewall / WAF / PrivateLink Checks
    for rule in snapshot.network_rules:
        checks_run += 2
        exposed_sensitive = [p for p in rule.ports if p in SENSITIVE_PORTS]
        if rule.direction == "inbound" and rule.cidr == "0.0.0.0/0" and exposed_sensitive:
            add_finding(
                control_id="MSB-NET-001",
                framework_ref="CIS Networking 5.2 / PCI-DSS",
                category="Network",
                severity=Severity.CRITICAL,
                provider=rule.provider,
                resource_id=rule.id,
                resource_name=rule.name,
                title="Admin/Database Port Exposed to 0.0.0.0/0",
                detail=f"Inbound rule '{rule.name}' exposes ports {exposed_sensitive} globally to the Internet.",
                remediation_summary="Remove 0.0.0.0/0 ingress; route administrative access through PrivateLink/ExpressRoute or SSM Session Manager.",
            )
        if not rule.waf_attached and not rule.private_link_enabled:
            add_finding(
                control_id="MSB-NET-002",
                framework_ref="Cloud Perimeter Defense",
                category="Network",
                severity=Severity.MEDIUM,
                provider=rule.provider,
                resource_id=rule.id,
                resource_name=rule.name,
                title="Missing WAF and PrivateLink Boundary",
                detail=f"Network boundary '{rule.name}' lacks both WAF inspection and PrivateLink/private endpoint isolation.",
                remediation_summary="Enable PrivateLink/Private Endpoint or attach managed WAF before workload cutover.",
            )

    # 5. Data Protection & Logging Checks
    for asset in snapshot.data_assets:
        checks_run += 3
        if asset.public_access:
            add_finding(
                control_id="MSB-DATA-002",
                framework_ref="CIS S3/Storage 2.1.5",
                category="DataProtection",
                severity=Severity.CRITICAL,
                provider=asset.provider,
                resource_id=asset.id,
                resource_name=asset.name,
                title="Public Access Enabled on Sensitive Storage",
                detail=f"Data asset '{asset.name}' allows public bucket/container access while holding PII={asset.contains_pii}.",
                remediation_summary="Enable BlockPublicAcls/BlockPublicPolicy and enforce VPC endpoint bucket policy.",
            )
        if asset.contains_pii and not asset.cmk_encrypted:
            add_finding(
                control_id="MSB-DATA-001",
                framework_ref="EY-MSB Encryption / KMS CMK",
                category="DataProtection",
                severity=Severity.HIGH,
                provider=asset.provider,
                resource_id=asset.id,
                resource_name=asset.name,
                title="Regulated Data Missing KMS Customer-Managed Key",
                detail=f"Asset '{asset.name}' contains PII/financial data without customer-managed KMS key encryption.",
                remediation_summary="Attach customer-managed KMS key with automatic annual rotation and strict Key Policy.",
            )
        if not asset.logging_enabled:
            add_finding(
                control_id="MSB-LOG-001",
                framework_ref="CIS Logging / Azure Sentinel",
                category="Logging",
                severity=Severity.MEDIUM,
                provider=asset.provider,
                resource_id=asset.id,
                resource_name=asset.name,
                title="Audit & Data-Plane Access Logging Disabled",
                detail=f"Asset '{asset.name}' is not streaming object/query audit logs to CloudTrail/Sentinel SIEM.",
                remediation_summary="Enable data-event logging and forward telemetry to centralized SIEM.",
            )

    severity_counts = {s.value: 0 for s in Severity}
    total_penalty = 0.0
    for f in findings:
        severity_counts[f.severity.value] += 1
        total_penalty += SEVERITY_PENALTY[f.severity]

    passed_controls = max(0, checks_run - len(findings))
    if total_penalty == 0:
        readiness_score = 100.0
    else:
        readiness_score = round(100.0 * (1.0 - (total_penalty / (total_penalty + max(10.0, passed_controls * 4.0)))), 1)
    if severity_counts["CRITICAL"] > 0 or readiness_score < 65.0:
        cert_status = "BLOCKED"
    elif severity_counts["HIGH"] > 0 or readiness_score < 85.0:
        cert_status = "CONDITIONAL"
    else:
        cert_status = "READY"

    # Consulting baseline benchmark: ~0.45 hrs saved per automated control verified
    hours_saved = round(checks_run * 0.45, 1)

    # Sort findings by severity priority
    order = {Severity.CRITICAL: 0, Severity.HIGH: 1, Severity.MEDIUM: 2, Severity.LOW: 3}
    findings.sort(key=lambda item: order[item.severity])

    return BaselineAssessmentResult(
        scenario_id=snapshot.scenario_id,
        scenario_name=snapshot.name,
        readiness_score=readiness_score,
        certification_status=cert_status,  # type: ignore[arg-type]
        total_controls_evaluated=checks_run,
        passed_controls=passed_controls,
        failed_controls=len(findings),
        estimated_manual_review_hours_saved=hours_saved,
        severity_counts=severity_counts,
        findings=findings,
    )
