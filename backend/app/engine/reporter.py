from __future__ import annotations

from datetime import datetime, timezone

from app.models import (
    AnomalyDetectionResult,
    AttackGraphResult,
    BaselineAssessmentResult,
    CloudEnvironmentSnapshot,
)


def generate_markdown_report(
    snapshot: CloudEnvironmentSnapshot,
    assessment: BaselineAssessmentResult,
    graph: AttackGraphResult,
    anomalies: list[AnomalyDetectionResult],
) -> str:
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    flagged_anomalies = [a for a in anomalies if a.is_anomaly]

    lines = [
        f"# Infosec Minimum Security Baseline & IAM Assessment Report",
        f"**Engagement / Scenario:** {snapshot.name}  ",
        f"**Baseline Framework:** {snapshot.framework}  ",
        f"**Generated:** {generated_at}  ",
        "",
        "---",
        "",
        "## 1. Executive Summary",
        f"- **Overall Baseline Readiness Score:** **{assessment.readiness_score}%** (`{assessment.certification_status}`)",
        f"- **Controls Evaluated:** {assessment.total_controls_evaluated} ({assessment.passed_controls} passed, {assessment.failed_controls} failed)",
        f"- **Critical / High Findings:** {assessment.severity_counts.get('CRITICAL', 0)} Critical, {assessment.severity_counts.get('HIGH', 0)} High",
        f"- **Crown-Jewel Blast Radius:** **{graph.blast_radius_percentage}%** of sensitive assets reachable via risky IAM/network chains",
        f"- **Estimated Manual Infosec Review Savings:** **~{assessment.estimated_manual_review_hours_saved} hours** (~55–60% cycle-time reduction)",
        "",
        "## 2. Prioritized Baseline Findings",
        "| Control ID | Severity | Provider | Resource | Finding | Recommended Action |",
        "| :--- | :--- | :--- | :--- | :--- | :--- |",
    ]

    for f in assessment.findings:
        lines.append(
            f"| `{f.control_id}` | **{f.severity.value}** | {f.provider.value} | `{f.resource_name}` | {f.title} | {f.remediation_summary} |"
        )

    lines.extend(["", "## 3. Critical IAM & Network Attack Paths"])
    if not graph.attack_paths:
        lines.append("- No transitive attack paths to crown-jewel assets detected.")
    else:
        for p in graph.attack_paths:
            lines.append(f"- **{p.path_id}** (Risk {p.risk_score}/100): `{p.summary}`")

    lines.extend(["", "## 4. AI/ML Behavioral Security Analytics (CloudTrail & Entra ID)"])
    if not flagged_anomalies:
        lines.append("- No anomalous principal sessions detected in current telemetry window.")
    else:
        for a in flagged_anomalies:
            lines.append(
                f"- **{a.event.actor}** (`{a.event.provider.value}`, Score {a.anomaly_score}/100, Contained={a.contained}): "
                + "; ".join(a.explanation)
            )

    lines.extend(
        [
            "",
            "## 5. 30-Day Remediation Roadmap",
            "1. **Immediate (0–48 hrs):** Eliminate `0.0.0.0/0` ingress on DB/admin ports, block public PII storage, and require signed SAML assertions.",
            "2. **Short-Term (Week 1–2):** Migrate standing administrators to Just-in-Time (JIT) PAM leases with Conditional Access & FIDO2 MFA.",
            "3. **Continuous (Week 3+):** Enforce `stratum-iam` OPA gatekeeper in CI/CD so non-compliant Terraform plans are blocked pre-merge.",
        ]
    )
    return "\n".join(lines)
