from __future__ import annotations

from enum import Enum
from typing import Any, Literal
from pydantic import BaseModel, Field


class CloudProvider(str, Enum):
    AWS = "AWS"
    AZURE = "AZURE"
    GCP = "GCP"
    HYBRID_AD = "HYBRID_AD"
    SAP_CLOUD = "SAP_CLOUD"


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class IAMStatement(BaseModel):
    effect: Literal["Allow", "Deny"] = "Allow"
    actions: list[str] = Field(default_factory=list)
    resources: list[str] = Field(default_factory=list)
    conditions: dict[str, Any] = Field(default_factory=dict)


class IAMPolicy(BaseModel):
    id: str
    name: str
    provider: CloudProvider = CloudProvider.AWS
    attached_to: list[str] = Field(default_factory=list)
    statements: list[IAMStatement] = Field(default_factory=list)
    last_used_days: int = 0


class IdentityPrincipal(BaseModel):
    id: str
    name: str
    kind: Literal["human_user", "service_principal", "iam_role", "external_contractor"] = "human_user"
    provider: CloudProvider = CloudProvider.AZURE
    is_human: bool = True
    mfa_enabled: bool = True
    conditional_access_enforced: bool = True
    standing_admin: bool = False
    can_assume: list[str] = Field(default_factory=list)
    access_keys_age_days: int = 15
    federated_via: str | None = None


class FederationTrust(BaseModel):
    id: str
    name: str
    protocol: Literal["SAML2", "OIDC"] = "SAML2"
    issuer: str
    target_roles: list[str] = Field(default_factory=list)
    require_signed_assertions: bool = True
    short_lived_tokens: bool = True
    external_id_enforced: bool = True


class NetworkRule(BaseModel):
    id: str
    name: str
    provider: CloudProvider = CloudProvider.AWS
    direction: Literal["inbound", "outbound"] = "inbound"
    cidr: str
    ports: list[int] = Field(default_factory=list)
    waf_attached: bool = True
    private_link_enabled: bool = False
    target_asset_ids: list[str] = Field(default_factory=list)


class DataAsset(BaseModel):
    id: str
    name: str
    provider: CloudProvider = CloudProvider.AWS
    asset_type: Literal["s3_bucket", "azure_blob", "cloud_sql", "sap_papm", "kms_key", "bigquery"] = "s3_bucket"
    contains_pii: bool = False
    public_access: bool = False
    cmk_encrypted: bool = True
    kms_key_id: str | None = None
    logging_enabled: bool = True
    crown_jewel: bool = False


class CloudEnvironmentSnapshot(BaseModel):
    scenario_id: str
    name: str
    description: str
    framework: str = "EY-MSB + CIS Multi-Cloud + Zero Trust"
    identities: list[IdentityPrincipal] = Field(default_factory=list)
    iam_policies: list[IAMPolicy] = Field(default_factory=list)
    federations: list[FederationTrust] = Field(default_factory=list)
    network_rules: list[NetworkRule] = Field(default_factory=list)
    data_assets: list[DataAsset] = Field(default_factory=list)


class BaselineFinding(BaseModel):
    finding_id: str
    control_id: str
    framework_ref: str
    category: Literal["IAM", "Federation", "Network", "DataProtection", "Logging", "PAM"]
    severity: Severity
    provider: CloudProvider
    resource_id: str
    resource_name: str
    title: str
    detail: str
    remediation_summary: str
    remediable: bool = True


class BaselineAssessmentResult(BaseModel):
    scenario_id: str
    scenario_name: str
    readiness_score: float
    certification_status: Literal["READY", "CONDITIONAL", "BLOCKED"]
    total_controls_evaluated: int
    passed_controls: int
    failed_controls: int
    estimated_manual_review_hours_saved: float
    severity_counts: dict[str, int]
    findings: list[BaselineFinding]


class GraphNode(BaseModel):
    id: str
    label: str
    node_type: Literal["identity", "federation", "role", "policy", "network", "kms", "asset"]
    provider: str
    risk_level: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"]
    metadata: dict[str, Any] = Field(default_factory=dict)


class GraphEdge(BaseModel):
    source: str
    target: str
    relation: str
    risky: bool = False


class AttackPath(BaseModel):
    path_id: str
    entry_node: str
    target_crown_jewel: str
    hops: list[str]
    hop_labels: list[str]
    risk_score: int
    summary: str


class AttackGraphResult(BaseModel):
    nodes: list[GraphNode]
    edges: list[GraphEdge]
    attack_paths: list[AttackPath]
    blast_radius_percentage: float


class JITAccessRequestInput(BaseModel):
    requester: str
    role_id: str
    provider: CloudProvider = CloudProvider.AWS
    duration_minutes: int = Field(default=15, ge=1, le=240)
    ticket_id: str = Field(..., min_length=3)
    justification: str = Field(..., min_length=5)
    mfa_verified: bool = True
    device_compliant: bool = True
    source_ip_trusted: bool = True


class JITLease(BaseModel):
    lease_id: str
    requester: str
    role_id: str
    provider: CloudProvider
    ticket_id: str
    justification: str
    status: Literal["PENDING", "ACTIVE", "REVOKED", "DENIED", "EXPIRED"]
    conditional_access_checks: dict[str, bool]
    denial_reason: str | None = None
    created_at: str
    expires_at: str | None = None
    revoked_at: str | None = None
    ephemeral_token_preview: str | None = None


class AuditLogEntry(BaseModel):
    seq: int
    timestamp: str
    actor: str
    action: str
    target: str
    outcome: str
    details: dict[str, Any]
    prev_hash: str
    entry_hash: str


class TelemetryEvent(BaseModel):
    event_id: str
    timestamp: str
    actor: str
    provider: CloudProvider
    action: str
    source_ip: str
    geo_country: str
    hour_utc: int
    travel_kmh: float
    assume_role_depth: int
    api_calls_per_min: int
    failed_mfa_count: int
    kms_decrypt_count: int


class AnomalyDetectionResult(BaseModel):
    event: TelemetryEvent
    is_anomaly: bool
    anomaly_score: float
    risk_severity: Severity
    explanation: list[str]
    recommended_containment: str
    contained: bool = False


class RemediationSuggestion(BaseModel):
    finding_id: str
    control_id: str
    explanation: str
    before_snippet: str
    after_snippet: str
    terraform_patch: str
    opa_verified: bool
    verification_note: str
    score_after_fix: float
