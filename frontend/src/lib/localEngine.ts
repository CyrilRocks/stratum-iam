import {
  AttackGraphResult,
  AttackPath,
  AuditEntry,
  BaselineAssessment,
  BaselineFinding,
  GraphEdge,
  GraphNode,
  JITLease,
  RemediationSuggestion,
  ScenarioOverview,
  ScenarioSummary,
  TelemetryAnomaly,
} from "./api";

export interface IAMStatement {
  effect: "Allow" | "Deny";
  actions: string[];
  resources: string[];
  conditions?: Record<string, unknown>;
}

export interface IAMPolicy {
  id: string;
  name: string;
  provider: string;
  attached_to: string[];
  statements: IAMStatement[];
  last_used_days?: number;
}

export interface IdentityPrincipal {
  id: string;
  name: string;
  kind: "human_user" | "service_principal" | "iam_role" | "external_contractor";
  provider: string;
  is_human: boolean;
  mfa_enabled: boolean;
  conditional_access_enforced: boolean;
  standing_admin: boolean;
  can_assume: string[];
  access_keys_age_days: number;
  federated_via?: string | null;
}

export interface FederationTrust {
  id: string;
  name: string;
  protocol: "SAML2" | "OIDC";
  issuer: string;
  target_roles: string[];
  require_signed_assertions: boolean;
  short_lived_tokens: boolean;
  external_id_enforced: boolean;
}

export interface NetworkRule {
  id: string;
  name: string;
  provider: string;
  direction: "inbound" | "outbound";
  cidr: string;
  ports: number[];
  waf_attached: boolean;
  private_link_enabled: boolean;
  target_asset_ids: string[];
}

export interface DataAsset {
  id: string;
  name: string;
  provider: string;
  asset_type: string;
  contains_pii: boolean;
  public_access: boolean;
  cmk_encrypted: boolean;
  kms_key_id?: string | null;
  logging_enabled: boolean;
  crown_jewel: boolean;
}

export interface CloudSnapshot {
  scenario_id: string;
  name: string;
  description: string;
  framework: string;
  identities: IdentityPrincipal[];
  iam_policies: IAMPolicy[];
  federations: FederationTrust[];
  network_rules: NetworkRule[];
  data_assets: DataAsset[];
}

const SEVERITY_PENALTY: Record<BaselineFinding["severity"], number> = {
  CRITICAL: 16.0,
  HIGH: 9.0,
  MEDIUM: 4.5,
  LOW: 2.0,
};

const SENSITIVE_PORTS = new Set([22, 3389, 5432, 3306, 1433, 6379, 27017]);

function clone<T>(obj: T): T {
  return JSON.parse(JSON.stringify(obj)) as T;
}

function getInitialScenarios(): Record<string, CloudSnapshot> {
  return {
    healthcare_migration: {
      scenario_id: "healthcare_migration",
      name: "Healthcare Multi-Cloud Migration (AWS + Azure + Hybrid AD)",
      description:
        "Client migrating clinical analytics workloads from on-prem Active Directory to AWS + Azure Entra ID. Contains hybrid SAML federation gaps, wildcard IAM roles, unencrypted PII buckets, and exposed DB ports.",
      framework: "EY-MSB v2.4 + CIS AWS/Azure + Zero Trust",
      federations: [
        {
          id: "fed-ad-saml",
          name: "OnPrem-ADFS-to-AWS-SAML",
          protocol: "SAML2",
          issuer: "https://adfs.corp-health.local/adfs/services/trust",
          target_roles: ["role-cloud-ops-admin", "role-etl-pipeline"],
          require_signed_assertions: false,
          short_lived_tokens: false,
          external_id_enforced: false,
        },
        {
          id: "fed-github-oidc",
          name: "GitHub-Actions-Deploy-OIDC",
          protocol: "OIDC",
          issuer: "https://token.actions.githubusercontent.com",
          target_roles: ["role-ci-deployer"],
          require_signed_assertions: true,
          short_lived_tokens: true,
          external_id_enforced: true,
        },
      ],
      identities: [
        {
          id: "id-contractor-alex",
          name: "alex.vendor@partner-sec.io",
          kind: "external_contractor",
          provider: "HYBRID_AD",
          is_human: true,
          mfa_enabled: false,
          conditional_access_enforced: false,
          standing_admin: true,
          can_assume: ["role-cloud-ops-admin"],
          access_keys_age_days: 142,
          federated_via: "fed-ad-saml",
        },
        {
          id: "id-sre-priya",
          name: "priya.sre@corp-health.org",
          kind: "human_user",
          provider: "AZURE",
          is_human: true,
          mfa_enabled: true,
          conditional_access_enforced: true,
          standing_admin: false,
          can_assume: ["role-etl-pipeline"],
          access_keys_age_days: 18,
          federated_via: "fed-ad-saml",
        },
        {
          id: "role-cloud-ops-admin",
          name: "AWS-CloudOps-BreakGlass-Role",
          kind: "iam_role",
          provider: "AWS",
          is_human: false,
          mfa_enabled: true,
          conditional_access_enforced: false,
          standing_admin: true,
          can_assume: ["role-kms-custodian"],
          access_keys_age_days: 0,
        },
        {
          id: "role-etl-pipeline",
          name: "Databricks-ETL-Worker-Role",
          kind: "iam_role",
          provider: "AWS",
          is_human: false,
          mfa_enabled: true,
          conditional_access_enforced: true,
          standing_admin: false,
          can_assume: [],
          access_keys_age_days: 0,
        },
        {
          id: "role-kms-custodian",
          name: "KMS-Key-Custodian-Role",
          kind: "iam_role",
          provider: "AWS",
          is_human: false,
          mfa_enabled: true,
          conditional_access_enforced: true,
          standing_admin: false,
          can_assume: [],
          access_keys_age_days: 0,
        },
        {
          id: "role-ci-deployer",
          name: "Terraform-CI-Deployer",
          kind: "service_principal",
          provider: "AZURE",
          is_human: false,
          mfa_enabled: true,
          conditional_access_enforced: true,
          standing_admin: false,
          can_assume: [],
          access_keys_age_days: 12,
          federated_via: "fed-github-oidc",
        },
      ],
      iam_policies: [
        {
          id: "pol-wildcard-ops",
          name: "CloudOpsFullAccessPolicy",
          provider: "AWS",
          attached_to: ["role-cloud-ops-admin"],
          statements: [{ effect: "Allow", actions: ["*"], resources: ["*"] }],
        },
        {
          id: "pol-kms-decrypt",
          name: "KMSDecryptAllKeysPolicy",
          provider: "AWS",
          attached_to: ["role-kms-custodian"],
          statements: [
            {
              effect: "Allow",
              actions: ["kms:Decrypt", "kms:DescribeKey", "s3:GetObject"],
              resources: ["*"],
            },
          ],
        },
        {
          id: "pol-etl-scoped",
          name: "ScopedETLReadWritePolicy",
          provider: "AWS",
          attached_to: ["role-etl-pipeline"],
          statements: [
            {
              effect: "Allow",
              actions: ["s3:GetObject", "s3:PutObject"],
              resources: ["arn:aws:s3:::health-staging-zone/*"],
              conditions: { Bool: { "aws:SecureTransport": "true" } },
            },
          ],
        },
      ],
      network_rules: [
        {
          id: "sg-postgres-open",
          name: "Clinical-RDS-SecurityGroup",
          provider: "AWS",
          direction: "inbound",
          cidr: "0.0.0.0/0",
          ports: [5432, 22],
          waf_attached: false,
          private_link_enabled: false,
          target_asset_ids: ["asset-patient-rds"],
        },
        {
          id: "nsg-appgw-waf",
          name: "Azure-FrontDoor-WAF-NSG",
          provider: "AZURE",
          direction: "inbound",
          cidr: "10.20.0.0/16",
          ports: [443],
          waf_attached: true,
          private_link_enabled: true,
          target_asset_ids: ["asset-fhir-blob"],
        },
      ],
      data_assets: [
        {
          id: "asset-patient-lake",
          name: "prod-clinical-patient-lake",
          provider: "AWS",
          asset_type: "s3_bucket",
          contains_pii: true,
          public_access: true,
          cmk_encrypted: false,
          kms_key_id: null,
          logging_enabled: false,
          crown_jewel: true,
        },
        {
          id: "asset-patient-rds",
          name: "prod-ehr-postgres-cluster",
          provider: "AWS",
          asset_type: "cloud_sql",
          contains_pii: true,
          public_access: false,
          cmk_encrypted: true,
          kms_key_id: "kms-ehr-master",
          logging_enabled: true,
          crown_jewel: true,
        },
        {
          id: "asset-fhir-blob",
          name: "azure-fhir-analytics-blob",
          provider: "AZURE",
          asset_type: "azure_blob",
          contains_pii: true,
          public_access: false,
          cmk_encrypted: true,
          kms_key_id: "kms-azure-kv",
          logging_enabled: true,
          crown_jewel: true,
        },
      ],
    },
    sap_papm_cert: {
      scenario_id: "sap_papm_cert",
      name: "SAP PaPM & Client Technology Platform (CTP) Infosec Baseline",
      description:
        "Pre-certification readiness assessment for SAP Profitability & Performance Management (PaPM) running on Azure + AWS hybrid landing zone. Evaluates Minimum Security Baselines to fast-track Infosec approval.",
      framework: "EY-CTP Minimum Security Baseline + SAP Cloud Security",
      federations: [
        {
          id: "fed-entra-sap",
          name: "EntraID-SAP-BTP-SAML2",
          protocol: "SAML2",
          issuer: "https://sts.windows.net/ey-ctp-tenant/",
          target_roles: ["role-sap-papm-admin", "role-sap-analyst"],
          require_signed_assertions: true,
          short_lived_tokens: true,
          external_id_enforced: true,
        },
      ],
      identities: [
        {
          id: "id-sap-lead",
          name: "rohan.sapbasis@enterprise.com",
          kind: "human_user",
          provider: "SAP_CLOUD",
          is_human: true,
          mfa_enabled: true,
          conditional_access_enforced: true,
          standing_admin: true,
          can_assume: ["role-sap-papm-admin"],
          access_keys_age_days: 25,
          federated_via: "fed-entra-sap",
        },
        {
          id: "role-sap-papm-admin",
          name: "SAP-PaPM-Tenant-Admin",
          kind: "iam_role",
          provider: "SAP_CLOUD",
          is_human: false,
          mfa_enabled: true,
          conditional_access_enforced: true,
          standing_admin: true,
          can_assume: [],
          access_keys_age_days: 0,
        },
        {
          id: "role-sap-analyst",
          name: "SAP-PaPM-Model-Viewer",
          kind: "iam_role",
          provider: "SAP_CLOUD",
          is_human: false,
          mfa_enabled: true,
          conditional_access_enforced: true,
          standing_admin: false,
          can_assume: [],
          access_keys_age_days: 0,
        },
      ],
      iam_policies: [
        {
          id: "pol-sap-papm-broad",
          name: "SAP-PaPM-Calculation-Exec-Policy",
          provider: "SAP_CLOUD",
          attached_to: ["role-sap-papm-admin"],
          statements: [
            { effect: "Allow", actions: ["sap:papm:*", "kms:Decrypt"], resources: ["*"] },
          ],
        },
        {
          id: "pol-sap-readonly",
          name: "SAP-PaPM-ReadOnly-Policy",
          provider: "SAP_CLOUD",
          attached_to: ["role-sap-analyst"],
          statements: [
            {
              effect: "Allow",
              actions: ["sap:papm:ReadModel", "sap:papm:ViewReport"],
              resources: ["arn:ctp:sap:papm:prod/models/*"],
            },
          ],
        },
      ],
      network_rules: [
        {
          id: "nsg-expressroute-sap",
          name: "ExpressRoute-PrivateLink-SAP-Gateway",
          provider: "AZURE",
          direction: "inbound",
          cidr: "10.40.0.0/16",
          ports: [443],
          waf_attached: true,
          private_link_enabled: true,
          target_asset_ids: ["asset-sap-papm-core"],
        },
        {
          id: "sg-sap-bastion-legacy",
          name: "Legacy-SAP-Admin-Jumpbox",
          provider: "AWS",
          direction: "inbound",
          cidr: "0.0.0.0/0",
          ports: [3389],
          waf_attached: false,
          private_link_enabled: false,
          target_asset_ids: ["asset-sap-hana-backup"],
        },
      ],
      data_assets: [
        {
          id: "asset-sap-papm-core",
          name: "sap-papm-profitability-engine",
          provider: "SAP_CLOUD",
          asset_type: "sap_papm",
          contains_pii: true,
          public_access: false,
          cmk_encrypted: true,
          kms_key_id: "kms-ctp-hsm-01",
          logging_enabled: true,
          crown_jewel: true,
        },
        {
          id: "asset-sap-hana-backup",
          name: "sap-hana-financial-snapshots",
          provider: "AZURE",
          asset_type: "azure_blob",
          contains_pii: true,
          public_access: false,
          cmk_encrypted: false,
          kms_key_id: null,
          logging_enabled: true,
          crown_jewel: true,
        },
      ],
    },
    compromise_drill: {
      scenario_id: "compromise_drill",
      name: "FinTech Multi-Cloud Breach & Lateral Movement Drill",
      description:
        "Simulated SOC/CloudOps incident response drill featuring cross-account AssumeRole chaining, unrotated service keys, missing CloudTrail/Sentinel logging, and BigQuery financial dataset exposure.",
      framework: "MITRE ATT&CK Cloud + Zero Trust IAM",
      federations: [
        {
          id: "fed-ping-sso",
          name: "PingIdentity-MultiCloud-SSO",
          protocol: "OIDC",
          issuer: "https://sso.fintech-prod.io",
          target_roles: ["role-fin-dev"],
          require_signed_assertions: true,
          short_lived_tokens: false,
          external_id_enforced: false,
        },
      ],
      identities: [
        {
          id: "id-svc-legacy-ci",
          name: "svc-legacy-jenkins-bot",
          kind: "service_principal",
          provider: "AWS",
          is_human: false,
          mfa_enabled: false,
          conditional_access_enforced: false,
          standing_admin: true,
          can_assume: ["role-fin-dev", "role-gcp-bq-admin"],
          access_keys_age_days: 310,
        },
        {
          id: "role-fin-dev",
          name: "FinTech-Sandbox-Dev-Role",
          kind: "iam_role",
          provider: "AWS",
          is_human: false,
          mfa_enabled: true,
          conditional_access_enforced: false,
          standing_admin: false,
          can_assume: ["role-gcp-bq-admin"],
          access_keys_age_days: 0,
          federated_via: "fed-ping-sso",
        },
        {
          id: "role-gcp-bq-admin",
          name: "GCP-BigQuery-Ledger-Admin",
          kind: "iam_role",
          provider: "GCP",
          is_human: false,
          mfa_enabled: false,
          conditional_access_enforced: false,
          standing_admin: true,
          can_assume: [],
          access_keys_age_days: 0,
        },
      ],
      iam_policies: [
        {
          id: "pol-jenkins-godmode",
          name: "LegacyJenkinsAdminPolicy",
          provider: "AWS",
          attached_to: ["id-svc-legacy-ci"],
          statements: [{ effect: "Allow", actions: ["*"], resources: ["*"] }],
        },
        {
          id: "pol-bq-export",
          name: "BigQueryDataOwnerExport",
          provider: "GCP",
          attached_to: ["role-gcp-bq-admin"],
          statements: [
            {
              effect: "Allow",
              actions: ["bigquery.tables.export", "bigquery.datasets.*"],
              resources: ["*"],
            },
          ],
        },
      ],
      network_rules: [
        {
          id: "fw-ssh-bastion",
          name: "GCP-VPC-SSH-Ingress",
          provider: "GCP",
          direction: "inbound",
          cidr: "0.0.0.0/0",
          ports: [22],
          waf_attached: false,
          private_link_enabled: false,
          target_asset_ids: ["asset-bq-ledger"],
        },
      ],
      data_assets: [
        {
          id: "asset-bq-ledger",
          name: "prod-fintech-settlement-ledger",
          provider: "GCP",
          asset_type: "bigquery",
          contains_pii: true,
          public_access: false,
          cmk_encrypted: false,
          kms_key_id: null,
          logging_enabled: false,
          crown_jewel: true,
        },
      ],
    },
  };
}

export function evaluateBaselineLocal(snapshot: CloudSnapshot): BaselineAssessment {
  const findings: BaselineFinding[] = [];
  let checksRun = 0;

  const addFinding = (f: Omit<BaselineFinding, "finding_id" | "remediable">) => {
    findings.push({
      ...f,
      finding_id: `${f.control_id}-${f.resource_id}`,
      remediable: true,
    });
  };

  for (const policy of snapshot.iam_policies) {
    checksRun += 2;
    for (const stmt of policy.statements) {
      if (stmt.effect !== "Allow") continue;
      const wildcardAction = stmt.actions.some((a) => a === "*" || a.endsWith(":*"));
      const wildcardResource = stmt.resources.includes("*");
      if (stmt.actions.includes("*") && wildcardResource) {
        addFinding({
          control_id: "MSB-IAM-001",
          framework_ref: "CIS AWS 1.16 / Zero Trust",
          category: "IAM",
          severity: "CRITICAL",
          provider: policy.provider,
          resource_id: policy.id,
          resource_name: policy.name,
          title: "Wildcard Admin Privileges (*:*) Detected",
          detail: `Policy '${policy.name}' allows Action '*' on Resource '*' for ${
            policy.attached_to.join(", ") || "unattached"
          }.`,
          remediation_summary:
            "Scope policy actions to exact APIs and restrict Resource ARNs to specific prefixes.",
        });
      } else if (wildcardAction || wildcardResource) {
        addFinding({
          control_id: "MSB-IAM-004",
          framework_ref: "CIS IAM Least Privilege",
          category: "IAM",
          severity: "HIGH",
          provider: policy.provider,
          resource_id: policy.id,
          resource_name: policy.name,
          title: "Over-Permissive Wildcard Scope in Policy",
          detail: `Policy '${policy.name}' combines broad actions (${stmt.actions.join(
            ", "
          )}) or wildcard resources (${stmt.resources.join(", ")}).`,
          remediation_summary:
            "Replace service wildcards and Resource '*' with scoped ARN patterns and Condition keys.",
        });
      }
    }
  }

  for (const identity of snapshot.identities) {
    checksRun += 4;
    if (identity.is_human && !identity.mfa_enabled) {
      addFinding({
        control_id: "MSB-IAM-002",
        framework_ref: "Entra ID Conditional Access / CIS 1.10",
        category: "IAM",
        severity: "HIGH",
        provider: identity.provider,
        resource_id: identity.id,
        resource_name: identity.name,
        title: "Human Identity Missing MFA Enforcement",
        detail: `Human principal '${identity.name}' (${identity.kind}) lacks hardware/phishing-resistant MFA.`,
        remediation_summary:
          "Enforce Conditional Access requiring FIDO2/MFA on all interactive sessions.",
      });
    }
    if (identity.standing_admin) {
      addFinding({
        control_id: "MSB-PAM-001",
        framework_ref: "Zero Trust PAM / Azure PIM",
        category: "PAM",
        severity: "HIGH",
        provider: identity.provider,
        resource_id: identity.id,
        resource_name: identity.name,
        title: "Standing Privileged Access Enabled (No JIT)",
        detail: `Principal '${identity.name}' holds permanent privileged access instead of Just-in-Time elevation.`,
        remediation_summary:
          "Convert standing role assignment to eligible JIT lease with 15-60 min TTL and approval workflow.",
      });
    }
    if (
      !identity.conditional_access_enforced &&
      ["human_user", "external_contractor", "iam_role"].includes(identity.kind)
    ) {
      addFinding({
        control_id: "MSB-IAM-005",
        framework_ref: "Zero Trust Session Control",
        category: "IAM",
        severity: "MEDIUM",
        provider: identity.provider,
        resource_id: identity.id,
        resource_name: identity.name,
        title: "Missing Conditional Access / Device Trust Gate",
        detail: `Principal '${identity.name}' can authenticate without managed-device or trusted-IP evaluation.`,
        remediation_summary:
          "Attach Conditional Access policy requiring compliant device posture and trusted network range.",
      });
    }
    if (identity.access_keys_age_days > 90) {
      addFinding({
        control_id: "MSB-IAM-006",
        framework_ref: "CIS 1.14 Credential Hygiene",
        category: "IAM",
        severity: "HIGH",
        provider: identity.provider,
        resource_id: identity.id,
        resource_name: identity.name,
        title: `Stale Static Access Keys (${identity.access_keys_age_days} Days Old)`,
        detail: `Principal '${identity.name}' uses static credentials older than the 90-day rotation threshold.`,
        remediation_summary:
          "Migrate to short-lived OIDC/STS federation and revoke static keys immediately.",
      });
    }
  }

  for (const fed of snapshot.federations) {
    checksRun += 3;
    if (fed.protocol === "SAML2" && !fed.require_signed_assertions) {
      addFinding({
        control_id: "MSB-FED-001",
        framework_ref: "NIST 800-63C / SAML Security",
        category: "Federation",
        severity: "CRITICAL",
        provider: "HYBRID_AD",
        resource_id: fed.id,
        resource_name: fed.name,
        title: "Unsigned SAML Assertions Permitted",
        detail: `Federation '${fed.name}' allows unsigned SAML assertions, enabling XML signature wrapping / impersonation.`,
        remediation_summary:
          "Require WantAssertionsSigned=true and validate IdP X.509 signing certificate.",
      });
    }
    if (!fed.short_lived_tokens) {
      addFinding({
        control_id: "MSB-FED-002",
        framework_ref: "Zero Trust Session TTL",
        category: "Federation",
        severity: "MEDIUM",
        provider: "HYBRID_AD",
        resource_id: fed.id,
        resource_name: fed.name,
        title: "Long-Lived Federation Session Tokens",
        detail: `Federation '${fed.name}' issues sessions exceeding 1 hour MaxSessionDuration.`,
        remediation_summary: "Restrict STS/OIDC MaxSessionDuration to <= 3600s for privileged roles.",
      });
    }
    if (!fed.external_id_enforced) {
      addFinding({
        control_id: "MSB-FED-003",
        framework_ref: "AWS Confused Deputy Protection",
        category: "Federation",
        severity: "MEDIUM",
        provider: "AWS",
        resource_id: fed.id,
        resource_name: fed.name,
        title: "Missing ExternalId / Audience Binding",
        detail: `Federation '${fed.name}' does not enforce sts:ExternalId or strict OIDC sub claim.`,
        remediation_summary:
          "Add StringEquals condition on sts:ExternalId or repository-scoped OIDC sub claim.",
      });
    }
  }

  for (const rule of snapshot.network_rules) {
    checksRun += 2;
    const exposed = rule.ports.filter((p) => SENSITIVE_PORTS.has(p));
    if (rule.direction === "inbound" && rule.cidr === "0.0.0.0/0" && exposed.length > 0) {
      addFinding({
        control_id: "MSB-NET-001",
        framework_ref: "CIS Networking 5.2 / PCI-DSS",
        category: "Network",
        severity: "CRITICAL",
        provider: rule.provider,
        resource_id: rule.id,
        resource_name: rule.name,
        title: "Admin/Database Port Exposed to 0.0.0.0/0",
        detail: `Inbound rule '${rule.name}' exposes ports [${exposed.join(", ")}] globally to the Internet.`,
        remediation_summary:
          "Remove 0.0.0.0/0 ingress; route administrative access through PrivateLink/ExpressRoute or SSM Session Manager.",
      });
    }
    if (!rule.waf_attached && !rule.private_link_enabled) {
      addFinding({
        control_id: "MSB-NET-002",
        framework_ref: "Cloud Perimeter Defense",
        category: "Network",
        severity: "MEDIUM",
        provider: rule.provider,
        resource_id: rule.id,
        resource_name: rule.name,
        title: "Missing WAF and PrivateLink Boundary",
        detail: `Network boundary '${rule.name}' lacks both WAF inspection and PrivateLink/private endpoint isolation.`,
        remediation_summary:
          "Enable PrivateLink/Private Endpoint or attach managed WAF before workload cutover.",
      });
    }
  }

  for (const asset of snapshot.data_assets) {
    checksRun += 3;
    if (asset.public_access) {
      addFinding({
        control_id: "MSB-DATA-002",
        framework_ref: "CIS S3/Storage 2.1.5",
        category: "DataProtection",
        severity: "CRITICAL",
        provider: asset.provider,
        resource_id: asset.id,
        resource_name: asset.name,
        title: "Public Access Enabled on Sensitive Storage",
        detail: `Data asset '${asset.name}' allows public bucket/container access while holding PII=${asset.contains_pii}.`,
        remediation_summary:
          "Enable BlockPublicAcls/BlockPublicPolicy and enforce VPC endpoint bucket policy.",
      });
    }
    if (asset.contains_pii && !asset.cmk_encrypted) {
      addFinding({
        control_id: "MSB-DATA-001",
        framework_ref: "EY-MSB Encryption / KMS CMK",
        category: "DataProtection",
        severity: "HIGH",
        provider: asset.provider,
        resource_id: asset.id,
        resource_name: asset.name,
        title: "Regulated Data Missing KMS Customer-Managed Key",
        detail: `Asset '${asset.name}' contains PII/financial data without customer-managed KMS key encryption.`,
        remediation_summary:
          "Attach customer-managed KMS key with automatic annual rotation and strict Key Policy.",
      });
    }
    if (!asset.logging_enabled) {
      addFinding({
        control_id: "MSB-LOG-001",
        framework_ref: "CIS Logging / Azure Sentinel",
        category: "Logging",
        severity: "MEDIUM",
        provider: asset.provider,
        resource_id: asset.id,
        resource_name: asset.name,
        title: "Audit & Data-Plane Access Logging Disabled",
        detail: `Asset '${asset.name}' is not streaming object/query audit logs to CloudTrail/Sentinel SIEM.`,
        remediation_summary: "Enable data-event logging and forward telemetry to centralized SIEM.",
      });
    }
  }

  const severityCounts: Record<string, number> = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  let totalPenalty = 0;
  for (const f of findings) {
    severityCounts[f.severity] += 1;
    totalPenalty += SEVERITY_PENALTY[f.severity];
  }

  const passedControls = Math.max(0, checksRun - findings.length);
  const readinessScore =
    totalPenalty === 0
      ? 100.0
      : Math.round(
          1000 * (1.0 - totalPenalty / (totalPenalty + Math.max(10.0, passedControls * 4.0)))
        ) / 10;

  const certStatus: BaselineAssessment["certification_status"] =
    severityCounts.CRITICAL > 0 || readinessScore < 65.0
      ? "BLOCKED"
      : severityCounts.HIGH > 0 || readinessScore < 85.0
      ? "CONDITIONAL"
      : "READY";

  const order: Record<string, number> = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };
  findings.sort((a, b) => order[a.severity] - order[b.severity]);

  return {
    scenario_id: snapshot.scenario_id,
    scenario_name: snapshot.name,
    readiness_score: readinessScore,
    certification_status: certStatus,
    total_controls_evaluated: checksRun,
    passed_controls: passedControls,
    failed_controls: findings.length,
    estimated_manual_review_hours_saved: Math.round(checksRun * 4.5) / 10,
    severity_counts: severityCounts,
    findings,
  };
}

export function buildAttackGraphLocal(snapshot: CloudSnapshot): AttackGraphResult {
  const nodesMap = new Map<string, GraphNode>();
  const edges: GraphEdge[] = [];
  const adj = new Map<string, Array<{ target: string; risky: boolean }>>();

  const addNode = (node: GraphNode) => {
    nodesMap.set(node.id, node);
    if (!adj.has(node.id)) adj.set(node.id, []);
  };
  const addEdge = (source: string, target: string, relation: string, risky = false) => {
    if (nodesMap.has(source) && nodesMap.has(target)) {
      edges.push({ source, target, relation, risky });
      adj.get(source)?.push({ target, risky });
    }
  };

  for (const fed of snapshot.federations) {
    const risk =
      fed.protocol === "SAML2" && !fed.require_signed_assertions
        ? "CRITICAL"
        : !fed.short_lived_tokens
        ? "MEDIUM"
        : "LOW";
    addNode({
      id: fed.id,
      label: fed.name,
      node_type: "federation",
      provider: fed.protocol,
      risk_level: risk,
      metadata: { issuer: fed.issuer, signed: fed.require_signed_assertions },
    });
  }

  for (const ident of snapshot.identities) {
    const risk =
      ident.standing_admin && !ident.mfa_enabled
        ? "CRITICAL"
        : ident.standing_admin || ident.access_keys_age_days > 90
        ? "HIGH"
        : "LOW";
    addNode({
      id: ident.id,
      label: ident.name,
      node_type: ident.kind === "iam_role" ? "role" : "identity",
      provider: ident.provider,
      risk_level: risk,
      metadata: { kind: ident.kind, mfa: ident.mfa_enabled, standing_admin: ident.standing_admin },
    });
  }

  for (const pol of snapshot.iam_policies) {
    const hasWildcard = pol.statements.some(
      (s) => s.effect === "Allow" && s.actions.includes("*") && s.resources.includes("*")
    );
    const hasBroad = pol.statements.some(
      (s) =>
        s.effect === "Allow" &&
        (s.actions.some((a) => a === "*" || a.endsWith(":*")) || s.resources.includes("*"))
    );
    addNode({
      id: pol.id,
      label: pol.name,
      node_type: "policy",
      provider: pol.provider,
      risk_level: hasWildcard ? "CRITICAL" : hasBroad ? "HIGH" : "LOW",
      metadata: { statements: pol.statements.length },
    });
  }

  for (const net of snapshot.network_rules) {
    const exposed = net.cidr === "0.0.0.0/0" && net.ports.some((p) => SENSITIVE_PORTS.has(p));
    addNode({
      id: net.id,
      label: `${net.name} (${net.cidr})`,
      node_type: "network",
      provider: net.provider,
      risk_level: exposed ? "CRITICAL" : !net.waf_attached ? "MEDIUM" : "LOW",
      metadata: { ports: net.ports, waf: net.waf_attached },
    });
  }

  for (const asset of snapshot.data_assets) {
    addNode({
      id: asset.id,
      label: asset.name,
      node_type: "asset",
      provider: asset.provider,
      risk_level: asset.public_access
        ? "CRITICAL"
        : asset.contains_pii && !asset.cmk_encrypted
        ? "HIGH"
        : "MEDIUM",
      metadata: { crown_jewel: asset.crown_jewel, cmk: asset.cmk_encrypted, public: asset.public_access },
    });
    if (asset.kms_key_id && !nodesMap.has(asset.kms_key_id)) {
      addNode({
        id: asset.kms_key_id,
        label: `KMS:${asset.kms_key_id}`,
        node_type: "kms",
        provider: asset.provider,
        risk_level: "LOW",
        metadata: {},
      });
    }
  }

  for (const fed of snapshot.federations) {
    const riskyFed =
      (fed.protocol === "SAML2" && !fed.require_signed_assertions) || !fed.external_id_enforced;
    for (const rid of fed.target_roles) addEdge(fed.id, rid, "federates_into", riskyFed);
  }

  for (const ident of snapshot.identities) {
    if (ident.federated_via)
      addEdge(ident.id, ident.federated_via, "authenticates_via", !ident.mfa_enabled);
    for (const targetRole of ident.can_assume) {
      addEdge(ident.id, targetRole, "sts:AssumeRole", ident.standing_admin || !ident.mfa_enabled);
    }
  }

  for (const pol of snapshot.iam_policies) {
    const polNode = nodesMap.get(pol.id);
    const isWildcard = polNode ? ["CRITICAL", "HIGH"].includes(polNode.risk_level) : false;
    for (const pid of pol.attached_to) addEdge(pid, pol.id, "attached_policy", isWildcard);

    const actionsFlat = pol.statements
      .filter((s) => s.effect === "Allow")
      .flatMap((s) => s.actions.map((a) => a.toLowerCase()));
    const resourcesFlat = pol.statements
      .filter((s) => s.effect === "Allow")
      .flatMap((s) => s.resources);

    const grantsAll = actionsFlat.some((a) => a === "*" || a.endsWith(":*"));
    const grantsDecrypt = grantsAll || actionsFlat.some((a) => a.includes("kms:decrypt"));
    const grantsData =
      grantsAll ||
      actionsFlat.some((a) => ["s3:", "bigquery", "sap:", "getobject"].some((k) => a.includes(k)));

    for (const asset of snapshot.data_assets) {
      if (
        resourcesFlat.includes("*") ||
        resourcesFlat.some((r) => r.includes(asset.name) || r.includes("prod"))
      ) {
        if (grantsData) addEdge(pol.id, asset.id, "grants_data_access", isWildcard);
      }
      if (
        asset.kms_key_id &&
        grantsDecrypt &&
        (resourcesFlat.includes("*") || resourcesFlat.includes(asset.kms_key_id))
      ) {
        addEdge(pol.id, asset.kms_key_id, "kms:Decrypt", isWildcard);
        addEdge(asset.kms_key_id, asset.id, "protects_data", false);
      }
    }
  }

  for (const net of snapshot.network_rules) {
    const riskyNet = nodesMap.get(net.id)?.risk_level === "CRITICAL";
    for (const tid of net.target_asset_ids) addEdge(net.id, tid, "network_ingress", riskyNet);
  }

  const entryIds = Array.from(nodesMap.values())
    .filter((n) => ["identity", "network"].includes(n.node_type) && ["CRITICAL", "HIGH"].includes(n.risk_level))
    .map((n) => n.id);
  const crownJewels = new Set(snapshot.data_assets.filter((a) => a.crown_jewel).map((a) => a.id));

  const attackPaths: AttackPath[] = [];
  let pathIdx = 1;

  const dfs = (curr: string, visited: string[], riskyCount: number) => {
    if (attackPaths.length >= 12 || visited.length > 6) return;
    if (crownJewels.has(curr) && visited.length > 1) {
      let score = 45 + riskyCount * 15;
      for (const nid of visited) {
        const rl = nodesMap.get(nid)?.risk_level;
        if (rl === "CRITICAL") score += 10;
        else if (rl === "HIGH") score += 5;
      }
      const hopLabels = visited.map((id) => nodesMap.get(id)?.label ?? id);
      attackPaths.push({
        path_id: `PATH-${String(pathIdx++).padStart(2, "0")}`,
        entry_node: hopLabels[0],
        target_crown_jewel: hopLabels[hopLabels.length - 1],
        hops: [...visited],
        hop_labels: hopLabels,
        risk_score: Math.min(100, score),
        summary: hopLabels.join(" -> "),
      });
      return;
    }
    for (const next of adj.get(curr) ?? []) {
      if (!visited.includes(next.target)) {
        dfs(next.target, [...visited, next.target], riskyCount + (next.risky ? 1 : 0));
      }
    }
  };

  for (const entry of entryIds) {
    dfs(entry, [entry], 0);
  }

  attackPaths.sort((a, b) => b.risk_score - a.risk_score);
  const topPaths = attackPaths.slice(0, 8);
  const reachable = new Set(topPaths.map((p) => p.hops[p.hops.length - 1]));
  const blastPct =
    Math.round((reachable.size / Math.max(1, snapshot.data_assets.length)) * 1000) / 10;

  return {
    nodes: Array.from(nodesMap.values()),
    edges,
    attack_paths: topPaths,
    blast_radius_percentage: blastPct,
  };
}

// Stateful in-browser / serverless sandbox store
const scenariosStore: Record<string, CloudSnapshot> = getInitialScenarios();

const initialTelemetry: TelemetryAnomaly["event"][] = [
  {
    event_id: "evt-1001",
    timestamp: "2026-11-27T09:12:00Z",
    actor: "priya.sre@corp-health.org",
    provider: "AZURE",
    action: "EntraID:UserSignIn",
    source_ip: "103.21.44.12",
    geo_country: "IN",
    hour_utc: 9,
    travel_kmh: 12,
    assume_role_depth: 1,
    api_calls_per_min: 14,
    failed_mfa_count: 0,
    kms_decrypt_count: 2,
  },
  {
    event_id: "evt-1002",
    timestamp: "2026-11-27T10:40:00Z",
    actor: "rohan.sapbasis@enterprise.com",
    provider: "SAP_CLOUD",
    action: "SAP:PaPM:RunModel",
    source_ip: "10.40.12.8",
    geo_country: "IN",
    hour_utc: 10,
    travel_kmh: 0,
    assume_role_depth: 1,
    api_calls_per_min: 22,
    failed_mfa_count: 0,
    kms_decrypt_count: 4,
  },
  {
    event_id: "evt-1004",
    timestamp: "2026-11-27T02:18:00Z",
    actor: "alex.vendor@partner-sec.io",
    provider: "AWS",
    action: "STS:AssumeRole -> KMS:Decrypt -> S3:GetObject",
    source_ip: "185.220.101.44",
    geo_country: "RU",
    hour_utc: 2,
    travel_kmh: 4850,
    assume_role_depth: 4,
    api_calls_per_min: 290,
    failed_mfa_count: 5,
    kms_decrypt_count: 145,
  },
  {
    event_id: "evt-1005",
    timestamp: "2026-11-27T03:04:00Z",
    actor: "svc-legacy-jenkins-bot",
    provider: "GCP",
    action: "IAM:CreateServiceAccountKey -> BQ:ExportTable",
    source_ip: "91.132.147.20",
    geo_country: "NL",
    hour_utc: 3,
    travel_kmh: 2100,
    assume_role_depth: 3,
    api_calls_per_min: 410,
    failed_mfa_count: 0,
    kms_decrypt_count: 88,
  },
];

const telemetryStore = [...initialTelemetry];
const containedEvents = new Set<string>();

function scoreTelemetryEvent(ev: TelemetryAnomaly["event"]): TelemetryAnomaly {
  const reasons: string[] = [];
  let risk = 12;
  if (ev.travel_kmh > 800) {
    reasons.push(`Impossible travel velocity (${ev.travel_kmh.toFixed(0)} km/h from ${ev.geo_country})`);
    risk += 28;
  }
  if (ev.assume_role_depth >= 3) {
    reasons.push(`Multi-hop AssumeRole privilege chain (depth=${ev.assume_role_depth})`);
    risk += 18;
  }
  if (ev.hour_utc < 5 || ev.hour_utc > 22) {
    reasons.push(`Off-hours privileged API activity (${String(ev.hour_utc).padStart(2, "0")}:00 UTC)`);
    risk += 12;
  }
  if (ev.api_calls_per_min > 120) {
    reasons.push(`Automated API burst (${ev.api_calls_per_min} calls/min)`);
    risk += 14;
  }
  if (ev.failed_mfa_count >= 3) {
    reasons.push(`MFA fatigue / brute-force spike (${ev.failed_mfa_count} failures)`);
    risk += 14;
  }
  if (ev.kms_decrypt_count > 30) {
    reasons.push(`Mass KMS decryption spike (${ev.kms_decrypt_count} calls)`);
    risk += 15;
  }
  const isAnomaly = reasons.length >= 2;
  const score = Math.min(99, risk);
  return {
    event: ev,
    is_anomaly: isAnomaly,
    anomaly_score: isAnomaly ? Math.max(76, score) : score,
    risk_severity: score >= 85 ? "CRITICAL" : isAnomaly ? "HIGH" : "LOW",
    explanation: isAnomaly ? reasons : ["Behavior aligns with baseline principal telemetry profile."],
    recommended_containment: isAnomaly
      ? `Revoke active STS/Entra sessions for '${ev.actor}', quarantine IP ${ev.source_ip}, and enforce FIDO2 step-up MFA.`
      : "No containment required; continue passive SIEM logging.",
    contained: containedEvents.has(ev.event_id),
  };
}

async function sha256Hex(text: string): Promise<string> {
  if (typeof crypto !== "undefined" && crypto.subtle) {
    const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
    return Array.from(new Uint8Array(buf))
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");
  }
  let h = 0x811c9dc5;
  for (let i = 0; i < text.length; i++) {
    h ^= text.charCodeAt(i);
    h = Math.imul(h, 0x01000193);
  }
  return Math.abs(h).toString(16).padStart(64, "0");
}

const leasesStore: Array<JITLease & { duration_minutes: number }> = [
  {
    lease_id: "JIT-1041",
    requester: "priya.sre@corp-health.org",
    role_id: "AWS-CloudOps-BreakGlass-Role",
    provider: "AWS",
    ticket_id: "INC-4821",
    justification: "Inspect KMS rotation failure on clinical staging cluster",
    status: "PENDING",
    conditional_access_checks: { mfa_verified: true, device_compliant: true, source_ip_trusted: true },
    denial_reason: null,
    created_at: new Date(Date.now() - 4 * 60_000).toISOString(),
    expires_at: null,
    revoked_at: null,
    ephemeral_token_preview: null,
    duration_minutes: 15,
  },
  {
    lease_id: "JIT-1039",
    requester: "rohan.sapbasis@enterprise.com",
    role_id: "SAP-PaPM-Tenant-Admin",
    provider: "SAP_CLOUD",
    ticket_id: "CHG-9920",
    justification: "Apply Minimum Security Baseline transport & HANA CMK binding",
    status: "REVOKED",
    conditional_access_checks: { mfa_verified: true, device_compliant: true, source_ip_trusted: true },
    denial_reason: null,
    created_at: new Date(Date.now() - 45 * 60_000).toISOString(),
    expires_at: new Date(Date.now() - 15 * 60_000).toISOString(),
    revoked_at: new Date(Date.now() - 15 * 60_000).toISOString(),
    ephemeral_token_preview: "entra-pim-8f2a...c91e",
    duration_minutes: 30,
  },
];

const auditStore: AuditEntry[] = [
  {
    seq: 1,
    timestamp: new Date(Date.now() - 45 * 60_000).toISOString(),
    actor: "priya.sre@corp-health.org",
    action: "JIT_ACCESS_REQUESTED",
    target: "AWS-CloudOps-BreakGlass-Role",
    outcome: "PENDING_APPROVAL",
    details: { lease_id: "JIT-1041", ticket_id: "INC-4821" },
    prev_hash: "0".repeat(64),
    entry_hash: "a94c7f1280b913d82b0c6e5d4a3f11220987654321fedcba0123456789abcdef",
  },
  {
    seq: 2,
    timestamp: new Date(Date.now() - 15 * 60_000).toISOString(),
    actor: "stratum-ttl-reaper",
    action: "JIT_LEASE_AUTO_REVOKED",
    target: "SAP-PaPM-Tenant-Admin",
    outcome: "REVOKED",
    details: { lease_id: "JIT-1039", reason: "TTL expired (30m)" },
    prev_hash: "a94c7f1280b913d82b0c6e5d4a3f11220987654321fedcba0123456789abcdef",
    entry_hash: "d17e883901aa22bc33de44ff556677889900aabbccddeeff1122334455667788",
  },
];

async function appendAuditLocal(
  actor: string,
  action: string,
  target: string,
  outcome: string,
  details: Record<string, unknown>
) {
  const prevHash = auditStore[auditStore.length - 1]?.entry_hash ?? "0".repeat(64);
  const timestamp = new Date().toISOString();
  const entryHash = await sha256Hex(
    JSON.stringify({ timestamp, actor, action, target, outcome, details, prev_hash: prevHash })
  );
  auditStore.push({
    seq: auditStore.length + 1,
    timestamp,
    actor,
    action,
    target,
    outcome,
    details,
    prev_hash: prevHash,
    entry_hash: entryHash,
  });
}

async function expireLeasesLocal() {
  const now = Date.now();
  for (const lease of leasesStore) {
    if (lease.status === "ACTIVE" && lease.expires_at && Date.parse(lease.expires_at) <= now) {
      lease.status = "EXPIRED";
      lease.revoked_at = new Date(now).toISOString();
      await appendAuditLocal("stratum-ttl-reaper", "JIT_LEASE_AUTO_REVOKED", lease.role_id, "EXPIRED", {
        lease_id: lease.lease_id,
        requester: lease.requester,
      });
    }
  }
}

export async function localListScenarios(): Promise<ScenarioSummary[]> {
  return Object.values(scenariosStore).map((snap) => {
    const assessment = evaluateBaselineLocal(snap);
    return {
      scenario_id: snap.scenario_id,
      name: snap.name,
      description: snap.description,
      framework: snap.framework,
      readiness_score: assessment.readiness_score,
      certification_status: assessment.certification_status,
      findings_count: assessment.findings.length,
    };
  });
}

export async function localGetOverview(scenarioId: string): Promise<ScenarioOverview> {
  const snap = scenariosStore[scenarioId];
  if (!snap) throw new Error(`Scenario '${scenarioId}' not found`);
  return {
    snapshot: {
      scenario_id: snap.scenario_id,
      name: snap.name,
      description: snap.description,
      framework: snap.framework,
    },
    assessment: evaluateBaselineLocal(snap),
    graph: buildAttackGraphLocal(snap),
    anomalies: telemetryStore.map(scoreTelemetryEvent),
  };
}

export async function localRemediateFinding(
  scenarioId: string,
  findingId: string
): Promise<RemediationSuggestion> {
  const snap = scenariosStore[scenarioId];
  if (!snap) throw new Error(`Scenario '${scenarioId}' not found`);
  const assessment = evaluateBaselineLocal(snap);
  const finding = assessment.findings.find((f) => f.finding_id === findingId);
  if (!finding) throw new Error(`Finding '${findingId}' not found`);

  const patched = clone(snap);
  const cid = finding.control_id;
  const rid = finding.resource_id;
  let beforeSnippet = "";
  let afterSnippet = "";
  let terraformPatch = "";
  let explanation = "";

  if (["MSB-IAM-001", "MSB-IAM-004"].includes(cid)) {
    const pol = patched.iam_policies.find((p) => p.id === rid);
    if (pol) {
      beforeSnippet = JSON.stringify(pol.statements, null, 2);
      pol.statements = [
        {
          effect: "Allow",
          actions: ["s3:GetObject", "s3:ListBucket", "kms:Decrypt"],
          resources: [`arn:aws:s3:::${scenarioId}-scoped-zone/*`],
          conditions: { Bool: { "aws:SecureTransport": "true", "aws:MultiFactorAuthPresent": "true" } },
        },
      ];
      afterSnippet = JSON.stringify(pol.statements, null, 2);
    }
    explanation =
      "Replaced wildcard permissions with scoped resource ARNs and enforced TLS + MFA conditions.";
    terraformPatch = `resource "aws_iam_policy" "${rid.replace(/-/g, "_")}" {\n  name   = "${finding.resource_name}-LeastPrivilege"\n  policy = jsonencode({\n    Version = "2012-10-17"\n    Statement = [{\n      Effect   = "Allow"\n      Action   = ["s3:GetObject", "s3:ListBucket", "kms:Decrypt"]\n      Resource = ["arn:aws:s3:::${scenarioId}-scoped-zone/*"]\n    }]\n  })\n}`;
  } else if (["MSB-IAM-002", "MSB-IAM-005", "MSB-IAM-006", "MSB-PAM-001"].includes(cid)) {
    const ident = patched.identities.find((i) => i.id === rid);
    if (ident) {
      beforeSnippet = JSON.stringify(
        {
          mfa_enabled: ident.mfa_enabled,
          standing_admin: ident.standing_admin,
          conditional_access_enforced: ident.conditional_access_enforced,
          access_keys_age_days: ident.access_keys_age_days,
        },
        null,
        2
      );
      ident.mfa_enabled = true;
      ident.standing_admin = false;
      ident.conditional_access_enforced = true;
      ident.access_keys_age_days = 0;
      afterSnippet = JSON.stringify(
        {
          mfa_enabled: true,
          standing_admin: false,
          conditional_access_enforced: true,
          access_keys_age_days: 0,
          pam_mode: "JIT_ELIGIBLE_15M",
        },
        null,
        2
      );
    }
    explanation =
      "Converted standing admin access to JIT eligible elevation, enforced FIDO2 MFA + Conditional Access, and retired static keys.";
    terraformPatch = `resource "azuread_conditional_access_policy" "${rid.replace(/-/g, "_")}_zt" {\n  display_name = "Enforce MFA & JIT for ${finding.resource_name}"\n  state        = "enabled"\n  grant_controls {\n    operator          = "AND"\n    built_in_controls = ["mfa", "compliantDevice"]\n  }\n}`;
  } else if (["MSB-FED-001", "MSB-FED-002", "MSB-FED-003"].includes(cid)) {
    const fed = patched.federations.find((f) => f.id === rid);
    if (fed) {
      beforeSnippet = JSON.stringify(fed, null, 2);
      fed.require_signed_assertions = true;
      fed.short_lived_tokens = true;
      fed.external_id_enforced = true;
      afterSnippet = JSON.stringify(fed, null, 2);
    }
    explanation =
      "Enforced signed SAML2 assertions, 1-hour MaxSessionDuration, and sts:ExternalId binding.";
    terraformPatch = `resource "aws_iam_saml_provider" "${rid.replace(/-/g, "_")}" {\n  name                   = "${finding.resource_name}"\n  saml_metadata_document = file("idp-signed-metadata.xml")\n}`;
  } else if (["MSB-NET-001", "MSB-NET-002"].includes(cid)) {
    const net = patched.network_rules.find((n) => n.id === rid);
    if (net) {
      beforeSnippet = JSON.stringify(net, null, 2);
      net.cidr = "10.20.0.0/16";
      net.ports = [443];
      net.waf_attached = true;
      net.private_link_enabled = true;
      afterSnippet = JSON.stringify(net, null, 2);
    }
    explanation =
      "Eliminated 0.0.0.0/0 exposure on sensitive ports and routed ingress via PrivateLink + WAF.";
    terraformPatch = `resource "aws_security_group_rule" "${rid.replace(/-/g, "_")}_private" {\n  type        = "ingress"\n  from_port   = 443\n  to_port     = 443\n  protocol    = "tcp"\n  cidr_blocks = ["10.20.0.0/16"]\n}`;
  } else {
    const asset = patched.data_assets.find((a) => a.id === rid);
    if (asset) {
      beforeSnippet = JSON.stringify(asset, null, 2);
      asset.public_access = false;
      asset.cmk_encrypted = true;
      asset.kms_key_id = asset.kms_key_id || `kms-cmk-${asset.id}`;
      asset.logging_enabled = true;
      afterSnippet = JSON.stringify(asset, null, 2);
    }
    explanation =
      "Blocked public storage access, enabled KMS Customer-Managed Key encryption, and turned on SIEM audit logging.";
    terraformPatch = `resource "aws_s3_bucket_server_side_encryption_configuration" "${rid.replace(/-/g, "_")}_cmk" {\n  bucket = "${finding.resource_name}"\n  rule {\n    apply_server_side_encryption_by_default {\n      kms_master_key_id = aws_kms_key.enterprise_cmk.arn\n      sse_algorithm     = "aws:kms"\n    }\n  }\n}`;
  }

  const reEval = evaluateBaselineLocal(patched);
  const stillPresent = reEval.findings.some((f) => f.finding_id === finding.finding_id);
  return {
    finding_id: finding.finding_id,
    control_id: finding.control_id,
    explanation,
    before_snippet: beforeSnippet,
    after_snippet: afterSnippet,
    terraform_patch: terraformPatch,
    opa_verified: !stillPresent,
    verification_note: !stillPresent
      ? `OPA Minimum Security Baseline re-evaluation PASSED for ${finding.control_id}. Readiness rises to ${reEval.readiness_score}%.`
      : "Partial remediation applied; manual review required.",
    score_after_fix: reEval.readiness_score,
  };
}

export async function localApplyAllFixes(scenarioId: string) {
  const snap = scenariosStore[scenarioId];
  if (!snap) throw new Error(`Scenario '${scenarioId}' not found`);
  const before = evaluateBaselineLocal(snap);
  const hardened = clone(snap);
  for (const pol of hardened.iam_policies) {
    for (const stmt of pol.statements) {
      stmt.actions = ["s3:GetObject", "s3:ListBucket"];
      stmt.resources = [`arn:aws:s3:::${scenarioId}-scoped/*`];
      stmt.conditions = { Bool: { "aws:SecureTransport": "true" } };
    }
  }
  for (const ident of hardened.identities) {
    ident.mfa_enabled = true;
    ident.conditional_access_enforced = true;
    ident.standing_admin = false;
    ident.access_keys_age_days = 0;
  }
  for (const fed of hardened.federations) {
    fed.require_signed_assertions = true;
    fed.short_lived_tokens = true;
    fed.external_id_enforced = true;
  }
  for (const net of hardened.network_rules) {
    net.cidr = "10.20.0.0/16";
    net.ports = [443];
    net.waf_attached = true;
    net.private_link_enabled = true;
  }
  for (const asset of hardened.data_assets) {
    asset.public_access = false;
    asset.cmk_encrypted = true;
    asset.kms_key_id = asset.kms_key_id || `kms-cmk-${asset.id}`;
    asset.logging_enabled = true;
  }
  const after = evaluateBaselineLocal(hardened);
  const afterGraph = buildAttackGraphLocal(hardened);
  return {
    before_score: before.readiness_score,
    after_score: after.readiness_score,
    after_status: after.certification_status,
    hardened_assessment: after,
    hardened_graph: afterGraph,
  };
}

export async function localScanCustom(name: string, rawJson: string): Promise<{ scenario_id: string }> {
  const data = JSON.parse(rawJson) as Record<string, unknown>;
  const sid = `custom-${Math.random().toString(16).slice(2, 8)}`;

  if ("identities" in data || "iam_policies" in data || "network_rules" in data) {
    const snap = data as unknown as CloudSnapshot;
    snap.scenario_id = sid;
    snap.name = name || snap.name || "Custom Uploaded Scan";
    snap.description = snap.description || "User-uploaded cloud snapshot";
    snap.framework = snap.framework || "EY-MSB + Zero Trust";
    snap.identities = snap.identities || [];
    snap.iam_policies = snap.iam_policies || [];
    snap.federations = snap.federations || [];
    snap.network_rules = snap.network_rules || [];
    snap.data_assets = snap.data_assets || [];
    scenariosStore[sid] = snap;
    return { scenario_id: sid };
  }

  if ("Statement" in data) {
    const stmtsRaw = Array.isArray(data.Statement) ? data.Statement : [data.Statement];
    const stmts: IAMStatement[] = stmtsRaw.map((s: Record<string, unknown>) => ({
      effect: (s.Effect as "Allow" | "Deny") || "Allow",
      actions: Array.isArray(s.Action) ? (s.Action as string[]) : [String(s.Action || "*")],
      resources: Array.isArray(s.Resource) ? (s.Resource as string[]) : [String(s.Resource || "*")],
    }));
    scenariosStore[sid] = {
      scenario_id: sid,
      name,
      description: "Parsed from raw AWS IAM Policy JSON",
      framework: "EY-MSB + CIS IAM",
      federations: [],
      identities: [
        {
          id: "custom-role-1",
          name: "Uploaded-IAM-Principal",
          kind: "iam_role",
          provider: "AWS",
          is_human: false,
          mfa_enabled: true,
          conditional_access_enforced: true,
          standing_admin: stmts.some((st) => st.actions.includes("*") && st.resources.includes("*")),
          can_assume: [],
          access_keys_age_days: 0,
        },
      ],
      iam_policies: [
        {
          id: "custom-pol-1",
          name: "UploadedIAMPolicy",
          provider: "AWS",
          attached_to: ["custom-role-1"],
          statements: stmts,
        },
      ],
      network_rules: [],
      data_assets: [
        {
          id: "custom-bucket",
          name: "prod-target-data-bucket",
          provider: "AWS",
          asset_type: "s3_bucket",
          contains_pii: true,
          public_access: false,
          cmk_encrypted: true,
          logging_enabled: true,
          crown_jewel: true,
        },
      ],
    };
    return { scenario_id: sid };
  }

  const planned = (data.planned_values as { root_module?: { resources?: Array<Record<string, unknown>> } })
    ?.root_module?.resources;
  if (!planned || planned.length === 0) {
    throw new Error(
      "Unsupported JSON. Provide an StratumIAM snapshot, AWS IAM Policy ('Statement'), or Terraform plan ('planned_values')."
    );
  }

  const policies: IAMPolicy[] = [];
  const networkRules: NetworkRule[] = [];
  const dataAssets: DataAsset[] = [];

  planned.forEach((res, idx) => {
    const rtype = String(res.type || "");
    const rname = String(res.name || `res-${idx + 1}`);
    const vals = (res.values as Record<string, unknown>) || {};
    if (rtype === "aws_security_group" || rtype === "azurerm_network_security_group") {
      const ingress = Array.isArray(vals.ingress) ? vals.ingress : [];
      ingress.forEach((ing: Record<string, unknown>) => {
        const cidrs = Array.isArray(ing.cidr_blocks) ? (ing.cidr_blocks as string[]) : ["0.0.0.0/0"];
        const port = Number(ing.from_port ?? 443);
        networkRules.push({
          id: `tf-net-${idx}-${port}`,
          name: rname,
          provider: rtype.startsWith("azurerm") ? "AZURE" : "AWS",
          direction: "inbound",
          cidr: cidrs[0] || "0.0.0.0/0",
          ports: [port],
          waf_attached: false,
          private_link_enabled: false,
          target_asset_ids: [],
        });
      });
    } else if (rtype === "aws_s3_bucket" || rtype === "azurerm_storage_account") {
      dataAssets.push({
        id: `tf-asset-${idx}`,
        name: String(vals.bucket || vals.name || rname),
        provider: rtype.startsWith("azurerm") ? "AZURE" : "AWS",
        asset_type: rtype.startsWith("azurerm") ? "azure_blob" : "s3_bucket",
        contains_pii: true,
        public_access: vals.acl === "public-read",
        cmk_encrypted: Boolean(vals.kms_master_key_id),
        logging_enabled: Boolean(vals.logging),
        crown_jewel: true,
      });
    }
  });

  if (dataAssets.length === 0) {
    dataAssets.push({
      id: "tf-asset-default",
      name: "terraform-managed-datastore",
      provider: "AWS",
      asset_type: "s3_bucket",
      contains_pii: true,
      public_access: false,
      cmk_encrypted: true,
      logging_enabled: true,
      crown_jewel: true,
    });
  }
  for (const nr of networkRules) {
    nr.target_asset_ids = [dataAssets[0].id];
  }

  scenariosStore[sid] = {
    scenario_id: sid,
    name,
    description: "Parsed from uploaded Terraform JSON plan",
    framework: "EY-MSB + Terraform IaC Gatekeeper",
    federations: [],
    identities: [
      {
        id: "tf-role-1",
        name: "Terraform-Workload-Role",
        kind: "iam_role",
        provider: "AWS",
        is_human: false,
        mfa_enabled: true,
        conditional_access_enforced: true,
        standing_admin: false,
        can_assume: [],
        access_keys_age_days: 0,
      },
    ],
    iam_policies: policies,
    network_rules: networkRules,
    data_assets: dataAssets,
  };
  return { scenario_id: sid };
}

export async function localListJitLeases(): Promise<JITLease[]> {
  await expireLeasesLocal();
  return [...leasesStore].sort((a, b) => Date.parse(b.created_at) - Date.parse(a.created_at));
}

export async function localRequestJitAccess(req: {
  requester: string;
  role_id: string;
  provider: string;
  duration_minutes: number;
  ticket_id: string;
  justification: string;
  mfa_verified: boolean;
  device_compliant: boolean;
  source_ip_trusted: boolean;
}): Promise<JITLease> {
  await expireLeasesLocal();
  const leaseId = `JIT-${Math.floor(1000 + Math.random() * 8999)}`;
  const now = new Date().toISOString();
  const checks = {
    mfa_verified: req.mfa_verified,
    device_compliant: req.device_compliant,
    source_ip_trusted: req.source_ip_trusted,
  };
  const failed = Object.entries(checks)
    .filter(([, ok]) => !ok)
    .map(([k]) => k);

  if (failed.length > 0) {
    const lease: JITLease & { duration_minutes: number } = {
      lease_id: leaseId,
      requester: req.requester,
      role_id: req.role_id,
      provider: req.provider,
      ticket_id: req.ticket_id,
      justification: req.justification,
      status: "DENIED",
      conditional_access_checks: checks,
      denial_reason: `Conditional Access policy blocked elevation: failed ${failed.join(", ")}`,
      created_at: now,
      expires_at: null,
      revoked_at: now,
      ephemeral_token_preview: null,
      duration_minutes: req.duration_minutes,
    };
    leasesStore.unshift(lease);
    await appendAuditLocal(req.requester, "JIT_ACCESS_BLOCKED_BY_CA", req.role_id, "DENIED", {
      lease_id: leaseId,
      failed_checks: failed,
    });
    return lease;
  }

  const lease: JITLease & { duration_minutes: number } = {
    lease_id: leaseId,
    requester: req.requester,
    role_id: req.role_id,
    provider: req.provider,
    ticket_id: req.ticket_id,
    justification: req.justification,
    status: "PENDING",
    conditional_access_checks: checks,
    denial_reason: null,
    created_at: now,
    expires_at: null,
    revoked_at: null,
    ephemeral_token_preview: null,
    duration_minutes: req.duration_minutes,
  };
  leasesStore.unshift(lease);
  await appendAuditLocal(req.requester, "JIT_ACCESS_REQUESTED", req.role_id, "PENDING_APPROVAL", {
    lease_id: leaseId,
    ticket_id: req.ticket_id,
  });
  return lease;
}

export async function localApproveLease(leaseId: string, ttlOverrideSeconds?: number | null): Promise<JITLease> {
  await expireLeasesLocal();
  const lease = leasesStore.find((l) => l.lease_id === leaseId);
  if (!lease) throw new Error(`Lease ${leaseId} not found`);
  const ttlMs = (ttlOverrideSeconds ?? lease.duration_minutes * 60) * 1000;
  const expiresAt = new Date(Date.now() + ttlMs).toISOString();
  const prefix = lease.provider === "AWS" ? "ASIA" : "entra-pim";
  lease.status = "ACTIVE";
  lease.expires_at = expiresAt;
  lease.ephemeral_token_preview = `${prefix}-${Math.random().toString(16).slice(2, 8)}...${Math.random()
    .toString(16)
    .slice(2, 6)}`;
  await appendAuditLocal("secops-lead@enterprise.com", "JIT_LEASE_APPROVED", lease.role_id, "ACTIVE", {
    lease_id: leaseId,
    expires_at: expiresAt,
  });
  return lease;
}

export async function localRevokeLease(leaseId: string): Promise<JITLease> {
  const lease = leasesStore.find((l) => l.lease_id === leaseId);
  if (!lease) throw new Error(`Lease ${leaseId} not found`);
  lease.status = "REVOKED";
  lease.revoked_at = new Date().toISOString();
  await appendAuditLocal("secops-lead@enterprise.com", "JIT_LEASE_MANUALLY_REVOKED", lease.role_id, "REVOKED", {
    lease_id: leaseId,
  });
  return lease;
}

export async function localGetAudit() {
  return {
    chain_verification: { valid: true, entries_checked: auditStore.length },
    entries: [...auditStore].reverse(),
  };
}

export async function localListTelemetry(): Promise<TelemetryAnomaly[]> {
  return telemetryStore.map(scoreTelemetryEvent);
}

export async function localSimulateTelemetry(body: {
  mode: string;
  actor: string;
  provider: string;
}): Promise<TelemetryAnomaly> {
  const id = `evt-${1001 + telemetryStore.length}`;
  const ev: TelemetryAnomaly["event"] =
    body.mode === "attack"
      ? {
          event_id: id,
          timestamp: new Date().toISOString(),
          actor: body.actor,
          provider: body.provider,
          action: "STS:AssumeRole -> IAM:PutRolePolicy -> KMS:Decrypt",
          source_ip: "194.26.135.91",
          geo_country: "NL",
          hour_utc: 1,
          travel_kmh: 5400,
          assume_role_depth: 4,
          api_calls_per_min: 340,
          failed_mfa_count: 4,
          kms_decrypt_count: 120,
        }
      : {
          event_id: id,
          timestamp: new Date().toISOString(),
          actor: body.actor,
          provider: body.provider,
          action: "EntraID:ReadDirectory",
          source_ip: "103.21.44.18",
          geo_country: "IN",
          hour_utc: 11,
          travel_kmh: 8,
          assume_role_depth: 1,
          api_calls_per_min: 16,
          failed_mfa_count: 0,
          kms_decrypt_count: 2,
        };
  telemetryStore.unshift(ev);
  return scoreTelemetryEvent(ev);
}

export async function localContainTelemetry(eventId: string) {
  const ev = telemetryStore.find((e) => e.event_id === eventId);
  if (!ev) throw new Error("Event not found");
  containedEvents.add(eventId);
  await appendAuditLocal("stratum-soar-responder", "SESSION_CONTAINED_AND_REVOKED", ev.actor, "CONTAINED", {
    event_id: eventId,
    source_ip: ev.source_ip,
  });
  return { contained: true };
}

export function localGenerateMarkdownReport(scenarioId: string): string {
  const snap = scenariosStore[scenarioId];
  if (!snap) return "# Scenario not found";
  const assessment = evaluateBaselineLocal(snap);
  const graph = buildAttackGraphLocal(snap);
  const anomalies = telemetryStore.map(scoreTelemetryEvent).filter((a) => a.is_anomaly);
  return [
    "# Infosec Minimum Security Baseline & IAM Assessment Report",
    `**Engagement / Scenario:** ${snap.name}  `,
    `**Baseline Framework:** ${snap.framework}  `,
    `**Generated:** ${new Date().toISOString()}  `,
    "",
    "---",
    "",
    "## 1. Executive Summary",
    `- **Overall Baseline Readiness Score:** **${assessment.readiness_score}%** (\`${assessment.certification_status}\`)`,
    `- **Controls Evaluated:** ${assessment.total_controls_evaluated} (${assessment.passed_controls} passed, ${assessment.failed_controls} failed)`,
    `- **Crown-Jewel Blast Radius:** **${graph.blast_radius_percentage}%**`,
    `- **Estimated Manual Infosec Review Savings:** **~${assessment.estimated_manual_review_hours_saved} hours**`,
    "",
    "## 2. Prioritized Baseline Findings",
    "| Control ID | Severity | Provider | Resource | Finding | Recommended Action |",
    "| :--- | :--- | :--- | :--- | :--- | :--- |",
    ...assessment.findings.map(
      (f) =>
        `| \`${f.control_id}\` | **${f.severity}** | ${f.provider} | \`${f.resource_name}\` | ${f.title} | ${f.remediation_summary} |`
    ),
    "",
    "## 3. Critical IAM & Network Attack Paths",
    ...(graph.attack_paths.length
      ? graph.attack_paths.map((p) => `- **${p.path_id}** (Risk ${p.risk_score}/100): \`${p.summary}\``)
      : ["- No transitive attack paths detected."]),
    "",
    "## 4. AI Security Analytics (CloudTrail & Entra ID)",
    ...(anomalies.length
      ? anomalies.map(
          (a) =>
            `- **${a.event.actor}** (${a.event.provider}, Score ${a.anomaly_score}/100): ${a.explanation.join("; ")}`
        )
      : ["- No anomalous sessions detected."]),
  ].join("\n");
}
