package StratumIAM.baseline

import rego.v1

# Minimum Security Baseline (MSB) OPA/Rego policies for Multi-Cloud IAM,
# Federation, Network Boundaries, and Encryption.

deny contains msg if {
    some policy in input.iam_policies
    some stmt in policy.statements
    stmt.effect == "Allow"
    "*" in stmt.actions
    "*" in stmt.resources
    msg := {
        "control_id": "MSB-IAM-001",
        "severity": "CRITICAL",
        "resource": policy.id,
        "title": "Wildcard Admin Privileges (*:*) Detected",
        "detail": sprintf("Policy '%s' grants unrestricted Action:* on Resource:*", [policy.name]),
    }
}

deny contains msg if {
    some identity in input.identities
    identity.is_human == true
    identity.mfa_enabled == false
    msg := {
        "control_id": "MSB-IAM-002",
        "severity": "HIGH",
        "resource": identity.id,
        "title": "Human Identity Missing MFA Enforcement",
        "detail": sprintf("Identity '%s' (%s) lacks MFA/Conditional Access enforcement", [identity.name, identity.provider]),
    }
}

deny contains msg if {
    some fed in input.federations
    fed.protocol == "SAML2"
    not fed.require_signed_assertions
    msg := {
        "control_id": "MSB-FED-001",
        "severity": "CRITICAL",
        "resource": fed.id,
        "title": "Unsigned SAML Federation Assertions Allowed",
        "detail": sprintf("Federation '%s' accepts unsigned SAML assertions, risking token forgery", [fed.name]),
    }
}

deny contains msg if {
    some net in input.network_rules
    net.direction == "inbound"
    net.cidr == "0.0.0.0/0"
    some port in net.ports
    port in [22, 3389, 5432, 3306, 1433]
    msg := {
        "control_id": "MSB-NET-001",
        "severity": "CRITICAL",
        "resource": net.id,
        "title": "Administrative or Database Port Exposed to Internet",
        "detail": sprintf("Rule '%s' exposes sensitive port %d to 0.0.0.0/0", [net.name, port]),
    }
}

deny contains msg if {
    some asset in input.data_assets
    asset.contains_pii == true
    not asset.cmk_encrypted
    msg := {
        "control_id": "MSB-DATA-001",
        "severity": "HIGH",
        "resource": asset.id,
        "title": "Sensitive Data Asset Missing KMS Customer-Managed Key",
        "detail": sprintf("Asset '%s' stores regulated/PII data without CMK encryption", [asset.name]),
    }
}
