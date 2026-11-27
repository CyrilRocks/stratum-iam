# StratumIAM System Architecture

## 1. Component Architecture

```mermaid
flowchart LR
    UI["Next.js Control Plane"] --> API["FastAPI Gateway"]
    CLI["stratum-iam CLI / GitHub Action"] --> BASE["OPA & MSB Baseline Engine"]
    API --> BASE
    API --> GRAPH["NetworkX IAM Blast-Radius Engine"]
    API --> JIT["JIT PAM & Conditional Access Engine"]
    API --> ML["Isolation Forest SIEM Anomaly Detector"]
    API --> REP["Infosec Baseline Report Generator"]
    JIT --> DB[("SQLite / PostgreSQL + SHA-256 Audit Chain")]
    ML --> JIT
    BASE --> GRAPH
```

## 2. Key Design Decisions & Trade-Offs
- **Guardrailed Remediation (`OPA Verification Loop`):** Rather than blindly trusting generated policy patches, `generate_opa_verified_remediation()` clones the environment snapshot, applies the patch, and re-runs `evaluate_baseline()` to assert `opa_verified == true`.
- **Dual-Layer AI Security:** Deterministic policy enforcement (OPA/Rego) handles known misconfigurations with zero false negatives, while `IsolationForest` captures behavioral telemetry anomalies across CloudTrail/Entra ID sign-ins.
- **Tamper-Evident Audit Chain:** Every JIT elevation, Conditional Access block, TTL auto-revocation, and SOAR containment event is linked via `entry_hash = SHA256(payload + prev_hash)` and verifiable via `/api/audit`.
