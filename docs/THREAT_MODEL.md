# StratumIAM Threat Model

How StratumIAM secures its own control plane:

| Threat Vector | Control Implemented |
| :--- | :--- |
| **Tampering with PAM Audit Logs** | Every audit record is hash-chained (`SHA-256(payload + prev_hash)`) and verifiable via `verify_audit_chain()`. |
| **Standing Privilege Creep** | Ephemeral JIT leases require passing MFA, compliant-device, and trusted-IP Conditional Access checks and auto-expire via TTL enforcement. |
| **Malicious / Invalid IaC Uploads** | Uploaded JSON is strictly validated through Pydantic v2 schemas (`CloudEnvironmentSnapshot`) before evaluation; no arbitrary shell or `eval()` execution. |
| **Hallucinated Remediation Policies** | AI/automated policy patches must pass a re-evaluation pass through the Minimum Security Baseline engine (`opa_verified`) before surfacing to operators. |
| **Cross-Origin API Abuse** | Configurable strict `CORS_ORIGINS` allowlist in production (`backend/app/main.py`). |
