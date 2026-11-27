# StratumIAM — Autonomous Multi-Cloud IAM, Minimum Security Baseline & AI Security Platform

[![CI & Baseline Gatekeeper](https://github.com/CyrilRocks/stratum-iam/actions/workflows/stratum-gatekeeper.yml/badge.svg)](https://github.com/CyrilRocks/stratum-iam/actions/workflows/stratum-gatekeeper.yml)
![Python](https://img.shields.io/badge/Python-3.11-blue)
![FastAPI](https://img.shields.io/badge/FastAPI-0.165-009688)
![Next.js](https://img.shields.io/badge/Next.js-15-black)
![OPA](https://img.shields.io/badge/Policy-OPA%20%2F%20Rego-7D9199)
![License](https://img.shields.io/badge/License-MIT-green)

**StratumIAM** is an end-to-end **Multi-Cloud IAM Automation, CSPM Minimum Security Baseline, Just-in-Time (JIT) PAM, and AI Security Analytics** platform. It automates pre-deployment Infosec baseline reviews, maps transitive IAM blast-radius attack paths across hybrid/multi-cloud environments, eliminates standing admin privileges, and detects behavioral identity anomalies in SIEM telemetry.

---

## Key Capabilities

### 1. Multi-Cloud Minimum Security Baseline (CSPM) + OPA/Rego Parity
- Evaluates **AWS IAM, Azure Entra ID, GCP IAM, Hybrid AD/SAML2, SAP Cloud, Network Security Groups/WAF/PrivateLink, KMS CMK encryption, and Terraform (`tfplan.json`)** against Zero-Trust & CIS-aligned controls ([baseline.py](backend/app/engine/baseline.py), [iam_baseline.rego](backend/policies/rego/iam_baseline.rego)).
- Ships with 3 realistic enterprise scenarios:
  - **`healthcare_migration`**: Hybrid ADFS + AWS + Azure clinical analytics migration with unsigned SAML, wildcard policies, public PII storage, and open DB ports.
  - **`sap_papm_cert`**: SAP Profitability & Performance Management (PaPM) pre-certification readiness check against Minimum Security Baselines.
  - **`compromise_drill`**: FinTech multi-cloud lateral movement & unrotated service key drill.

### 2. Graph-Based IAM Blast-Radius Analyzer (`networkx`)
- Constructs a directed security graph (`Principals / Network -> Federation -> Roles -> Policies -> KMS -> Crown-Jewel Data Assets`) in [graph.py](backend/app/engine/graph.py).
- Computes transitive privilege escalation chains, risk scores (`0–100`), and crown-jewel blast-radius percentage—rendered as an interactive SVG topology in the web console.

### 3. Automated JIT PAM, Conditional Access & SHA-256 Audit Chain
- Enforces **Conditional Access** (`mfa_verified`, `device_compliant`, `source_ip_trusted`) before allowing privileged role elevation ([jit_pam.py](backend/app/engine/jit_pam.py)).
- Mints short-lived ephemeral leases with automatic TTL revocation and logs every action to a **SHA-256 hash-chained immutable audit log** (`GET /api/audit`).

### 4. Frontier AI Security Analytics & OPA-Verified Remediation
- **ML Anomaly Detector (`scikit-learn` Isolation Forest):** Evaluates CloudTrail, Entra ID, and GCP Audit telemetry for impossible travel, deep `AssumeRole` chains, MFA fatigue spikes, and bulk KMS decryption with one-click SOAR session containment ([ai_analytics.py](backend/app/engine/ai_analytics.py)).
- **Guardrailed Remediation Copilot:** Generates before/after least-privilege IAM JSON and Terraform HCL patches, then **re-runs the baseline validator** (`opa_verified: true`) before presenting the fix.

### 5. Consulting-Grade Infosec Reports & CI/CD Pre-Merge Gatekeeper
- Generates downloadable Markdown Infosec Assessment & 30-Day Remediation Roadmaps (`GET /api/scenarios/{id}/report`).
- Includes `cli/stratum_iam.py` and a GitHub Actions gatekeeper workflow ([stratum-gatekeeper.yml](.github/workflows/stratum-gatekeeper.yml)) to block non-compliant IaC/IAM changes pre-merge.

---

## System Architecture

```text
+-------------------------------------------------------------------+
|  Next.js 15 Dashboard (TypeScript + Tailwind + Interactive Graph) |
|  Zero-Login Live Enterprise Sandbox                               |
+---------------------------------+---------------------------------+
                                  | REST JSON
                                  v
+-------------------------------------------------------------------+
|  FastAPI Control Plane (Python 3.11)                              |
|  ├── Baseline Engine (OPA/Rego + Python Control Evaluator)        |
|  ├── Attack-Path Graph Engine (NetworkX DiGraph)                  |
|  ├── JIT PAM & Conditional Access Engine (SQLite + SHA-256 Chain) |
|  ├── ML Anomaly Detector (scikit-learn Isolation Forest)          |
|  └── Guardrailed Remediation & Report Generator                   |
+-------------------------------------------------------------------+
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) for architecture diagrams and control-plane threat modeling.

---

## API Reference

| Method | Endpoint | Purpose |
| :--- | :--- | :--- |
| `GET` | `/health` | Service health check |
| `GET` | `/api/scenarios` | List pre-loaded & custom scenarios with readiness scores |
| `GET` | `/api/scenarios/{id}/overview` | Fetch snapshot, baseline findings, attack graph, and ML anomalies |
| `POST` | `/api/scan/custom` | Parse & scan uploaded AWS IAM Policy JSON or Terraform `tfplan.json` |
| `POST` | `/api/remediate/{id}/{finding_id}` | Generate OPA-verified least-privilege policy & Terraform HCL patch |
| `POST` | `/api/remediate/{id}/apply-all` | Simulate full Zero-Trust hardening & compute before/after score |
| `GET` | `/api/jit/leases` | List JIT leases (auto-expiring due leases) |
| `POST` | `/api/jit/request` | Submit Conditional Access & JIT elevation request |
| `POST` | `/api/jit/{lease_id}/approve` | Approve lease and issue ephemeral token with TTL |
| `POST` | `/api/jit/{lease_id}/revoke` | Manually revoke or deny a lease |
| `GET` | `/api/audit` | Retrieve audit log & SHA-256 chain integrity verification |
| `GET` | `/api/telemetry` | List ML-scored cloud telemetry events |
| `POST` | `/api/telemetry/simulate` | Inject simulated normal or attack telemetry event |
| `POST` | `/api/telemetry/{event_id}/contain` | Contain anomalous session & append to audit chain |
| `GET` | `/api/scenarios/{id}/report` | Download Markdown Infosec Assessment Report |

---

## Quick Start (Local Development)

### Prerequisites
- Python 3.11+
- Node.js 20+

### 1. Start the Backend API
```bash
cd backend
python -m venv .venv
# Windows: .venv\Scripts\activate  |  Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
```

### 2. Start the Frontend Dashboard
```bash
cd frontend
npm install
npm run dev
```
Open **http://localhost:3000** — loads directly in **Live Enterprise Sandbox** mode.

### 3. Run the CLI Gatekeeper & Tests
```bash
# Run pytest suite
pytest backend/tests/test_stratum_iam.py -v

# Scan a built-in scenario or your own Terraform/IAM JSON file
python cli/stratum_iam.py scan --scenario healthcare_migration --fail-on-critical
python cli/stratum_iam.py scan --file path/to/tfplan.json
```

### 4. Run Full Stack with Docker
```bash
docker compose up --build
```

---

## Free Cloud Deployment (One-Click Public Portfolio Demo)

### Option A: One-Click Vercel Deploy (Zero Backend Setup Needed)
StratumIAM includes a **full zero-config built-in sandbox engine** inside `frontend/` so recruiters and hiring managers can click your Vercel URL and immediately test every single feature (CSPM baselines, interactive IAM attack-path graph, JIT PAM auto-revocation, ML threat simulation, custom Terraform/IAM scanner, and Markdown report export) with **zero login and zero cold-start**.

[![Deploy with Vercel](https://vercel.com/button)](https://vercel.com/new/clone?repository-url=https%3A%2F%2Fgithub.com%2FCyrilRocks%2Fstratum-iam&root-directory=frontend)

Or in [Vercel](https://vercel.com/new):
1. Import `CyrilRocks/stratum-iam`.
2. Set **Root Directory** to `frontend`.
3. Click **Deploy** (no environment variables required!).

### Option B: Full Python FastAPI + Next.js Split Deploy
1. **Backend (Render / Fly.io):** Deploy `backend/` using [backend/Dockerfile](backend/Dockerfile) on port `8000`, setting `CORS_ORIGINS=https://your-vercel-app.vercel.app`.
2. **Frontend (Vercel):** Set `NEXT_PUBLIC_API_URL=https://your-backend-url` so the dashboard connects to the Python FastAPI + `scikit-learn` + SQLite backend.

---

## License
[MIT](LICENSE)
