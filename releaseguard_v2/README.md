# ReleaseGuard — Context-Aware CI/CD Security Gate

Runnable research MVP for **Context-Aware Security Risk Assessment and Deployment Decision Software for CI/CD Pipelines**. It implements the deterministic risk model from the accompanying proposal, plus a browser dashboard, release gate API, CI CLI, scanner adapters, contextual policies, approvals, alerts, audit trail and evaluation scripts.

## CI/CD evaluation — start here

**Version 2: CI/CD enforcement audit.** Three workflows cover CI tests, a reproducible CD evaluation, and a separate live scanner/Docker deployment. Read [evaluation-day walkthrough](docs/EVALUATION_GUIDE.md) and [CI/CD architecture](docs/CI_INTEGRATION.md) before your viva.

Local end-to-end evaluation, after installing requirements:

```bash
python -m scripts.pipeline build
python -m scripts.pipeline run --case all
```

This builds actual executable workload bytes and proves conditional deployment using a real HTTP gate and local process health checks; scans are synthetic in this evaluation. Run the live workflow on GitHub for real Trivy, Semgrep, Gitleaks and Docker. The hosted workflow and Docker cannot be executed in the authoring environment.

## Start locally (Windows PowerShell)

Python 3.13 is the tested version. From the repository root:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt
$env:RG_DEMO='1'
$env:RG_CI_KEY='local-ci-demo-key'
$env:RG_REVIEWER_KEY='local-review-demo-key'
$env:RG_READER_KEY='local-read-demo-key'
python -m scripts.demo
uvicorn releaseguard.api:app --host 127.0.0.1 --port 8000
```

Open http://127.0.0.1:8000. In a second terminal, activate the same venv, set `RG_CI_KEY` to the same demo value and run `python -m scripts.demo --submit`. This regenerates the synthetic snapshot and submits five decisions. Login to the dashboard using the reader or reviewer key; use the CI key for uploads. Use the reviewer key to approve a score-only REVIEW. The token stays in browser memory. On macOS/Linux use `source .venv/bin/activate` and `export RG_DEMO=1`, `export RG_CI_KEY=local-ci-demo-key`, etc. The API docs are at `/docs`.

**Important:** example keys, CVEs, scan results and intelligence are synthetic. Do not use demo mode on a real deployment. Regenerate examples when they expire. Regenerating intelligence invalidates older decisions by design.

## Docker alternative

Copy `.env.example` to `.env`, replace keys with three distinct high-entropy values, and run `docker compose up --build`. This starts a clean gate, no demo data. For the simplest demonstration use the native Python demo above. For real intelligence, generate the snapshot on a trusted machine and copy it to `/app/data/intelligence.json` in the container with appropriate ownership. Docker build/Compose was not executed in this environment.

## Architecture

```mermaid
flowchart LR
  CI[Trusted CI runner] --> A[Trivy / Semgrep / Gitleaks JSON]
  A --> B[Authenticated assessment API]
  C[Asset context registry] --> D[Risk scoring]
  E[EPSS and KEV snapshot] --> D
  B --> D --> P[Versioned policy]
  P --> S[(SQLite decisions and audit)]
  P --> Q[Alert outbox]
  S --> UI[Dashboard / security reviewer]
  UI --> S
  S --> V[Pre-deploy verification]
  V --> G[Protected deployment step]
```

- FastAPI, Pydantic, SQLite WAL, responsive dependency-free HTML/CSS/JS. The repository intentionally uses Python policy logic and SQLite instead of OPA/PostgreSQL/Redis and a lightweight UI instead of React, reducing setup friction for the research MVP.
- Context and policy are trusted server-side JSON, not arbitrary release-supplied weights. Reports are normalized and deduplicated by finding type, identifier, and location. Raw report bodies are not persisted; SHA-256 evidence references are retained.
- Severity uses CVSS 3/4 when available; otherwise maps scanner labels. Threat uses EPSS for CVEs and a documented heuristic for non-CVE code findings. Missing EPSS triggers review. KEV presence is a separate hard-block input for exposed production.
- `risk = clamp(30*S + 25*T + 20*E + 25*B - 15*C, 0, 100)`, where S is CVSS/10 and remaining features are in [0,1]. Release risk is max finding risk. Hard-blocks (integrity invalid, digest mismatch, reported secret, exposed production KEV), then risk block >=75, then incomplete evidence review, then score review >=40, else allow. A missing scan never leads to auto-allow. A score-only review may be approved for a limited period by the reviewer role; evidence-related reviews cannot be approved.
- Verification binds decision to digest, service, environment, run ID and commit. Policy/context/intelligence changes and TTL expiry invalidate it. No decision is a guarantee of absence of vulnerabilities.
- Alert outbox persists review/block notifications; `python -m scripts.notify` sends pending events to a configured `RG_SLACK_WEBHOOK` (optional, not live-tested). Dashboard exposes alerts and audit integrity. Audit is hash-chained, **not** immutable against a database administrator.

## API and CI/CD

| Endpoint | Purpose | Role |
|---|---|---|
| POST /api/assessments | Normalize and assess release | CI |
| GET /api/assessments | Latest 200 assessments | any authenticated |
| GET /api/assessments/{id} | Inspect decision and approval | any authenticated |
| POST /api/assessments/{id}/approve | Time-limited exception | reviewer |
| POST /api/assessments/{id}/verify | Deployment authorization | CI |
| GET /api/alerts | Alert outbox | any authenticated |
| GET /api/audit | Verify chain and inspect events | any authenticated |

Use `Authorization: Bearer <key>`. The verified deployment command requires the exact artifact file:

```bash
python -m releaseguard.cli assess build/manifest.json --output build/decision.json
python -m releaseguard.cli verify build/decision.json build/manifest.json --artifact build/checkout.tar
```

Never deploy on nonzero exit. Exit codes: 0 allow/verified, 3 review, 4 block, 5 verification denied, 10 invalid request/network failure. For score-only REVIEW, a reviewer may approve the original decision; verify again with the original artifact. The strict live workflow stops on REVIEW instead of auto-approving it. The demonstration pipeline exercises both approved and denied review paths. Read [CI integration](docs/CI_INTEGRATION.md) for evidence and trust boundaries.

### Live intelligence

`python -m releaseguard.cli refresh manifest.json` downloads CISA KEV and queries FIRST EPSS for CVEs in the manifest. Run on a trusted intelligence updater, not arbitrary untrusted CI. Place the resulting snapshot at `RG_INTEL` (default `data/intelligence.json`) where the gate can read it. Refresh on schedule. Stale/missing signals cause a non-allow decision; EPSS source dates and KEV retrieval freshness are checked. An unchanged cumulative KEV catalog publication date does not alone make a freshly retrieved catalog stale. Online feeds were not fetched during local tests. Official sources: https://www.first.org/epss/api , https://www.cisa.gov/known-exploited-vulnerabilities-catalog , https://www.first.org/cvss/v4.0/user-guide .

## Evaluation and research

```bash
python -m pytest -q
python -m scripts.evaluate
```

`reports/test-results.txt`, `reports/pipeline-results.json`, `reports/evaluation.json`, `reports/scenarios.csv` contain executed test results, baseline comparisons, authored scenario labels and in-process latency. These are synthetic, hand-authored scenarios, not independent expert labels or externally validated predictive performance. No ML is trained: the proposal prioritizes a deterministic interpretable baseline before ML. An independent holdout with expert labels and real time-stamped CVE/EPSS/KEV histories is needed for H1 validation. The measured risk-engine latency excludes HTTP, DB, real scanning and network calls. The separately executed pipeline report covers the real local process launch and HTTP gate. See `docs/RESEARCH.md` for methodology and experiment plan.

## Production hardening backlog

OIDC and individual identity/RBAC, tenant isolation, TLS, trusted signed scan attestations and provenance verification, immutable external audit storage, report retention, body/rate limits, transactional notification worker, PostgreSQL/Redis and OPA integration, protected deployment/admission policies, real scanner integration tests, external expert-labeled evaluation and deployment monitoring. This is an end-to-end local MVP, not production-certified security software.
