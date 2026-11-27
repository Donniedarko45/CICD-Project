# Evaluation day: CI/CD is the primary demonstration

## What to show

ReleaseGuard is a policy-controlled deployment gate, not just a dashboard. The runnable CD evaluation builds a real executable Checkout service once, uploads it as an Actions artifact, downloads and checks the same bytes in eight independent jobs, calls a running ReleaseGuard API, and launches the service only when authorized. The synthetic scanner data is explicitly marked and cannot be used with demo mode disabled. The separate live workflow uses real scanner tools and a Docker image.

## A. GitHub Actions setup (no cloud account or paid service needed)

1. Extract the ZIP. Open the `releaseguard_v2` folder itself (the folder containing `.github`, `README.md`, and `requirements.txt`). Enable hidden files if needed. Create an empty GitHub repository. Do not commit `.env`, `data`, `build`, `.pipeline`, credentials, or raw reports.
2. From a terminal in the repository root, initialize and push:

   ```bash
   git init -b main
   git add .
   git commit -m "ReleaseGuard CI-CD evaluation"
   git remote add origin https://github.com/YOUR_USERNAME/YOUR_REPOSITORY.git
   git push -u origin main
   ```

   Replace the URL with your real repository. If Git requires identity, set `git config user.name` and `git config user.email` first. Authenticate using GitHub's supported login mechanism. A pre-existing repository may require a different Git setup; do not overwrite it blindly.
3. Open GitHub → repository → Actions. Enable Actions if disabled. On the first push, **CI - tests and research evaluation** and **CD - reproducible gate and deployment evaluation** run automatically. If needed, use Run workflow on `main` after the workflow files are present there.
4. Open CD workflow. Show the **build** job, checksum, uploaded `checkout-artifact`, and the eight `gate-and-deploy` matrix jobs. Open `allow` and show `deployed: true` and `health.status: ok`; open `block` and show `deployed: false`. Download the individual `gate-*` evidence artifacts. Green jobs in this test matrix mean the expected policy outcome was enforced, **not** that all eight workloads were deployed.
5. Show `approved` (a synthetic security reviewer authorizes a score-only review), `review` (same context, no approval), and `tampered` (a previous ALLOW is denied at verification). The real deploy command is guarded by a nonzero exit code. The evaluation runner checks this exit code and treats an expected refusal as a successful *test*.
6. Optional: open **Live DevSecOps - build scan gate deploy** → Run workflow → main → development. This is the real Docker scanner workflow. It builds a target from the checked-out commit, scans the immutable saved image with Trivy, scans workload source with Semgrep and Gitleaks, fetches EPSS and KEV, assesses the manifest, verifies the exact tar bytes and image ID, runs the container only on ALLOW, and probes `/health`. It may correctly stop with REVIEW/BLOCK or external error. Do not weaken policy to force green. It deploys on the temporary GitHub runner only, not AWS/Kubernetes, and cleans up. No secrets required for this lab workflow. The live workflow has not been executed from the authoring environment; run it once before your evaluation to check registry/network access.

## B. Local fallback (works without Docker/GitHub)

Install Python 3.13 and from the project root:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements-dev.txt
python -m pytest -q
python -m scripts.pipeline build
python -m scripts.pipeline run --case all
```

For Bash: `source .venv/bin/activate`. The pipeline starts/stops its own isolated gate and target workload, uses loopback HTTP and creates `.pipeline/summary.json` plus per-scenario decisions, audit events, alerts and logs. No fixed port or demo environment setup required. To see one case only, use `python -m scripts.pipeline run --case block`.

## C. Dashboard (separate interactive demonstration)

Follow README local setup and submit examples. Show assessment history, risk contributions, deployment context, evidence hashes, alerts and audit trail. Approve the score-only production review using the reviewer key, explain that approval is time-limited and the CI CLI still needs verification. The dashboard is not a substitute for the actual deployment gate.

## Expected outcomes (executed locally)

| Scenario | Assessment exit | Verification exit | Workload started? | Why |
|---|---:|---:|---|---|
| allow | 0 | 0 | Yes | Development, risk 38.5 |
| review | 3 | 5 | No | Production, risk 74; no approval |
| approved | 3 | 0 | Yes | Reviewer authorization |
| block | 4 | 5 | No | Exposed production KEV |
| missing | 3 | 5 | No | Missing Semgrep evidence; non-overridable |
| secret | 4 | 5 | No | Reported secret; hard block |
| tampered | 0 | 5 | No | Actual bytes differ from manifest |
| unavailable | 10 | N/A | No | Gate unavailable; fail closed |

## Examiner questions

- **What is CI?** Every push/PR runs automated tests, builds a real artifact and repeats the evaluation cases.
- **What is CD?** Deployment automation launches a workload only after the risk gate authorizes the exact artifact and performs a health check.
- **Why context-aware?** Identical high severity vulnerability (8.0 CVSS; 0.20 synthetic EPSS) scores 38.5 in development versus 74 in production, resulting in different decisions under the same policy.
- **Why not simply CVSS?** CVSS expresses severity, not actual exploit probability or local business impact. EPSS and KEV complement it; context expresses exposure, impact and controls.
- **What if the gate or scanner fails?** Nonzero exit prevents deployment. Missing evidence cannot be overridden. Live jobs fail if a scan command fails or report is invalid. A synthetic expected refusal is a green test of enforcement, not a green release.
- **What does the hash prove?** It ties the assessment to exact bytes and detects changes in a trusted runner. It is not a digital signature or remote provenance attestation. A production system needs trusted signed evidence and separate deployment controls.
- **What is the research contribution?** An explainable context-sensitive score, policy rules, fail-closed release gate, traceability and a comparative evaluation harness. The small authored scenario study is not a generalization claim.

## Evidence checklist

Capture your own GitHub Actions screenshots for CI tests, build artifact, allowed deployment and health, denied deployment, actual live scanner stages (if run), and the dashboard. The packaged reports are genuine local test outputs, not GitHub-hosted screenshots. The workflow itself is included but hosted runs require your repository.
