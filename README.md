# Google Cloud AI SRE Agent

Production Python **Agent Development Kit (ADK)** multi-agent AI SRE system bootstrapped with `agents-cli` (`google-agents-cli@1.4.1`) and engineered for **Vertex AI Agent Engine** (`us-central1`). It performs strictly read-only, evidence-grounded root cause analysis across **Cloud Run**, **GKE**, and **GCE** Google Cloud architectures using runtime-loaded **Agent Skills**, **Google Cloud MCP servers** authenticated via ADC / Service Account, defense-in-depth security guardrails, 4-pipeline PII redaction, out-of-band Human-in-the-Loop (HITL) approval gates, OpenTelemetry observability, and automated golden evaluations.

---

## System Architecture

![Google Cloud AI SRE Agent — End-to-End System Architecture](docs/diagrams/system_architecture.png)

### Multi-Agent Orchestration & AgentOps Flow

![Google Cloud AI SRE Agent — Multi-Agent Orchestration & AgentOps Flow](docs/diagrams/multi_agent_orchestration.png)

> Detailed architectural deep dive, editable Mermaid diagram sources, IAM/security threat controls, and ADRs are documented in [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

---

## Key Capabilities

### 1. Multi-Agent ADK Orchestration & Strategic Model Routing
Instead of a monolithic prompt loop, the agent uses proven ADK multi-agent patterns (`app/agent_factories.py`, `app/agent.py`, `app/model_router.py`):
- **Root Coordinator (`sre_triage_coordinator` — Gemini 2.5 Pro)**: Enforces the SRE Constitution (`app/prompts.py`), initializes session state, routes targeted vs. full-stack investigations, preloads persistent incident memory, and triggers non-blocking background memory consolidation.
- **Sequential Investigation Pipeline (`sre_investigation_pipeline` — `SequentialAgent`)**:
  1. **Architecture Planner (`architecture_planner_agent` — Gemini 2.5 Pro)**: Classifies GCP architectures/topologies across target projects and dynamically loads matching runtime Agent Skills (`SKILL.md` + `references/*.md`).
  2. **Parallel Evidence Gatherer (`parallel_evidence_gatherer` — `ParallelAgent`)** running three **Gemini 2.5 Flash** specialists concurrently:
     - `pipeline_runtime_diagnostics_agent`: Cloud Run Services/Jobs + NEGs/LBs/PubSub/DBs, GKE Zonal/Regional/Multi-Regional/Hybrid Fleet + multi-namespace workloads, GCE Standalone VMs & Autoscaling MIGs + LBs/DBs.
     - `pipeline_observability_support_agent`: Cloud Monitoring MCP (PromQL & active alerts), Cloud Logging queries, and multi-project Google Cloud Support cases (`user_filed` and `proactive`).
     - `pipeline_docs_grounding_agent`: Developer Knowledge MCP document search, full-doc retrieval, and grounded answers with citations.
  3. **Root Cause Synthesizer (`root_cause_synthesizer_agent` — Gemini 2.5 Pro)**: Correlates all signals into a cited Root Cause Analysis; high-stakes remediation proposals ALWAYS hit the out-of-band **Human-in-the-Loop (HITL)** hard stop (`propose_high_stakes_remediation_action`).

### 2. Standalone Runtime Agent Skills (`skills/`)
Each architecture playbook is maintained as a standalone Agent Skill (`SKILL.md` + `references/{architecture_checklist,logging_filters,promql_queries}.md`) that is both loaded dynamically at runtime by `app/skills_runtime/loader.py` and packaged into deterministic ZIP archives for **Google Cloud Agent Registry**:

| Skill ID | Architecture Scope |
| :--- | :--- |
| `cloud-run-troubleshooting` | Cloud Run Services & Jobs, serverless containers, HTTPS Serverless NEGs + Internal/External Application Load Balancers, Pub/Sub & Eventarc triggers, Cloud SQL / AlloyDB / Firestore / Memorystore backing DBs |
| `gke-troubleshooting` | Zonal (single-zone), Regional (multi-zonal), Multi-Regional (MCI/Global LB), and Hybrid / Multi-Cloud (GKE Enterprise Fleet, Connect Gateway, Config Sync, Bare Metal/VMware/AWS/Azure) clusters, multi-namespace apps, Pub/Sub, backing DBs |
| `gce-troubleshooting` | Legacy non-scalable standalone VMs, autoscaling zonal/regional Managed Instance Groups (MIGs) behind Load Balancers, Google health-check prober firewall ranges, Ops Agent diagnostics, backing DBs |

### 3. Verified Google Cloud MCP Integrations (ADC Service Account Auth)
Both MCP servers authenticate via `app/auth.py` using Application Default Credentials (attached Service Account, `GOOGLE_APPLICATION_CREDENTIALS`, or optional SA impersonation) with `Authorization: Bearer <token>` and `X-Goog-User-Project`:
- **Developer Knowledge MCP Server** (`https://developerknowledge.googleapis.com/mcp`): `search_documents`, `get_documents`, `answer_query` — grounds troubleshooting recommendations in official Google Cloud documentation.
- **Cloud Monitoring MCP Server** (`https://monitoring.googleapis.com/mcp`): `query_range` (PromQL), `list_alert_policies`, `list_alerts` — inspects live telemetry and active alert incidents.

---

## Deployment Architecture

The repository supports **two production Terraform deployment topologies** — **Single-Project** (`deployment/terraform/single-project/`) and **3-Project Enterprise** (`deployment/terraform/cicd/`) — powered by the **same three mode-aware GitHub Actions workflows** with zero duplicated workflow YAML.

### Topology Comparison

| Dimension | Single-Project (`deployment/terraform/single-project/`) | 3-Project Enterprise (`deployment/terraform/cicd/`) |
| :--- | :--- | :--- |
| **GCP Projects & Blast Radius** | 1 shared GCP project (`var.project_id`) hosting runtime, telemetry, and optional CI/CD identity | 3 isolated GCP projects: CI/CD Runner (`cicd_runner_project_id`), Staging (`staging_project_id`), and Production (`prod_project_id`) |
| **GCP APIs** | 22 baseline APIs + **3 opt-in CI/CD APIs** (`iamcredentials`, `sts`, `artifactregistry`) enabled only when `enable_github_cicd = true` | 13 CI/CD APIs + `cloudresourcemanager` on the CI/CD Runner project; 22 runtime/SRE APIs on both Staging and Production |
| **GitHub OIDC WIF & Runner SA** | **Opt-in** (`enable_github_cicd = true`, default `false`): WIF Pool/Provider + `cicd_runner_sa` (`${var.project_name}-cb`, 7 least-privilege roles) in `var.project_id` | Always provisioned in `cicd_runner_project_id` with cross-project deployment roles onto Staging and Production |
| **GitHub Repo Bootstrap (`github.tf`)** | **Opt-in** (`manage_github_actions_config = true`, default `false`): writes 3 Secrets, 5 Variables, `production` Environment + `main` branch policy (intentionally omits `STAGING_PROJECT_ID`) | Managed by `cicd/github.tf`: writes 3 Secrets, all Staging/Prod/CI/CD Variables (including `STAGING_PROJECT_ID` and `PROD_PROJECT_ID`), and both `staging` & `production` Environments |
| **Deploy Pipeline Flow** | `test-and-eval` → `deploy-staging` (**skipped**) → `deploy-production` (deploys once directly to production) | `test-and-eval` → `deploy-staging` → `deploy-production` (staging gate before production promotion) |
| **Recommended Use Case** | Fast single-project production rollout, lab/POC deployments, or local non-CI usage | Regulated enterprise teams requiring strict project-level separation between CI/CD, Staging, and Production |

---

### 1. Single-Project Deployment Topology (`deployment/terraform/single-project/`)

![Google Cloud AI SRE Agent — Single-Project Deployment Architecture](docs/diagrams/deployment_single_project.png)

`deployment/terraform/single-project/` is designed with **three progressive opt-in tiers** (both CI/CD flags default to `false`), keeping local or non-CI usage zero-friction while unlocking full keyless GitHub Actions CI/CD when desired:

1. **Tier 1 — Default Local / Non-CI (`enable_github_cicd = false`, `manage_github_actions_config = false`)**:
   - Provisions the **22 baseline GCP APIs**, **Vertex AI Agent Engine** (`google_vertex_ai_reasoning_engine`), least-privilege read-only SRE `app_sa`, Secret Manager runtime configuration container (`secrets.tf`), and privacy-by-default GCS/BigQuery OpenTelemetry telemetry (`telemetry.tf`).
   - Requires **zero GitHub PAT, Workload Identity Federation, or CI/CD runner resources**.

2. **Tier 2 — Opt-In WIF + Manual `terraform output` (`enable_github_cicd = true`, `manage_github_actions_config = false`)**:
   - Set `enable_github_cicd = true`, `repository_owner`, and `repository_name` (validated to block CEL injection).
   - Enables **3 additional CI/CD APIs** in `apis.tf`: `iamcredentials.googleapis.com`, `sts.googleapis.com`, and `artifactregistry.googleapis.com`.
   - Creates `cicd_runner_sa` (`${var.project_name}-cb`) in `wif.tf` with **7 least-privilege roles** on `var.project_id`:
     - `roles/aiplatform.user`
     - `roles/iam.serviceAccountUser`
     - `roles/storage.objectAdmin`
     - `roles/artifactregistry.writer`
     - `roles/cloudbuild.builds.builder`
     - `roles/agentregistry.editor`
     - `roles/discoveryengine.editor`
   - Provisions a keyless **GitHub OIDC Workload Identity Pool** (`${var.project_name}-pool`) and **OIDC Provider** (`${var.project_name}-oidc`, issuer `https://token.actions.githubusercontent.com`) strictly scoped by `attribute_condition = "attribute.repository == '${var.repository_owner}/${var.repository_name}'"`, binding `roles/iam.workloadIdentityUser` and `roles/iam.serviceAccountTokenCreator` exclusively to that repository's `principalSet://` principal.
   - Emits all **8 GitHub Actions values** via non-sensitive `terraform output` (plus a grouped `github_actions_config` map) so operators who prefer not to supply a GitHub PAT can copy them directly into **GitHub → Settings → Secrets and variables → Actions**:

| Terraform Output (`wif.tf`) | GitHub Actions Target | Kind | Purpose |
| :--- | :--- | :---: | :--- |
| `GCP_PROJECT_NUMBER` | `vars.GCP_PROJECT_NUMBER` | Variable | Numeric GCP project number hosting WIF (`var.project_id`) |
| `WIF_POOL_ID` | `secrets.WIF_POOL_ID` | Secret | Workload Identity Pool ID (`${var.project_name}-pool`) |
| `WIF_PROVIDER_ID` | `secrets.WIF_PROVIDER_ID` | Secret | Workload Identity Provider ID (`${var.project_name}-oidc`) |
| `GCP_SERVICE_ACCOUNT` | `secrets.GCP_SERVICE_ACCOUNT` | Secret | `cicd_runner_sa` email (`${var.project_name}-cb@...`) |
| `PROD_PROJECT_ID` | `vars.PROD_PROJECT_ID` | Variable | Target GCP project ID (`var.project_id`) |
| `APP_SERVICE_ACCOUNT_PROD` | `vars.APP_SERVICE_ACCOUNT_PROD` | Variable | Read-only SRE runtime `app_sa` email |
| `LOGS_BUCKET_NAME_PROD` | `vars.LOGS_BUCKET_NAME_PROD` | Variable | GCS OTel telemetry bucket name |
| `REGION` | `vars.REGION` | Variable | Target deployment region (default `us-central1`) |

3. **Tier 3 — Opt-In Automated GitHub Actions Bootstrap (`enable_github_cicd = true`, `manage_github_actions_config = true` + `GITHUB_TOKEN`)**:
   - Enables `deployment/terraform/single-project/github.tf` (using `integrations/github` with `GITHUB_TOKEN` in the operator's environment) to automatically configure:
     - **3 Repository Secrets**: `WIF_POOL_ID`, `WIF_PROVIDER_ID`, `GCP_SERVICE_ACCOUNT`.
     - **5 Repository Variables**: `GCP_PROJECT_NUMBER`, `PROD_PROJECT_ID`, `APP_SERVICE_ACCOUNT_PROD`, `LOGS_BUCKET_NAME_PROD`, `REGION`.
     - **Production Environment & Branch Policy**: `production` GitHub Environment (`github_repository_environment.production_environment`) restricted to `main` via `github_repository_environment_deployment_policy.production_main_branch`.
   - Intentionally leaves **`STAGING_PROJECT_ID`** (and the `staging` environment) **unset**, signaling the shared workflows to operate in single-project mode and deploy directly to `production`.
   - **Note on GitHub plans**: GitHub Environment deployment branch policies (`github_repository_environment_deployment_policy`) require either a **public repository** or a **GitHub Pro, Team, or Enterprise** plan on private repositories.

Example opt-in variables in `deployment/terraform/single-project/vars/env.tfvars`:

```hcl
project_id                   = "my-gcp-project-id"
region                       = "us-central1"
enable_github_cicd           = true
repository_owner             = "my-github-org-or-user"
repository_name              = "google-cloud-ai-sre"
manage_github_actions_config = false # Set true + export GITHUB_TOKEN to auto-bootstrap GitHub Secrets/Vars/Environment
```

---

### 2. 3-Project Enterprise Deployment Topology (`deployment/terraform/cicd/`)

![Google Cloud AI SRE Agent — 3-Project Enterprise Deployment Architecture](docs/diagrams/deployment_enterprise_cicd.png)

`deployment/terraform/cicd/` isolates CI/CD execution, pre-production validation, and production serving across **three separate GCP projects** to minimize blast radius:

- **Project 1 — CI/CD Runner (`cicd_runner_project_id`)**: Hosts the GitHub OIDC Workload Identity Pool & Provider (`attribute.repository == '${var.repository_owner}/${var.repository_name}'`), `cicd_runner_sa` (`${var.project_name}-cb`), Cloud Build, and Artifact Registry.
- **Project 2 — Staging (`staging_project_id`)**: Hosts an isolated pre-production Vertex AI Agent Engine runtime, dedicated `app_sa["staging"]` (read-only SRE roles), Secret Manager container, and GCS/BigQuery OTel telemetry.
- **Project 3 — Production (`prod_project_id`)**: Hosts the production Vertex AI Agent Engine runtime, dedicated `app_sa["prod"]`, Secret Manager container, GCS/BigQuery OTel telemetry, Google Cloud Agent Registry, and Gemini Enterprise.
- **Cross-Project IAM & Automated GitHub Bootstrap (`iam.tf` & `github.tf`)**: Grants `cicd_runner_sa` cross-project deployment roles (`roles/aiplatform.user`, `roles/iam.serviceAccountUser`, `roles/storage.objectAdmin`, `roles/agentregistry.editor`, `roles/discoveryengine.editor`) onto Staging and Production, and provisions **both** `staging` and `production` GitHub Environments plus all repository variables — including **both `STAGING_PROJECT_ID` and `PROD_PROJECT_ID`** (`GCP_PROJECT_NUMBER` points to `cicd_runner_project_id`).

---

### 3. Mode-Aware Shared GitHub Actions Workflows (Zero Duplicate YAML)

All three workflows in `.github/workflows/` detect the active topology automatically from repository variables (`vars.GCP_PROJECT_NUMBER`, `vars.STAGING_PROJECT_ID`, `vars.PROD_PROJECT_ID`) and trigger inputs — no separate single-project vs. multi-project workflow files are needed:

| Workflow & Trigger | Single-Project (`GCP_PROJECT_NUMBER` + `PROD_PROJECT_ID` set; `STAGING_PROJECT_ID` unset) | 3-Project Enterprise (`GCP_PROJECT_NUMBER` + `STAGING_PROJECT_ID` + `PROD_PROJECT_ID` set) | Unbootstrapped / Fork (`GCP_PROJECT_NUMBER` unset) |
| :--- | :--- | :--- | :--- |
| **`deploy-agent-engine.yml`** — `pull_request` (`main`) | Runs `test-and-eval` (lint, `mypy --strict`, `pytest`, golden evals, `terraform fmt`/`validate` on both topologies); skips both deploy jobs | Runs `test-and-eval`; skips both deploy jobs | Runs `test-and-eval`; skips both deploy jobs |
| **`deploy-agent-engine.yml`** — `push` (`main`) | Runs `test-and-eval` → **skips `deploy-staging`** → runs `deploy-production` **once** against `PROD_PROJECT_ID` | Runs `test-and-eval` → runs `deploy-staging` → runs `deploy-production` (only if `deploy-staging` succeeds) | Runs `test-and-eval` → **skips both deploy jobs** (CI stays green without failing on empty WIF audience) |
| **`deploy-agent-engine.yml`** — `workflow_dispatch` | `target_env=production`: runs `test-and-eval` → skips staging → deploys `production`. `target_env=staging`: runs `test-and-eval`, skips staging (`STAGING_PROJECT_ID` unset) | `target_env=staging`: runs `test-and-eval` → `deploy-staging` only. `target_env=production`: runs `test-and-eval` → `deploy-staging` → `deploy-production` | Runs `test-and-eval` → skips both deploy jobs cleanly |
| **`skills-agent-registry.yml`** — `push` (`main`, `skills/**`) | Packages & verifies skill ZIPs + SHA-256 manifest, uploads artifact, authenticates via WIF, and registers skills in `PROD_PROJECT_ID` | Packages & verifies skill ZIPs + SHA-256 manifest, uploads artifact, authenticates via WIF, and registers skills in `PROD_PROJECT_ID` | Packages, verifies, and uploads skill ZIP artifacts, emits a `::notice::`, and **skips WIF auth + live registration** cleanly |
| **`skills-agent-registry.yml`** — `workflow_dispatch` | `dry_run=true`: packages/uploads and prints `[DRY RUN]` commands (no WIF auth). `dry_run=false`: WIF auth + live registration | `dry_run=true`: packages/uploads and prints `[DRY RUN]` commands (no WIF auth). `dry_run=false`: WIF auth + live registration | `dry_run=true`: packages/uploads and prints `[DRY RUN]` commands. `dry_run=false`: **fails fast** on missing WIF configuration |
| **`register-gemini-enterprise.yml`** — `workflow_dispatch` **ONLY** | `dry_run=true`: validates inputs & prints publish command (no WIF auth). `dry_run=false`: WIF auth + one-time `adk`/`a2a` registration | `dry_run=true`: validates inputs & prints publish command (no WIF auth). `dry_run=false`: WIF auth + one-time `adk`/`a2a` registration | `dry_run=true`: validates inputs & prints publish command. `dry_run=false`: **fails fast** on missing WIF configuration |

---

## Quickstart (Local Development)

### Prerequisites
- Python `>=3.11,<3.14` and [`uv`](https://docs.astral.sh/uv/)
- `terraform >= 1.0.0` (tested on v1.3.3+) for IaC static validation
- Graphviz `dot` (for regenerating PNG architecture diagrams)
- Google Cloud CLI (`gcloud`) with ADC configured (only required for live read-only GCP queries)

### 1. Install Dependencies & Configure Environment
```bash
uv sync --locked
cp .env.example .env
# Edit .env with your target GOOGLE_CLOUD_PROJECT (never commit .env)
```

### 2. Run Locally (FastAPI + ADK + A2A Server)
```bash
uv run uvicorn app.fast_api_app:app --host 127.0.0.1 --port 8000 --reload
```

### 3. Verify `agents-cli` Project Recognition
```bash
agents-cli info
```

---

## Testing, Static Analysis & Automated Evaluation

Run all quality gates locally from the repository root:

```bash
# 1. Lint & strict static typing (zero errors)
uv run ruff check app scripts tests
uv run mypy --strict app scripts

# 2. Unit & integration test suites
uv run pytest tests/unit tests/integration -v

# 3. Deterministic 12-scenario Golden Evaluation Suite (CI regression gate)
uv run python -m tests.eval.run_eval_suite
uv run pytest tests/eval -v

# 4. Package & verify deterministic Agent Skill ZIP archives + SHA-256 manifest
uv run python scripts/package_skills.py --skills-dir skills --output-dir dist/skills --verify

# 5. Regenerate Official GCP Icon PNG architecture diagrams
uv run python scripts/generate_diagrams.py
```

---

## Infrastructure as Code (`deployment/terraform/`)

Terraform configurations target **Vertex AI Agent Engine** (`google_vertex_ai_reasoning_engine`) with two deployment topologies (see [Deployment Architecture](#deployment-architecture) above for full diagrams, IAM roles, and output mappings):
- `deployment/terraform/single-project/`: Single-project deployment (Vertex AI Agent Engine, least-privilege read-only SRE `app_sa`, Secret Manager runtime config container, GCS/BigQuery OTel telemetry, 22 baseline GCP APIs) with opt-in GitHub OIDC WIF (`enable_github_cicd = true` in `wif.tf` + 3 conditional CI/CD APIs in `apis.tf`) and optional automated GitHub Actions bootstrap (`manage_github_actions_config = true` in `github.tf`).
- `deployment/terraform/cicd/`: 3-project Enterprise topology isolating CI/CD Runner (`cicd_runner_project_id`), Staging (`staging_project_id`), and Production (`prod_project_id`), with GitHub OIDC Workload Identity Federation (`wif.tf`), automated GitHub Actions `staging` + `production` configuration (`github.tf`), `roles/agentregistry.editor`, and `roles/discoveryengine.editor` on `cicd_runner_sa`.

**Security & Privacy Defaults**:
- Least-privilege read-only SRE `app_sa_roles` (zero `roles/owner`, `roles/editor`, or `roles/storage.admin`).
- Keyless GitHub OIDC Workload Identity Federation strictly locked to `attribute.repository == "${var.repository_owner}/${var.repository_name}"` (zero static JSON service account keys).
- Zero hardcoded secret payloads in `.tf` (`secrets.tf` provisions containers and least-privilege `roles/secretmanager.secretAccessor` bindings only).
- Privacy-by-default telemetry: `OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT=NO_CONTENT`, `ADK_CAPTURE_MESSAGE_CONTENT_IN_SPANS=false`, `SRE_READ_ONLY_MODE=true`, and `OTEL_INSTRUMENTATION_GENAI_COMPLETION_HOOK=upload` gated behind opt-in `var.enable_unredacted_completion_upload = false`.

### Offline Static Validation (No Live State Mutation)
```bash
terraform fmt -check -recursive deployment/terraform
(cd deployment/terraform/single-project && terraform init -backend=false -no-color && terraform validate -no-color)
(cd deployment/terraform/cicd && terraform init -backend=false -no-color && terraform validate -no-color)
```

---

## GitHub Actions CI/CD Pipelines (`.github/workflows/`)

All three pipelines are **mode-aware** across Single-Project, 3-Project Enterprise, and Unbootstrapped/Fork repositories (see the [Mode-Aware Workflow Matrix](#3-mode-aware-shared-github-actions-workflows-zero-duplicate-yaml)) and authenticate via keyless **Workload Identity Federation (WIF)** with least-privilege `permissions` blocks:

| Workflow | Trigger | Purpose |
| :--- | :--- | :--- |
| [`.github/workflows/skills-agent-registry.yml`](.github/workflows/skills-agent-registry.yml) | `push` (`main`, `skills/**`) + `workflow_dispatch` (`dry_run` supported) | Packages `skills/*` into reproducible ZIPs + SHA-256 `manifest.json` via `scripts/package_skills.py --verify` and uploads artifacts; idempotently registers/updates revisions in **Google Cloud Agent Registry** via GA `gcloud agent-registry skills` (automatically skipping live registration on `push` when `GCP_PROJECT_NUMBER` is unset, while failing fast on manual `dry_run=false` if unconfigured). |
| [`.github/workflows/deploy-agent-engine.yml`](.github/workflows/deploy-agent-engine.yml) | `pull_request` (`main`), `push` (`main`), `workflow_dispatch` (`staging` / `production`) | Runs `ruff`, `mypy --strict`, `pytest`, 12-scenario golden eval suite, and `terraform fmt`/`validate` on both `single-project` and `cicd`, then deploys via `uvx google-agents-cli@1.4.1 deploy --deployment-target agent_runtime` (skipping `deploy-staging` in single-project mode, promoting Staging → Production in 3-project enterprise mode, and skipping live deploys cleanly in unbootstrapped/fork repos). |
| [`.github/workflows/register-gemini-enterprise.yml`](.github/workflows/register-gemini-enterprise.yml) | **`workflow_dispatch` ONLY** (manual one-time on-demand) | Validates resource IDs and registers the deployed Agent Engine onto **Gemini Enterprise** (`adk` or `a2a` mode, with `dry_run` support) via `uvx google-agents-cli@1.4.1 publish gemini-enterprise`. |

---

## Strictly Read-Only Live GCP Verification

Live read-only verification against `jimit-testproj-001` (`us-central1`) executes **ONLY** read-only `GET` APIs, read-only `logging.googleapis.com/v2/entries:list`, and read-only MCP calls — zero deployments, zero `terraform apply`, zero resource mutations:

```bash
SRE_READ_ONLY_MODE=true SRE_ALLOW_GCLOUD_CLI_TOKEN_FALLBACK=true \
  uv run python scripts/verify_live_readonly.py \
    --project jimit-testproj-001 \
    --region us-central1 \
    --output docs/LIVE_VERIFICATION_REPORT.md
```

Observed live responses and verified guided error recovery results are documented in [`docs/LIVE_VERIFICATION_REPORT.md`](docs/LIVE_VERIFICATION_REPORT.md).

---

## License

Licensed under the Apache License, Version 2.0. See [`LICENSE`](LICENSE).
