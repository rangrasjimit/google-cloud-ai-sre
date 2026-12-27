# Google Cloud AI SRE Agent

Production Python **Agent Development Kit (ADK)** multi-agent AI SRE system bootstrapped with `agents-cli` (`google-agents-cli@1.4.1`) and engineered for **Vertex AI Agent Engine** (`us-central1`). It performs strictly read-only, evidence-grounded root cause analysis across **Cloud Run**, **GKE**, and **GCE** Google Cloud architectures using runtime-loaded **Agent Skills**, **Google Cloud MCP servers** authenticated via ADC / Service Account, and full compliance with the **19-criterion (95/95) AgentOps Code Review Matrix**.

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

## AgentOps Code Review Matrix (19 / 19 Criteria — 95 / 95 Points)

| Category | Criteria (5 pts each) | Score | Primary Modules |
| :--- | :--- | :---: | :--- |
| **1. Tool & Interface Design** | Comprehensive Docstrings, Descriptive Naming, Explicit Strict JSON Schemas, Guided Error Handling | **20 / 20** | `app/schemas/tools.py`, `app/core/tool_wrapper.py`, `app/tools/*.py`, `app/skills_runtime/tools.py` |
| **2. Context & Memory** | Robust System Instructions, History Compaction, Persistent Session State, Async Memory Operations | **20 / 20** | `app/prompts.py`, `app/memory/{store,compaction,async_consolidator}.py`, `app/app_utils/services.py` |
| **3. Orchestration & Logic** | Multi-Agent Patterns, Strategic Model Routing, Guardrails & Policy Plugins, Out-of-Band HITL Hooks | **20 / 20** | `app/agent.py`, `app/agent_factories.py`, `app/model_router.py`, `app/plugins/guardrails.py`, `app/tools/remediation.py` |
| **4. Observability & Tracing** | Structured JSON Logging (0 `print`), Intent vs. Outcome Capture, OTel Distributed Tracing, 4-Pipeline PII Redaction | **20 / 20** | `app/observability/{logging,audit,tracing}.py`, `app/plugins/observability_plugin.py`, `app/security/pii_redactor.py` |
| **5. Infrastructure & CI/CD** | Automated Golden Eval Suite (12 Scenarios), Vertex AI Agent Engine Terraform IaC, Secret Manager Injection | **15 / 15** | `tests/eval/**`, `deployment/terraform/**`, `app/security/secrets.py`, `.github/workflows/**` |
| **Total** | **19 / 19 Criteria Verified** | **95 / 95** | Automated via `pytest`, `mypy --strict`, `ruff`, `run_eval_suite`, `terraform validate` |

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

Terraform configurations target **Vertex AI Agent Engine** (`google_vertex_ai_reasoning_engine`) with two deployment topologies:
- `deployment/terraform/single-project/`: Single-project deployment (Vertex AI Agent Engine, least-privilege read-only SRE `app_sa`, Secret Manager runtime config container, GCS/BigQuery OTel telemetry, 22 required GCP APIs).
- `deployment/terraform/cicd/`: Multi-project Staging + Production + CI/CD runner topology with GitHub OIDC Workload Identity Federation (`wif.tf`), GitHub Actions repository variables/secrets (`github.tf`), `roles/agentregistry.editor`, and `roles/discoveryengine.editor` on `cicd_runner_sa`.

**Security & Privacy Defaults**:
- Least-privilege read-only SRE `app_sa_roles` (zero `roles/owner`, `roles/editor`, or `roles/storage.admin`).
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

All three pipelines authenticate via keyless **Workload Identity Federation (WIF)** with least-privilege `permissions` blocks:

| Workflow | Trigger | Purpose |
| :--- | :--- | :--- |
| [`.github/workflows/skills-agent-registry.yml`](.github/workflows/skills-agent-registry.yml) | `push` (`main`, `skills/**`) + `workflow_dispatch` (`dry_run` supported) | Packages `skills/*` into reproducible ZIPs + SHA-256 `manifest.json` via `scripts/package_skills.py --verify` and idempotently registers/updates revisions in **Google Cloud Agent Registry** using GA `gcloud agent-registry skills`. |
| [`.github/workflows/deploy-agent-engine.yml`](.github/workflows/deploy-agent-engine.yml) | `pull_request` (`main`), `push` (`main`), `workflow_dispatch` (`staging` / `production`) | Runs `ruff`, `mypy --strict`, `pytest`, 12-scenario golden eval suite, and `terraform fmt`/`validate`, then deploys via `uvx google-agents-cli@1.4.1 deploy --deployment-target agent_runtime` to Staging and Production. |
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
