# Google Cloud AI SRE Agent — Technical Architecture

This document defines the production architecture of the **Google Cloud AI SRE Agent** targeting **Vertex AI Agent Engine** (`us-central1`), including visual diagrams, editable Mermaid source definitions, multi-agent orchestration topology, strategic model routing, MCP authentication, security/PII/HITL threat controls, Terraform IaC design, and Architectural Decision Records (ADRs).

---

## 1. End-to-End System Architecture

### Rendered Architecture Diagram (Official GCP Icons)

![Google Cloud AI SRE Agent — End-to-End System Architecture](diagrams/system_architecture.png)

### Editable Source Syntax (Mermaid)

```mermaid
flowchart LR
    subgraph Consumers["1. Consumers"]
        Users["SRE Engineers\n(CLI / Web / A2A)"]
        GeminiEnt["Gemini Enterprise\n(Manual Reg.)"]
    end

    subgraph Security["Identity & Secrets"]
        IAM["IAM & WIF\n(ADC Service Account)"]
        SM["Secret Manager\n(Runtime Config)"]
    end

    subgraph SkillsReg["Agent Skills Registry"]
        Skills["Runtime Skills\n(Run / GKE / GCE)"]
    end

    subgraph AgentEngine["2. Vertex AI Agent Engine (us-central1)"]
        Guard["Guardrails, PII & HITL Gate"]
        Core["ADK Multi-Agent (Pro + Flash)"]
        McpHub["MCP Client Layer (Streamable HTTP)"]
        ToolsHub["Read-Only SRE Tools (Strict Schemas)"]
        ObsHub["Audit, Support & Memory Hooks"]
    end

    subgraph MCP["3A. MCP Servers (ADC Service Account)"]
        DevDocs["Developer Knowledge MCP\ndeveloperknowledge.googleapis.com/mcp"]
        MonMCP["Cloud Monitoring MCP\nmonitoring.googleapis.com/mcp"]
    end

    subgraph Workloads["3B. Target GCP Architectures (Strictly Read-Only)"]
        GKE["GKE Zonal / Regional / Multi-Regional"]
        CR["Cloud Run Services & Jobs"]
        GCE["GCE Standalone & Autoscaling MIG"]
        DBs["Backing Databases — Cloud SQL (All 3)"]
        GKEHyb["Hybrid Fleet & Config Sync"]
        PubSub["Pub/Sub Eventing (Run & GKE)"]
        LB["Cloud LB & NEGs (GCE MIG & Run)"]
    end

    subgraph Telemetry["3C. Observability, Support, State & Telemetry"]
        Support["Cloud Support (User & Proactive)"]
        Memory["Persistent State (SQLite / Memory Bank)"]
        Logging["Cloud Logging & JSON Audit"]
        GCS["GCS Telemetry Bucket"]
        BQ["BigQuery OTel Analytics"]
    end

    Users --> Guard
    GeminiEnt --> Guard
    Guard --> Core
    IAM -. "ADC Token" .-> Core
    SM -. "Config" .-> Core
    Skills -. "SKILL.md" .-> Core

    Core --> McpHub
    Core --> ToolsHub
    Core --> ObsHub

    McpHub --> DevDocs
    McpHub --> MonMCP

    ToolsHub --> GKE
    ToolsHub --> CR
    ToolsHub --> GCE
    ToolsHub --> DBs

    GKE --> GKEHyb
    GKE --> PubSub
    CR --> PubSub
    CR --> LB
    GCE --> LB

    ObsHub --> Support
    ObsHub -. "Async Memory" .-> Memory
    ObsHub --> Logging
    Logging --> GCS
    Logging --> BQ
```

---

## 2. Multi-Agent Orchestration Topology

### Rendered Orchestration Diagram (Official GCP Icons)

![Google Cloud AI SRE Agent — Multi-Agent Orchestration & AgentOps Flow](diagrams/multi_agent_orchestration.png)

### Editable Source Syntax (Mermaid)

```mermaid
flowchart LR
    Q["SRE Incident Query"] --> Sec["SreSecurityGuardrailPlugin\n& TokenBudgetHistoryCompactor"]
    Sec --> Coord["sre_triage_coordinator\n(Gemini 2.5 Pro)"]
    Coord --> Planner["Stage 1: architecture_planner_agent\n(Gemini 2.5 Pro)\noutput_key: investigation_plan"]
    SkillLoader["SkillRegistry\nSKILL.md + References"] -.-> Planner

    subgraph Parallel["Stage 2: parallel_evidence_gatherer (ADK ParallelAgent — Gemini 2.5 Flash)"]
        RT["pipeline_runtime_diagnostics_agent\noutput_key: runtime_diagnostics_findings"]
        OBS["pipeline_observability_support_agent\noutput_key: observability_support_findings"]
        DOCS["pipeline_docs_grounding_agent\noutput_key: docs_grounding_findings"]
    end

    Planner --> RT
    Planner --> OBS
    Planner --> DOCS

    RT --> Synth["Stage 3: root_cause_synthesizer_agent\n(Gemini 2.5 Pro)\noutput_key: root_cause_report"]
    OBS --> Synth
    DOCS --> Synth

    Synth --> Eval["SreSelfEvaluationGuardrailPlugin\n(Grounding & PII Check)"]
    Eval --> HITL["Out-of-Band HITL Hard Stop\nHitlApprovalGate + ToolConfirmation"]
    Eval -. "asyncio.create_task" .-> Mem["AsyncMemoryConsolidator\nSQLite WAL / Memory Bank"]
    Eval -. "PII-Scrubbed" .-> OTel["Intent/Outcome JSON Audit\n& OpenTelemetry Cloud Trace"]
```

### Agent Hierarchy & Ownership Guarantees (`app/agent_factories.py`, `app/agent.py`)
1. **Unique Parent Ownership**: ADK requires every sub-agent instance to belong to at most one parent agent. `build_sre_agent_hierarchy()` constructs distinct `LlmAgent` instances via `name_prefix` for pipeline stages (`pipeline_*`) versus direct coordinator specialists (`direct_*`).
2. **Disjoint Session State Keys**: `before_agent_callback` initializes `investigation_plan`, `selected_skills`, `runtime_diagnostics_findings`, `observability_support_findings`, `docs_grounding_findings`, `root_cause_report`, and `hitl_pending_approvals` so concurrent `ParallelAgent` branches write to disjoint `output_key` slots without race conditions or `KeyError` template failures.
3. **Runtime Plugin Stack on `App(name="app", ...)`**:
   - `SreSecurityGuardrailPlugin` (`app/plugins/guardrails.py`): Prompt-injection screening, optional Google Cloud Model Armor adapter, destructive tool blocking, and `SRE_ALLOWED_PROJECTS` boundary validation.
   - `SreObservabilityPlugin` (`app/plugins/observability_plugin.py`): OTel spans, paired intent/outcome structured logs, and deterministic `TokenBudgetHistoryCompactor` safety net on `before_model_callback`.
   - `SreSelfEvaluationGuardrailPlugin` (`app/plugins/guardrails.py`): Evaluates candidate RCA outputs for evidence grounding, citation presence, PII hygiene, and actionable verification steps.

---

## 3. Strategic Model Routing (`app/model_router.py`)

`ModelRouter` routes each cognitive role to the optimal Gemini model tier (overridable via `SRE_PRO_MODEL` and `SRE_FLASH_MODEL`) and exposes `route_request()` for dynamic complexity escalation:

| `TaskType` | `ModelTier` | Default Model | Rationale |
| :--- | :--- | :--- | :--- |
| `COORDINATOR_TRIAGE` | `PLANNING_PRO` | `gemini-2.5-pro` | Multi-architecture intent classification, cross-project triage, final synthesis |
| `ARCHITECTURE_PLANNING` | `PLANNING_PRO` | `gemini-2.5-pro` | Multi-tier dependency reasoning and runtime skill selection |
| `ROOT_CAUSE_SYNTHESIS` | `PLANNING_PRO` | `gemini-2.5-pro` | Cross-signal RCA correlation, hypothesis ranking, citation verification |
| `RUNTIME_DIAGNOSTICS` | `FAST_FLASH` | `gemini-2.5-flash` | Low-latency parallel inspection calls for Cloud Run, GKE, and GCE APIs |
| `OBSERVABILITY_QUERY` | `FAST_FLASH` | `gemini-2.5-flash` | High-throughput PromQL, active alert, Cloud Logging, and Support case calls |
| `DOCS_GROUNDING` | `FAST_FLASH` | `gemini-2.5-flash` | Rapid Developer Knowledge MCP document retrieval and excerpt grounding |
| `HISTORY_COMPACTION` | `FAST_FLASH` | `gemini-2.5-flash` | Cost-efficient summarization of older session turns |
| `MEMORY_CONSOLIDATION` | `FAST_FLASH` | `gemini-2.5-flash` | Async background extraction of durable incident learnings |

---

## 4. Runtime Agent Skills & Agent Registry Packaging

Each troubleshooting domain is authored as a self-contained directory under `skills/<skill-id>/`:
- `SKILL.md`: YAML frontmatter (`name`, `description`, `metadata.{architecture,version,triggers,author}`) + structured SRE investigation playbook.
- `references/architecture_checklist.md`: Architecture-specific failure modes and dependency checklists.
- `references/promql_queries.md`: Verified PromQL templates for Cloud Monitoring MCP `query_range`.
- `references/logging_filters.md`: Cloud Logging filter expressions for rapid root-cause isolation.

**Dual Consumption Model**:
1. **Runtime Loading**: `app/skills_runtime/loader.py` (`SkillRegistry`) discovers `skills/*/SKILL.md` inside the deployed container (`Dockerfile` copies `./skills ./skills`), exposed through `list_available_troubleshooting_skills` and `load_troubleshooting_skill_playbook`.
2. **Governance Packaging**: `scripts/package_skills.py` validates frontmatter and reference playbooks, emits deterministic ZIP archives (fixed `2026-01-01T00:00:00` timestamps + sorted POSIX paths) with SHA-256 digests in `manifest.json`, and is invoked by `.github/workflows/skills-agent-registry.yml` to idempotently register revisions onto **Google Cloud Agent Registry** via GA `gcloud agent-registry skills`.

---

## 5. Authentication & MCP Server Architecture

### ADC & Service Account Credential Flow (`app/auth.py`)
1. Primary chain uses `google.auth.default(scopes=...)`:
   - Attached Service Account on Vertex AI Agent Engine / Cloud Run / GKE / GCE (zero static keys).
   - `GOOGLE_APPLICATION_CREDENTIALS` Service Account file when explicitly configured.
   - Optional Service Account impersonation via `SRE_IMPERSONATE_SERVICE_ACCOUNT` (`google.auth.impersonated_credentials.Credentials`).
2. Every REST and MCP call attaches fresh `Authorization: Bearer <oauth2_access_token>` and `X-Goog-User-Project: <project_id>` headers.
3. Optional local read-only fallback (`SRE_ALLOW_GCLOUD_CLI_TOKEN_FALLBACK=true`, strictly `false` in production) supports local CLI verification; when `false`, ADC `RefreshError` returns a structured `AUTH_ERROR` Guided Error Recovery payload.

### Streamable HTTP MCP Client (`app/mcp_clients/`)
- `StreamableHttpMcpClient` (`app/mcp_clients/base.py`) implements MCP JSON-RPC 2.0 (`protocolVersion: "2025-03-26"`) over Streamable HTTP, parsing both `application/json` and `text/event-stream` SSE responses, translating HTTP 200 JSON-RPC errors and MCP `isError: true` payloads into structured `McpToolError` → `ToolErrorResponse` guidance, with bounded exponential backoff on HTTP 429/503.
- `build_adk_mcp_toolset()` provides an ADK-native `McpToolset` factory backed by dynamic OAuth2 ADC `header_provider`, while the 5 governed SRE MCP FunctionTools route through `app/core/tool_wrapper.py` to guarantee strict Pydantic I/O schema validation, PII redaction, guided error recovery, and paired intent/outcome audit logging.

---

## 6. Security, Privacy & Threat Controls

| Threat Vector | Control Mechanism | Module / IaC File |
| :--- | :--- | :--- |
| **Unintended Production Mutation** | Strictly read-only GCP viewer IAM roles; `SRE_READ_ONLY_MODE=true`; security plugin blocks destructive tool names; remediation tool defaults to dry-run only | `deployment/terraform/*/variables.tf`, `app/plugins/guardrails.py`, `app/tools/remediation.py` |
| **LLM Self-Approval / HITL Bypass** | `propose_high_stakes_remediation_action` exposes **zero** `human_confirmed` or `approver_identity` parameters to the LLM; approval requires ADK `ToolConfirmation(confirmed=True)` or out-of-band server call `HitlApprovalGate.record_human_decision(...)` | `app/tools/remediation.py`, `app/agent.py` (`ResumabilityConfig`, `require_confirmation=True`) |
| **Prompt Injection & Out-of-Scope Projects** | `SreSecurityGuardrailPlugin` detects prompt-injection signatures (plus optional Model Armor REST integration) and enforces `SRE_ALLOWED_PROJECTS` allowlist / GCP project ID regex | `app/plugins/guardrails.py` |
| **PII & Credential Leakage** | `PiiRedactor` (regex + recursive structure scrubber + optional Cloud DLP adapter) wired across **all four** pipelines: structured JSON logs, persistent memory/compaction, OTel span attributes, and tool return payloads; preserves valid GCP resource paths (`projects/...`, `documents/...`, PromQL) | `app/security/pii_redactor.py`, `app/core/tool_wrapper.py`, `app/observability/{logging,tracing}.py`, `app/memory/` |
| **Hardcoded API Keys / Secrets** | Zero static keys in code or Terraform; `SecretManagerProvider` resolves secrets via ADC Secret Manager REST; `load_runtime_secret_config()` actively consumes Terraform-injected `SRE_RUNTIME_CONFIG_SECRET_ID` at startup via `get_secret_provider()` and registers all resolved secret leaf strings with `PiiRedactor`; Terraform provisions empty containers + least-privilege `roles/secretmanager.secretAccessor` | `app/security/secrets.py`, `app/config.py`, `deployment/terraform/*/secrets.tf` |
| **Raw Prompt Upload Leakage** | Privacy-by-default Terraform config sets `OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT=NO_CONTENT`, `ADK_CAPTURE_MESSAGE_CONTENT_IN_SPANS=false`, and gates `OTEL_INSTRUMENTATION_GENAI_COMPLETION_HOOK=upload` behind `var.enable_unredacted_completion_upload = false` | `deployment/terraform/*/service.tf` |

---

## 7. Persistent State, Compaction & Async Memory

- **Dual Isolated SQLite WAL Databases (Local) / Managed Vertex AI Services (Deployed)** (`app/app_utils/services.py`, `app/memory/store.py`):
  - Sessions: `VertexAiSessionService` when `GOOGLE_CLOUD_AGENT_ENGINE_ID` is set; locally `DatabaseSessionService` backed by `.sre_state/sessions.db` (SQLite WAL).
  - Memory: `VertexAiMemoryBankService` when deployed; locally `PersistentSqliteMemoryService(BaseMemoryService)` backed by a separate `.sre_state/memory.db` (SQLite WAL with cosine vector similarity + FTS5 keyword search). When `SreAgentSettings.vertex_ai_search_datastore_id` is configured, `PersistentSqliteMemoryService.search_memory` also queries `VertexAiSearchMemoryAdapter`, scrubs PII on returned snippets, and merges deduplicated results with local SQLite recall. Using separate DB files eliminates cross-service SQLite write lock contention.
- **History Compaction**: Configured declaratively on ADK `App` via `EventsCompactionConfig` + `ContextCacheConfig`, paired with `TokenBudgetHistoryCompactor` (`app/memory/compaction.py`) in `SreObservabilityPlugin.before_model_callback` as a deterministic PII-scrubbed runtime safety net.
- **Async Memory Consolidation & Ordered Teardown** (`app/memory/async_consolidator.py`, `app/app_utils/services.py`): `AsyncMemoryConsolidator` schedules consolidation via `asyncio.create_task` with strong task reference retention, bounded concurrency semaphore, error done-callback logging, and strict two-phase FastAPI lifespan teardown (`register_shutdown_hook(..., phase="flush" | "close")`), guaranteeing all `"flush"` hooks (`AsyncMemoryConsolidator.flush`) finish before any `"close"` hooks close SQLite handles or dispose SQLAlchemy engines.

---

## 8. Infrastructure as Code & CI/CD Governance

- **Terraform (`deployment/terraform/{single-project,cicd,shared}/`)**: Strictly Terraform v1.3.3+ compatible (`required_version = ">= 1.0.0"`), provisioning `google_vertex_ai_reasoning_engine`, 22 required GCP APIs, least-privilege `app_sa` + Vertex AI service agent bindings, `cicd_runner_sa` (with `roles/agentregistry.editor` and `roles/discoveryengine.editor`), GitHub OIDC Workload Identity Federation (`wif.tf`), Secret Manager containers (`secrets.tf`), and GCS/BigQuery telemetry views (`telemetry.tf`).
- **GitHub Actions (`.github/workflows/`)**:
  1. `skills-agent-registry.yml`: Packages deterministic skill ZIPs (`scripts/package_skills.py --verify`) and idempotently publishes revisions via GA `gcloud agent-registry skills`.
  2. `deploy-agent-engine.yml`: Enforces `ruff`, `mypy --strict`, `pytest`, 12-scenario golden eval suite, and `terraform fmt`/`validate`, then deploys Staging → Production via `uvx google-agents-cli@1.4.1 deploy --deployment-target agent_runtime`.
  3. `register-gemini-enterprise.yml`: Strictly manual `workflow_dispatch`-only one-time registration pipeline using `uvx google-agents-cli@1.4.1 publish gemini-enterprise`.

---

## 9. Architectural Decision Records (ADRs)

| ADR | Decision | Context & Rationale |
| :--- | :--- | :--- |
| **ADR-001** | **ADK Coordinator + Sequential + Parallel Multi-Agent Pattern** | Isolates strategic reasoning (Gemini 2.5 Pro) from high-volume diagnostic tool execution (Gemini 2.5 Flash), lowering tail latency while keeping each sub-agent prompt focused and testable. |
| **ADR-002** | **Single DRY Governance Wrapper (`app/core/tool_wrapper.py`) for All 13 Tools** | Guarantees uniform strict Pydantic v2 (`extra="forbid"`) I/O enforcement, guided error recovery, PII scrubbing, OTel spans, and paired intent/outcome logs without duplicating boilerplate across tools. |
| **ADR-003** | **Out-of-Band HITL Gate (`HitlApprovalGate` + ADK `ToolConfirmation`)** | Prevents prompt-injection or LLM hallucination from self-approving high-stakes remediation by removing all approval booleans from the tool schema and requiring out-of-band server or ADK confirmation state. |
| **ADR-004** | **Dual-Use Standalone Agent Skills (`skills/*/SKILL.md`)** | Keeps runtime playbooks and Agent Registry artifacts synchronized from a single source of truth via deterministic ZIP packaging (`scripts/package_skills.py`). |
| **ADR-005** | **Privacy-by-Default Telemetry in Terraform & Runtime** | Disables unredacted prompt/completion GCS upload by default (`enable_unredacted_completion_upload = false`) and scrubs PII before writing logs, traces, tool returns, or persistent memory. |
| **ADR-006** | **Wildcard & Aggregated Regional GCP Discovery** | Querying GKE via `locations/-/clusters` and GCE via `aggregated/*` ensures passing a region (e.g., `us-central1`) automatically discovers both regional resources AND zonal resources (`us-central1-a`, etc.). |
