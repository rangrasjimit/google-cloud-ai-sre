---
name: cloud-run-troubleshooting
description: >
  Production read-only SRE troubleshooting playbook for Google Cloud Run Services,
  Cloud Run Jobs, serverless containers, HTTPS Serverless NEGs with Internal and
  External Application Load Balancers, Pub/Sub and Eventarc eventing, and backing
  databases (Cloud SQL, AlloyDB, Firestore, Memorystore).
metadata:
  architecture: cloud_run
  version: "1.0.0"
  author: "Google Cloud AI SRE"
  triggers:
    - cloud run
    - cloud run service
    - cloud run job
    - serverless container
    - serverless neg
    - revision
    - cold start
    - concurrency
    - eventarc
    - cloud run 503
    - cloud run 504
    - cloud run oom
    - vpc connector
    - direct vpc egress
---

# Cloud Run Troubleshooting Playbook

## Scope & Applicability

Activate this skill whenever troubleshooting applications running on **Google Cloud Run**, including:

- **Cloud Run Services**: HTTP/gRPC serverless containers, revisions, traffic splitting, cold starts, concurrency saturation, CPU throttling/startup CPU boost, OOMKilled (`137`), container port mismatches, startup/liveness probes, and IAM invoker (`roles/run.invoker`) failures.
- **Cloud Run Jobs**: Batch container tasks, task count, parallelism, task timeout, max retries, non-zero exit codes, and execution state failures.
- **HTTPS Ingress, Serverless NEGs & Load Balancers**: External and Internal Application Load Balancers, Serverless Network Endpoint Groups (NEGs), URL maps, backend services, Cloud Armor WAF `403` blocks, managed SSL certificate provisioning, ingress controls (`all`, `internal`, `internal-and-cloud-load-balancing`), Serverless VPC Access connectors, and Direct VPC Egress IP exhaustion.
- **Eventing (Pub/Sub & Eventarc)**: Push/pull subscriptions, Eventarc triggers, OIDC service account token (`401`/`403`) failures, ack deadline expirations, retry storms, and dead-letter topic (DLQ) backlogs.
- **Backing Databases**: Cloud SQL (Unix socket / Auth Proxy, connection pool exhaustion, Private Services Access / PSC latency), AlloyDB, Firestore quota/contention, and Memorystore Redis connectivity over VPC egress.

All operations in this playbook are **strictly read-only**. Never mutate revisions, traffic splits, IAM bindings, or database settings without an out-of-band Human-in-the-Loop (HITL) approval gate.

---

## Mandatory Evidence-Gathering Workflow

Execute these steps systematically across every target GCP project and region:

### Step 1 — Inspect Cloud Run Runtime, Networking, Eventing & Backing DBs
Call `inspect_cloud_run_architecture` with:
- `project_id`: target GCP project ID.
- `region`: target region (e.g., `us-central1`).
- `service_name` / `job_name`: narrow if known; omit to discover all services and jobs in the region.
- `include_networking=True`, `include_pubsub=True`, `include_databases=True`.

Verify:
1. **Service Readiness & Revisions**: Check `conditions` (`Ready`, `ConfigurationsReady`, `RoutesReady`), latest created vs. latest ready revision, traffic split percentages, `maxInstanceRequestConcurrency`, container CPU/memory limits, `cpuIdle` throttling, startup/liveness probe paths/ports, and `run.googleapis.com/cloudsql-instances` annotations.
2. **Job Executions**: Inspect recent job executions for `failedCount > 0`, `taskCount`, `parallelism`, `maxRetries`, and `timeout` exhaustion.
3. **Serverless NEGs & Load Balancers**: Confirm Serverless NEGs point to the active service/URL mask and check backend service configuration, Cloud Armor security policies, and ingress compatibility (`internal-and-cloud-load-balancing` rejects direct `*.run.app` calls with `404`).
4. **Pub/Sub & Backing Databases**: Verify push subscription `oidcToken` service account, `ackDeadlineSeconds` vs. P99 container latency, dead-letter policies, and Cloud SQL instance `state == RUNNABLE` / private IP configuration.

### Step 2 — Query Cloud Monitoring Metrics & Active Alerts via MCP
1. Call `list_cloud_monitoring_alerts_mcp` (`include_policies=True`, `include_active_alerts=True`) to surface firing alert incidents and policy thresholds.
2. Call `query_cloud_monitoring_promql_mcp` using targeted queries from `references/promql_queries.md`:
   - HTTP 5xx / 4xx error rate by `service_name`, `revision_name`, and `response_code_class`.
   - Request latency P95/P99 (`request_latencies`) and container startup latency (cold starts).
   - Memory utilization (`container/memory/utilizations`) approaching `1.0` (OOMKilled risk) and CPU utilization (`container/cpu/utilizations`) indicating throttling.
   - Active instance count (`container/instance_count`) against configured `maxScale` and billable time.
   - Cloud Run Job `job/completed_execution_count` and `job/completed_task_attempt_count` by result.
   - Load Balancer `loadbalancing.googleapis.com/https/request_count` (`status_details`) to isolate LB/Cloud Armor drops from container errors.
   - Pub/Sub `subscription/num_undelivered_messages` and `subscription/oldest_unacked_message_age`.
   - Cloud SQL `database/network/connections`, CPU, and memory utilization.

### Step 3 — Inspect Cloud Logging Error & Request Traces
Call `query_cloud_logging_entries` using filters from `references/logging_filters.md`:
- `resource.type="cloud_run_revision"` for container crashes, OOM messages (`Memory limit of ... exceeded`), startup probe failures (`Container failed to start`), `503`/`504` upstream timeout entries, and Cloud SQL socket errors (`dial unix /cloudsql/...`).
- `resource.type="cloud_run_job"` for non-zero task exit codes, `TASK_TIMEOUT`, and OOM terminations.
- `resource.type="http_load_balancer"` for `statusDetails` (`backend_connection_closed_before_data_sent_to_client`, `backend_timeout`, `denied_by_security_policy`, `failed_to_pick_backend`).

### Step 4 — Correlate Open Google Cloud Support Cases
Call `list_open_gcp_support_cases` across all impacted project IDs (`include_user_filed=True`, `include_proactive=True`) to check whether:
- A **proactive** Google Support case (`google_support_created=True`) reports regional control-plane, Serverless VPC Access, Cloud SQL maintenance, or networking issues.
- A **user-filed** case already tracks ongoing quota increases or networking escalations.

### Step 5 — Verify Official Behavior via Developer Knowledge MCP
Before asserting limits, quotas, HTTP error semantics, or remediation commands, call `search_gcp_developer_knowledge_mcp` / `get_gcp_developer_knowledge_documents_mcp` / `answer_gcp_developer_knowledge_query_mcp` and cite the exact `documents/...` names.

---

## Diagnostic Decision Matrix

| Primary Symptom | Most Likely Root Causes | Key Evidence to Confirm |
| :--- | :--- | :--- |
| **HTTP 503 (`no_healthy_upstream` / instance unavailable)** | `maxScale` hit during burst; concurrency saturated; cold start exceeds request timeout; container crashing during startup | `container/instance_count` at cap; `request_latencies` spike; revision logs showing `The request failed because either the HTTP response was malformed or connection to the instance had an error` |
| **HTTP 504 / Deadline Exceeded** | Request exceeds Cloud Run service timeout or LB backend timeout; Cloud SQL connection wait/deadlock; VPC egress blackhole | `http_load_balancer` `statusDetails="backend_timeout"`; slow SQL queries or `max_connections` saturation; Direct VPC Egress subnet IP exhaustion |
| **HTTP 403 / 401** | Missing `roles/run.invoker`; Cloud Armor WAF block; expired/wrong Pub/Sub OIDC SA; ingress mismatch | LB log `statusDetails="denied_by_security_policy"`; Cloud Run IAM audit log; Pub/Sub push `oidcToken.serviceAccountEmail` check |
| **Container OOMKilled (exit 137) / 500** | Memory limit too low for peak concurrency; in-memory file writes filling tmpfs (counts toward RAM!) | `container/memory/utilizations` P99 >= 0.95; Cloud Logging `Memory limit of ... exceeded with ...` |
| **Cloud Run Job Failing Tasks** | Non-zero exit code; `taskTimeout` exceeded; `maxRetries` exhausted; missing DB/Pub/Sub IAM role on Job SA | `resource.type="cloud_run_job"` logs with `exitCode` or `Memory limit exceeded`; execution `failedCount` |
| **Pub/Sub Push Backlog / DLQ Spike** | `ackDeadlineSeconds` shorter than container P99 processing time; `429`/`503` causing exponential backoff; OIDC auth rejected | `oldest_unacked_message_age` climbing; Cloud Run `401`/`403`/`503` responses on push endpoint; DLQ message count rising |
| **Cloud SQL / DB Connection Failures** | Connection pool exhaustion across scaled-out revisions (`maxScale * pool_size > max_connections`); missing `roles/cloudsql.client`; missing VPC connector/Direct VPC Egress for Private IP | Logs showing `too many connections` / `FATAL: remaining connection slots` / `dial unix /cloudsql/...`; Cloud SQL `network/connections` metric at ceiling |

---

## References

- `references/architecture_checklist.md` — Deep verification checklist across Cloud Run Services, Jobs, Serverless NEGs/LBs, Pub/Sub/Eventarc, and backing databases.
- `references/promql_queries.md` — Ready-to-run Cloud Monitoring MCP PromQL queries for Cloud Run, Load Balancers, Pub/Sub, and Cloud SQL.
- `references/logging_filters.md` — Ready-to-run Cloud Logging filters for revision crashes, startup probes, job failures, LB status details, and DB errors.
