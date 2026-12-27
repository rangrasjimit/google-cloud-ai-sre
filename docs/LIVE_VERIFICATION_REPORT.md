# Google Cloud AI SRE Agent — Live Read-Only GCP Verification Report

## Execution Summary

| Field | Value |
| :--- | :--- |
| **Verification Timestamp (UTC)** | `2026-12-27T20:24:20.871659+00:00` |
| **Target GCP Project** | `jimit-testproj-001` |
| **Target GCP Region** | `us-central1` |
| **SRE Read-Only Mode (`SRE_READ_ONLY_MODE`)** | `true` |
| **Active Authentication Mode (`auth_mode`)** | `gcloud_cli_fallback` |
| **Standard ADC Probe Result** | Standard ADC attempt failed (Google Cloud ADC authentication failed: Reauthentication is needed. Please run 'gcloud auth application-default login' to reauthenticate.); falling back only because `SRE_ALLOW_GCLOUD_CLI_TOKEN_FALLBACK` is enabled for local read-only verification. |
| **Probes Executed** | `10` (`8` Live Data, `2` Verified Guided Recovery) |
| **Total Outbound HTTP Requests Audited** | `20` (`GET`=12, `POST`=8) |
| **Mutating / Non-Allowlisted HTTP Calls** | `0` (**PASS — 100% Strictly Read-Only**) |

---

## Read-Only HTTP Audit Verification

Every outbound HTTP call across both GCP REST APIs (`app/tools/_gcp_http.py`) and Streamable HTTP MCP servers (`app/mcp_clients/base.py`) was intercepted via `app.mcp_clients.register_http_audit_hook` and asserted against the strict read-only policy:

- Allowed verbs/endpoints: `GET https://*.googleapis.com/*`, `POST https://logging.googleapis.com/v2/entries:list`, `POST https://monitoring.googleapis.com/mcp`, and `POST https://developerknowledge.googleapis.com/mcp`.
- Zero `terraform apply`, `agents-cli deploy`, `agents-cli publish`, `gcloud agent-registry skills create/update`, or resource-mutation calls were executed.

| HTTP Method | Endpoint URL | Call Count | Read-Only Policy |
| :---: | :--- | :---: | :---: |
| `GET` | `https://cloudsupport.googleapis.com/v2/projects/jimit-testproj-001/cases` | 1 | **PASS** |
| `GET` | `https://compute.googleapis.com/compute/v1/projects/jimit-testproj-001/aggregated/autoscalers` | 1 | **PASS** |
| `GET` | `https://compute.googleapis.com/compute/v1/projects/jimit-testproj-001/aggregated/backendServices` | 1 | **PASS** |
| `GET` | `https://compute.googleapis.com/compute/v1/projects/jimit-testproj-001/aggregated/healthChecks` | 1 | **PASS** |
| `GET` | `https://compute.googleapis.com/compute/v1/projects/jimit-testproj-001/aggregated/instanceGroupManagers` | 1 | **PASS** |
| `GET` | `https://compute.googleapis.com/compute/v1/projects/jimit-testproj-001/aggregated/instances` | 1 | **PASS** |
| `GET` | `https://container.googleapis.com/v1/projects/jimit-testproj-001/locations/-/clusters` | 1 | **PASS** |
| `GET` | `https://gkehub.googleapis.com/v1/projects/jimit-testproj-001/locations/global/memberships` | 1 | **PASS** |
| `GET` | `https://pubsub.googleapis.com/v1/projects/jimit-testproj-001/subscriptions` | 1 | **PASS** |
| `GET` | `https://run.googleapis.com/v2/projects/jimit-testproj-001/locations/us-central1/services` | 1 | **PASS** |
| `GET` | `https://sqladmin.googleapis.com/v1/projects/jimit-testproj-001/instances` | 2 | **PASS** |
| `POST` | `https://developerknowledge.googleapis.com/mcp` | 3 | **PASS** |
| `POST` | `https://logging.googleapis.com/v2/entries:list` | 2 | **PASS** |
| `POST` | `https://monitoring.googleapis.com/mcp` | 3 | **PASS** |

---

## Live Read-Only Probe Results

| # | Tool | Outcome | Tool Status | Latency (ms) |
| :-: | :--- | :--- | :---: | ---: |
| 1 | `inspect_gke_cluster_and_workloads` | **LIVE_DATA** | `ok` | 8108.8 |
| 2 | `inspect_gce_instances_and_migs` | **LIVE_DATA** | `ok` | 9952.7 |
| 3 | `inspect_cloud_run_architecture` | **VERIFIED_GUIDED_RECOVERY** | `error` | 1678.3 |
| 4 | `query_cloud_monitoring_promql_mcp` | **LIVE_DATA** | `ok` | 1605.0 |
| 5 | `list_cloud_monitoring_alerts_mcp` | **LIVE_DATA** | `ok` | 3448.5 |
| 6 | `query_cloud_logging_entries` | **LIVE_DATA** | `ok` | 1805.2 |
| 7 | `list_open_gcp_support_cases` | **VERIFIED_GUIDED_RECOVERY** | `ok` | 1440.1 |
| 8 | `search_gcp_developer_knowledge_mcp` | **LIVE_DATA** | `ok` | 1808.1 |
| 9 | `get_gcp_developer_knowledge_documents_mcp` | **LIVE_DATA** | `ok` | 1638.4 |
| 10 | `answer_gcp_developer_knowledge_query_mcp` | **LIVE_DATA** | `ok` | 7683.2 |

### Probe 1: `inspect_gke_cluster_and_workloads` (`LIVE_DATA`)

- Topology Classification: `zonal`
- Clusters Discovered (1): `agent-sandbox-vllm-cluster` (`us-central1-a`, status=`RUNNING`)
- Fleet Memberships: 0 | Namespace Error Logs: 2 | Pub/Sub Subs: 0 | Backing DBs: 0
- Graceful Sub-check Degradation (1): cloud_sql_databases=API_DISABLED

### Probe 2: `inspect_gce_instances_and_migs` (`LIVE_DATA`)

- Architecture Pattern: `autoscaling_mig`
- VM Instances (1): `gke-agent-sandbox-vllm-c-default-pool-4383d781-s8ay` (`us-central1-a`, `RUNNING`)
- Managed Instance Groups (1): `gke-agent-sandbox-vllm-c-default-pool-4383d781-grp` (`zones/us-central1-a`, targetSize=`1`)
- Autoscalers: 0 | LB Backends: 0 | Health Checks: 0 | Backing DBs: 0
- Graceful Sub-check Degradation (1): cloud_sql_databases=API_DISABLED

### Probe 3: `inspect_cloud_run_architecture` (`VERIFIED_GUIDED_RECOVERY`)

- Guided Error Code: `API_DISABLED` (HTTP `403`)
- Error Message: `GCP API `run.googleapis.com` returned HTTP 403: { "error": { "code": 403, "message": "Cloud Run Admin API has not been used in project jimit-testproj-001 before or it is disabled. Enable it by visiting https://console.de`
- Next Suggested Tools: `query_cloud_monitoring_promql_mcp`, `list_cloud_monitoring_alerts_mcp`, `query_cloud_logging_entries`, `search_gcp_developer_knowledge_mcp`
- **Verified Guided Recovery Steps**:
  - API `run.googleapis.com` is disabled or has not been enabled in Cloud Run services in us-central1 in project `jimit-testproj-001`.
  - Do not mutate project state automatically; inform the operator that this read-only API is disabled.
  - Continue troubleshooting via alternative read-only signals (Cloud Monitoring MCP, Cloud Logging, or Developer Knowledge MCP).

### Probe 4: `query_cloud_monitoring_promql_mcp` (`LIVE_DATA`)

- MCP Server: `monitoring.googleapis.com/mcp` | Auth Mode: `gcloud_cli_fallback`
- PromQL Query: `up` -> `2` time series returned
- Window: `2026-12-27T19:54:42.754751Z` to `2026-12-27T20:24:42.754751Z` (step `60s`)

### Probe 5: `list_cloud_monitoring_alerts_mcp` (`LIVE_DATA`)

- MCP Server: `monitoring.googleapis.com/mcp` | Auth Mode: `gcloud_cli_fallback`
- Alert Policies (1): `Container Uptime`
- Active Alerts Returned: `0`

### Probe 6: `query_cloud_logging_entries` (`LIVE_DATA`)

- Entries Returned: `10` (severities: INFO=10)
- Effective Filter: `timestamp>="2026-12-27T19:24:47.808278Z" AND severity>=INFO`

### Probe 7: `list_open_gcp_support_cases` (`VERIFIED_GUIDED_RECOVERY`)

- Open Cases: `0` (`user_filed=0`, `proactive=0`)
- Per-Project Guided Error Isolation: project=`jimit-testproj-001`, error_code=`API_DISABLED`, http_status=`403`
- **Verified Guided Recovery Steps**:
  - API `cloudsupport.googleapis.com` is disabled or has not been enabled in open Google Cloud Support cases in project `jimit-testproj-001`.
  - Do not mutate project state automatically; inform the operator that this read-only API is disabled.
  - Continue troubleshooting via alternative read-only signals (Cloud Monitoring MCP, Cloud Logging, or Developer Knowledge MCP).

### Probe 8: `search_gcp_developer_knowledge_mcp` (`LIVE_DATA`)

- MCP Server: `developerknowledge.googleapis.com/mcp` | Auth Mode: `gcloud_cli_fallback`
- Document Chunks Returned: `5`
- Top Matching Documents: `documents/docs.cloud.google.com/run/docs/troubleshooting`, `documents/docs.cloud.google.com/load-balancing/docs/https/troubleshooting-ext-https-lbs`, `documents/docs.cloud.google.com/load-balancing/docs/negs/serverless-neg-concepts`, `documents/docs.cloud.google.com/run/docs/troubleshooting`, `documents/docs.cloud.google.com/load-balancing/docs/https/troubleshooting-ext-https-lbs`

### Probe 9: `get_gcp_developer_knowledge_documents_mcp` (`LIVE_DATA`)

- Requested Document(s): `documents/docs.cloud.google.com/run/docs/troubleshooting`
- Full Markdown Documents Retrieved: `1`
- First Document Payload Size: `108243` chars

### Probe 10: `answer_gcp_developer_knowledge_query_mcp` (`LIVE_DATA`)

- MCP Server: `developerknowledge.googleapis.com/mcp` | Auth Mode: `gcloud_cli_fallback`
- Answer Excerpt: In Cloud Monitoring, the PromQL `query_range` functionality allows you to evaluate a PromQL query over a specified range of time. It is supported both as a REST API endpoint and as a Model Context Protocol (MCP) tool. Here is how `query_ran...
- Citations Extracted (6): `documents/docs.cloud.google.com/monitoring/api/ref_v3_mcp/mcp/tools_list/query_range`, `documents/docs.cloud.google.com/monitoring/api/ref_v3/rest`, `documents/docs.cloud.google.com/monitoring/api/ref_v3/rpc/google.monitoring.prometheus.v1`, `documents/docs.cloud.google.com/monitoring/promql`, `documents/docs.cloud.google.com/stackdriver/docs/managed-prometheus/query-api-ui`
