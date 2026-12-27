# Cloud Run Architecture Troubleshooting Checklist

Use this checklist to validate every tier of a Cloud Run deployment without omitting cross-component dependencies.

## 1. Cloud Run Services (Serverless Containers)

- **Revision & Traffic State**:
  - Confirm `latestReadyRevision` equals `latestCreatedRevision`; if not, inspect the failed revision's `conditions` and startup logs.
  - Check `traffic` allocations for unintended canary splits or pinned stale revisions.
- **Scaling, Concurrency & Cold Starts**:
  - Compare `maxInstanceRequestConcurrency` against application thread/worker pool limits and memory footprint per request.
  - Check `minScale` (`autoscaling.knative.dev/minScale`) vs. `maxScale` (`autoscaling.knative.dev/maxScale`); hitting `maxScale` causes request queueing and `429`/`503` responses.
  - Verify whether `startup_cpu_boost` is enabled for heavy runtimes (JVM, Python ML, Node bundles).
  - Verify `cpu_idle` (request-based billing throttles CPU outside active requests, breaking background threads/async connection pools).
- **Container Contract & Probes**:
  - Container MUST listen on `0.0.0.0:$PORT` (default `8080`). Binding `127.0.0.1` causes startup probe failure.
  - Verify TCP/HTTP/gRPC startup probe `initialDelaySeconds`, `periodSeconds`, and `failureThreshold` accommodate cold start time.
  - Confirm in-memory `/tmp` writes do not exhaust container memory limits (Cloud Run filesystem is RAM-backed).
- **Identity & Secrets**:
  - Verify runtime Service Account has least-privilege roles (`roles/cloudsql.client`, `roles/secretmanager.secretAccessor`, `roles/pubsub.publisher`).
  - Verify callers hold `roles/run.invoker` (unless intentionally unauthenticated behind External LB / IAP / Cloud Armor).

## 2. Cloud Run Jobs

- **Execution Configuration**:
  - Check `taskCount`, `parallelism`, `maxRetries`, and `timeout` (up to 24h for standard jobs / 7d for long-running jobs where supported).
  - Inspect `CLOUD_RUN_TASK_INDEX`, `CLOUD_RUN_TASK_ATTEMPT`, and `CLOUD_RUN_TASK_COUNT` partitioning logic for skew or duplicate work on retries.
- **Failure Modes**:
  - Distinguish exit code `137` (OOMKilled), exit code `143` (SIGTERM from timeout), and application exit codes `1..125`.
  - Confirm VPC egress and database connection pooling do not exhaust DB connections when `parallelism` spikes.

## 3. HTTPS Ingress, Serverless NEGs & Internal/External Load Balancers

- **Ingress Control Alignment**:
  - `INGRESS_TRAFFIC_ALL`: allows direct `*.run.app` and External/Internal LBs.
  - `INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCING`: allows Internal LBs and External Application LBs via Serverless NEG; direct public `*.run.app` calls return `404`.
  - `INGRESS_TRAFFIC_INTERNAL_ONLY`: blocks External LBs; only VPC / Internal LB / Shared VPC traffic allowed.
- **Serverless NEG & Backend Service**:
  - Verify Serverless NEG `region` matches the Cloud Run service region and `cloudRun.service` / `urlMask` resolves to an existing service.
  - Confirm backend service timeout >= Cloud Run service request timeout if long responses are expected.
  - Inspect attached Cloud Armor security policy for false-positive WAF rules (`OWASP CRS`, rate-limit bans, geo restrictions) emitting `403`.
  - Verify Google-managed SSL certificate status is `ACTIVE` (not `PROVISIONING` or `FAILED_NOT_VISIBLE` due to DNS mismatch).
- **VPC Egress (Serverless VPC Access Connector vs. Direct VPC Egress)**:
  - For Serverless VPC Access connectors, check connector instance utilization and `/28` subnet availability.
  - For Direct VPC Egress, confirm the target subnet has sufficient free IPv4 addresses (minimum `/26` recommended; each Cloud Run instance can consume multiple IPs during scale-up/revision rollouts).
  - Verify `vpcEgress` setting (`PRIVATE_RANGES_ONLY` vs. `ALL_TRAFFIC`) and Cloud NAT configuration if `ALL_TRAFFIC` must reach public endpoints.

## 4. Pub/Sub & Eventarc Integrations

- **Push Subscriptions**:
  - Confirm `pushEndpoint` matches the Cloud Run HTTPS URL (or Internal LB URL if ingress is internal).
  - Confirm `oidcToken.serviceAccountEmail` holds `roles/run.invoker` on the target Cloud Run service, and `oidcToken.audience` matches the service URL.
  - Verify `ackDeadlineSeconds` is strictly greater than P99 request latency to prevent duplicate redeliveries and retry storms.
  - Check `deadLetterPolicy` topic and `maxDeliveryAttempts`; inspect unacked message age and DLQ backlog.
- **Eventarc Triggers**:
  - Verify Eventarc service agent IAM bindings, underlying Pub/Sub transport subscription health, and Cloud Audit Logs enablement for audit-log-triggered workflows.

## 5. Backing Databases (Cloud SQL, AlloyDB, Firestore, Memorystore)

- **Cloud SQL**:
  - Verify `run.googleapis.com/cloudsql-instances` annotation matches `<project>:<region>:<instance>` when using the built-in Unix socket `/cloudsql/...`.
  - Calculate worst-case connection count: `maxScale * app_pool_max_size <= Cloud SQL max_connections` (reserve ~15% for admin/proxy overhead).
  - For Private IP Cloud SQL or AlloyDB, verify Private Services Access peering or Private Service Connect endpoint reachability through Direct VPC Egress / VPC Connector.
- **Memorystore (Redis/Valkey)**:
  - Requires VPC egress (Direct VPC Egress or Serverless VPC Connector) in the same VPC/Shared VPC and firewall rules permitting TCP `6379`/`6378`.
- **Firestore**:
  - Watch for `429 RESOURCE_EXHAUSTED`, hot-spotting on monotonic document IDs, and transaction contention retries (`ABORTED`).
