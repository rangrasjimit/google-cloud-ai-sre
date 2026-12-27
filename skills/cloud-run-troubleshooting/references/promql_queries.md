# Cloud Run PromQL Queries (Cloud Monitoring MCP)

Execute these read-only PromQL queries via `query_cloud_monitoring_promql_mcp`. Replace `<SERVICE>` and `<REGION>` where scoping to a single workload.

## 1. Cloud Run Service Request Rate & Error Ratio

### HTTP Request Rate by Response Code Class
```promql
sum by (service_name, revision_name, response_code_class) (
  rate(run_googleapis_com:request_count{service_name=~".+"}[5m])
)
```

### HTTP 5xx Error Percentage
```promql
100 * (
  sum by (service_name) (rate(run_googleapis_com:request_count{response_code_class="5xx"}[5m]))
  /
  clamp_min(sum by (service_name) (rate(run_googleapis_com:request_count[5m])), 1e-6)
)
```

## 2. Latency & Cold Starts

### P95 Request Latency (ms)
```promql
histogram_quantile(
  0.95,
  sum by (service_name, revision_name, le) (
    rate(run_googleapis_com:request_latencies_bucket[5m])
  )
)
```

### P95 Container Startup Latency (Cold Start Duration, ms)
```promql
histogram_quantile(
  0.95,
  sum by (service_name, revision_name, le) (
    rate(run_googleapis_com:container_startup_latencies_bucket[5m])
  )
)
```

## 3. Container Saturation (CPU, Memory, Instances, Concurrency)

### P99 Container Memory Utilization (0.0 to 1.0 — >= 0.95 indicates OOM risk)
```promql
histogram_quantile(
  0.99,
  sum by (service_name, revision_name, le) (
    rate(run_googleapis_com:container_memory_utilizations_bucket[5m])
  )
)
```

### P95 Container CPU Utilization (0.0 to 1.0 — >= 0.90 indicates throttling)
```promql
histogram_quantile(
  0.95,
  sum by (service_name, revision_name, le) (
    rate(run_googleapis_com:container_cpu_utilizations_bucket[5m])
  )
)
```

### Active vs. Idle Container Instance Count
```promql
sum by (service_name, revision_name, state) (
  run_googleapis_com:container_instance_count
)
```

## 4. Cloud Run Jobs Execution Health

### Failed vs. Succeeded Job Executions
```promql
sum by (job_name, result) (
  increase(run_googleapis_com:job_completed_execution_count[1h])
)
```

### Failed Task Attempts per Job
```promql
sum by (job_name, result) (
  increase(run_googleapis_com:job_completed_task_attempt_count{result!="succeeded"}[1h])
)
```

## 5. Load Balancer, Pub/Sub & Cloud SQL Correlation

### HTTPS Load Balancer 5xx / 4xx Rate by Backend Target
```promql
sum by (backend_target_name, response_code_class) (
  rate(loadbalancing_googleapis_com:https_request_count{response_code_class=~"4xx|5xx"}[5m])
)
```

### Pub/Sub Oldest Unacked Message Age (seconds)
```promql
max by (subscription_id) (
  pubsub_googleapis_com:subscription_oldest_unacked_message_age
)
```

### Pub/Sub Undelivered Message Backlog
```promql
max by (subscription_id) (
  pubsub_googleapis_com:subscription_num_undelivered_messages
)
```

### Cloud SQL Active Connections
```promql
max by (database_id) (
  cloudsql_googleapis_com:database_network_connections
)
```
