# GKE PromQL Queries (Cloud Monitoring MCP & Managed Prometheus)

Execute these read-only PromQL queries via `query_cloud_monitoring_promql_mcp`.

## 1. Pod & Container Health (Multi-Namespace)

### Container Restart Rate by Cluster, Namespace & Container
```promql
sum by (cluster_name, namespace_name, pod_name, container_name) (
  increase(kubernetes_io:container_restart_count[15m])
) > 0
```

### Managed Prometheus Pod Restarts (if kube-state-metrics / GMP enabled)
```promql
sum by (cluster, namespace, pod, container) (
  increase(kube_pod_container_status_restarts_total[15m])
) > 0
```

### Container Memory Utilization vs. Configured Limit (OOMKilled Risk >= 0.90)
```promql
max by (cluster_name, namespace_name, pod_name, container_name) (
  kubernetes_io:container_memory_limit_utilization{memory_type="non-evictable"}
)
```

### Container Memory Working Set Bytes (GMP / cAdvisor)
```promql
sum by (cluster, namespace, pod, container) (
  container_memory_working_set_bytes{container!=""}
)
```

### Container CPU Usage Cores & Throttling Ratio
```promql
sum by (cluster_name, namespace_name, container_name) (
  rate(kubernetes_io:container_cpu_core_usage_time[5m])
)
```

```promql
sum by (cluster, namespace, pod, container) (
  rate(container_cpu_cfs_throttled_seconds_total[5m])
)
```

## 2. Node Saturation & Cluster Liveness

### Scrape Target Liveness (`up`)
```promql
avg by (cluster, job) (up)
```

### Node Allocatable CPU Utilization
```promql
max by (cluster_name, location, node_name) (
  kubernetes_io:node_cpu_allocatable_utilization
)
```

### Node Allocatable Memory Utilization
```promql
max by (cluster_name, location, node_name) (
  kubernetes_io:node_memory_allocatable_utilization{memory_type="non-evictable"}
)
```

### Ephemeral Storage / Disk Utilization
```promql
max by (cluster_name, node_name) (
  kubernetes_io:node_ephemeral_storage_allocatable_utilization
)
```

## 3. Multi-Regional Load Balancer, Hybrid Config Sync, DB & Pub/Sub

### Global / Multi-Cluster Load Balancer Backend 5xx Rate
```promql
sum by (backend_target_name, response_code_class) (
  rate(loadbalancing_googleapis_com:https_request_count{response_code_class="5xx"}[5m])
)
```

### Config Sync Declared Resources vs. Sync Errors (when GMP/Config Sync metrics enabled)
```promql
sum by (cluster, name, status) (
  config_sync_last_sync_timestamp
)
```

### Pub/Sub Backlog for GKE Consumer Subscriptions
```promql
max by (subscription_id) (
  pubsub_googleapis_com:subscription_num_undelivered_messages
)
```

### Cloud SQL CPU & Connection Saturation
```promql
max by (database_id) (
  cloudsql_googleapis_com:database_cpu_utilization
)
```

```promql
max by (database_id) (
  cloudsql_googleapis_com:database_network_connections
)
```
