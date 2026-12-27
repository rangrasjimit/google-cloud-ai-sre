# GCE, MIG & Load Balancer PromQL Queries (Cloud Monitoring MCP)

Execute these read-only PromQL queries via `query_cloud_monitoring_promql_mcp`.

## 1. GCE VM CPU, Memory & Disk Saturation

### VM CPU Utilization (0.0 to 1.0)
```promql
max by (instance_id, zone) (
  compute_googleapis_com:instance_cpu_utilization
)
```

### Ops Agent Memory Percent Used (Requires Ops Agent)
```promql
max by (instance_id, zone) (
  agent_googleapis_com:memory_percent_used{state="used"}
)
```

### Ops Agent Disk Space Percent Used (Flag >= 85% / Critical >= 95%)
```promql
max by (instance_id, zone, device) (
  agent_googleapis_com:disk_percent_used{state="used"}
)
```

### Persistent Disk Throttled Read / Write Operations (IOPS Exhaustion)
```promql
sum by (instance_id, zone, device_name) (
  rate(compute_googleapis_com:instance_disk_throttled_read_ops_count[5m])
  +
  rate(compute_googleapis_com:instance_disk_throttled_write_ops_count[5m])
)
```

### VM Network Received Packets Rate
```promql
sum by (instance_id, zone) (
  rate(compute_googleapis_com:instance_network_received_packets_count[5m])
)
```

### Guest Interface Packet Errors & Drops (Requires Ops Agent)
```promql
sum by (instance_id, zone, device, direction) (
  rate(agent_googleapis_com:interface_errors[5m])
)
```

## 2. Managed Instance Group (MIG) & Autoscaler Health

### Active MIG Instance Count (Compute Engine Group Size)
```promql
max by (instance_group_name, location) (
  compute_googleapis_com:instance_group_size
)
```

### Autoscaler Recommended Size vs. Current Capacity
```promql
max by (instance_group_name, location) (
  autoscaler_googleapis_com:current_utilization
)
```

## 3. Internal / External Load Balancer Health

### HTTPS Load Balancer 5xx Rate by Backend Target & Status Code
```promql
sum by (backend_target_name, response_code) (
  rate(loadbalancing_googleapis_com:https_request_count{response_code_class="5xx"}[5m])
)
```

### HTTPS Load Balancer P95 Backend Latency (ms)
```promql
histogram_quantile(
  0.95,
  sum by (backend_target_name, le) (
    rate(loadbalancing_googleapis_com:https_backend_latencies_bucket[5m])
  )
)
```

## 4. Backing Database Correlation (Cloud SQL)

### Cloud SQL Active Connections
```promql
max by (database_id) (
  cloudsql_googleapis_com:database_network_connections
)
```

### Cloud SQL CPU & Disk Utilization
```promql
max by (database_id) (
  cloudsql_googleapis_com:database_cpu_utilization
)
```

```promql
max by (database_id) (
  cloudsql_googleapis_com:database_disk_utilization
)
```
