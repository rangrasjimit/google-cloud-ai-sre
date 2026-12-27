# GKE Cloud Logging Filters

Pass these filters into `query_cloud_logging_entries`. Replace `<CLUSTER>`, `<NAMESPACE>`, and `<POD_PREFIX>` with target values.

## 1. Multi-Namespace Container & Application Errors

```text
resource.type="k8s_container"
resource.labels.cluster_name="<CLUSTER>"
resource.labels.namespace_name="<NAMESPACE>"
severity>=ERROR
```

### Cross-Namespace Search (Multiple Namespaces)
```text
resource.type="k8s_container"
resource.labels.cluster_name="<CLUSTER>"
resource.labels.namespace_name=("frontend" OR "payments" OR "orders")
severity>=ERROR
```

## 2. Pod Lifecycle, OOMKilled, Scheduling & PDB Drain Blocks

### Kubernetes Events (`OOMKilling`, `FailedScheduling`, `BackOff`, `Evicted`, `FailedMount`)
```text
resource.type=("k8s_pod" OR "k8s_cluster")
resource.labels.cluster_name="<CLUSTER>"
jsonPayload.reason=("OOMKilling" OR "FailedScheduling" OR "BackOff" OR "Unhealthy" OR "Evicted" OR "FailedMount" OR "NotTriggerScaleUp")
```

### PodDisruptionBudget (PDB) Eviction Blocks During Regional Upgrades
```text
resource.type="k8s_cluster"
resource.labels.cluster_name="<CLUSTER>"
(jsonPayload.message:"disruption budget" OR textPayload:"disruption budget")
```

### Node Pressure, OOM Killer & Kubelet Errors
```text
resource.type="k8s_node"
resource.labels.cluster_name="<CLUSTER>"
(textPayload:"Out of memory" OR textPayload:"Killed process" OR textPayload:"NodeNotReady" OR textPayload:"PLEG is not healthy" OR severity>=ERROR)
```

## 3. Networking, DNS, NetworkPolicy & Workload Identity

### CoreDNS / kube-dns Errors
```text
resource.type="k8s_container"
resource.labels.cluster_name="<CLUSTER>"
resource.labels.namespace_name="kube-system"
resource.labels.container_name=("kubedns" OR "dnsmasq" OR "coredns")
severity>=WARNING
```

### Dataplane V2 NetworkPolicy Drops
```text
logName:"policy-action"
resource.labels.cluster_name="<CLUSTER>"
jsonPayload.disposition="deny"
```

### Workload Identity / Metadata Server Auth Failures
```text
resource.type="k8s_container"
resource.labels.cluster_name="<CLUSTER>"
(textPayload:"workloadIdentity" OR textPayload:"GKE_METADATA" OR textPayload:"169.254.169.254" OR textPayload:"PERMISSION_DENIED")
```

## 4. Hybrid / Multi-Cloud (Fleet Connect, Config Sync & Interconnect BGP)

### Connect Agent / Fleet Tunnel Logs
```text
resource.type="k8s_container"
resource.labels.namespace_name="gke-connect"
severity>=WARNING
```

### Config Sync (`RootSync` / `RepoSync`) Reconciliation Errors
```text
resource.type="k8s_container"
resource.labels.namespace_name="config-management-system"
(severity>=ERROR OR textPayload:"KNV1" OR textPayload:"KNV2")
```

### Cloud Router BGP Flaps (Hybrid Interconnect / HA VPN)
```text
resource.type="gce_router"
(textPayload:"BGP" OR jsonPayload.event:"BGP")
severity>=WARNING
```
