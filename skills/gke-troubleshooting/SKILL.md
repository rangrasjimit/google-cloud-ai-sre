---
name: gke-troubleshooting
description: >
  Production read-only SRE troubleshooting playbook for Google Kubernetes Engine (GKE)
  across Zonal, Regional, Multi-Regional, and Hybrid/Multi-Cloud (GKE Enterprise Fleet,
  Connect Gateway, Config Sync, Bare Metal/VMware/AWS/Azure) topologies, multi-namespace
  workloads, backing databases, and Pub/Sub integrations.
metadata:
  architecture: gke
  version: "1.0.0"
  author: "Google Cloud AI SRE"
  triggers:
    - gke
    - kubernetes
    - k8s
    - pod
    - crashloopbackoff
    - oomkilled
    - imagepullbackoff
    - pending pod
    - networkpolicy
    - coredns
    - kube-dns
    - workload identity
    - regional cluster
    - zonal cluster
    - multi-regional
    - multi-cluster ingress
    - mci
    - fleet
    - connect gateway
    - config sync
    - rootsync
    - reposync
    - anthos
    - hybrid
    - on-prem
    - multi-cloud
    - pdb
    - poddisruptionbudget
---

# GKE Troubleshooting Playbook (Zonal, Regional, Multi-Regional & Hybrid)

## Scope & Applicability

Activate this skill whenever troubleshooting workloads on **Google Kubernetes Engine (GKE)** or **GKE Enterprise / Anthos**, spanning:

- **Zonal (Single-Zone) Clusters**: Control-plane unavailability during single-master upgrades/maintenance, single-AZ node pool exhaustion/stockouts, zonal Persistent Disk attachment locks.
- **Regional (Multi-Zonal) Clusters**: Multi-zone control plane HA, cross-zone network latency/egress costs, `PodDisruptionBudget` (PDB) and `topologySpreadConstraints` drain/scheduling deadlocks, zonal vs. regional PD scheduling conflicts.
- **Multi-Regional Architectures**: Multi-Cluster Ingress (MCI) / Multi-Cluster Gateway (MCG), Fleet Service Mesh / Cloud Service Mesh cross-region failover, Global Load Balancer backend health & NEGs, cross-region database replication lag.
- **Multi-Namespace Applications**: Cross-namespace `NetworkPolicy` drops, RBAC (`RoleBinding`/`ClusterRoleBinding`) denials, Workload Identity Federation (`iam.gke.io/gcp-service-account`) token errors, `ResourceQuota` / `LimitRange` starvation, CoreDNS / `kube-dns` cross-namespace resolution failures, `CrashLoopBackOff`, `OOMKilled`, `ImagePullBackOff`, and `Pending` pods.
- **Backing Databases & Eventing**: Cloud SQL / AlloyDB / Spanner / Memorystore connectivity over Private Services Access or PSC with Workload Identity, plus Pub/Sub subscriber backlog, unacked message age, and IAM binding checks.
- **Cloud-Native GCP & Hybrid (Multi-Cloud / On-Prem)**: GKE Enterprise Fleet membership health, Connect Gateway / Connect Agent tunnel drops, Config Sync (`RootSync` / `RepoSync`) reconciliation errors, GKE on Bare Metal / VMware / AWS / Azure, and Cloud Interconnect / HA VPN BGP flaps or MTU blackholes.

All operations in this playbook are **strictly read-only**. Never cordon/drain nodes, delete pods, edit Config Sync repos, or modify cluster settings without an out-of-band HITL approval gate.

---

## Mandatory Evidence-Gathering Workflow

### Step 1 — Inspect GKE Clusters, Topology, Fleet/Hybrid & Dependencies
Call `inspect_gke_cluster_and_workloads` with:
- `project_id`: target GCP project ID.
- `location`: pass `"-"` to discover every cluster across all zones and regions, or pass a region (e.g., `us-central1`, which discovers both regional `us-central1` AND child zonal `us-central1-a/b/c` clusters).
- `cluster_name` & `namespaces`: supply when known; omit to inspect cluster-wide signals.
- `include_fleet_hybrid=True`, `include_pubsub=True`, `include_databases=True`.

Verify:
1. **Cluster Topology & Control Plane**: Determine whether the architecture is `zonal`, `regional`, `multi_regional`, or `hybrid_multicloud`. Check cluster `status` (`RUNNING`, `DEGRADED`, `RECONCILING`), `statusMessage`, `currentMasterVersion`, release channel, node pool `status` / `autoscaling` limits, Workload Identity pool (`workloadIdentityConfig`), Dataplane V2 / `networkPolicy` config, and Autopilot vs. Standard mode.
2. **Fleet & Hybrid Memberships**: For hybrid/multi-cloud/multi-regional fleets, inspect `fleet_memberships` state (`READY`, `CONNECT_AGENT` tunnel health, `onPremCluster` / `multiCloudCluster` metadata) and correlate Config Sync `RootSync` / `RepoSync` status.
3. **Multi-Namespace Workload Errors**: Inspect `namespace_error_logs` for pod restarts, `OOMKilled`, `ImagePullBackOff`, `FailedScheduling`, `NetworkPolicy` packet drops, and `kube-dns` / CoreDNS timeouts.
4. **Backing Databases & Pub/Sub**: Verify Cloud SQL instances (`RUNNABLE`, Private IP / PSC) and Pub/Sub subscriptions backing consumer pods.

### Step 2 — Query Cloud Monitoring Metrics & Active Alerts via MCP
1. Call `list_cloud_monitoring_alerts_mcp` (`include_policies=True`, `include_active_alerts=True`) to correlate active alerts.
2. Call `query_cloud_monitoring_promql_mcp` using queries from `references/promql_queries.md`:
   - Container restarts (`kube_pod_container_status_restarts_total` / `kubernetes_io:container_restart_count`).
   - Container memory working set vs. limit (`container_memory_working_set_bytes`, `kubernetes_io:container_memory_limit_utilization`).
   - Container CPU throttling (`container_cpu_cfs_throttled_seconds_total` / `kubernetes_io:container_cpu_core_usage_time`).
   - Node CPU/memory/disk/PID pressure (`kubernetes_io:node_cpu_allocatable_utilization`, `node_memory_allocatable_utilization`).
   - Unschedulable / pending pods and Cluster Autoscaler scale-up blocks.
   - Managed Prometheus target liveness (`up`), Config Sync sync error metrics, and Pub/Sub / Cloud SQL saturation.

### Step 3 — Inspect Cloud Logging Across Cluster, Node, Container & Fleet Scopes
Call `query_cloud_logging_entries` using filters from `references/logging_filters.md`:
- `resource.type="k8s_container"` filtered by `cluster_name` and target `namespace_name`(s) for application exceptions, DB timeouts, and WIF/IAM errors.
- `resource.type="k8s_pod"` / `k8s_cluster` for Kubernetes Events (`OOMKilling`, `FailedScheduling`, `BackOff`, `FailedMount`, `Evicted`, `PodDisruptionBudget` drain blocks).
- `resource.type="k8s_node"` for `kubelet`, `containerd`, OOM killer, and node `NotReady` transitions.
- Config Sync (`config-management-system`), Connect Agent (`gke-connect`), and Cloud Router / Interconnect BGP logs for hybrid deployments.

### Step 4 — Correlate Open Google Cloud Support Cases
Call `list_open_gcp_support_cases` across ALL impacted GCP projects (host VPC project, cluster project, Fleet host project, database project) with `include_user_filed=True` and `include_proactive=True` to catch proactive GKE control-plane advisories, GCE regional stockouts, or hybrid Interconnect maintenance notifications.

### Step 5 — Verify Official GKE Guidance via Developer Knowledge MCP
Ground Kubernetes/GKE error behaviors, Dataplane V2 troubleshooting, Workload Identity Federation annotations, MCI/MCG failover semantics, and Config Sync error codes via `search_gcp_developer_knowledge_mcp` / `get_gcp_developer_knowledge_documents_mcp` / `answer_gcp_developer_knowledge_query_mcp` and cite `documents/...`.

---

## Diagnostic Decision Matrix

| Primary Symptom | Most Likely Root Causes | Key Evidence to Confirm |
| :--- | :--- | :--- |
| **`CrashLoopBackOff` / `OOMKilled` (exit 137)** | Container memory limit undersized; memory leak; misconfigured liveness probe killing slow startup; missing secret/env var | `k8s_pod` / `k8s_node` `OOMKilling` events; `memory_limit_utilization >= 0.95`; previous container logs |
| **Pods Stuck `Pending` (`FailedScheduling`)** | Node pool at `maxNodeCount`; `ResourceQuota` exceeded; zonal PD pinned to another zone; taint/toleration or `topologySpreadConstraints` unsatisfiable; GCE regional/zonal stockout | `k8s_cluster` `FailedScheduling` / `NotTriggerScaleUp` events; node pool autoscaling ceiling; `ResourceQuota` limit logs |
| **Cross-Namespace Timeouts / Connection Refused** | Restrictive `NetworkPolicy` (default-deny missing namespaceSelector); CoreDNS / `kube-dns` saturation or `ndots:5` lookup storm; Service selector / targetPort mismatch | Dataplane V2 policy-drop logs; `kube-dns` error/latency metrics; cross-namespace curl/DNS errors in `k8s_container` logs |
| **GCP API `403` from Pods (WIF / RBAC)** | Missing `iam.gke.io/gcp-service-account` KSA annotation; missing `roles/iam.workloadIdentityUser` IAM policy binding; GKE Metadata Server unreachable | Container logs showing `metadata server` / `403 PERMISSION_DENIED` / `Unable to generate access token` |
| **Regional Upgrade / Node Drain Stall** | `PodDisruptionBudget` (`minAvailable=100%` or `maxUnavailable=0`) blocking eviction; single-replica StatefulSet with strict PDB | `k8s_cluster` event `Cannot evict pod as it would violate the pod's disruption budget` |
| **Multi-Regional MCI / MCG / Global LB 502/503** | Unhealthy NEG backends in one region; Envoy/Gateway route misconfiguration; failover capacity exceeded in surviving region | `http_load_balancer` `statusDetails`; NEG health check failures; Fleet Service Mesh / MCI controller logs |
| **Hybrid / On-Prem Fleet or Config Sync Failure** | `gke-connect` agent tunnel disconnected (firewall/proxy/BGP/MTU); `RootSync`/`RepoSync` Git auth or KNV schema error; stale Anthos membership certificate | `gke-connect` / `config-management-system` logs (`KNV1xxx`/`KNV2xxx`); `gkehub` membership state; Cloud Router BGP flap logs |

---

## References

- `references/architecture_checklist.md` — Deep checklist covering Zonal, Regional, Multi-Regional, Multi-Namespace, Backing DB/Pub/Sub, and Hybrid/Multi-Cloud GKE architectures.
- `references/promql_queries.md` — Cloud Monitoring / Managed Prometheus PromQL queries for pods, nodes, DNS, Config Sync, Load Balancers, Pub/Sub, and Cloud SQL.
- `references/logging_filters.md` — Cloud Logging filters for `k8s_container`, `k8s_pod`, `k8s_node`, `k8s_cluster`, Dataplane V2, `gke-connect`, `config-management-system`, and Cloud Router BGP.
