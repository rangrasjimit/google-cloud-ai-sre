# GKE Architecture Troubleshooting Checklist

Verify every applicable layer based on the cluster topology (`zonal`, `regional`, `multi_regional`, or `hybrid_multicloud`).

## 1. Cluster Topology Verification

### Zonal (Single-Zone) Clusters
- Confirm whether a control-plane maintenance window or upgrade is in progress (`status == RECONCILING`), as single-zone control planes experience brief API unavailability during upgrades.
- Check single-AZ node pool capacity (`autoscaling.maxNodeCount`), IP exhaustion on pod/service secondary CIDR ranges, and zonal GCE stockouts.
- Check zonal Persistent Disk (`pd-ssd` / `pd-balanced`) `Multi-Attach error` when pods reschedule before detaching from a cordoned or dead node.

### Regional (Multi-Zonal) Clusters
- Verify control plane and node pools are balanced across >= 3 zones.
- Inspect `PodDisruptionBudget` (PDB) objects: `maxUnavailable: 0` or `minAvailable == replicas` stalls node upgrades and auto-repair drains.
- Inspect `topologySpreadConstraints` and `podAntiAffinity` for `DoNotSchedule` constraints preventing pods from landing in surviving zones during zonal disruption.
- Verify regional Persistent Disks (`regional-pd`) vs. zonal PDs; zonal PDs force pods back into a single zone.

### Multi-Regional Clusters (MCI / MCG / Fleet Service Mesh / Global LB)
- Check Multi-Cluster Ingress (MCI) / Multi-Cluster Gateway (MCG) config cluster health and `MultiClusterService` / `Gateway` status conditions.
- Verify Container-Native Load Balancing (Standalone NEGs) backend health across all participating regions and confirm backend capacity scaler can absorb failover traffic.
- Inspect Fleet Service Mesh / Cloud Service Mesh control plane (`istiod` / Managed ASM) certificate rotation and locality load balancing failover rules.
- Check cross-region database replication lag (AlloyDB / Cloud SQL read replicas / Spanner multi-region).

## 2. Multi-Namespace Application Health

- **Pod Lifecycle**: Separate `CrashLoopBackOff`, `OOMKilled` (exit `137`), `ImagePullBackOff` (Artifact Registry IAM / VPC-SC / tag missing), `CreateContainerConfigError` (missing Secret/ConfigMap), and `Pending` (resources/quotas/taints).
- **NetworkPolicy & Dataplane V2**:
  - Verify cross-namespace traffic allows both **egress** from the calling namespace AND **ingress** into the target namespace (plus UDP/TCP port 53 egress to `kube-system` for DNS!).
  - Inspect Cilium / Dataplane V2 network policy drop logs when pods across namespaces time out.
- **RBAC & Workload Identity Federation (WIF)**:
  - Check Kubernetes `RoleBinding` / `ClusterRoleBinding` for `403 Forbidden` against K8s API resources.
  - Check Workload Identity Federation: cluster `workloadPool` enabled, node pool `GKE_METADATA` enabled, KSA annotated with `iam.gke.io/gcp-service-account`, and GSA granting `roles/iam.workloadIdentityUser` to `serviceAccount:<PROJECT>.svc.id.goog[<NAMESPACE>/<KSA>]`.
- **ResourceQuota, LimitRange & DNS**:
  - Inspect namespace `ResourceQuota` limits (CPU, memory, pod count, PVCs) — quota exhaustion causes ReplicaSets to fail pod creation silently until events are inspected.
  - Inspect `kube-dns` / CoreDNS pods, NodeLocal DNSCache, and `ndots:5` lookup amplification causing intermittent `NXDOMAIN` or 5-second `conntrack` DNS timeouts.

## 3. Backing Databases & Eventing (Pub/Sub)

- **Cloud SQL / AlloyDB / Spanner / Memorystore**:
  - Check VPC-native Alias IP routing to Private Services Access peering or Private Service Connect endpoints (verify secondary pod CIDR is exported/advertised to the peering/PSC network!).
  - Inspect Cloud SQL Auth Proxy sidecar logs for IAM/WIF failures, `max_connections` exhaustion across scaled replicas, or `connection reset by peer`.
- **Pub/Sub**:
  - Check subscriber pod IAM (`roles/pubsub.subscriber`), flow control / `maxOutstandingMessages`, ack deadline extension failures, and dead-letter queue accumulation.

## 4. Hybrid & Multi-Cloud (GKE Enterprise / Anthos / On-Prem)

- **GKE Enterprise Fleet & Connect Gateway**:
  - Verify `gkehub` membership state is `READY` and `gke-connect` / `connect-agent` pods have an active gRPC tunnel to `gkeconnect.googleapis.com`.
  - Check outbound corporate proxy / firewall rules (`443/tcp` to `*.googleapis.com`, `gcr.io`, `pkg.dev`) and Connect Agent service account key/WIF validity.
- **Config Sync (`RootSync` / `RepoSync`)**:
  - Check `RootSync` (cluster-scoped) and `RepoSync` (namespace-scoped) conditions for `KNV1xxx` (source/YAML/validation errors) and `KNV2xxx` (sync/API/RBAC/webhook errors) and `reconciler-manager` restarts.
- **On-Prem & Multi-Cloud Infrastructure (Bare Metal / VMware / AWS / Azure)**:
  - Verify control-plane VIP / MetalLB / BGP speaker health (Bare Metal / VMware) and cloud IAM/VPC peering health (GKE on AWS / Azure).
  - Inspect Cloud Interconnect / HA VPN Cloud Router BGP session state (`ESTABLISHED` vs. `IDLE`/`ACTIVE`) and Path MTU mismatches (1460 vs. 1500 causing large TLS handshakes or gRPC frames to hang).
