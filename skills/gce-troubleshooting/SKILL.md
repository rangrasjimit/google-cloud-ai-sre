---
name: gce-troubleshooting
description: >
  Production read-only SRE troubleshooting playbook for Google Compute Engine (GCE)
  VM-based architectures, covering legacy non-scalable standalone VMs, autoscaling
  zonal and regional Managed Instance Groups (MIGs) behind Internal and External Load
  Balancers, health check prober firewalls, and backing databases.
metadata:
  architecture: gce
  version: "1.0.0"
  author: "Google Cloud AI SRE"
  triggers:
    - gce
    - compute engine
    - vm
    - virtual machine
    - standalone vm
    - legacy vm
    - mig
    - managed instance group
    - autoscaler
    - instance template
    - health check
    - load balancer 502
    - load balancer 503
    - ops agent
    - serial console
    - live migration
    - host error
    - persistent disk
---

# GCE VM & Managed Instance Group (MIG) Troubleshooting Playbook

## Scope & Applicability

Activate this skill whenever troubleshooting **Google Compute Engine (GCE)** architectures, including:

- **Legacy Non-Scalable Standalone VMs**: Instance lifecycle (`RUNNING`, `TERMINATED`, `STOPPING`, `STAGING`, `SUSPENDED`), live migration / host error / preemption events, serial port console output, Ops Agent telemetry, CPU steal/saturation, Linux OOM killer, Persistent Disk IOPS/throughput throttling and root/data filesystem full (`100%`), startup/shutdown script failures, VPC firewall rules, IAM/Service Account OAuth scopes, and OS-level service crashes.
- **Autoscaling Managed Instance Groups (MIGs) behind Internal/External Load Balancers**: Zonal and regional MIG stability (`status.isStable`, `versionTarget`, `currentActions`), instance template misconfigurations, autoscaler limits (`maxNumReplicas` saturation, missing custom metric signals, cooldown period oscillation), autohealing vs. LB backend health checks (firewall rules allowing Google health-check prober IP ranges `130.211.0.0/22` and `35.191.0.0/16`), backend service `502`/`503`/`504` responses, and connection draining during scale-in or rolling updates.
- **Backing Databases**: Cloud SQL, AlloyDB, or self-managed database VMs (connection pool exhaustion, Private Services Access / VPC peering / PSC routes, Persistent Disk IOPS/latency, firewall egress on DB ports).

All operations in this playbook are **strictly read-only**. Never reset VMs, resize MIGs, recreate instances, or edit firewall rules without an out-of-band HITL approval gate.

---

## Mandatory Evidence-Gathering Workflow

### Step 1 — Inspect GCE Instances, MIGs, Autoscalers, Load Balancers & Backing DBs
Call `inspect_gce_instances_and_migs` with:
- `project_id`: target GCP project ID.
- `zone_or_region`: pass a specific zone (e.g., `us-central1-a`), a region (e.g., `us-central1`, which discovers both zonal VMs/MIGs in `us-central1-*` AND regional MIGs in `us-central1`), or omit to inspect all zones/regions.
- `instance_name` / `mig_name`: narrow if known.
- `include_load_balancers=True`, `include_databases=True`.

Verify:
1. **Architecture Classification**: Confirm whether the workload is `standalone_vm`, `autoscaling_mig`, or `mixed`.
2. **Standalone VM Health**: Check VM `status`, `machineType`, `scheduling` (`onHostMaintenance`, `preemptible`/`SPOT`), network tags (needed for firewall rules), attached Service Account scopes, and disk sizes/types.
3. **MIG & Autoscaler State**: Check `status.isStable`, `targetSize`, `currentActions` (`recreating`, `creating`, `deleting`, `restarting`), `autoHealingPolicies`, `autoscalingPolicy.maxNumReplicas`, `coolDownPeriodSec`, and `recommendedSize`.
4. **Load Balancer Backends & Health Checks**: Inspect `load_balancer_backends` (timeout, balancing mode, `connectionDraining`, named port mapping) and `health_checks` (protocol, port, `requestPath`, `checkIntervalSec`, `unhealthyThreshold`).
5. **Backing Databases**: Verify Cloud SQL instance health (`RUNNABLE`, Private IP, maintenance state) or self-managed DB VM status.

### Step 2 — Query Cloud Monitoring Metrics & Active Alerts via MCP
1. Call `list_cloud_monitoring_alerts_mcp` (`include_policies=True`, `include_active_alerts=True`) to inspect active incidents and policies.
2. Call `query_cloud_monitoring_promql_mcp` using queries from `references/promql_queries.md`:
   - VM CPU utilization (`compute_googleapis_com:instance_cpu_utilization`) and CPU reserved cores/steal.
   - Ops Agent memory utilization (`agent_googleapis_com:memory_percent_used`) and disk space utilization (`agent_googleapis_com:disk_percent_used`).
   - Persistent Disk read/write ops and throttled ops (`compute_googleapis_com:instance_disk_read_ops_count`, `throttled_read_ops_count`).
   - MIG autoscaler utilization vs. capacity and active replica count.
   - HTTPS Load Balancer `5xx` / `502` / `503` / `504` rates and backend latencies.
   - Cloud SQL active connections and CPU/memory utilization.

### Step 3 — Inspect Cloud Logging Across GCE, MIG, Health Check & Load Balancer Logs
Call `query_cloud_logging_entries` using filters from `references/logging_filters.md`:
- `resource.type="gce_instance"` for `compute.instances.hostError`, `compute.instances.migrateOnHostMaintenance`, `compute.instances.preempted`, startup script failures, systemd crashes, and Linux OOM killer (`Out of memory: Killed process`).
- `resource.type="gce_instance_group_manager"` for MIG creation quota errors, `ZONE_RESOURCE_POOL_EXHAUSTED`, instance template errors, and autohealing recreation loops.
- `resource.type="http_load_balancer"` for `statusDetails` (`backend_connection_closed_before_data_sent_to_client`, `failed_to_pick_backend`, `backend_timeout`, `response_sent_by_backend`).
- `resource.type="gce_network"` / health check logs for firewall drops blocking `130.211.0.0/22` or `35.191.0.0/16`.

### Step 4 — Correlate Open Google Cloud Support Cases
Call `list_open_gcp_support_cases` across all involved GCP projects (including Shared VPC host project if applicable) with `include_user_filed=True` and `include_proactive=True` to detect proactive host hardware retirement notices, zonal stockout advisories, or ongoing quota tickets.

### Step 5 — Verify Official GCE & LB Guidance via Developer Knowledge MCP
Confirm Google health-check prober ranges, backend service `502` keepalive tuning (`keepalive_timeout > 620s` for External Application LB), MIG autohealing initial delay guidance, and Persistent Disk IOPS scaling limits via `search_gcp_developer_knowledge_mcp` / `get_gcp_developer_knowledge_documents_mcp` / `answer_gcp_developer_knowledge_query_mcp` and cite `documents/...`.

---

## Diagnostic Decision Matrix

| Primary Symptom | Most Likely Root Causes | Key Evidence to Confirm |
| :--- | :--- | :--- |
| **LB 502 Bad Gateway (`backend_connection_closed_before_data_sent_to_client`)** | Backend web server (NGINX/Apache/Envoy) HTTP keepalive timeout shorter than Google Cloud LB's 600s idle timeout (race condition); backend process crashed mid-request | `http_load_balancer` logs with `statusDetails="backend_connection_closed_before_data_sent_to_client"`; backend app keepalive < 620s |
| **LB 503 (`failed_to_pick_backend`) / All Backends Unhealthy** | VPC ingress firewall missing Google health check prober ranges `130.211.0.0/22` and `35.191.0.0/16` (or missing target network tag on MIG template); wrong named port or health check `requestPath` returning non-200 | Health check config vs. firewall rules & instance tags; MIG `currentActions.recreating > 0` (autohealing flap loop) |
| **MIG Not Scaling Up Under Load** | Autoscaler hit `maxNumReplicas`; project CPU/IP quota exhausted; `ZONE_RESOURCE_POOL_EXHAUSTED`; custom metric missing or wrong label filter; `coolDownPeriodSec` too long | Autoscaler `statusDetails`; `gce_instance_group_manager` `QUOTA_EXCEEDED` / stockout logs; MIG `targetSize == maxNumReplicas` |
| **Standalone Legacy VM Unreachable / Down** | `TERMINATED` after host error or preemption; disk 100% full preventing SSH/app writes; startup script hung; VPC firewall blocking ingress; guest OS OOM killer killed daemon | `gce_instance` audit logs (`hostError`, `guestTerminate`); Ops Agent `disk_percent_used >= 98%`; serial console / OOM logs |
| **High Tail Latency on Standalone VM or MIG** | Persistent Disk IOPS/throughput throttling (undersized `pd-standard`/`pd-balanced`); CPU steal on shared-core (`e2-micro`/`e2-small`); backing DB connection pool exhaustion | `throttled_read_ops_count` / `throttled_write_ops_count > 0`; Cloud SQL `network/connections` or CPU saturated |
| **502/504 Spikes During MIG Rolling Update or Scale-In** | `connectionDraining.drainingTimeoutSec` set to `0` (abrupt termination of in-flight requests); `initialDelaySec` on autohealer shorter than app boot time | Backend service `connectionDraining` config; MIG `versionTarget` rollout timeline matching 502 bursts |

---

## References

- `references/architecture_checklist.md` — Deep verification checklist for legacy standalone VMs, autoscaling MIGs, Internal/External Load Balancers, health checks, and backing databases.
- `references/promql_queries.md` — Cloud Monitoring MCP PromQL queries for GCE CPU, Ops Agent memory/disk, PD IOPS throttling, Load Balancer errors, and Cloud SQL.
- `references/logging_filters.md` — Cloud Logging filters for `gce_instance`, `gce_instance_group_manager`, `http_load_balancer`, host maintenance/errors, OOM killer, and DB connectivity.
