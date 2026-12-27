# GCE Architecture Troubleshooting Checklist

Use this checklist for both legacy non-scalable standalone VMs and autoscaling Managed Instance Groups (MIGs) behind Load Balancers.

## 1. Legacy Non-Scalable Standalone VMs

- **Instance State & Host Events**:
  - Confirm `status == RUNNING`. Inspect Cloud Audit Logs for `compute.instances.hostError`, `compute.instances.migrateOnHostMaintenance`, `compute.instances.preempted`, or `compute.instances.guestTerminate`.
  - Verify `scheduling.onHostMaintenance` (`MIGRATE` vs. `TERMINATE`) and `automaticRestart` (`true` for stateful non-scalable legacy VMs).
- **Compute, Memory & Disk Health (Ops Agent + Serial Console)**:
  - Check CPU saturation and CPU steal (especially on shared-core `e2-micro`/`e2-small`/`e2-medium` or burstable workloads).
  - Verify Ops Agent (`google-cloud-ops-agent`) is running and reporting `agent.googleapis.com/memory/percent_used` and `disk/percent_used`.
  - Check for root (`/`) or data volume filesystem `100%` full (blocks logging, temp files, DB WAL writes, and SSH logins) and inode exhaustion.
  - Check Persistent Disk type (`pd-standard`, `pd-balanced`, `pd-ssd`, `hyperdisk-balanced`) IOPS/throughput limits relative to disk size and vCPU count.
- **Boot, Firewall & Identity**:
  - Review startup script execution logs (`GCEMetadataScripts`) and serial console output for failed package pulls, mount errors (`/etc/fstab`), or hung services.
  - Verify VPC firewall ingress/egress rules, network tags, external IP / Cloud NAT egress, and attached Service Account + OAuth access scopes (`cloud-platform`).

## 2. Autoscaling Managed Instance Groups (MIGs) & Load Balancers

- **MIG Stability & Templates**:
  - Inspect `status.isStable`, `status.versionTarget.isReached`, and `currentActions` (`creating`, `recreating`, `deleting`, `restarting`, `verifying`).
  - Confirm instance template specifies the right machine type, boot image, network tags (matching health-check firewall rules!), Service Account, and startup script.
  - For Regional MIGs, verify target distribution shape (`EVEN` / `BALANCED`) and multi-zone quota availability (`CPUS`, `IN_USE_ADDRESSES`, `SSD_TOTAL_GB`).
- **Autoscaler Behavior**:
  - Compare `recommendedSize` and `targetSize` against `minNumReplicas` and `maxNumReplicas`.
  - Check `coolDownPeriodSec`: too short causes premature scale-up before new VMs warm up; too long delays reaction to real traffic spikes.
  - Inspect `autoscaler.statusDetails` for `UNKNOWN_ERROR`, `RESOURCE_QUOTA_EXCEEDED`, or `NO_DATA` on Cloud Monitoring metric targets.
- **Health Checks & Prober Firewall Ranges (CRITICAL)**:
  - Confirm VPC ingress firewall allows TCP probes from **Google Cloud health check prober IP ranges**:
    - `130.211.0.0/22`
    - `35.191.0.0/16`
    (And for legacy Network Load Balancer / Regional Internal passthrough probes, confirm proxy-only subnet or `35.191.0.0/16`, `130.211.0.0/22`, `209.85.152.0/22`, `209.85.204.0/22` as applicable.)
  - Confirm the instance group **named port** matches the Backend Service `portName` and the application's actual listening port.
  - Confirm health check `requestPath` (e.g., `/healthz`) returns HTTP `200` quickly without calling heavy downstream DBs that could trigger cascading autohealing deletion loops!
  - Ensure autohealing `initialDelaySec` exceeds the worst-case VM boot + startup script + app warm-up time.
- **Load Balancer `502` / `503` / `504` & Connection Draining**:
  - For External Application Load Balancers, backend HTTP server `keepalive_timeout` MUST exceed `620s` (Google LB idle timeout is `600s`) to eliminate `502 backend_connection_closed_before_data_sent_to_client` races.
  - Verify `connectionDraining.drainingTimeoutSec` is configured (e.g., `60–300s`) so scale-in and rolling updates do not sever active requests.
  - Verify `timeoutSec` on the Backend Service exceeds expected P99 response latency (`504 backend_timeout`).

## 3. Backing Databases (Cloud SQL, AlloyDB, Self-Managed DB VMs)

- **Connectivity & Routing**:
  - Verify VPC firewall egress permits DB port (`5432` PostgreSQL, `3306` MySQL, `1433` SQL Server) to Private Services Access peering range or Private Service Connect endpoint.
  - For Cloud SQL with public IP, check Cloud SQL Auth Proxy service health on VMs (or authorized networks).
- **Capacity & Pool Sizing**:
  - For autoscaling MIGs, calculate `maxNumReplicas * app_pool_size <= DB max_connections` so a scale-out event cannot DDoS the database!
  - For self-managed DB VMs, inspect Persistent Disk latency/throttling, replication lag, checkpoint stalls, and Linux `vm.swappiness` / OOM scores.
