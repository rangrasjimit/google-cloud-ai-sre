# GCE & Load Balancer Cloud Logging Filters

Pass these filters into `query_cloud_logging_entries`. Replace `<INSTANCE_ID>`, `<MIG_NAME>`, and `<BACKEND_SERVICE>` with target values.

## 1. Standalone VM Lifecycle, Host Errors, Preemption & OOM Killer

### Compute Engine Host Errors, Live Migrations & Preemptions
```text
resource.type="gce_instance"
protoPayload.methodName:("hostError" OR "migrateOnHostMaintenance" OR "preempted" OR "guestTerminate" OR "automaticRestart")
```

### Guest OS / Ops Agent Errors, OOM Killer & Filesystem Full
```text
resource.type="gce_instance"
(textPayload:"Out of memory" OR textPayload:"Killed process" OR textPayload:"No space left on device" OR textPayload:"systemd" OR severity>=ERROR)
```

### Startup Script Failures (`GCEMetadataScripts`)
```text
resource.type="gce_instance"
(textPayload:"startup-script" OR jsonPayload.SYSLOG_IDENTIFIER="GCEMetadataScripts")
severity>=WARNING
```

## 2. Managed Instance Groups (MIGs) & Autoscaler Events

### MIG Creation, Autohealing & Quota / Stockout Errors
```text
resource.type="gce_instance_group_manager"
(severity>=WARNING OR protoPayload.status.message:"QUOTA" OR protoPayload.status.message:"ZONE_RESOURCE_POOL_EXHAUSTED" OR protoPayload.methodName:"recreateInstances")
```

### Autoscaler Scaling Decisions & Errors
```text
resource.type="gce_instance_group_manager"
protoPayload.methodName:"autoscaler"
```

## 3. Load Balancer 502/503/504 & Health Check Transition Logs

### Load Balancer 5xx & Status Details (`failed_to_pick_backend`, `backend_timeout`, `502`)
```text
resource.type="http_load_balancer"
httpRequest.status>=500
(jsonPayload.statusDetails="failed_to_pick_backend" OR jsonPayload.statusDetails="backend_timeout" OR jsonPayload.statusDetails="backend_connection_closed_before_data_sent_to_client" OR jsonPayload.statusDetails="backend_connection_refused")
```

### Health Check State Transitions (Healthy <-> Unhealthy Flapping)
```text
logName:"compute.googleapis.com%2Fhealthchecks"
jsonPayload.healthCheckProbeResult.detailedHealthState!=("HEALTHY")
```

## 4. Backing Database Error Correlation

### Cloud SQL Server Errors
```text
resource.type="cloudsql_database"
severity>=ERROR
```

### Application VM Database Connection Errors
```text
resource.type="gce_instance"
(textPayload:"too many connections" OR textPayload:"connection timed out" OR textPayload:"ECONNREFUSED" OR textPayload:"deadlock detected")
```
