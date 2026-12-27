# Cloud Run Cloud Logging Filters

Pass these filters into `query_cloud_logging_entries` (combining with `min_severity` and `lookback_minutes`). Replace `<SERVICE>`, `<JOB>`, `<REGION>`, and `<BACKEND_SERVICE>` with target values.

## 1. Cloud Run Service Errors, Crashes & OOMKilled

```text
resource.type="cloud_run_revision"
resource.labels.service_name="<SERVICE>"
resource.labels.location="<REGION>"
severity>=ERROR
```

### Container OOMKilled / Memory Limit Exceeded
```text
resource.type="cloud_run_revision"
resource.labels.service_name="<SERVICE>"
(textPayload:"Memory limit" OR textPayload:"OOM" OR textPayload:"exit status 137" OR textPayload:"signal: killed")
```

### Startup Probe & Container Boot Failures
```text
resource.type="cloud_run_revision"
resource.labels.service_name="<SERVICE>"
(textPayload:"Container failed to start" OR textPayload:"startup probe" OR textPayload:"liveness probe" OR textPayload:"PORT")
```

### HTTP 5xx Request Logs (with Revision & Latency Correlation)
```text
resource.type="cloud_run_revision"
resource.labels.service_name="<SERVICE>"
httpRequest.status>=500
```

### HTTP 401 / 403 / 429 Auth & Throttling Logs
```text
resource.type="cloud_run_revision"
resource.labels.service_name="<SERVICE>"
(httpRequest.status=401 OR httpRequest.status=403 OR httpRequest.status=429)
```

## 2. Cloud Run Job Execution & Task Failures

```text
resource.type="cloud_run_job"
resource.labels.job_name="<JOB>"
resource.labels.location="<REGION>"
severity>=ERROR
```

### Job Timeout / Non-Zero Exit Codes
```text
resource.type="cloud_run_job"
resource.labels.job_name="<JOB>"
(textPayload:"Container called exit" OR textPayload:"timeout" OR textPayload:"Memory limit")
```

## 3. HTTPS Load Balancer, Serverless NEG & Cloud Armor Logs

### Load Balancer 5xx & Backend Errors
```text
resource.type="http_load_balancer"
jsonPayload.statusDetails!=("response_sent_by_backend")
httpRequest.status>=500
```

### Cloud Armor WAF Denials (403)
```text
resource.type="http_load_balancer"
(jsonPayload.statusDetails="denied_by_security_policy" OR jsonPayload.enforcedSecurityPolicy.outcome="DENY")
```

### Backend Timeouts & Connection Drops
```text
resource.type="http_load_balancer"
(jsonPayload.statusDetails="backend_timeout" OR jsonPayload.statusDetails="backend_connection_closed_before_data_sent_to_client" OR jsonPayload.statusDetails="failed_to_pick_backend")
```

## 4. Backing Database & Pub/Sub Error Correlation

### Cloud SQL Socket / Connection Pool Errors from Cloud Run
```text
resource.type="cloud_run_revision"
resource.labels.service_name="<SERVICE>"
(textPayload:"/cloudsql/" OR textPayload:"too many connections" OR textPayload:"remaining connection slots" OR textPayload:"ECONNREFUSED" OR textPayload:"dial tcp")
```

### Cloud SQL Server-Side Errors
```text
resource.type="cloudsql_database"
severity>=ERROR
```

### Pub/Sub Push Delivery & Eventarc Errors
```text
(resource.type="pubsub_subscription" OR resource.type="eventarc_trigger")
severity>=WARNING
```
