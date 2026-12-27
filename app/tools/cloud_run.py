# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Read-only Cloud Run architecture inspection tool (Services, Jobs, NEGs/LBs, Pub/Sub, DBs)."""

from __future__ import annotations

import re
from typing import Any

from app.core.tool_wrapper import execute_governed_tool
from app.schemas.common import SubcheckWarning
from app.schemas.tools import InspectCloudRunInput, InspectCloudRunOutput
from app.tools._gcp_http import (
    as_dict,
    as_list,
    exception_to_subcheck_warning,
    extract_resource_short_name,
    fetch_cloud_sql_instances_safe,
    fetch_pubsub_subscriptions_safe,
    gcp_rest_get,
)

_RUN_API = "run.googleapis.com"
_COMPUTE_API = "compute.googleapis.com"
_MAX_DETAIL_TARGETS = 5
_REGION_SEGMENT_RE = re.compile(r"^[a-z][a-z0-9-]{1,62}[a-z0-9]$")
_RESOURCE_SEGMENT_RE = re.compile(r"^[a-zA-Z0-9](?:[a-zA-Z0-9._-]{0,126}[a-zA-Z0-9])?$")
_FORBIDDEN_SEGMENT_TOKENS = ("/", "\\", "..", "?", "#", "%")
_CLOUD_RUN_RECOVERY_TOOLS = [
    "query_cloud_monitoring_promql_mcp",
    "list_cloud_monitoring_alerts_mcp",
    "query_cloud_logging_entries",
    "search_gcp_developer_knowledge_mcp",
]


def _validate_url_segment(
    value: str,
    *,
    field_name: str,
    pattern: re.Pattern[str],
) -> str:
    """Validate a single URL path segment to prevent path traversal or query injection."""
    cleaned = value.strip()
    if (
        not cleaned
        or any(tok in cleaned for tok in _FORBIDDEN_SEGMENT_TOKENS)
        or any(ch.isspace() for ch in cleaned)
        or not pattern.match(cleaned)
    ):
        raise ValueError(
            f"Invalid Cloud Run `{field_name}` value {value!r}: must be a single valid "
            "GCP identifier without '/', '..', '?', '#', or whitespace."
        )
    return cleaned


def _extract_cloudsql_connections(obj: dict[str, Any]) -> list[str]:
    """Extract Cloud SQL instance connection names from Run v2 annotations and volumes."""
    found: list[str] = []

    def _add(conn: str) -> None:
        cleaned = conn.strip()
        if cleaned and cleaned not in found:
            found.append(cleaned)

    for container in (obj, as_dict(obj.get("template"))):
        annotations = as_dict(container.get("annotations"))
        raw_annot = annotations.get("run.googleapis.com/cloudsql-instances")
        if isinstance(raw_annot, str):
            for part in raw_annot.split(","):
                _add(part)
        for vol in as_list(container.get("volumes")):
            if not isinstance(vol, dict):
                continue
            sql_vol = as_dict(vol.get("cloudSqlInstance"))
            for inst in as_list(sql_vol.get("instances")):
                if isinstance(inst, str):
                    _add(inst)
    return found


def _summarize_service(svc: dict[str, Any]) -> dict[str, Any]:
    template = as_dict(svc.get("template"))
    scaling = as_dict(template.get("scaling"))
    vpc_access = as_dict(template.get("vpcAccess"))
    return {
        "name": extract_resource_short_name(str(svc.get("name") or "")),
        "full_name": str(svc.get("name") or ""),
        "uri": str(svc.get("uri") or ""),
        "ingress": str(svc.get("ingress") or ""),
        "latest_ready_revision": extract_resource_short_name(
            str(svc.get("latestReadyRevision") or "")
        ),
        "latest_created_revision": extract_resource_short_name(
            str(svc.get("latestCreatedRevision") or "")
        ),
        "traffic": as_list(svc.get("traffic")),
        "traffic_statuses": as_list(svc.get("trafficStatuses")),
        "terminal_condition": svc.get("terminalCondition"),
        "conditions": as_list(svc.get("conditions")),
        "service_account": str(template.get("serviceAccount") or ""),
        "scaling": scaling,
        "vpc_access": vpc_access or None,
        "cloudsql_connections": _extract_cloudsql_connections(svc),
        "update_time": str(svc.get("updateTime") or ""),
    }


def _summarize_revision(rev: dict[str, Any]) -> dict[str, Any]:
    containers: list[dict[str, Any]] = []
    for c in as_list(rev.get("containers")):
        if not isinstance(c, dict):
            continue
        containers.append(
            {
                "name": str(c.get("name") or ""),
                "image": str(c.get("image") or ""),
                "ports": as_list(c.get("ports")),
                "resources": as_dict(c.get("resources")),
            }
        )
    vpc_access = as_dict(rev.get("vpcAccess"))
    return {
        "name": extract_resource_short_name(str(rev.get("name") or "")),
        "service": extract_resource_short_name(str(rev.get("service") or "")),
        "scaling": as_dict(rev.get("scaling")),
        "max_instance_request_concurrency": rev.get("maxInstanceRequestConcurrency"),
        "timeout": str(rev.get("timeout") or ""),
        "service_account": str(rev.get("serviceAccount") or ""),
        "vpc_access": vpc_access or None,
        "containers": containers,
        "cloudsql_connections": _extract_cloudsql_connections(rev),
        "conditions": as_list(rev.get("conditions")),
        "create_time": str(rev.get("createTime") or ""),
    }


def _summarize_job(job: dict[str, Any]) -> dict[str, Any]:
    template = as_dict(job.get("template"))
    task_template = as_dict(template.get("template"))
    return {
        "name": extract_resource_short_name(str(job.get("name") or "")),
        "full_name": str(job.get("name") or ""),
        "execution_count": job.get("executionCount", 0),
        "latest_created_execution": job.get("latestCreatedExecution"),
        "task_count": template.get("taskCount"),
        "parallelism": template.get("parallelism"),
        "max_retries": task_template.get("maxRetries"),
        "timeout": str(task_template.get("timeout") or ""),
        "terminal_condition": job.get("terminalCondition"),
        "conditions": as_list(job.get("conditions")),
        "cloudsql_connections": _extract_cloudsql_connections(task_template),
        "update_time": str(job.get("updateTime") or ""),
    }


def _summarize_execution(exe: dict[str, Any]) -> dict[str, Any]:
    return {
        "name": extract_resource_short_name(str(exe.get("name") or "")),
        "job": extract_resource_short_name(str(exe.get("job") or "")),
        "task_count": exe.get("taskCount"),
        "running_count": exe.get("runningCount", 0),
        "succeeded_count": exe.get("succeededCount", 0),
        "failed_count": exe.get("failedCount", 0),
        "cancelled_count": exe.get("cancelledCount", 0),
        "retried_count": exe.get("retriedCount", 0),
        "conditions": exe.get("conditions") if isinstance(exe.get("conditions"), list) else [],
        "start_time": str(exe.get("startTime") or ""),
        "completion_time": str(exe.get("completionTime") or ""),
    }


def _fetch_serverless_networking_safe(
    project_id: str,
    region: str,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[SubcheckWarning]]:
    """Inspect Serverless NEGs and LB backend services with graceful error handling."""
    negs: list[dict[str, Any]] = []
    backends: list[dict[str, Any]] = []
    warnings: list[SubcheckWarning] = []
    neg_self_links: set[str] = set()
    neg_names: set[str] = set()
    neg_lookup_succeeded = False

    neg_url = (
        f"https://compute.googleapis.com/compute/v1/projects/{project_id}"
        f"/regions/{region}/networkEndpointGroups"
    )
    try:
        neg_data = gcp_rest_get(
            neg_url,
            project_id,
            api_name=_COMPUTE_API,
            resource_hint=f"Serverless NEGs in {region}",
        )
        neg_lookup_succeeded = True
        for item in neg_data.get("items") or []:
            if not isinstance(item, dict):
                continue
            neg_type = str(item.get("networkEndpointType") or "")
            cloud_run_cfg = item.get("cloudRun")
            if neg_type == "SERVERLESS" or isinstance(cloud_run_cfg, dict):
                name = str(item.get("name") or "")
                self_link = str(item.get("selfLink") or "")
                if name:
                    neg_names.add(name)
                if self_link:
                    neg_self_links.add(self_link)
                negs.append(
                    {
                        "name": name,
                        "region": region,
                        "network_endpoint_type": neg_type or "SERVERLESS",
                        "cloud_run": cloud_run_cfg if isinstance(cloud_run_cfg, dict) else {},
                        "self_link": self_link,
                    }
                )
    except Exception as exc:
        warnings.append(exception_to_subcheck_warning("cloud_run_serverless_negs", exc))

    bs_url = (
        f"https://compute.googleapis.com/compute/v1/projects/{project_id}"
        "/aggregated/backendServices"
    )
    try:
        bs_data = gcp_rest_get(
            bs_url,
            project_id,
            api_name=_COMPUTE_API,
            resource_hint="Load Balancer backend services",
        )
        scoped_items = bs_data.get("items")
        if isinstance(scoped_items, dict):
            for scope_key, scope_val in scoped_items.items():
                if not isinstance(scope_val, dict):
                    continue
                if scope_key != "global" and scope_key != f"regions/{region}":
                    continue
                for bs in scope_val.get("backendServices") or []:
                    if not isinstance(bs, dict):
                        continue
                    bs_backends = as_list(bs.get("backends"))
                    groups = [
                        str(b.get("group") or "")
                        for b in bs_backends
                        if isinstance(b, dict) and b.get("group")
                    ]
                    if neg_lookup_succeeded:
                        references_serverless = any(
                            "networkEndpointGroups" in grp
                            and (
                                grp in neg_self_links
                                or extract_resource_short_name(grp) in neg_names
                            )
                            for grp in groups
                        )
                    else:
                        references_serverless = any(
                            "networkEndpointGroups" in grp and f"/regions/{region}/" in grp
                            for grp in groups
                        )
                    if not references_serverless:
                        continue
                    scheme = str(bs.get("loadBalancingScheme") or "")
                    exposure = "internal" if "INTERNAL" in scheme.upper() else "external"
                    backends.append(
                        {
                            "name": str(bs.get("name") or ""),
                            "scope": scope_key,
                            "protocol": str(bs.get("protocol") or ""),
                            "load_balancing_scheme": scheme,
                            "lb_exposure": exposure,
                            "security_policy": bs.get("securityPolicy"),
                            "backend_groups": groups,
                        }
                    )
    except Exception as exc:
        warnings.append(exception_to_subcheck_warning("cloud_run_load_balancer_backends", exc))

    return negs, backends, warnings


def _handle_inspect_cloud_run(params: InspectCloudRunInput) -> InspectCloudRunOutput:
    project_id = params.project_id
    region = _validate_url_segment(
        params.region,
        field_name="region",
        pattern=_REGION_SEGMENT_RE,
    )
    service_name = (
        _validate_url_segment(
            params.service_name,
            field_name="service_name",
            pattern=_RESOURCE_SEGMENT_RE,
        )
        if params.service_name is not None
        else None
    )
    job_name = (
        _validate_url_segment(
            params.job_name,
            field_name="job_name",
            pattern=_RESOURCE_SEGMENT_RE,
        )
        if params.job_name is not None
        else None
    )
    services: list[dict[str, Any]] = []
    revisions: list[dict[str, Any]] = []
    jobs: list[dict[str, Any]] = []
    executions: list[dict[str, Any]] = []
    warnings: list[SubcheckWarning] = []
    annotated_sql_connections: set[str] = set()

    inspect_services = service_name is not None or job_name is None
    inspect_jobs = job_name is not None or service_name is None

    if inspect_services:
        if service_name:
            svc_url = (
                f"https://run.googleapis.com/v2/projects/{project_id}"
                f"/locations/{region}/services/{service_name}"
            )
            svc_data = gcp_rest_get(
                svc_url,
                project_id,
                api_name=_RUN_API,
                resource_hint=f"Cloud Run service `{service_name}` in {region}",
                suggested_recovery_tools=_CLOUD_RUN_RECOVERY_TOOLS,
            )
            raw_services = [svc_data] if svc_data else []
        else:
            svc_url = (
                f"https://run.googleapis.com/v2/projects/{project_id}"
                f"/locations/{region}/services"
            )
            svc_data = gcp_rest_get(
                svc_url,
                project_id,
                api_name=_RUN_API,
                resource_hint=f"Cloud Run services in {region}",
                suggested_recovery_tools=_CLOUD_RUN_RECOVERY_TOOLS,
            )
            raw_services = [
                item for item in (svc_data.get("services") or []) if isinstance(item, dict)
            ]

        for raw_svc in raw_services:
            summary_svc = _summarize_service(raw_svc)
            services.append(summary_svc)
            annotated_sql_connections.update(summary_svc.get("cloudsql_connections", []))

        for svc in services[:_MAX_DETAIL_TARGETS]:
            svc_short = svc["name"]
            if not svc_short:
                continue
            rev_url = (
                f"https://run.googleapis.com/v2/projects/{project_id}"
                f"/locations/{region}/services/{svc_short}/revisions"
            )
            try:
                rev_data = gcp_rest_get(
                    rev_url,
                    project_id,
                    api_name=_RUN_API,
                    params={"pageSize": 10},
                    resource_hint=f"Cloud Run revisions for `{svc_short}`",
                )
                for raw_rev in rev_data.get("revisions") or []:
                    if isinstance(raw_rev, dict):
                        summary_rev = _summarize_revision(raw_rev)
                        revisions.append(summary_rev)
                        annotated_sql_connections.update(
                            summary_rev.get("cloudsql_connections", [])
                        )
            except Exception as exc:
                warnings.append(
                    exception_to_subcheck_warning(f"cloud_run_revisions:{svc_short}", exc)
                )

    if inspect_jobs:
        if job_name:
            job_url = (
                f"https://run.googleapis.com/v2/projects/{project_id}"
                f"/locations/{region}/jobs/{job_name}"
            )
            job_data = gcp_rest_get(
                job_url,
                project_id,
                api_name=_RUN_API,
                resource_hint=f"Cloud Run job `{job_name}` in {region}",
                suggested_recovery_tools=_CLOUD_RUN_RECOVERY_TOOLS,
            )
            raw_jobs = [job_data] if job_data else []
        else:
            job_url = (
                f"https://run.googleapis.com/v2/projects/{project_id}"
                f"/locations/{region}/jobs"
            )
            try:
                job_data = gcp_rest_get(
                    job_url,
                    project_id,
                    api_name=_RUN_API,
                    resource_hint=f"Cloud Run jobs in {region}",
                    suggested_recovery_tools=_CLOUD_RUN_RECOVERY_TOOLS,
                )
                raw_jobs = [
                    item for item in (job_data.get("jobs") or []) if isinstance(item, dict)
                ]
            except Exception as exc:
                if not inspect_services:
                    raise
                warnings.append(exception_to_subcheck_warning("cloud_run_jobs", exc))
                raw_jobs = []

        for raw_job in raw_jobs:
            summary_job = _summarize_job(raw_job)
            jobs.append(summary_job)
            annotated_sql_connections.update(summary_job.get("cloudsql_connections", []))

        for job in jobs[:_MAX_DETAIL_TARGETS]:
            job_short = job["name"]
            if not job_short:
                continue
            exe_url = (
                f"https://run.googleapis.com/v2/projects/{project_id}"
                f"/locations/{region}/jobs/{job_short}/executions"
            )
            try:
                exe_data = gcp_rest_get(
                    exe_url,
                    project_id,
                    api_name=_RUN_API,
                    params={"pageSize": 10},
                    resource_hint=f"Cloud Run executions for job `{job_short}`",
                )
                for raw_exe in exe_data.get("executions") or []:
                    if isinstance(raw_exe, dict):
                        executions.append(_summarize_execution(raw_exe))
            except Exception as exc:
                warnings.append(
                    exception_to_subcheck_warning(f"cloud_run_executions:{job_short}", exc)
                )

    serverless_negs: list[dict[str, Any]] = []
    load_balancer_backends: list[dict[str, Any]] = []
    if params.include_networking:
        serverless_negs, load_balancer_backends, net_warnings = _fetch_serverless_networking_safe(
            project_id, region
        )
        warnings.extend(net_warnings)

    pubsub_subscriptions: list[dict[str, Any]] = []
    if params.include_pubsub:
        pubsub_subscriptions, pubsub_warn = fetch_pubsub_subscriptions_safe(project_id)
        if pubsub_warn is not None:
            warnings.append(pubsub_warn)

    backing_databases: list[dict[str, Any]] = []
    if params.include_databases:
        sql_instances, sql_warn = fetch_cloud_sql_instances_safe(project_id)
        if sql_warn is not None:
            warnings.append(sql_warn)
        backing_databases.extend(sql_instances)
        known_conn_names = {
            str(db.get("connection_name") or "") for db in backing_databases if db.get("connection_name")
        }
        for conn in sorted(annotated_sql_connections):
            if conn not in known_conn_names:
                backing_databases.append(
                    {
                        "name": conn.rsplit(":", 1)[-1],
                        "connection_name": conn,
                        "source": "cloud_run_revision_annotation",
                    }
                )

    summary = (
        f"Cloud Run inspection for project `{project_id}` ({region}): "
        f"{len(services)} service(s), {len(revisions)} revision(s), "
        f"{len(jobs)} job(s), {len(executions)} execution(s), "
        f"{len(serverless_negs)} Serverless NEG(s), {len(load_balancer_backends)} LB backend(s), "
        f"{len(pubsub_subscriptions)} Pub/Sub subscription(s), "
        f"{len(backing_databases)} backing database(s), {len(warnings)} sub-check warning(s)."
    )

    return InspectCloudRunOutput(
        project_id=project_id,
        region=region,
        services=services,
        revisions=revisions,
        jobs=jobs,
        executions=executions,
        serverless_negs=serverless_negs,
        load_balancer_backends=load_balancer_backends,
        pubsub_subscriptions=pubsub_subscriptions,
        backing_databases=backing_databases,
        subcheck_warnings=warnings,
        summary=summary,
    )


def inspect_cloud_run_architecture(
    project_id: str,
    region: str = "us-central1",
    service_name: str | None = None,
    job_name: str | None = None,
    include_networking: bool = True,
    include_pubsub: bool = True,
    include_databases: bool = True,
) -> dict[str, Any]:
    """Inspect a Google Cloud Run architecture strictly read-only across workloads and dependencies.

    Queries Cloud Run API v2 Services, Revisions, Jobs, and Executions alongside optional
    Serverless NEGs, Internal/External Load Balancer backend services, Pub/Sub push/pull
    subscriptions, and Cloud SQL backing databases (including revision annotations).
    Optional dependency checks degrade gracefully into ``subcheck_warnings`` without
    aborting the primary Cloud Run inspection; if ``run.googleapis.com`` is disabled,
    returns structured ``API_DISABLED`` guided recovery instructions.

    Args:
        project_id: Target Google Cloud project ID (e.g., ``my-prod-project-01``).
        region: Google Cloud region hosting the Cloud Run resources (defaults to ``us-central1``).
        service_name: Optional Cloud Run Service short name to inspect exclusively.
        job_name: Optional Cloud Run Job short name to inspect exclusively.
        include_networking: When True, inspect regional Serverless NEGs and LB backend services.
        include_pubsub: When True, inspect project Pub/Sub subscriptions for push/pull eventing.
        include_databases: When True, inspect Cloud SQL instances and revision SQL annotations.

    Returns:
        Dictionary validated against ``InspectCloudRunOutput`` containing services, revisions,
        jobs, executions, serverless_negs, load_balancer_backends, pubsub_subscriptions,
        backing_databases, subcheck_warnings, and summary — or a ``ToolErrorResponse`` with
        actionable recovery steps if validation or primary API calls fail.
    """
    return execute_governed_tool(
        tool_name="inspect_cloud_run_architecture",
        input_model=InspectCloudRunInput,
        output_model=InspectCloudRunOutput,
        raw_args={
            "project_id": project_id,
            "region": region,
            "service_name": service_name,
            "job_name": job_name,
            "include_networking": include_networking,
            "include_pubsub": include_pubsub,
            "include_databases": include_databases,
        },
        handler=_handle_inspect_cloud_run,
        suggested_recovery_tools=_CLOUD_RUN_RECOVERY_TOOLS,
    )
