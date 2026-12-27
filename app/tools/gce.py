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

"""Read-only GCE standalone VM, autoscaling MIG, Load Balancer, and DB inspection tool."""

from __future__ import annotations

from typing import Any, Literal

from app.core.tool_wrapper import execute_governed_tool
from app.schemas.common import SubcheckWarning
from app.schemas.tools import InspectGceInput, InspectGceOutput
from app.tools._gcp_http import (
    GCP_ZONE_RE,
    as_dict,
    as_list,
    exception_to_subcheck_warning,
    extract_region_from_location,
    extract_resource_short_name,
    fetch_cloud_sql_instances_safe,
    gcp_rest_get,
)

_COMPUTE_API = "compute.googleapis.com"
_GCE_RECOVERY_TOOLS = [
    "query_cloud_monitoring_promql_mcp",
    "list_cloud_monitoring_alerts_mcp",
    "query_cloud_logging_entries",
    "search_gcp_developer_knowledge_mcp",
]


def _extract_created_by_mig(instance: dict[str, Any]) -> str | None:
    """Return MIG resource path from instance metadata ``created-by``, if present."""
    metadata = instance.get("metadata")
    if not isinstance(metadata, dict):
        return None
    items = metadata.get("items")
    if not isinstance(items, list):
        return None
    for item in items:
        if not isinstance(item, dict):
            continue
        if item.get("key") == "created-by":
            val = str(item.get("value") or "")
            if "instanceGroupManagers/" in val:
                return val
    return None


def _summarize_instance(inst: dict[str, Any]) -> dict[str, Any]:
    zone_raw = str(inst.get("zone") or "")
    machine_type_raw = str(inst.get("machineType") or "")
    created_by_mig = _extract_created_by_mig(inst)
    disks: list[dict[str, Any]] = [
        {
            "device_name": str(d.get("deviceName") or ""),
            "boot": bool(d.get("boot", False)),
            "disk_size_gb": d.get("diskSizeGb"),
            "type": str(d.get("type") or ""),
            "mode": str(d.get("mode") or ""),
        }
        for d in as_list(inst.get("disks"))
        if isinstance(d, dict)
    ]
    scheduling = as_dict(inst.get("scheduling"))
    return {
        "name": str(inst.get("name") or ""),
        "zone": extract_resource_short_name(zone_raw),
        "status": str(inst.get("status") or ""),
        "status_message": str(inst.get("statusMessage") or ""),
        "machine_type": extract_resource_short_name(machine_type_raw),
        "managed_by_mig": bool(created_by_mig),
        "created_by_mig": created_by_mig,
        "provisioning_model": str(scheduling.get("provisioningModel") or ""),
        "automatic_restart": scheduling.get("automaticRestart"),
        "on_host_maintenance": str(scheduling.get("onHostMaintenance") or ""),
        "disks": disks,
        "labels": as_dict(inst.get("labels")),
        "creation_timestamp": str(inst.get("creationTimestamp") or ""),
    }


def _summarize_mig(mig: dict[str, Any], *, scope_label: str) -> dict[str, Any]:
    status = as_dict(mig.get("status"))
    return {
        "name": str(mig.get("name") or ""),
        "scope": scope_label,
        "base_instance_name": str(mig.get("baseInstanceName") or ""),
        "target_size": mig.get("targetSize", 0),
        "is_stable": status.get("isStable"),
        "version_target": status.get("versionTarget"),
        "current_actions": as_dict(mig.get("currentActions")),
        "instance_template": extract_resource_short_name(str(mig.get("instanceTemplate") or "")),
        "auto_healing_policies": as_list(mig.get("autoHealingPolicies")),
        "named_ports": as_list(mig.get("namedPorts")),
        "update_policy": as_dict(mig.get("updatePolicy")),
    }


def _summarize_autoscaler(autoscaler: dict[str, Any], *, scope_label: str) -> dict[str, Any]:
    policy = as_dict(autoscaler.get("autoscalingPolicy"))
    return {
        "name": str(autoscaler.get("name") or ""),
        "scope": scope_label,
        "target": extract_resource_short_name(str(autoscaler.get("target") or "")),
        "status": str(autoscaler.get("status") or ""),
        "status_details": as_list(autoscaler.get("statusDetails")),
        "mode": str(policy.get("mode") or ""),
        "min_num_replicas": policy.get("minNumReplicas"),
        "max_num_replicas": policy.get("maxNumReplicas"),
        "cool_down_period_sec": policy.get("coolDownPeriodSec"),
        "cpu_utilization": policy.get("cpuUtilization"),
        "load_balancing_utilization": policy.get("loadBalancingUtilization"),
        "recommended_size": autoscaler.get("recommendedSize"),
    }


def _scope_matches_region(scope_key: str, region: str | None) -> bool:
    """Return True if a Compute aggregated scope key belongs to ``region`` (or all if None)."""
    if not region:
        return True
    return scope_key == f"regions/{region}" or scope_key.startswith(f"zones/{region}-")


def _iter_aggregated_entries(
    data: dict[str, Any],
    *,
    list_field: str,
    region_filter: str | None = None,
    include_global: bool = False,
) -> list[tuple[str, dict[str, Any]]]:
    """Flatten a Compute Engine ``aggregated/*`` response matching optional region filter."""
    results: list[tuple[str, dict[str, Any]]] = []
    scoped_items = data.get("items")
    if not isinstance(scoped_items, dict):
        return results
    for scope_key, scope_val in scoped_items.items():
        if not isinstance(scope_val, dict):
            continue
        if scope_key == "global":
            if not include_global and region_filter is not None:
                continue
        elif not _scope_matches_region(scope_key, region_filter):
            continue
        raw_list = scope_val.get(list_field)
        if not isinstance(raw_list, list):
            continue
        for entry in raw_list:
            if isinstance(entry, dict):
                results.append((scope_key, entry))
    return results


def _fetch_lb_and_health_checks_safe(
    project_id: str,
    *,
    region_filter: str | None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[SubcheckWarning]]:
    """Inspect Compute backend services and global/regional health checks gracefully."""
    backends: list[dict[str, Any]] = []
    health_checks: list[dict[str, Any]] = []
    warnings: list[SubcheckWarning] = []

    bs_url = (
        f"https://compute.googleapis.com/compute/v1/projects/{project_id}"
        "/aggregated/backendServices"
    )
    try:
        bs_data = gcp_rest_get(
            bs_url,
            project_id,
            api_name=_COMPUTE_API,
            resource_hint="Compute Engine backend services",
        )
        for scope_key, bs in _iter_aggregated_entries(
            bs_data,
            list_field="backendServices",
            region_filter=region_filter,
            include_global=True,
        ):
            raw_backends = as_list(bs.get("backends"))
            groups = [
                str(b.get("group") or "")
                for b in raw_backends
                if isinstance(b, dict) and b.get("group")
            ]
            backends.append(
                {
                    "name": str(bs.get("name") or ""),
                    "scope": scope_key,
                    "protocol": str(bs.get("protocol") or ""),
                    "load_balancing_scheme": str(bs.get("loadBalancingScheme") or ""),
                    "timeout_sec": bs.get("timeoutSec"),
                    "connection_draining": bs.get("connectionDraining"),
                    "health_checks": [
                        extract_resource_short_name(str(hc))
                        for hc in (bs.get("healthChecks") or [])
                    ],
                    "backend_groups": groups,
                }
            )
    except Exception as exc:
        warnings.append(exception_to_subcheck_warning("gce_backend_services", exc))

    agg_hc_url = (
        f"https://compute.googleapis.com/compute/v1/projects/{project_id}"
        "/aggregated/healthChecks"
    )
    try:
        agg_hc_data = gcp_rest_get(
            agg_hc_url,
            project_id,
            api_name=_COMPUTE_API,
            resource_hint="Global and regional Compute health checks",
        )
        for scope_key, hc in _iter_aggregated_entries(
            agg_hc_data,
            list_field="healthChecks",
            region_filter=region_filter,
            include_global=True,
        ):
            health_checks.append(_summarize_health_check(hc, scope_label=scope_key))
    except Exception as exc:
        warnings.append(exception_to_subcheck_warning("gce_health_checks", exc))

    return backends, health_checks, warnings


def _summarize_health_check(hc: dict[str, Any], *, scope_label: str) -> dict[str, Any]:
    return {
        "name": str(hc.get("name") or ""),
        "scope": scope_label,
        "type": str(hc.get("type") or ""),
        "check_interval_sec": hc.get("checkIntervalSec"),
        "timeout_sec": hc.get("timeoutSec"),
        "healthy_threshold": hc.get("healthyThreshold"),
        "unhealthy_threshold": hc.get("unhealthyThreshold"),
    }


def _classify_gce_architecture_pattern(
    instances: list[dict[str, Any]],
    migs: list[dict[str, Any]],
) -> Literal["none", "standalone_vm", "autoscaling_mig", "mixed"]:
    if not instances and not migs:
        return "none"
    mig_prefixes = tuple(
        f"{m['base_instance_name']}-" for m in migs if str(m.get("base_instance_name") or "").strip()
    )
    has_standalone = False
    for inst in instances:
        is_mig_member = bool(inst.get("managed_by_mig")) or (
            bool(mig_prefixes) and str(inst.get("name") or "").startswith(mig_prefixes)
        )
        if not is_mig_member:
            has_standalone = True
            break

    if migs and has_standalone:
        return "mixed"
    if migs:
        return "autoscaling_mig"
    return "standalone_vm"


def _handle_inspect_gce(params: InspectGceInput) -> InspectGceOutput:
    project_id = params.project_id
    raw_scope = params.zone_or_region.strip() if params.zone_or_region else ""
    scope_filter = raw_scope or "all"
    warnings: list[SubcheckWarning] = []

    instances: list[dict[str, Any]] = []
    migs: list[dict[str, Any]] = []
    autoscalers: list[dict[str, Any]] = []

    is_zone_scope = bool(raw_scope and GCP_ZONE_RE.match(raw_scope))
    region_filter: str | None = (
        extract_region_from_location(raw_scope) if raw_scope else None
    )

    if is_zone_scope:
        zone = raw_scope
        parent_region = extract_region_from_location(zone)

        inst_url = (
            f"https://compute.googleapis.com/compute/v1/projects/{project_id}"
            f"/zones/{zone}/instances"
        )
        inst_data = gcp_rest_get(
            inst_url,
            project_id,
            api_name=_COMPUTE_API,
            resource_hint=f"Compute Engine instances in {zone}",
            suggested_recovery_tools=_GCE_RECOVERY_TOOLS,
        )
        for item in inst_data.get("items") or []:
            if isinstance(item, dict):
                instances.append(_summarize_instance(item))

        zonal_mig_url = (
            f"https://compute.googleapis.com/compute/v1/projects/{project_id}"
            f"/zones/{zone}/instanceGroupManagers"
        )
        try:
            z_mig_data = gcp_rest_get(
                zonal_mig_url,
                project_id,
                api_name=_COMPUTE_API,
                resource_hint=f"Zonal MIGs in {zone}",
            )
            for item in z_mig_data.get("items") or []:
                if isinstance(item, dict):
                    migs.append(_summarize_mig(item, scope_label=f"zones/{zone}"))
        except Exception as exc:
            warnings.append(exception_to_subcheck_warning("gce_zonal_migs", exc))

        reg_mig_url = (
            f"https://compute.googleapis.com/compute/v1/projects/{project_id}"
            f"/regions/{parent_region}/instanceGroupManagers"
        )
        try:
            r_mig_data = gcp_rest_get(
                reg_mig_url,
                project_id,
                api_name=_COMPUTE_API,
                resource_hint=f"Regional MIGs in {parent_region}",
            )
            for item in r_mig_data.get("items") or []:
                if isinstance(item, dict):
                    migs.append(_summarize_mig(item, scope_label=f"regions/{parent_region}"))
        except Exception as exc:
            warnings.append(exception_to_subcheck_warning("gce_regional_migs", exc))

        zonal_as_url = (
            f"https://compute.googleapis.com/compute/v1/projects/{project_id}"
            f"/zones/{zone}/autoscalers"
        )
        try:
            z_as_data = gcp_rest_get(
                zonal_as_url,
                project_id,
                api_name=_COMPUTE_API,
                resource_hint=f"Zonal autoscalers in {zone}",
            )
            for item in z_as_data.get("items") or []:
                if isinstance(item, dict):
                    autoscalers.append(_summarize_autoscaler(item, scope_label=f"zones/{zone}"))
        except Exception as exc:
            warnings.append(exception_to_subcheck_warning("gce_zonal_autoscalers", exc))

        reg_as_url = (
            f"https://compute.googleapis.com/compute/v1/projects/{project_id}"
            f"/regions/{parent_region}/autoscalers"
        )
        try:
            r_as_data = gcp_rest_get(
                reg_as_url,
                project_id,
                api_name=_COMPUTE_API,
                resource_hint=f"Regional autoscalers in {parent_region}",
            )
            for item in r_as_data.get("items") or []:
                if isinstance(item, dict):
                    autoscalers.append(
                        _summarize_autoscaler(item, scope_label=f"regions/{parent_region}")
                    )
        except Exception as exc:
            warnings.append(exception_to_subcheck_warning("gce_regional_autoscalers", exc))
    else:
        agg_inst_url = (
            f"https://compute.googleapis.com/compute/v1/projects/{project_id}"
            "/aggregated/instances"
        )
        agg_inst_data = gcp_rest_get(
            agg_inst_url,
            project_id,
            api_name=_COMPUTE_API,
            resource_hint=f"Compute Engine instances (scope={scope_filter})",
            suggested_recovery_tools=_GCE_RECOVERY_TOOLS,
        )
        for _scope_key, item in _iter_aggregated_entries(
            agg_inst_data,
            list_field="instances",
            region_filter=region_filter,
        ):
            instances.append(_summarize_instance(item))

        agg_mig_url = (
            f"https://compute.googleapis.com/compute/v1/projects/{project_id}"
            "/aggregated/instanceGroupManagers"
        )
        try:
            agg_mig_data = gcp_rest_get(
                agg_mig_url,
                project_id,
                api_name=_COMPUTE_API,
                resource_hint=f"Managed Instance Groups (scope={scope_filter})",
            )
            for scope_key, item in _iter_aggregated_entries(
                agg_mig_data,
                list_field="instanceGroupManagers",
                region_filter=region_filter,
            ):
                migs.append(_summarize_mig(item, scope_label=scope_key))
        except Exception as exc:
            warnings.append(exception_to_subcheck_warning("gce_aggregated_migs", exc))

        agg_as_url = (
            f"https://compute.googleapis.com/compute/v1/projects/{project_id}"
            "/aggregated/autoscalers"
        )
        try:
            agg_as_data = gcp_rest_get(
                agg_as_url,
                project_id,
                api_name=_COMPUTE_API,
                resource_hint=f"Compute autoscalers (scope={scope_filter})",
            )
            for scope_key, item in _iter_aggregated_entries(
                agg_as_data,
                list_field="autoscalers",
                region_filter=region_filter,
            ):
                autoscalers.append(_summarize_autoscaler(item, scope_label=scope_key))
        except Exception as exc:
            warnings.append(exception_to_subcheck_warning("gce_aggregated_autoscalers", exc))

    if params.instance_name:
        instances = [i for i in instances if i.get("name") == params.instance_name]
    if params.mig_name:
        migs = [m for m in migs if m.get("name") == params.mig_name]
        autoscalers = [a for a in autoscalers if a.get("target") == params.mig_name]

    load_balancer_backends: list[dict[str, Any]] = []
    health_checks: list[dict[str, Any]] = []
    if params.include_load_balancers:
        load_balancer_backends, health_checks, lb_warnings = _fetch_lb_and_health_checks_safe(
            project_id,
            region_filter=region_filter,
        )
        warnings.extend(lb_warnings)

    backing_databases: list[dict[str, Any]] = []
    if params.include_databases:
        backing_databases, sql_warn = fetch_cloud_sql_instances_safe(project_id)
        if sql_warn is not None:
            warnings.append(sql_warn)

    pattern = _classify_gce_architecture_pattern(instances, migs)
    summary = (
        f"GCE inspection for project `{project_id}` (scope `{scope_filter}`): "
        f"pattern={pattern}, {len(instances)} VM instance(s), {len(migs)} MIG(s), "
        f"{len(autoscalers)} autoscaler(s), {len(load_balancer_backends)} LB backend(s), "
        f"{len(health_checks)} health check(s), {len(backing_databases)} backing database(s), "
        f"{len(warnings)} sub-check warning(s)."
    )

    return InspectGceOutput(
        project_id=project_id,
        scope_filter=scope_filter,
        architecture_pattern=pattern,
        instances=instances,
        managed_instance_groups=migs,
        autoscalers=autoscalers,
        load_balancer_backends=load_balancer_backends,
        health_checks=health_checks,
        backing_databases=backing_databases,
        subcheck_warnings=warnings,
        summary=summary,
    )


def inspect_gce_instances_and_migs(
    project_id: str,
    zone_or_region: str | None = None,
    instance_name: str | None = None,
    mig_name: str | None = None,
    include_load_balancers: bool = True,
    include_databases: bool = True,
) -> dict[str, Any]:
    """Inspect Compute Engine standalone VMs, autoscaling MIGs, Load Balancers, and DBs read-only.

    Supports either a specific zone (e.g., ``us-central1-a``, also checking parent-region MIGs)
    or a region / omitted scope via Compute Engine ``aggregated/*`` APIs filtered across
    ``zones/{region}-*`` and ``regions/{region}``. Classifies whether workloads represent
    ``standalone_vm``, ``autoscaling_mig``, ``mixed``, or ``none``, and optionally inspects
    backend services, global/regional health checks, and backing Cloud SQL databases.

    Args:
        project_id: Target Google Cloud project ID (e.g., ``my-prod-project-01``).
        zone_or_region: Optional GCP zone (e.g., ``us-central1-a``) or region
            (e.g., ``us-central1``). When omitted, inspects all zones and regions in the project.
        instance_name: Optional Compute Engine VM instance name filter.
        mig_name: Optional Managed Instance Group name filter (also filters matching autoscalers).
        include_load_balancers: When True, inspect backend services and global/regional health checks.
        include_databases: When True, inspect backing Cloud SQL instances in the project.

    Returns:
        Dictionary validated against ``InspectGceOutput`` containing architecture_pattern,
        instances, managed_instance_groups, autoscalers, load_balancer_backends, health_checks,
        backing_databases, subcheck_warnings, and summary — or a ``ToolErrorResponse`` with
        guided recovery steps if validation or primary API calls fail.
    """
    return execute_governed_tool(
        tool_name="inspect_gce_instances_and_migs",
        input_model=InspectGceInput,
        output_model=InspectGceOutput,
        raw_args={
            "project_id": project_id,
            "zone_or_region": zone_or_region,
            "instance_name": instance_name,
            "mig_name": mig_name,
            "include_load_balancers": include_load_balancers,
            "include_databases": include_databases,
        },
        handler=_handle_inspect_gce,
        suggested_recovery_tools=_GCE_RECOVERY_TOOLS,
    )
