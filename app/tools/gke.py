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

"""Read-only GKE cluster, Fleet/hybrid, multi-namespace, Pub/Sub, and DB inspection tool."""

from __future__ import annotations

from typing import Any, Literal

from app.core.tool_wrapper import execute_governed_tool
from app.schemas.common import SubcheckWarning
from app.schemas.tools import InspectGkeInput, InspectGkeOutput
from app.tools._gcp_http import (
    GCP_ZONE_RE,
    as_dict,
    as_list,
    exception_to_subcheck_warning,
    extract_region_from_location,
    extract_resource_short_name,
    fetch_cloud_sql_instances_safe,
    fetch_pubsub_subscriptions_safe,
    gcp_logging_entries_list,
    gcp_rest_get,
    normalize_log_entry,
    utc_rfc3339_lookback_bounds,
)

_CONTAINER_API = "container.googleapis.com"
_GKEHUB_API = "gkehub.googleapis.com"
_GKE_RECOVERY_TOOLS = [
    "query_cloud_monitoring_promql_mcp",
    "list_cloud_monitoring_alerts_mcp",
    "query_cloud_logging_entries",
    "search_gcp_developer_knowledge_mcp",
]


def _classify_single_cluster_topology(location: str) -> str:
    if GCP_ZONE_RE.match(location.strip()):
        return "zonal"
    return "regional"


def _summarize_cluster(cluster: dict[str, Any]) -> dict[str, Any]:
    location = str(cluster.get("location") or cluster.get("zone") or "")
    node_pools: list[dict[str, Any]] = []
    for pool in as_list(cluster.get("nodePools")):
        if not isinstance(pool, dict):
            continue
        node_pools.append(
            {
                "name": str(pool.get("name") or ""),
                "status": str(pool.get("status") or ""),
                "status_message": str(pool.get("statusMessage") or ""),
                "version": str(pool.get("version") or ""),
                "initial_node_count": pool.get("initialNodeCount"),
                "autoscaling": as_dict(pool.get("autoscaling")),
                "management": as_dict(pool.get("management")),
                "conditions": as_list(pool.get("conditions")),
            }
        )

    autopilot = as_dict(cluster.get("autopilot"))
    return {
        "name": str(cluster.get("name") or ""),
        "location": location,
        "region": extract_region_from_location(location),
        "topology": _classify_single_cluster_topology(location),
        "status": str(cluster.get("status") or ""),
        "status_message": str(cluster.get("statusMessage") or ""),
        "current_master_version": str(cluster.get("currentMasterVersion") or ""),
        "current_node_version": str(cluster.get("currentNodeVersion") or ""),
        "current_node_count": cluster.get("currentNodeCount", 0),
        "locations": as_list(cluster.get("locations")),
        "autopilot_enabled": bool(autopilot.get("enabled", False)),
        "workload_identity_config": cluster.get("workloadIdentityConfig"),
        "network": str(cluster.get("network") or ""),
        "subnetwork": str(cluster.get("subnetwork") or ""),
        "release_channel": cluster.get("releaseChannel"),
        "node_pools": node_pools,
        "conditions": as_list(cluster.get("conditions")),
    }


def _fetch_fleet_memberships_safe(
    project_id: str,
) -> tuple[list[dict[str, Any]], bool, SubcheckWarning | None]:
    """Query GKE Hub / Fleet memberships to detect hybrid and multi-cloud clusters."""
    url = f"https://gkehub.googleapis.com/v1/projects/{project_id}/locations/global/memberships"
    try:
        data = gcp_rest_get(
            url,
            project_id,
            api_name=_GKEHUB_API,
            resource_hint="GKE Fleet memberships",
        )
    except Exception as exc:
        return [], False, exception_to_subcheck_warning("gke_fleet_memberships", exc)

    memberships: list[dict[str, Any]] = []
    has_hybrid_multicloud = False

    for raw in data.get("resources") or []:
        if not isinstance(raw, dict):
            continue
        endpoint = as_dict(raw.get("endpoint"))
        is_on_prem = isinstance(endpoint.get("onPremCluster"), dict)
        is_multi_cloud = isinstance(endpoint.get("multiCloudCluster"), dict)
        is_gke = isinstance(endpoint.get("gkeCluster"), dict)
        if is_on_prem or is_multi_cloud:
            has_hybrid_multicloud = True
            cluster_kind = "on_prem" if is_on_prem else "multi_cloud"
        elif is_gke:
            cluster_kind = "gke_cloud_native"
        else:
            cluster_kind = "unknown"

        state = as_dict(raw.get("state"))
        memberships.append(
            {
                "name": extract_resource_short_name(str(raw.get("name") or "")),
                "full_name": str(raw.get("name") or ""),
                "cluster_kind": cluster_kind,
                "state": str(state.get("code") or ""),
                "external_id": str(raw.get("externalId") or ""),
                "endpoint": endpoint,
                "last_connection_time": str(raw.get("lastConnectionTime") or ""),
            }
        )
    return memberships, has_hybrid_multicloud, None


def _fetch_k8s_namespace_error_logs_safe(
    project_id: str,
    *,
    cluster_name: str | None,
    namespaces: list[str] | None,
) -> tuple[list[dict[str, Any]], SubcheckWarning | None]:
    """Correlate recent ``k8s_container`` ERROR+ logs across one or more namespaces."""
    start_ts, _ = utc_rfc3339_lookback_bounds(lookback_minutes=30)
    clauses: list[str] = [
        'resource.type="k8s_container"',
        "severity>=ERROR",
        f'timestamp>="{start_ts}"',
    ]
    if cluster_name:
        escaped_cluster = cluster_name.replace('"', '\\"')
        clauses.append(f'resource.labels.cluster_name="{escaped_cluster}"')
    if namespaces:
        cleaned_ns = [ns.strip() for ns in namespaces if ns.strip()]
        if cleaned_ns:
            ns_expr = " OR ".join(f'"{ns.replace(chr(34), chr(92) + chr(34))}"' for ns in cleaned_ns)
            clauses.append(f"resource.labels.namespace_name=({ns_expr})")

    effective_filter = " AND ".join(clauses)
    try:
        data = gcp_logging_entries_list(
            project_id,
            log_filter=effective_filter,
            max_entries=25,
        )
    except Exception as exc:
        return [], exception_to_subcheck_warning("gke_namespace_error_logs", exc)

    raw_entries = data.get("entries")
    if not isinstance(raw_entries, list):
        return [], None
    return [normalize_log_entry(e) for e in raw_entries if isinstance(e, dict)], None


def _classify_overall_topology(
    clusters: list[dict[str, Any]],
    has_hybrid_multicloud: bool,
) -> Literal["none", "zonal", "regional", "multi_regional", "hybrid_multicloud"]:
    if has_hybrid_multicloud:
        return "hybrid_multicloud"
    if not clusters:
        return "none"
    distinct_regions = {
        str(c.get("region") or "") for c in clusters if str(c.get("region") or "").strip()
    }
    if len(distinct_regions) >= 2:
        return "multi_regional"
    if any(c.get("topology") == "regional" for c in clusters):
        return "regional"
    return "zonal"


def _handle_inspect_gke(params: InspectGkeInput) -> InspectGkeOutput:
    project_id = params.project_id
    location_filter = params.location.strip()
    warnings: list[SubcheckWarning] = []

    # Always query wildcard locations/- so passing a region (e.g., us-central1)
    # reliably discovers BOTH regional clusters AND child zonal clusters (us-central1-a).
    clusters_url = f"https://container.googleapis.com/v1/projects/{project_id}/locations/-/clusters"
    clusters_data = gcp_rest_get(
        clusters_url,
        project_id,
        api_name=_CONTAINER_API,
        resource_hint=f"GKE clusters (filter={location_filter})",
        suggested_recovery_tools=_GKE_RECOVERY_TOOLS,
    )

    matched_clusters: list[dict[str, Any]] = []
    for raw_cluster in clusters_data.get("clusters") or []:
        if not isinstance(raw_cluster, dict):
            continue
        cluster_loc = str(raw_cluster.get("location") or raw_cluster.get("zone") or "")
        if location_filter != "-":
            if not (
                cluster_loc == location_filter
                or cluster_loc.startswith(f"{location_filter}-")
            ):
                continue
        if params.cluster_name and str(raw_cluster.get("name") or "") != params.cluster_name:
            continue
        matched_clusters.append(_summarize_cluster(raw_cluster))

    fleet_memberships: list[dict[str, Any]] = []
    has_hybrid = False
    if params.include_fleet_hybrid:
        fleet_memberships, has_hybrid, fleet_warn = _fetch_fleet_memberships_safe(project_id)
        if fleet_warn is not None:
            warnings.append(fleet_warn)

    topology = _classify_overall_topology(matched_clusters, has_hybrid)

    log_cluster_filter = params.cluster_name
    if not log_cluster_filter and len(matched_clusters) == 1:
        log_cluster_filter = str(matched_clusters[0].get("name") or "") or None
    namespace_error_logs, log_warn = _fetch_k8s_namespace_error_logs_safe(
        project_id,
        cluster_name=log_cluster_filter,
        namespaces=params.namespaces,
    )
    if log_warn is not None:
        warnings.append(log_warn)

    pubsub_subscriptions: list[dict[str, Any]] = []
    if params.include_pubsub:
        pubsub_subscriptions, pubsub_warn = fetch_pubsub_subscriptions_safe(project_id)
        if pubsub_warn is not None:
            warnings.append(pubsub_warn)

    backing_databases: list[dict[str, Any]] = []
    if params.include_databases:
        backing_databases, sql_warn = fetch_cloud_sql_instances_safe(project_id)
        if sql_warn is not None:
            warnings.append(sql_warn)

    summary = (
        f"GKE inspection for project `{project_id}` (location filter `{location_filter}`): "
        f"topology={topology}, {len(matched_clusters)} cluster(s), "
        f"{len(fleet_memberships)} Fleet membership(s), "
        f"{len(namespace_error_logs)} recent k8s_container error log(s), "
        f"{len(pubsub_subscriptions)} Pub/Sub subscription(s), "
        f"{len(backing_databases)} backing database(s), {len(warnings)} sub-check warning(s)."
    )

    return InspectGkeOutput(
        project_id=project_id,
        location_filter=location_filter,
        topology_classification=topology,
        clusters=matched_clusters,
        fleet_memberships=fleet_memberships,
        namespace_error_logs=namespace_error_logs,
        pubsub_subscriptions=pubsub_subscriptions,
        backing_databases=backing_databases,
        subcheck_warnings=warnings,
        summary=summary,
    )


def inspect_gke_cluster_and_workloads(
    project_id: str,
    location: str = "-",
    cluster_name: str | None = None,
    namespaces: list[str] | None = None,
    include_fleet_hybrid: bool = True,
    include_pubsub: bool = True,
    include_databases: bool = True,
) -> dict[str, Any]:
    """Inspect Google Kubernetes Engine clusters, hybrid Fleet memberships, and dependencies read-only.

    Queries the wildcard GKE Container API ``locations/-/clusters`` endpoint and matches
    both exact locations and child zones when a region is supplied (for example,
    ``location="us-central1"`` discovers both regional ``us-central1`` and zonal
    ``us-central1-a`` clusters). Classifies cluster topology across ``zonal``,
    ``regional``, ``multi_regional``, and ``hybrid_multicloud`` (via GKE Hub Fleet
    memberships), correlates recent multi-namespace ``k8s_container`` error logs,
    and checks optional Pub/Sub subscriptions and backing Cloud SQL databases.

    Args:
        project_id: Target Google Cloud project ID (e.g., ``my-prod-project-01``).
        location: Region, zone, or ``"-"`` wildcard (defaults to ``"-"``). Supplying a
            region matches both regional clusters and clusters in child zones.
        cluster_name: Optional GKE cluster name filter.
        namespaces: Optional list of Kubernetes namespaces to filter ``k8s_container``
            error log correlation across multi-namespace applications.
        include_fleet_hybrid: When True, query GKE Hub Fleet memberships to detect
            hybrid on-premises and multi-cloud clusters.
        include_pubsub: When True, inspect project Pub/Sub subscriptions used by workloads.
        include_databases: When True, inspect backing Cloud SQL instances in the project.

    Returns:
        Dictionary validated against ``InspectGkeOutput`` containing topology classification,
        clusters, fleet_memberships, namespace_error_logs, pubsub_subscriptions,
        backing_databases, subcheck_warnings, and summary — or a ``ToolErrorResponse`` with
        actionable recovery instructions if validation or primary API calls fail.
    """
    return execute_governed_tool(
        tool_name="inspect_gke_cluster_and_workloads",
        input_model=InspectGkeInput,
        output_model=InspectGkeOutput,
        raw_args={
            "project_id": project_id,
            "location": location,
            "cluster_name": cluster_name,
            "namespaces": namespaces,
            "include_fleet_hybrid": include_fleet_hybrid,
            "include_pubsub": include_pubsub,
            "include_databases": include_databases,
        },
        handler=_handle_inspect_gke,
        suggested_recovery_tools=_GKE_RECOVERY_TOOLS,
    )
