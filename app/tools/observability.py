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

"""Read-only Cloud Monitoring MCP (PromQL & alerts) and Cloud Logging tools."""

from __future__ import annotations

from typing import Any

from app.core.tool_wrapper import execute_governed_tool
from app.mcp_clients.base import McpToolError
from app.mcp_clients.cloud_monitoring import CloudMonitoringMcpClient
from app.schemas.common import SubcheckWarning
from app.schemas.tools import (
    AlertsMcpInput,
    AlertsMcpOutput,
    CloudLoggingQueryInput,
    CloudLoggingQueryOutput,
    PromqlMcpQueryInput,
    PromqlMcpQueryOutput,
)
from app.tools._gcp_http import (
    exception_to_subcheck_warning,
    gcp_logging_entries_list,
    normalize_log_entry,
    utc_rfc3339_lookback_bounds,
)

_MONITORING_RECOVERY_TOOLS = [
    "query_cloud_logging_entries",
    "inspect_cloud_run_architecture",
    "inspect_gke_cluster_and_workloads",
    "inspect_gce_instances_and_migs",
]
_LOGGING_RECOVERY_TOOLS = [
    "query_cloud_monitoring_promql_mcp",
    "list_cloud_monitoring_alerts_mcp",
    "list_open_gcp_support_cases",
]


def _mcp_exception_to_warning(subcheck: str, exc: Exception) -> SubcheckWarning:
    if isinstance(exc, McpToolError):
        return SubcheckWarning(
            subcheck=subcheck,
            error_code=exc.error_code,
            message=str(exc),
            recovery_steps=list(exc.recovery_steps),
        )
    return exception_to_subcheck_warning(subcheck, exc)


def _handle_query_promql(params: PromqlMcpQueryInput) -> PromqlMcpQueryOutput:
    start_ts, end_ts = utc_rfc3339_lookback_bounds(params.lookback_minutes)
    step = f"{params.step_seconds}s"
    client = CloudMonitoringMcpClient(default_project_id=params.project_id)
    series = client.query_range(
        params.project_id,
        query=params.promql_query,
        start=start_ts,
        end=end_ts,
        step=step,
    )
    summary = (
        f"Cloud Monitoring MCP PromQL query for project `{params.project_id}` "
        f"(window={params.lookback_minutes}m, step={step}) returned {len(series)} time series."
    )
    return PromqlMcpQueryOutput(
        project_id=params.project_id,
        promql_query=params.promql_query,
        start_time=start_ts,
        end_time=end_ts,
        step=step,
        series_count=len(series),
        series=series,
        auth_mode=client.last_auth_mode,
        summary=summary,
    )


def _handle_list_alerts(params: AlertsMcpInput) -> AlertsMcpOutput:
    client = CloudMonitoringMcpClient(default_project_id=params.project_id)
    alert_policies: list[dict[str, Any]] = []
    active_alerts: list[dict[str, Any]] = []
    warnings: list[SubcheckWarning] = []
    errors: list[Exception] = []
    attempted = 0

    if params.include_policies:
        attempted += 1
        try:
            alert_policies = client.list_alert_policies(
                params.project_id,
                filter_expression=params.filter_expression,
                page_size=params.page_size,
            )
        except Exception as exc:
            errors.append(exc)
            warnings.append(_mcp_exception_to_warning("list_alert_policies", exc))

    if params.include_active_alerts:
        attempted += 1
        try:
            active_alerts = client.list_alerts(
                params.project_id,
                filter_expression=params.filter_expression,
                page_size=params.page_size,
            )
        except Exception as exc:
            errors.append(exc)
            warnings.append(_mcp_exception_to_warning("list_alerts", exc))

    if attempted > 0 and len(errors) == attempted:
        raise errors[0]

    summary = (
        f"Cloud Monitoring MCP alerts lookup for project `{params.project_id}`: "
        f"{len(alert_policies)} alert policy/policies, {len(active_alerts)} active alert(s), "
        f"{len(warnings)} sub-check warning(s)."
    )
    return AlertsMcpOutput(
        project_id=params.project_id,
        alert_policies=alert_policies,
        active_alerts=active_alerts,
        subcheck_warnings=warnings,
        auth_mode=client.last_auth_mode,
        summary=summary,
    )


def _handle_query_logging(params: CloudLoggingQueryInput) -> CloudLoggingQueryOutput:
    start_ts, _ = utc_rfc3339_lookback_bounds(params.lookback_minutes)
    clauses: list[str] = [f'timestamp>="{start_ts}"']
    if params.min_severity != "DEFAULT":
        clauses.append(f"severity>={params.min_severity}")
    if params.log_filter.strip():
        clauses.append(f"({params.log_filter.strip()})")
    effective_filter = " AND ".join(clauses)

    data = gcp_logging_entries_list(
        params.project_id,
        log_filter=effective_filter,
        max_entries=params.max_entries,
    )
    raw_entries = data.get("entries")
    entries = (
        [normalize_log_entry(e) for e in raw_entries if isinstance(e, dict)]
        if isinstance(raw_entries, list)
        else []
    )
    summary = (
        f"Cloud Logging query for project `{params.project_id}` "
        f"(min_severity={params.min_severity}, lookback={params.lookback_minutes}m) "
        f"returned {len(entries)} entry/entries."
    )
    return CloudLoggingQueryOutput(
        project_id=params.project_id,
        effective_filter=effective_filter,
        entry_count=len(entries),
        entries=entries,
        summary=summary,
    )


def query_cloud_monitoring_promql_mcp(
    project_id: str,
    promql_query: str,
    lookback_minutes: int = 30,
    step_seconds: int = 60,
) -> dict[str, Any]:
    """Execute a read-only PromQL range query via the Google Cloud Monitoring MCP server.

    Authenticates with Application Default Credentials / Service Account OAuth2 tokens
    against ``https://monitoring.googleapis.com/mcp`` (``query_range`` tool) and returns
    normalized Prometheus time series for Cloud Run, GKE, GCE, Load Balancer, or database
    diagnostics.

    Args:
        project_id: Target Google Cloud project ID (e.g., ``my-prod-project-01``).
        promql_query: Read-only PromQL expression to evaluate across the lookback window.
        lookback_minutes: Lookback duration in minutes ending at current UTC time (1 to 10080).
        step_seconds: PromQL evaluation step resolution in seconds (10 to 3600).

    Returns:
        Dictionary validated against ``PromqlMcpQueryOutput`` containing series, series_count,
        query bounds, auth_mode, and summary — or a ``ToolErrorResponse`` with actionable
        recovery instructions if validation or MCP invocation fails.
    """
    return execute_governed_tool(
        tool_name="query_cloud_monitoring_promql_mcp",
        input_model=PromqlMcpQueryInput,
        output_model=PromqlMcpQueryOutput,
        raw_args={
            "project_id": project_id,
            "promql_query": promql_query,
            "lookback_minutes": lookback_minutes,
            "step_seconds": step_seconds,
        },
        handler=_handle_query_promql,
        suggested_recovery_tools=_MONITORING_RECOVERY_TOOLS,
    )


def list_cloud_monitoring_alerts_mcp(
    project_id: str,
    include_policies: bool = True,
    include_active_alerts: bool = True,
    filter_expression: str | None = None,
    page_size: int = 50,
) -> dict[str, Any]:
    """List Cloud Monitoring alert policies and active alert incidents read-only via MCP.

    Authenticates with Application Default Credentials / Service Account OAuth2 tokens
    against ``https://monitoring.googleapis.com/mcp``, invoking ``list_alert_policies``
    and ``list_alerts``. If one sub-call fails while the other succeeds, degrades
    gracefully via ``subcheck_warnings``.

    Args:
        project_id: Target Google Cloud project ID (e.g., ``my-prod-project-01``).
        include_policies: When True, fetch configured alerting policies via ``list_alert_policies``.
        include_active_alerts: When True, fetch active alert incidents via ``list_alerts``.
        filter_expression: Optional Cloud Monitoring alert filter expression.
        page_size: Maximum number of policies or alerts returned per MCP request (1 to 200).

    Returns:
        Dictionary validated against ``AlertsMcpOutput`` containing alert_policies,
        active_alerts, subcheck_warnings, auth_mode, and summary — or a ``ToolErrorResponse``
        with guided recovery steps on failure.
    """
    return execute_governed_tool(
        tool_name="list_cloud_monitoring_alerts_mcp",
        input_model=AlertsMcpInput,
        output_model=AlertsMcpOutput,
        raw_args={
            "project_id": project_id,
            "include_policies": include_policies,
            "include_active_alerts": include_active_alerts,
            "filter_expression": filter_expression,
            "page_size": page_size,
        },
        handler=_handle_list_alerts,
        suggested_recovery_tools=_MONITORING_RECOVERY_TOOLS,
    )


def query_cloud_logging_entries(
    project_id: str,
    log_filter: str = "",
    lookback_minutes: int = 30,
    max_entries: int = 50,
    min_severity: str = "ERROR",
) -> dict[str, Any]:
    """Query Google Cloud Logging entries strictly read-only with automatic PII redaction.

    Invokes the read-only ``POST https://logging.googleapis.com/v2/entries:list`` query API
    combining a UTC lookback window, severity threshold, and optional filter clause. All
    returned log payloads are automatically scrubbed for PII and credentials before return.

    Args:
        project_id: Target Google Cloud project ID (e.g., ``my-prod-project-01``).
        log_filter: Optional Cloud Logging filter expression (e.g., ``resource.type="k8s_container"``).
        lookback_minutes: Lookback window in minutes ending at current UTC time (1 to 10080).
        max_entries: Maximum number of log entries to return (1 to 200).
        min_severity: Minimum Cloud Logging severity threshold (``DEFAULT``, ``DEBUG``, ``INFO``,
            ``NOTICE``, ``WARNING``, ``ERROR``, ``CRITICAL``, ``ALERT``, or ``EMERGENCY``).

    Returns:
        Dictionary validated against ``CloudLoggingQueryOutput`` containing effective_filter,
        entry_count, PII-redacted entries, and summary — or a ``ToolErrorResponse`` with
        actionable recovery steps on failure.
    """
    return execute_governed_tool(
        tool_name="query_cloud_logging_entries",
        input_model=CloudLoggingQueryInput,
        output_model=CloudLoggingQueryOutput,
        raw_args={
            "project_id": project_id,
            "log_filter": log_filter,
            "lookback_minutes": lookback_minutes,
            "max_entries": max_entries,
            "min_severity": min_severity,
        },
        handler=_handle_query_logging,
        suggested_recovery_tools=_LOGGING_RECOVERY_TOOLS,
    )
