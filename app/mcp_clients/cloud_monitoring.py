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

"""Client for the Google Cloud Monitoring MCP server (PromQL & alerts)."""

from __future__ import annotations

from typing import Any

import httpx

from app.auth import GcpAuthProvider
from app.config import get_settings
from app.mcp_clients.base import (
    HttpAuditHook,
    StreamableHttpMcpClient,
    unpack_mcp_tool_result,
)

CLOUD_MONITORING_MCP_SCOPES: tuple[str, ...] = (
    "https://www.googleapis.com/auth/monitoring.read",
    "https://www.googleapis.com/auth/cloud-platform",
)


def _extract_dict_list(unpacked: Any, candidate_keys: tuple[str, ...]) -> list[dict[str, Any]]:
    """Extract a normalized list of dicts from an unpacked MCP response payload."""
    if isinstance(unpacked, dict):
        data_section = unpacked.get("data")
        if isinstance(data_section, dict):
            nested = data_section.get("result")
            if isinstance(nested, list):
                return [item for item in nested if isinstance(item, dict)]
        for key in candidate_keys:
            val = unpacked.get(key)
            if isinstance(val, list):
                return [item for item in val if isinstance(item, dict)]
        return []
    if isinstance(unpacked, list):
        collected: list[dict[str, Any]] = []
        for entry in unpacked:
            if isinstance(entry, dict):
                sub = _extract_dict_list(entry, candidate_keys)
                if sub:
                    collected.extend(sub)
                else:
                    collected.append(entry)
        return collected
    return []


class CloudMonitoringMcpClient(StreamableHttpMcpClient):
    """Streamable HTTP client for ``https://monitoring.googleapis.com/mcp``."""

    def __init__(
        self,
        *,
        server_url: str | None = None,
        default_project_id: str | None = None,
        auth_provider: GcpAuthProvider | None = None,
        timeout_seconds: float | None = None,
        max_retries: int = 2,
        retry_base_delay_seconds: float = 0.3,
        transport: httpx.BaseTransport | None = None,
        request_audit_hook: HttpAuditHook | None = None,
    ) -> None:
        settings = get_settings()
        super().__init__(
            server_url=server_url or settings.monitoring_mcp_url,
            scopes=CLOUD_MONITORING_MCP_SCOPES,
            default_project_id=default_project_id,
            auth_provider=auth_provider,
            timeout_seconds=timeout_seconds,
            max_retries=max_retries,
            retry_base_delay_seconds=retry_base_delay_seconds,
            transport=transport,
            request_audit_hook=request_audit_hook,
            suggested_recovery_tools=[
                "query_cloud_logging_entries",
                "inspect_cloud_run_architecture",
                "inspect_gke_cluster_and_workloads",
                "inspect_gce_instances_and_migs",
            ],
        )

    def query_range(
        self,
        project_id: str,
        *,
        query: str,
        start: str,
        end: str,
        step: str = "60s",
        location: str = "global",
        timeout: str | None = None,
    ) -> list[dict[str, Any]]:
        """Execute a PromQL range query via Cloud Monitoring MCP ``query_range``."""
        arguments: dict[str, Any] = {
            "name": f"projects/{project_id}",
            "query": query,
            "start": start,
            "end": end,
            "step": step,
            "location": location,
        }
        if timeout:
            arguments["timeout"] = timeout

        raw_result = self.call_tool("query_range", arguments, project_id=project_id)
        unpacked = unpack_mcp_tool_result(raw_result)
        return _extract_dict_list(unpacked, ("result", "series", "timeSeries", "items"))

    def list_timeseries(
        self,
        project_id: str,
        *,
        filter_expression: str,
        interval: dict[str, str],
        view: str = "FULL",
    ) -> list[dict[str, Any]]:
        """Query Cloud Monitoring time series via MCP ``list_timeseries``."""
        raw_result = self.call_tool(
            "list_timeseries",
            {
                "name": f"projects/{project_id}",
                "filter": filter_expression,
                "interval": interval,
                "view": view,
            },
            project_id=project_id,
        )
        unpacked = unpack_mcp_tool_result(raw_result)
        return _extract_dict_list(unpacked, ("timeSeries", "series", "items"))

    def list_alert_policies(
        self,
        project_id: str,
        *,
        filter_expression: str | None = None,
        order_by: str | None = None,
        page_size: int = 50,
        page_token: str | None = None,
    ) -> list[dict[str, Any]]:
        """List Cloud Monitoring alert policies via MCP ``list_alert_policies``."""
        arguments: dict[str, Any] = {
            "name": f"projects/{project_id}",
            "pageSize": page_size,
        }
        if filter_expression:
            arguments["filter"] = filter_expression
        if order_by:
            arguments["orderBy"] = order_by
        if page_token:
            arguments["pageToken"] = page_token

        raw_result = self.call_tool("list_alert_policies", arguments, project_id=project_id)
        unpacked = unpack_mcp_tool_result(raw_result)
        return _extract_dict_list(unpacked, ("alertPolicies", "policies", "items"))

    def get_alert_policy(
        self,
        policy_name: str,
        *,
        project_id: str,
    ) -> dict[str, Any]:
        """Fetch a single Cloud Monitoring alert policy via MCP ``get_alert_policy``."""
        raw_result = self.call_tool(
            "get_alert_policy",
            {"name": policy_name},
            project_id=project_id,
        )
        unpacked = unpack_mcp_tool_result(raw_result)
        return unpacked if isinstance(unpacked, dict) else {"value": unpacked}

    def list_alerts(
        self,
        project_id: str,
        *,
        filter_expression: str | None = None,
        order_by: str | None = None,
        page_size: int = 50,
        page_token: str | None = None,
    ) -> list[dict[str, Any]]:
        """List active/recent Cloud Monitoring alerts via MCP ``list_alerts``."""
        arguments: dict[str, Any] = {
            "parent": f"projects/{project_id}",
            "pageSize": page_size,
        }
        if filter_expression:
            arguments["filter"] = filter_expression
        if order_by:
            arguments["orderBy"] = order_by
        if page_token:
            arguments["pageToken"] = page_token

        raw_result = self.call_tool("list_alerts", arguments, project_id=project_id)
        unpacked = unpack_mcp_tool_result(raw_result)
        return _extract_dict_list(unpacked, ("alerts", "incidents", "items"))

    def get_alert(
        self,
        alert_name: str,
        *,
        project_id: str,
    ) -> dict[str, Any]:
        """Fetch a single Cloud Monitoring alert incident via MCP ``get_alert``."""
        raw_result = self.call_tool(
            "get_alert",
            {"name": alert_name},
            project_id=project_id,
        )
        unpacked = unpack_mcp_tool_result(raw_result)
        return unpacked if isinstance(unpacked, dict) else {"value": unpacked}
