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

"""Shared authenticated read-only GCP REST HTTP helpers and graceful sub-checks."""

from __future__ import annotations

import datetime
import re
import threading
import time
from typing import Any

import httpx

from app.auth import DEFAULT_CLOUD_PLATFORM_SCOPES, AuthError, get_auth_provider
from app.config import get_settings
from app.core.tool_wrapper import GuidedToolError, map_http_status_to_error_code
from app.mcp_clients.base import notify_http_audit_hooks
from app.observability.logging import get_logger
from app.observability.tracing import get_tracer, set_safe_span_attributes
from app.schemas.common import GuidedErrorCode, SubcheckWarning

GCP_ZONE_RE = re.compile(r"^[a-z]+-[a-z0-9]+-[a-z]$")
GCP_REGION_RE = re.compile(r"^[a-z]+-[a-z0-9]+$")

CLOUD_LOGGING_ENTRIES_LIST_URL = "https://logging.googleapis.com/v2/entries:list"
_ALLOWED_READONLY_POST_URLS = frozenset({CLOUD_LOGGING_ENTRIES_LIST_URL})
_RETRYABLE_STATUSES = frozenset({429, 503})
_MAX_RETRIES = 2
_RETRY_BASE_DELAY_SECONDS = 0.25

_logger = get_logger(__name__)
_transport_lock = threading.Lock()
_default_gcp_transport: httpx.BaseTransport | None = None


def set_default_gcp_http_transport(transport: httpx.BaseTransport | None) -> None:
    """Override the ``httpx.BaseTransport`` used for GCP REST API calls (for testing)."""
    global _default_gcp_transport
    with _transport_lock:
        _default_gcp_transport = transport


def get_default_gcp_http_transport() -> httpx.BaseTransport | None:
    """Return the currently configured default GCP REST ``httpx.BaseTransport``."""
    with _transport_lock:
        return _default_gcp_transport


def as_dict(value: Any) -> dict[str, Any]:
    """Return ``value`` if it is a ``dict``, otherwise an empty dict."""
    return value if isinstance(value, dict) else {}


def as_list(value: Any) -> list[Any]:
    """Return ``value`` if it is a ``list``, otherwise an empty list."""
    return value if isinstance(value, list) else []


def extract_resource_short_name(resource_path: str) -> str:
    """Return the trailing path segment of a GCP resource URI or self-link."""
    cleaned = resource_path.strip().rstrip("/")
    if not cleaned:
        return ""
    return cleaned.rsplit("/", 1)[-1]


def extract_region_from_location(location: str) -> str:
    """Derive the parent GCP region from either a zone or region identifier."""
    cleaned = location.strip()
    if GCP_ZONE_RE.match(cleaned):
        return cleaned.rsplit("-", 1)[0]
    return cleaned


def build_gcp_recovery_steps(
    error_code: GuidedErrorCode,
    *,
    api_name: str,
    project_id: str,
    resource_hint: str = "",
) -> list[str]:
    """Generate actionable, strictly read-only recovery instructions for a GCP API error."""
    target = f"{resource_hint} in project `{project_id}`" if resource_hint else f"project `{project_id}`"
    if error_code == GuidedErrorCode.API_DISABLED:
        return [
            f"API `{api_name}` is disabled or has not been enabled in {target}.",
            "Do not mutate project state automatically; inform the operator that this read-only API is disabled.",
            "Continue troubleshooting via alternative read-only signals (Cloud Monitoring MCP, Cloud Logging, or Developer Knowledge MCP).",
        ]
    if error_code == GuidedErrorCode.PERMISSION_DENIED:
        return [
            f"The ADC Service Account lacks read-only viewer permissions for `{api_name}` on {target}.",
            "Verify least-privilege viewer IAM bindings and roles/serviceusage.serviceUsageConsumer.",
            "Pivot to Cloud Monitoring MCP or Cloud Logging if this resource plane is restricted.",
        ]
    if error_code == GuidedErrorCode.AUTH_ERROR:
        return [
            f"OAuth2 authentication failed calling `{api_name}` on {target}.",
            "Verify attached Service Account ADC or refresh local ADC via `gcloud auth application-default login`.",
        ]
    if error_code == GuidedErrorCode.NOT_FOUND:
        return [
            f"The requested resource was not found via `{api_name}` in {target}.",
            "Retry with a broader scope (for example, omit specific service/cluster/instance names or use wildcard region scope).",
        ]
    if error_code == GuidedErrorCode.RATE_LIMITED:
        return [
            f"Quota or rate limit exceeded calling `{api_name}` on {target}; narrow the query scope and retry after backoff.",
        ]
    return [
        f"Upstream Google Cloud API `{api_name}` returned an error for {target}.",
        "Retry once or correlate incident signals using Cloud Monitoring MCP and Cloud Logging.",
    ]


def _execute_readonly_request(
    *,
    method: str,
    url: str,
    project_id: str,
    api_name: str,
    params: dict[str, Any] | None = None,
    json_body: dict[str, Any] | None = None,
    scopes: tuple[str, ...] = DEFAULT_CLOUD_PLATFORM_SCOPES,
    resource_hint: str = "",
    suggested_recovery_tools: list[str] | None = None,
) -> dict[str, Any]:
    """Execute a strictly read-only authenticated GCP REST HTTP request."""
    upper_method = method.upper()
    if upper_method == "GET":
        pass
    elif upper_method == "POST" and url in _ALLOWED_READONLY_POST_URLS:
        pass
    else:
        raise GuidedToolError(
            f"Blocked non-read-only HTTP request {upper_method} {url}.",
            error_code=GuidedErrorCode.POLICY_BLOCKED,
            retryable=False,
            recovery_steps=[
                "Only read-only GET requests and allowlisted read-only query endpoints are permitted.",
                "Use propose_high_stakes_remediation_action for any state-changing remediation proposal.",
            ],
            next_suggested_tools=suggested_recovery_tools or [],
        )

    settings = get_settings()
    tracer = get_tracer("app.tools._gcp_http")
    recovery_tools = list(suggested_recovery_tools or [])

    with tracer.start_as_current_span(f"sre.gcp_rest.{api_name}") as span:
        set_safe_span_attributes(
            span,
            {
                "http.method": upper_method,
                "gcp.api": api_name,
                "gcp.project_id": project_id,
                "url.full": url,
            },
        )

        for attempt in range(_MAX_RETRIES + 1):
            headers = get_auth_provider().get_auth_headers(
                project_id=project_id,
                scopes=scopes,
            )
            headers["Accept"] = "application/json"
            if json_body is not None:
                headers["Content-Type"] = "application/json"

            notify_http_audit_hooks(upper_method, url)

            try:
                with httpx.Client(
                    timeout=settings.sre_http_timeout_seconds,
                    transport=get_default_gcp_http_transport(),
                ) as client:
                    response = client.request(
                        upper_method,
                        url,
                        headers=headers,
                        params=params,
                        json=json_body,
                    )
            except httpx.TimeoutException as exc:
                raise GuidedToolError(
                    f"Timed out calling `{api_name}` ({upper_method} {url}): {exc}",
                    error_code=GuidedErrorCode.TIMEOUT,
                    http_status=504,
                    retryable=True,
                    recovery_steps=build_gcp_recovery_steps(
                        GuidedErrorCode.TIMEOUT,
                        api_name=api_name,
                        project_id=project_id,
                        resource_hint=resource_hint,
                    ),
                    next_suggested_tools=recovery_tools,
                ) from exc
            except httpx.RequestError as exc:
                raise GuidedToolError(
                    f"Network error calling `{api_name}` ({upper_method} {url}): {exc}",
                    error_code=GuidedErrorCode.UPSTREAM_ERROR,
                    retryable=True,
                    recovery_steps=build_gcp_recovery_steps(
                        GuidedErrorCode.UPSTREAM_ERROR,
                        api_name=api_name,
                        project_id=project_id,
                        resource_hint=resource_hint,
                    ),
                    next_suggested_tools=recovery_tools,
                ) from exc

            set_safe_span_attributes(
                span,
                {
                    "http.status_code": response.status_code,
                    "gcp.attempt": attempt + 1,
                },
            )

            if response.status_code in _RETRYABLE_STATUSES and attempt < _MAX_RETRIES:
                delay = min(_RETRY_BASE_DELAY_SECONDS * (2**attempt), 2.0)
                _logger.warning(
                    "gcp_rest_transient_retry",
                    api_name=api_name,
                    project_id=project_id,
                    http_status=response.status_code,
                    attempt=attempt + 1,
                    backoff_seconds=round(delay, 3),
                )
                time.sleep(delay)
                continue

            if response.status_code >= 400:
                body_snippet = response.text[:500]
                error_code = map_http_status_to_error_code(response.status_code, body_snippet)
                raise GuidedToolError(
                    f"GCP API `{api_name}` returned HTTP {response.status_code}: {body_snippet}",
                    error_code=error_code,
                    http_status=response.status_code,
                    retryable=response.status_code in _RETRYABLE_STATUSES,
                    recovery_steps=build_gcp_recovery_steps(
                        error_code,
                        api_name=api_name,
                        project_id=project_id,
                        resource_hint=resource_hint,
                    ),
                    next_suggested_tools=recovery_tools,
                )

            if not response.text.strip():
                return {}

            try:
                decoded = response.json()
            except ValueError as exc:
                raise GuidedToolError(
                    f"GCP API `{api_name}` returned non-JSON payload: {response.text[:300]}",
                    error_code=GuidedErrorCode.UPSTREAM_ERROR,
                    http_status=response.status_code,
                    retryable=False,
                    recovery_steps=build_gcp_recovery_steps(
                        GuidedErrorCode.UPSTREAM_ERROR,
                        api_name=api_name,
                        project_id=project_id,
                        resource_hint=resource_hint,
                    ),
                    next_suggested_tools=recovery_tools,
                ) from exc

            return decoded if isinstance(decoded, dict) else {"items": decoded}

        raise GuidedToolError(
            f"GCP API `{api_name}` exhausted retries for project `{project_id}`.",
            error_code=GuidedErrorCode.UPSTREAM_ERROR,
            retryable=True,
            recovery_steps=build_gcp_recovery_steps(
                GuidedErrorCode.UPSTREAM_ERROR,
                api_name=api_name,
                project_id=project_id,
                resource_hint=resource_hint,
            ),
            next_suggested_tools=recovery_tools,
        )


def gcp_rest_get(
    url: str,
    project_id: str,
    *,
    api_name: str,
    params: dict[str, Any] | None = None,
    scopes: tuple[str, ...] = DEFAULT_CLOUD_PLATFORM_SCOPES,
    resource_hint: str = "",
    suggested_recovery_tools: list[str] | None = None,
) -> dict[str, Any]:
    """Perform an authenticated read-only HTTP GET against a Google Cloud REST API."""
    return _execute_readonly_request(
        method="GET",
        url=url,
        project_id=project_id,
        api_name=api_name,
        params=params,
        scopes=scopes,
        resource_hint=resource_hint,
        suggested_recovery_tools=suggested_recovery_tools,
    )


def gcp_logging_entries_list(
    project_id: str,
    *,
    log_filter: str,
    max_entries: int = 50,
    order_by: str = "timestamp desc",
) -> dict[str, Any]:
    """Perform an authenticated read-only Cloud Logging ``v2/entries:list`` query."""
    return _execute_readonly_request(
        method="POST",
        url=CLOUD_LOGGING_ENTRIES_LIST_URL,
        project_id=project_id,
        api_name="logging.googleapis.com",
        json_body={
            "resourceNames": [f"projects/{project_id}"],
            "filter": log_filter,
            "orderBy": order_by,
            "pageSize": max_entries,
        },
        resource_hint="Cloud Logging entries",
        suggested_recovery_tools=[
            "query_cloud_monitoring_promql_mcp",
            "list_cloud_monitoring_alerts_mcp",
        ],
    )


def normalize_log_entry(entry: dict[str, Any]) -> dict[str, Any]:
    """Extract compact diagnostic fields from a Cloud Logging API v2 ``LogEntry``."""
    resource = as_dict(entry.get("resource"))
    payload: Any = None
    if "textPayload" in entry:
        payload = entry["textPayload"]
    elif "jsonPayload" in entry:
        payload = entry["jsonPayload"]
    elif "protoPayload" in entry:
        payload = entry["protoPayload"]

    result: dict[str, Any] = {
        "timestamp": str(entry.get("timestamp") or entry.get("receiveTimestamp") or ""),
        "severity": str(entry.get("severity") or "DEFAULT"),
        "log_name": str(entry.get("logName") or ""),
        "resource_type": str(resource.get("type") or ""),
        "resource_labels": as_dict(resource.get("labels")),
        "payload": payload,
    }
    if isinstance(entry.get("httpRequest"), dict):
        result["http_request"] = entry["httpRequest"]
    if isinstance(entry.get("trace"), str) and entry["trace"]:
        result["trace"] = entry["trace"]
    if isinstance(entry.get("insertId"), str) and entry["insertId"]:
        result["insert_id"] = entry["insertId"]
    return result


def exception_to_subcheck_warning(subcheck: str, exc: Exception) -> SubcheckWarning:
    """Convert a non-fatal optional sub-check exception into a ``SubcheckWarning``."""
    if isinstance(exc, GuidedToolError):
        return SubcheckWarning(
            subcheck=subcheck,
            error_code=exc.error_code,
            message=str(exc),
            recovery_steps=list(exc.recovery_steps),
        )
    if isinstance(exc, AuthError):
        return SubcheckWarning(
            subcheck=subcheck,
            error_code=GuidedErrorCode.AUTH_ERROR,
            message=str(exc),
            recovery_steps=list(exc.recovery_steps),
        )
    return SubcheckWarning(
        subcheck=subcheck,
        error_code=GuidedErrorCode.UPSTREAM_ERROR,
        message=f"Sub-check `{subcheck}` degraded: {type(exc).__name__}: {exc}",
        recovery_steps=[
            f"Optional sub-check `{subcheck}` could not be completed; primary inspection results remain valid."
        ],
    )


def fetch_cloud_sql_instances_safe(
    project_id: str,
) -> tuple[list[dict[str, Any]], SubcheckWarning | None]:
    """Fetch Cloud SQL instances via ``sqladmin/v1`` with graceful degradation."""
    url = f"https://sqladmin.googleapis.com/v1/projects/{project_id}/instances"
    try:
        data = gcp_rest_get(
            url,
            project_id,
            api_name="sqladmin.googleapis.com",
            resource_hint="Cloud SQL instances",
        )
    except Exception as exc:
        return [], exception_to_subcheck_warning("cloud_sql_databases", exc)

    raw_items = data.get("items")
    if not isinstance(raw_items, list):
        return [], None

    instances: list[dict[str, Any]] = []
    for item in raw_items:
        if not isinstance(item, dict):
            continue
        settings = as_dict(item.get("settings"))
        ip_cfg = as_dict(settings.get("ipConfiguration"))
        instances.append(
            {
                "name": str(item.get("name") or ""),
                "connection_name": str(item.get("connectionName") or ""),
                "database_version": str(item.get("databaseVersion") or ""),
                "region": str(item.get("region") or ""),
                "gce_zone": str(item.get("gceZone") or ""),
                "state": str(item.get("state") or ""),
                "tier": str(settings.get("tier") or ""),
                "availability_type": str(settings.get("availabilityType") or ""),
                "ipv4_enabled": ip_cfg.get("ipv4Enabled"),
                "private_network": ip_cfg.get("privateNetwork"),
                "source": "sqladmin_v1",
            }
        )
    return instances, None


def fetch_pubsub_subscriptions_safe(
    project_id: str,
) -> tuple[list[dict[str, Any]], SubcheckWarning | None]:
    """Fetch Pub/Sub subscriptions via ``pubsub/v1`` with graceful degradation."""
    url = f"https://pubsub.googleapis.com/v1/projects/{project_id}/subscriptions"
    try:
        data = gcp_rest_get(
            url,
            project_id,
            api_name="pubsub.googleapis.com",
            resource_hint="Pub/Sub subscriptions",
        )
    except Exception as exc:
        return [], exception_to_subcheck_warning("pubsub_subscriptions", exc)

    raw_subs = data.get("subscriptions")
    if not isinstance(raw_subs, list):
        return [], None

    subscriptions: list[dict[str, Any]] = []
    for sub in raw_subs:
        if not isinstance(sub, dict):
            continue
        push_cfg = as_dict(sub.get("pushConfig"))
        dlq = as_dict(sub.get("deadLetterPolicy"))
        retry = as_dict(sub.get("retryPolicy"))
        push_endpoint = str(push_cfg.get("pushEndpoint") or "")
        subscriptions.append(
            {
                "name": extract_resource_short_name(str(sub.get("name") or "")),
                "full_name": str(sub.get("name") or ""),
                "topic": extract_resource_short_name(str(sub.get("topic") or "")),
                "delivery_mode": "push" if push_endpoint else "pull",
                "push_endpoint": push_endpoint,
                "ack_deadline_seconds": sub.get("ackDeadlineSeconds"),
                "state": str(sub.get("state") or ""),
                "dead_letter_topic": dlq.get("deadLetterTopic"),
                "max_delivery_attempts": dlq.get("maxDeliveryAttempts"),
                "retry_policy": retry or None,
                "filter": str(sub.get("filter") or ""),
            }
        )
    return subscriptions, None


def utc_rfc3339_lookback_bounds(lookback_minutes: int) -> tuple[str, str]:
    """Return ``(start_rfc3339, end_rfc3339)`` UTC bounds for ``lookback_minutes``."""
    now = datetime.datetime.now(datetime.UTC)
    start = now - datetime.timedelta(minutes=lookback_minutes)
    return (
        start.isoformat().replace("+00:00", "Z"),
        now.isoformat().replace("+00:00", "Z"),
    )
