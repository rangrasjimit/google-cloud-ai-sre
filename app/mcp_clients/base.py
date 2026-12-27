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

"""Streamable HTTP JSON-RPC 2.0 / SSE MCP client and ADK McpToolset builder."""

from __future__ import annotations

import itertools
import json
import threading
import time
from collections.abc import Callable
from typing import Any

import httpx
from google.adk.agents.readonly_context import ReadonlyContext
from google.adk.tools.mcp_tool import McpToolset
from google.adk.tools.mcp_tool.mcp_session_manager import StreamableHTTPConnectionParams

from app.auth import DEFAULT_CLOUD_PLATFORM_SCOPES, GcpAuthProvider, get_auth_provider
from app.config import get_settings
from app.core.tool_wrapper import map_http_status_to_error_code
from app.observability.logging import get_logger
from app.observability.tracing import get_tracer, set_safe_span_attributes
from app.schemas.common import GuidedErrorCode

MCP_PROTOCOL_VERSION = "2025-03-26"
_RETRYABLE_HTTP_STATUSES = frozenset({429, 503})
_DEFAULT_MAX_RETRIES = 2
_DEFAULT_RETRY_BASE_DELAY_SECONDS = 0.3

HttpAuditHook = Callable[[str, str], None]

_logger = get_logger(__name__)
_audit_lock = threading.Lock()
_http_audit_hooks: list[HttpAuditHook] = []
_transport_lock = threading.Lock()
_default_mcp_transport: httpx.BaseTransport | None = None


def register_http_audit_hook(hook: HttpAuditHook) -> None:
    """Register a process-wide read-only audit hook invoked as ``hook(method, url)``."""
    with _audit_lock:
        if hook not in _http_audit_hooks:
            _http_audit_hooks.append(hook)


def unregister_http_audit_hook(hook: HttpAuditHook) -> None:
    """Unregister a previously registered HTTP audit hook."""
    with _audit_lock:
        if hook in _http_audit_hooks:
            _http_audit_hooks.remove(hook)


def clear_http_audit_hooks() -> None:
    """Remove all registered HTTP audit hooks."""
    with _audit_lock:
        _http_audit_hooks.clear()


def notify_http_audit_hooks(method: str, url: str) -> None:
    """Invoke all registered HTTP audit hooks for an outbound request."""
    with _audit_lock:
        hooks = list(_http_audit_hooks)
    for hook in hooks:
        hook(method, url)


def set_default_mcp_transport(transport: httpx.BaseTransport | None) -> None:
    """Override the default ``httpx.BaseTransport`` used by MCP clients (for testing)."""
    global _default_mcp_transport
    with _transport_lock:
        _default_mcp_transport = transport


def get_default_mcp_transport() -> httpx.BaseTransport | None:
    """Return the currently configured default MCP ``httpx.BaseTransport``, if any."""
    with _transport_lock:
        return _default_mcp_transport


class McpToolError(Exception):
    """Structured MCP transport, protocol, or remote tool error for guided LLM recovery.

    Exposes ``error_code``, ``recovery_steps``, ``http_status``, ``retryable``,
    and ``next_suggested_tools`` for seamless integration with
    ``app.core.tool_wrapper.execute_governed_tool``.
    """

    def __init__(
        self,
        message: str,
        *,
        error_code: GuidedErrorCode = GuidedErrorCode.MCP_ERROR,
        http_status: int | None = None,
        retryable: bool = False,
        recovery_steps: list[str] | None = None,
        next_suggested_tools: list[str] | None = None,
    ) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.http_status = http_status
        self.retryable = retryable
        self.recovery_steps = recovery_steps or [
            "Verify the MCP server URL, query arguments, and OAuth2 ADC/Service Account permissions.",
            "Continue the investigation using secondary read-only observability or inspection tools.",
        ]
        self.next_suggested_tools = next_suggested_tools or []


def _extract_mcp_text_content(result: dict[str, Any]) -> str:
    """Concatenate human-readable text items from an MCP ``result.content`` array."""
    content = result.get("content")
    if not isinstance(content, list):
        return ""
    parts: list[str] = []
    for item in content:
        if isinstance(item, dict):
            text = item.get("text")
            if isinstance(text, str) and text.strip():
                parts.append(text.strip())
    return "\n".join(parts)


def unpack_mcp_tool_result(result: dict[str, Any]) -> Any:
    """Unpack structured or JSON-encoded content from an MCP ``tools/call`` result."""
    structured = result.get("structuredContent")
    if structured is not None:
        return structured

    content = result.get("content")
    if isinstance(content, list):
        parsed_items: list[Any] = []
        raw_texts: list[str] = []
        for item in content:
            if not isinstance(item, dict):
                continue
            item_type = item.get("type")
            if item_type == "json" and "json" in item:
                parsed_items.append(item["json"])
                continue
            text = item.get("text")
            if isinstance(text, str):
                stripped = text.strip()
                if stripped:
                    raw_texts.append(stripped)
                    if stripped.startswith(("{", "[")):
                        try:
                            parsed_items.append(json.loads(stripped))
                            continue
                        except json.JSONDecodeError:
                            pass
        if len(parsed_items) == 1 and len(raw_texts) <= 1:
            return parsed_items[0]
        if parsed_items:
            return parsed_items
        if raw_texts:
            return "\n\n".join(raw_texts)
    return result


def _parse_sse_jsonrpc_messages(body_text: str) -> list[dict[str, Any]]:
    """Parse one or more JSON-RPC 2.0 payloads from an SSE ``text/event-stream`` body."""
    messages: list[dict[str, Any]] = []
    data_lines: list[str] = []

    def _flush() -> None:
        if not data_lines:
            return
        payload = "\n".join(data_lines).strip()
        data_lines.clear()
        if not payload or payload == "[DONE]":
            return
        try:
            decoded = json.loads(payload)
        except json.JSONDecodeError:
            return
        if isinstance(decoded, dict):
            messages.append(decoded)

    for raw_line in body_text.splitlines():
        line = raw_line.rstrip("\r")
        if not line:
            _flush()
            continue
        if line.startswith(":"):
            continue
        if line.startswith("data:"):
            data_lines.append(line[5:].lstrip(" "))
    _flush()
    return messages


def _classify_mcp_error_code(message: str, rpc_code: int | None = None) -> GuidedErrorCode:
    """Classify a JSON-RPC or MCP tool error message into a ``GuidedErrorCode``."""
    lowered = message.lower()
    if (
        "service_disabled" in lowered
        or "has not been used in project" in lowered
        or "api has not been used" in lowered
        or "it is disabled" in lowered
    ):
        return GuidedErrorCode.API_DISABLED
    if "permission denied" in lowered or "permission_denied" in lowered or "forbidden" in lowered:
        return GuidedErrorCode.PERMISSION_DENIED
    if "unauthenticated" in lowered or "invalid credentials" in lowered or "unauthorized" in lowered:
        return GuidedErrorCode.AUTH_ERROR
    if "not found" in lowered or "not_found" in lowered:
        return GuidedErrorCode.NOT_FOUND
    if "rate limit" in lowered or "resource_exhausted" in lowered or "quota" in lowered:
        return GuidedErrorCode.RATE_LIMITED
    if "deadline" in lowered or "timed out" in lowered or "timeout" in lowered:
        return GuidedErrorCode.TIMEOUT
    if rpc_code == -32602:
        return GuidedErrorCode.VALIDATION_ERROR
    return GuidedErrorCode.MCP_ERROR


def _recovery_steps_for_mcp_error(
    error_code: GuidedErrorCode,
    *,
    server_url: str,
    tool_name: str | None = None,
) -> list[str]:
    target = f"{server_url} (tool `{tool_name}`)" if tool_name else server_url
    if error_code == GuidedErrorCode.API_DISABLED:
        return [
            f"The Google Cloud MCP API backing {target} is not enabled for the target project.",
            "Continue troubleshooting with alternative read-only telemetry sources (Cloud Logging or direct architecture inspection).",
            "Do not mutate the project automatically; report the disabled API to the operator.",
        ]
    if error_code == GuidedErrorCode.PERMISSION_DENIED:
        return [
            f"Verify the ADC Service Account has roles/mcp.toolUser and least-privilege viewer IAM roles required by {target}.",
            "Verify the billing/quota project header (X-Goog-User-Project) grants serviceusage.services.use.",
        ]
    if error_code == GuidedErrorCode.AUTH_ERROR:
        return [
            f"Refresh ADC or Service Account OAuth2 credentials before retrying {target}.",
            "Ensure OAuth2 Bearer authentication is used (never replace ADC credentials with a static API key).",
        ]
    if error_code == GuidedErrorCode.RATE_LIMITED:
        return [
            f"MCP server {target} rate-limited the request; retry with a shorter lookback window or smaller page size.",
        ]
    if error_code == GuidedErrorCode.VALIDATION_ERROR:
        return [
            f"Check the argument schema and syntax sent to {target} (for example, PromQL syntax or document resource names).",
        ]
    return [
        f"Review the MCP response error from {target} and adjust query parameters before retrying.",
        "Correlate findings using secondary read-only tools such as Cloud Logging or direct resource inspection.",
    ]


class StreamableHttpMcpClient:
    """Streamable HTTP JSON-RPC 2.0 MCP client authenticated via Google Cloud ADC/SA.

    Supports both ``application/json`` and ``text/event-stream`` (SSE) server responses,
    translates HTTP 200 JSON-RPC ``error`` payloads and MCP ``isError: true`` tool results
    into structured :class:`McpToolError` exceptions, and retries transient HTTP 429/503
    failures with bounded exponential backoff.
    """

    def __init__(
        self,
        *,
        server_url: str,
        scopes: tuple[str, ...] = DEFAULT_CLOUD_PLATFORM_SCOPES,
        default_project_id: str | None = None,
        auth_provider: GcpAuthProvider | None = None,
        timeout_seconds: float | None = None,
        max_retries: int = _DEFAULT_MAX_RETRIES,
        retry_base_delay_seconds: float = _DEFAULT_RETRY_BASE_DELAY_SECONDS,
        transport: httpx.BaseTransport | None = None,
        request_audit_hook: HttpAuditHook | None = None,
        suggested_recovery_tools: list[str] | None = None,
    ) -> None:
        settings = get_settings()
        self._server_url = server_url
        self._scopes = scopes
        self._default_project_id = (
            default_project_id if default_project_id is not None else settings.google_cloud_project
        )
        self._auth_provider = auth_provider
        self._timeout_seconds = (
            timeout_seconds if timeout_seconds is not None else settings.sre_http_timeout_seconds
        )
        self._max_retries = max(0, max_retries)
        self._retry_base_delay_seconds = max(0.0, retry_base_delay_seconds)
        self._transport = transport
        self._request_audit_hook = request_audit_hook
        self._suggested_recovery_tools = list(suggested_recovery_tools or [])
        self._id_counter = itertools.count(1)
        self._session_id: str | None = None
        self._lock = threading.Lock()
        self._last_auth_mode = "uninitialized"

    @property
    def server_url(self) -> str:
        """Return the configured MCP Streamable HTTP endpoint URL."""
        return self._server_url

    @property
    def last_auth_mode(self) -> str:
        """Return the ADC authentication mode used on the latest MCP request."""
        return self._last_auth_mode

    def _resolve_auth_provider(self) -> GcpAuthProvider:
        return self._auth_provider if self._auth_provider is not None else get_auth_provider()

    def _resolve_transport(self) -> httpx.BaseTransport | None:
        return self._transport if self._transport is not None else get_default_mcp_transport()

    def _next_request_id(self) -> int:
        with self._lock:
            return next(self._id_counter)

    def _build_headers(self, project_id: str | None) -> dict[str, str]:
        provider = self._resolve_auth_provider()
        effective_project = (project_id or self._default_project_id or "").strip()
        headers = provider.get_auth_headers(
            project_id=effective_project,
            scopes=self._scopes,
        )
        self._last_auth_mode = provider.last_auth_mode
        headers["Content-Type"] = "application/json"
        headers["Accept"] = "application/json, text/event-stream"
        headers["MCP-Protocol-Version"] = MCP_PROTOCOL_VERSION
        if self._session_id:
            headers["Mcp-Session-Id"] = self._session_id
        return headers

    def _parse_response_payload(
        self,
        response: httpx.Response,
        *,
        request_id: int,
        tool_name: str | None,
    ) -> dict[str, Any]:
        content_type = response.headers.get("content-type", "").lower()
        body_text = response.text

        if "text/event-stream" in content_type or body_text.lstrip().startswith("data:"):
            messages = _parse_sse_jsonrpc_messages(body_text)
            if not messages:
                raise McpToolError(
                    f"MCP SSE stream from {self._server_url} contained no valid JSON-RPC payload.",
                    error_code=GuidedErrorCode.MCP_ERROR,
                    http_status=response.status_code,
                    retryable=True,
                    recovery_steps=_recovery_steps_for_mcp_error(
                        GuidedErrorCode.MCP_ERROR,
                        server_url=self._server_url,
                        tool_name=tool_name,
                    ),
                    next_suggested_tools=self._suggested_recovery_tools,
                )
            for msg in messages:
                if msg.get("id") == request_id and ("result" in msg or "error" in msg):
                    return msg
            for msg in reversed(messages):
                if "result" in msg or "error" in msg:
                    return msg
            return messages[-1]

        try:
            decoded = response.json()
        except ValueError as exc:
            raise McpToolError(
                f"MCP server {self._server_url} returned non-JSON response: {body_text[:300]}",
                error_code=GuidedErrorCode.MCP_ERROR,
                http_status=response.status_code,
                retryable=False,
                recovery_steps=_recovery_steps_for_mcp_error(
                    GuidedErrorCode.MCP_ERROR,
                    server_url=self._server_url,
                    tool_name=tool_name,
                ),
                next_suggested_tools=self._suggested_recovery_tools,
            ) from exc

        if not isinstance(decoded, dict):
            raise McpToolError(
                f"MCP server {self._server_url} returned unexpected JSON root type: {type(decoded).__name__}",
                error_code=GuidedErrorCode.MCP_ERROR,
                http_status=response.status_code,
                retryable=False,
                recovery_steps=_recovery_steps_for_mcp_error(
                    GuidedErrorCode.MCP_ERROR,
                    server_url=self._server_url,
                    tool_name=tool_name,
                ),
                next_suggested_tools=self._suggested_recovery_tools,
            )
        return decoded

    def _rpc_request(
        self,
        method: str,
        params: dict[str, Any],
        *,
        project_id: str | None = None,
        tool_name: str | None = None,
    ) -> dict[str, Any]:
        request_id = self._next_request_id()
        rpc_body: dict[str, Any] = {
            "jsonrpc": "2.0",
            "id": request_id,
            "method": method,
            "params": params,
        }
        tracer = get_tracer("app.mcp_clients.base")

        with tracer.start_as_current_span(f"sre.mcp.{method}") as span:
            set_safe_span_attributes(
                span,
                {
                    "mcp.server_url": self._server_url,
                    "mcp.method": method,
                    "mcp.tool_name": tool_name,
                    "gcp.project_id": project_id or self._default_project_id,
                },
            )
            last_error: McpToolError | None = None
            for attempt in range(self._max_retries + 1):
                headers = self._build_headers(project_id)
                if self._request_audit_hook is not None:
                    self._request_audit_hook("POST", self._server_url)
                notify_http_audit_hooks("POST", self._server_url)

                try:
                    with httpx.Client(
                        timeout=self._timeout_seconds,
                        transport=self._resolve_transport(),
                    ) as client:
                        response = client.post(
                            self._server_url,
                            headers=headers,
                            json=rpc_body,
                        )
                except httpx.TimeoutException as exc:
                    raise McpToolError(
                        f"MCP request `{method}` to {self._server_url} timed out: {exc}",
                        error_code=GuidedErrorCode.TIMEOUT,
                        http_status=504,
                        retryable=True,
                        recovery_steps=_recovery_steps_for_mcp_error(
                            GuidedErrorCode.TIMEOUT,
                            server_url=self._server_url,
                            tool_name=tool_name,
                        ),
                        next_suggested_tools=self._suggested_recovery_tools,
                    ) from exc
                except httpx.RequestError as exc:
                    raise McpToolError(
                        f"Network error calling MCP `{method}` at {self._server_url}: {exc}",
                        error_code=GuidedErrorCode.UPSTREAM_ERROR,
                        retryable=True,
                        recovery_steps=_recovery_steps_for_mcp_error(
                            GuidedErrorCode.UPSTREAM_ERROR,
                            server_url=self._server_url,
                            tool_name=tool_name,
                        ),
                        next_suggested_tools=self._suggested_recovery_tools,
                    ) from exc

                session_hdr = response.headers.get("mcp-session-id")
                if session_hdr:
                    self._session_id = session_hdr

                set_safe_span_attributes(
                    span,
                    {
                        "http.status_code": response.status_code,
                        "mcp.auth_mode": self._last_auth_mode,
                        "mcp.attempt": attempt + 1,
                    },
                )

                if response.status_code in _RETRYABLE_HTTP_STATUSES and attempt < self._max_retries:
                    delay = self._compute_retry_delay(response, attempt)
                    _logger.warning(
                        "mcp_transient_http_retry",
                        server_url=self._server_url,
                        method=method,
                        tool_name=tool_name,
                        http_status=response.status_code,
                        attempt=attempt + 1,
                        backoff_seconds=round(delay, 3),
                    )
                    if delay > 0:
                        time.sleep(delay)
                    continue

                if response.status_code >= 400:
                    body_snippet = response.text[:500]
                    error_code = map_http_status_to_error_code(response.status_code, body_snippet)
                    last_error = McpToolError(
                        f"MCP HTTP {response.status_code} from {self._server_url}: {body_snippet}",
                        error_code=error_code,
                        http_status=response.status_code,
                        retryable=response.status_code in _RETRYABLE_HTTP_STATUSES,
                        recovery_steps=_recovery_steps_for_mcp_error(
                            error_code,
                            server_url=self._server_url,
                            tool_name=tool_name,
                        ),
                        next_suggested_tools=self._suggested_recovery_tools,
                    )
                    raise last_error

                payload = self._parse_response_payload(
                    response,
                    request_id=request_id,
                    tool_name=tool_name,
                )

                if "error" in payload and payload["error"] is not None:
                    err_obj = payload["error"]
                    if isinstance(err_obj, dict):
                        rpc_code_raw = err_obj.get("code")
                        rpc_code = rpc_code_raw if isinstance(rpc_code_raw, int) else None
                        err_msg = str(err_obj.get("message") or err_obj)
                    else:
                        rpc_code = None
                        err_msg = str(err_obj)
                    error_code = _classify_mcp_error_code(err_msg, rpc_code=rpc_code)
                    raise McpToolError(
                        f"MCP JSON-RPC error ({rpc_code}) from {self._server_url}: {err_msg}",
                        error_code=error_code,
                        http_status=response.status_code,
                        retryable=error_code in (GuidedErrorCode.RATE_LIMITED, GuidedErrorCode.TIMEOUT),
                        recovery_steps=_recovery_steps_for_mcp_error(
                            error_code,
                            server_url=self._server_url,
                            tool_name=tool_name,
                        ),
                        next_suggested_tools=self._suggested_recovery_tools,
                    )

                if "result" not in payload or payload["result"] is None:
                    raise McpToolError(
                        f"MCP server {self._server_url} returned malformed JSON-RPC response "
                        f"missing both 'result' and 'error' fields (keys={sorted(payload.keys())}).",
                        error_code=GuidedErrorCode.MCP_ERROR,
                        http_status=response.status_code,
                        retryable=True,
                        recovery_steps=_recovery_steps_for_mcp_error(
                            GuidedErrorCode.MCP_ERROR,
                            server_url=self._server_url,
                            tool_name=tool_name,
                        ),
                        next_suggested_tools=self._suggested_recovery_tools,
                    )

                result = payload["result"]
                if not isinstance(result, dict):
                    return {"value": result}

                if result.get("isError") is True:
                    err_text = _extract_mcp_text_content(result) or json.dumps(result, default=str)[:400]
                    error_code = _classify_mcp_error_code(err_text)
                    raise McpToolError(
                        f"MCP tool `{tool_name or method}` returned isError=true: {err_text}",
                        error_code=error_code,
                        http_status=response.status_code,
                        retryable=error_code in (GuidedErrorCode.RATE_LIMITED, GuidedErrorCode.TIMEOUT),
                        recovery_steps=_recovery_steps_for_mcp_error(
                            error_code,
                            server_url=self._server_url,
                            tool_name=tool_name,
                        ),
                        next_suggested_tools=self._suggested_recovery_tools,
                    )
                return result

            if last_error is not None:
                raise last_error
            raise McpToolError(
                f"MCP request `{method}` to {self._server_url} exhausted retries.",
                error_code=GuidedErrorCode.UPSTREAM_ERROR,
                retryable=True,
                recovery_steps=_recovery_steps_for_mcp_error(
                    GuidedErrorCode.UPSTREAM_ERROR,
                    server_url=self._server_url,
                    tool_name=tool_name,
                ),
                next_suggested_tools=self._suggested_recovery_tools,
            )

    def _compute_retry_delay(self, response: httpx.Response, attempt: int) -> float:
        retry_after = response.headers.get("retry-after")
        if retry_after:
            try:
                parsed = float(retry_after)
                if parsed >= 0:
                    return min(parsed, 5.0)
            except ValueError:
                pass
        return min(self._retry_base_delay_seconds * float(2**attempt), 5.0)

    def initialize(self, project_id: str | None = None) -> dict[str, Any]:
        """Perform an MCP ``initialize`` handshake with protocol version ``2025-03-26``."""
        return self._rpc_request(
            "initialize",
            {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {
                    "name": "gcp-ai-sre-agent",
                    "version": "0.1.0",
                },
            },
            project_id=project_id,
        )

    def list_tools(self, project_id: str | None = None) -> list[dict[str, Any]]:
        """List available read-only tools advertised by the MCP server."""
        result = self._rpc_request("tools/list", {}, project_id=project_id)
        raw_tools = result.get("tools", [])
        if isinstance(raw_tools, list):
            return [item for item in raw_tools if isinstance(item, dict)]
        return []

    def call_tool(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        project_id: str | None = None,
    ) -> dict[str, Any]:
        """Invoke a remote MCP tool via JSON-RPC 2.0 ``tools/call``."""
        return self._rpc_request(
            "tools/call",
            {
                "name": tool_name,
                "arguments": arguments,
            },
            project_id=project_id,
            tool_name=tool_name,
        )


def build_adk_mcp_toolset(
    server_url: str,
    project_id: str,
    scopes: tuple[str, ...] = DEFAULT_CLOUD_PLATFORM_SCOPES,
    tool_filter: list[str] | None = None,
    *,
    auth_provider: GcpAuthProvider | None = None,
) -> McpToolset:
    """Build an ADK-native ``McpToolset`` using Streamable HTTP and ADC/SA OAuth2 headers.

    Authenticates via ``GcpAuthProvider.get_auth_headers`` (OAuth2 Bearer token +
    ``X-Goog-User-Project``) so credentials are refreshed dynamically per request
    with zero static API keys.
    """
    settings = get_settings()
    resolved_project = project_id.strip() or settings.google_cloud_project

    def _header_provider(_readonly_context: ReadonlyContext) -> dict[str, str]:
        provider = auth_provider if auth_provider is not None else get_auth_provider()
        headers = provider.get_auth_headers(project_id=resolved_project, scopes=scopes)
        headers["MCP-Protocol-Version"] = MCP_PROTOCOL_VERSION
        return headers

    return McpToolset(
        connection_params=StreamableHTTPConnectionParams(
            url=server_url,
            timeout=settings.sre_http_timeout_seconds,
        ),
        tool_filter=tool_filter,
        header_provider=_header_provider,
    )
