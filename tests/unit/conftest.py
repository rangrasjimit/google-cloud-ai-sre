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

"""Shared unit-test fixtures, singleton reset hooks, and mocked HTTP/MCP helpers."""

from __future__ import annotations

import datetime
import json
from collections.abc import Callable, Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest

from app.auth import GcpAuthProvider, reset_auth_provider
from app.config import reset_settings_cache
from app.mcp_clients import clear_http_audit_hooks, set_default_mcp_transport
from app.memory.store import reset_memory_store
from app.model_router import reset_model_router
from app.observability.audit import get_audit_tracker
from app.security.pii_redactor import reset_pii_redactor
from app.security.secrets import reset_secret_provider
from app.skills_runtime.loader import reset_skill_registry
from app.tools._gcp_http import set_default_gcp_http_transport
from app.tools.remediation import reset_hitl_approval_gate

_ENV_VARS_TO_CLEAR: tuple[str, ...] = (
    "GOOGLE_CLOUD_PROJECT",
    "GOOGLE_CLOUD_LOCATION",
    "SRE_PRO_MODEL",
    "SRE_FLASH_MODEL",
    "SRE_ALLOWED_PROJECTS",
    "SRE_SECRET_MANAGER_ENABLED",
    "SRE_USE_CLOUD_DLP",
    "SRE_IMPERSONATE_SERVICE_ACCOUNT",
    "MODEL_ARMOR_TEMPLATE_ID",
    "VERTEX_AI_SEARCH_DATASTORE_ID",
    "SESSION_SERVICE_URI",
    "GOOGLE_CLOUD_AGENT_ENGINE_ID",
    "LOGS_BUCKET_NAME",
)


class FakeServiceAccountCredentials:
    """Minimal duck-typed Service Account credential for deterministic ADC testing."""

    def __init__(
        self,
        *,
        token: str = "fake-sa-access-token-12345",
        service_account_email: str = "sre-agent@demo-project-001.iam.gserviceaccount.com",
        valid: bool = True,
        refresh_error: Exception | None = None,
    ) -> None:
        self.token: str | None = token if valid else None
        self.service_account_email = service_account_email
        self.valid = valid
        self.expiry = datetime.datetime.now(datetime.UTC) + datetime.timedelta(hours=1)
        self._refresh_token = token
        self._refresh_error = refresh_error
        self.refresh_calls = 0

    def refresh(self, _request: Any) -> None:
        self.refresh_calls += 1
        if self._refresh_error is not None:
            raise self._refresh_error
        self.token = self._refresh_token
        self.valid = True
        self.expiry = datetime.datetime.now(datetime.UTC) + datetime.timedelta(hours=1)


def make_fake_auth_provider(
    *,
    token: str = "fake-sa-access-token-12345",
    service_account_email: str = "sre-agent@demo-project-001.iam.gserviceaccount.com",
) -> GcpAuthProvider:
    """Build a ``GcpAuthProvider`` backed by deterministic fake SA credentials."""
    creds = FakeServiceAccountCredentials(
        token=token,
        service_account_email=service_account_email,
    )
    return GcpAuthProvider(credentials_loader=lambda _scopes: (creds, "demo-project-001"))


def mcp_json_response(
    *,
    request_id: int = 1,
    result: dict[str, Any] | None = None,
    error: dict[str, Any] | None = None,
    status_code: int = 200,
    headers: dict[str, str] | None = None,
) -> httpx.Response:
    """Construct an ``httpx.Response`` carrying a JSON-RPC 2.0 payload."""
    body: dict[str, Any] = {"jsonrpc": "2.0", "id": request_id}
    if error is not None:
        body["error"] = error
    else:
        body["result"] = result if result is not None else {}
    resp_headers = {"content-type": "application/json", **(headers or {})}
    return httpx.Response(status_code=status_code, json=body, headers=resp_headers)


def mcp_sse_response(
    *,
    request_id: int = 1,
    result: dict[str, Any] | None = None,
    error: dict[str, Any] | None = None,
    status_code: int = 200,
    headers: dict[str, str] | None = None,
) -> httpx.Response:
    """Construct an ``httpx.Response`` carrying an SSE ``text/event-stream`` MCP payload."""
    body: dict[str, Any] = {"jsonrpc": "2.0", "id": request_id}
    if error is not None:
        body["error"] = error
    else:
        body["result"] = result if result is not None else {}
    sse_payload = f": stream keepalive\nevent: message\ndata: {json.dumps(body)}\n\n"
    resp_headers = {"content-type": "text/event-stream", **(headers or {})}
    return httpx.Response(status_code=status_code, text=sse_payload, headers=resp_headers)


def mcp_tool_content_result(
    payload: Any,
    *,
    is_error: bool = False,
    structured: bool = False,
) -> dict[str, Any]:
    """Wrap ``payload`` into a valid MCP ``tools/call`` result object."""
    if structured:
        return {"structuredContent": payload, "isError": is_error}
    text_val = payload if isinstance(payload, str) else json.dumps(payload)
    return {
        "content": [{"type": "text", "text": text_val}],
        "isError": is_error,
    }


def make_mock_tool_context(
    *,
    agent_name: str = "sre_test_agent",
    invocation_id: str = "inv-test-001",
    function_call_id: str = "call-test-001",
    tool_confirmation: Any = None,
) -> Any:
    """Create a lightweight duck-typed ADK ``ToolContext`` for unit tests."""
    confirmations_requested: list[dict[str, Any]] = []

    def _request_confirmation(*, hint: str | None = None, payload: Any = None) -> None:
        confirmations_requested.append({"hint": hint, "payload": payload})

    return SimpleNamespace(
        agent_name=agent_name,
        invocation_id=invocation_id,
        function_call_id=function_call_id,
        tool_confirmation=tool_confirmation,
        request_confirmation=_request_confirmation,
        confirmations_requested=confirmations_requested,
        state={},
    )


def make_mock_callback_context(
    *,
    agent_name: str = "sre_test_agent",
    invocation_id: str = "inv-test-001",
    state: dict[str, Any] | None = None,
) -> Any:
    """Create a lightweight duck-typed ADK ``CallbackContext`` for unit tests."""
    return SimpleNamespace(
        agent_name=agent_name,
        invocation_id=invocation_id,
        state={} if state is None else state,
    )


def _reset_all_singletons() -> None:
    reset_settings_cache()
    reset_pii_redactor(None)
    reset_auth_provider(None)
    reset_secret_provider(None)
    reset_memory_store(None)
    reset_skill_registry(None)
    reset_model_router(None)
    reset_hitl_approval_gate(None)
    set_default_gcp_http_transport(None)
    set_default_mcp_transport(None)
    clear_http_audit_hooks()
    get_audit_tracker().clear_recent_events()


@pytest.fixture(autouse=True)
def clean_sre_test_environment(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> Iterator[Path]:
    """Isolate environment variables, singletons, transports, and SQLite state per test."""
    for env_name in _ENV_VARS_TO_CLEAR:
        monkeypatch.delenv(env_name, raising=False)

    state_dir = tmp_path / "sre_state"
    monkeypatch.setenv("SRE_STATE_DIR", str(state_dir))
    monkeypatch.setenv("SRE_READ_ONLY_MODE", "true")
    monkeypatch.setenv("SRE_ALLOW_GCLOUD_CLI_TOKEN_FALLBACK", "false")
    monkeypatch.setenv("GOOGLE_CLOUD_PROJECT", "demo-project-001")
    monkeypatch.setenv("GOOGLE_CLOUD_LOCATION", "us-central1")

    _reset_all_singletons()
    try:
        yield state_dir
    finally:
        _reset_all_singletons()


@pytest.fixture
def mock_auth_provider() -> GcpAuthProvider:
    """Install and return a deterministic fake SA ``GcpAuthProvider`` singleton."""
    provider = make_fake_auth_provider()
    reset_auth_provider(provider)
    return provider


@pytest.fixture
def install_mock_transports(
    mock_auth_provider: GcpAuthProvider,
) -> Callable[[Callable[[httpx.Request], httpx.Response]], httpx.MockTransport]:
    """Install a shared ``httpx.MockTransport`` for both GCP REST and MCP calls."""
    _ = mock_auth_provider

    def _install(
        handler: Callable[[httpx.Request], httpx.Response],
    ) -> httpx.MockTransport:
        transport = httpx.MockTransport(handler)
        set_default_gcp_http_transport(transport)
        set_default_mcp_transport(transport)
        return transport

    return _install
