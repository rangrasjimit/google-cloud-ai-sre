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

"""Unit tests for ADC Service Account auth paths, Streamable HTTP MCP clients, and ADK McpToolset."""

from __future__ import annotations

import datetime
import json
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from google.adk.tools.mcp_tool import McpToolset
from google.auth import compute_engine, impersonated_credentials
from google.auth import exceptions as google_auth_exceptions
from google.oauth2 import service_account

from app.auth import AuthError, GcpAuthProvider, reset_auth_provider
from app.config import SreAgentSettings
from app.mcp_clients import (
    CloudMonitoringMcpClient,
    DeveloperKnowledgeMcpClient,
    McpToolError,
    StreamableHttpMcpClient,
    build_adk_mcp_toolset,
    register_http_audit_hook,
)
from app.schemas.common import GuidedErrorCode, ToolErrorResponse
from app.tools import query_cloud_monitoring_promql_mcp
from tests.unit.conftest import (
    FakeServiceAccountCredentials,
    make_fake_auth_provider,
    mcp_json_response,
    mcp_sse_response,
    mcp_tool_content_result,
)


class _FakeComputeMetadataSaCredentials(compute_engine.Credentials):
    """Stub compute_engine.Credentials simulating attached metadata Service Account ADC."""

    def __init__(self) -> None:
        self.token = "metadata-sa-bearer-token-999"
        self.expiry = datetime.datetime.now(datetime.UTC) + datetime.timedelta(hours=1)
        self._service_account_email = "agent-sa@demo-project-001.iam.gserviceaccount.com"

    @property
    def valid(self) -> bool:
        return bool(self.token)

    def refresh(self, _request: Any) -> None:
        self.token = "metadata-sa-bearer-token-999"


class _FakeKeyfileSaCredentials(service_account.Credentials):
    """Stub service_account.Credentials simulating GOOGLE_APPLICATION_CREDENTIALS SA file."""

    def __init__(self) -> None:
        self.token = "keyfile-sa-bearer-token-777"
        self.expiry = datetime.datetime.now(datetime.UTC) + datetime.timedelta(hours=1)
        self._service_account_email = "ci-sa@demo-project-001.iam.gserviceaccount.com"

    @property
    def valid(self) -> bool:
        return bool(self.token)

    def refresh(self, _request: Any) -> None:
        self.token = "keyfile-sa-bearer-token-777"


def test_gcp_auth_provider_metadata_service_account_adc() -> None:
    """Path 1: Attached metadata Service Account ADC classifies as service_account_adc."""
    provider = GcpAuthProvider(
        settings=SreAgentSettings(),
        credentials_loader=lambda _scopes: (_FakeComputeMetadataSaCredentials(), "demo-project-001"),
    )
    token, mode = provider.get_access_token()
    assert token == "metadata-sa-bearer-token-999"
    assert mode == "service_account_adc"
    headers = provider.get_auth_headers("demo-project-001")
    assert headers == {
        "Authorization": "Bearer metadata-sa-bearer-token-999",
        "X-Goog-User-Project": "demo-project-001",
    }


def test_gcp_auth_provider_keyfile_service_account_adc() -> None:
    """Path 2: GOOGLE_APPLICATION_CREDENTIALS SA keyfile classifies as service_account_adc."""
    provider = GcpAuthProvider(
        settings=SreAgentSettings(),
        credentials_loader=lambda _scopes: (_FakeKeyfileSaCredentials(), "demo-project-001"),
    )
    token, mode = provider.get_access_token()
    assert token == "keyfile-sa-bearer-token-777"
    assert mode == "service_account_adc"
    assert provider.last_auth_mode == "service_account_adc"


def test_gcp_auth_provider_impersonated_service_account(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Path 3: SRE_IMPERSONATE_SERVICE_ACCOUNT wraps source creds in impersonated SA."""
    captured_target: dict[str, Any] = {}

    class _FakeImpersonatedCredentials:
        def __init__(
            self,
            *,
            source_credentials: Any,
            target_principal: str,
            target_scopes: list[str],
            lifetime: int,
        ) -> None:
            captured_target["principal"] = target_principal
            captured_target["scopes"] = target_scopes
            captured_target["lifetime"] = lifetime
            self.source_credentials = source_credentials
            self.token: str | None = None
            self.valid = False
            self.expiry: datetime.datetime | None = None

        def refresh(self, _request: Any) -> None:
            self.token = "impersonated-sa-token-888"
            self.valid = True
            self.expiry = datetime.datetime.now(datetime.UTC) + datetime.timedelta(hours=1)

    monkeypatch.setattr(
        impersonated_credentials,
        "Credentials",
        _FakeImpersonatedCredentials,
    )
    settings = SreAgentSettings(
        sre_impersonate_service_account="sre-readonly@demo-project-001.iam.gserviceaccount.com"
    )
    provider = GcpAuthProvider(
        settings=settings,
        credentials_loader=lambda _scopes: (FakeServiceAccountCredentials(), "demo-project-001"),
    )
    token, mode = provider.get_access_token()
    assert token == "impersonated-sa-token-888"
    assert mode == "impersonated_service_account"
    assert captured_target["principal"] == "sre-readonly@demo-project-001.iam.gserviceaccount.com"


def test_gcp_auth_provider_refresh_error_returns_guided_auth_error_when_fallback_disabled() -> None:
    """When fallback is False (default), ADC RefreshError must raise AuthError -> guided AUTH_ERROR."""
    broken_creds = FakeServiceAccountCredentials(
        valid=False,
        refresh_error=google_auth_exceptions.RefreshError("Reauthentication is needed"),
    )
    provider = GcpAuthProvider(
        settings=SreAgentSettings(sre_allow_gcloud_cli_token_fallback=False),
        credentials_loader=lambda _scopes: (broken_creds, "demo-project-001"),
    )
    with pytest.raises(AuthError) as exc_info:
        provider.get_access_token()
    assert exc_info.value.error_code == "AUTH_ERROR"
    assert exc_info.value.recovery_steps

    # Verify governed tool converts AuthError into structured AUTH_ERROR recovery without crashing.
    reset_auth_provider(provider)
    resp = query_cloud_monitoring_promql_mcp(project_id="demo-project-001", promql_query="up")
    err = ToolErrorResponse.model_validate(resp)
    assert err.error_code == GuidedErrorCode.AUTH_ERROR
    assert err.recovery_steps


def test_gcp_auth_provider_opt_in_gcloud_fallback() -> None:
    """When opt-in SRE_ALLOW_GCLOUD_CLI_TOKEN_FALLBACK=True, RefreshError uses CLI runner."""
    broken_creds = FakeServiceAccountCredentials(
        valid=False,
        refresh_error=google_auth_exceptions.RefreshError("Expired local ADC"),
    )
    provider = GcpAuthProvider(
        settings=SreAgentSettings(sre_allow_gcloud_cli_token_fallback=True),
        credentials_loader=lambda _scopes: (broken_creds, "demo-project-001"),
        gcloud_token_runner=lambda: "gcloud-cli-token-readonly-555",
    )
    token, mode = provider.get_access_token()
    assert token == "gcloud-cli-token-readonly-555"
    assert mode == "gcloud_cli_fallback"


def test_streamable_http_mcp_client_headers_json_and_sse_and_audit_hook() -> None:
    """StreamableHttpMcpClient must send OAuth2 Bearer + User-Project (no API key) & parse JSON/SSE."""
    seen_requests: list[httpx.Request] = []
    audited: list[tuple[str, str]] = []
    register_http_audit_hook(lambda m, u: audited.append((m, u)))

    def _handler(request: httpx.Request) -> httpx.Response:
        seen_requests.append(request)
        body = json.loads(request.content.decode("utf-8"))
        req_id = int(body["id"])
        method = body["method"]
        if method == "initialize":
            return mcp_json_response(
                request_id=req_id,
                result={"protocolVersion": "2025-03-26", "capabilities": {}},
                headers={"mcp-session-id": "sess-xyz"},
            )
        if method == "tools/list":
            return mcp_sse_response(
                request_id=req_id,
                result={"tools": [{"name": "query_range"}, {"name": "list_alerts"}]},
            )
        return mcp_sse_response(
            request_id=req_id,
            result=mcp_tool_content_result({"ok": True}),
        )

    client = StreamableHttpMcpClient(
        server_url="https://monitoring.googleapis.com/mcp",
        auth_provider=make_fake_auth_provider(token="oauth-sa-token-abc"),
        transport=httpx.MockTransport(_handler),
        retry_base_delay_seconds=0.0,
    )

    init_res = client.initialize(project_id="demo-project-001")
    assert init_res["protocolVersion"] == "2025-03-26"

    tools = client.list_tools(project_id="demo-project-001")
    assert [t["name"] for t in tools] == ["query_range", "list_alerts"]

    assert len(seen_requests) == 2
    for req in seen_requests:
        assert req.headers["authorization"] == "Bearer oauth-sa-token-abc"
        assert req.headers["x-goog-user-project"] == "demo-project-001"
        assert "x-goog-api-key" not in {k.lower() for k in req.headers}
        assert req.headers["mcp-protocol-version"] == "2025-03-26"
    assert seen_requests[1].headers["mcp-session-id"] == "sess-xyz"
    assert audited == [
        ("POST", "https://monitoring.googleapis.com/mcp"),
        ("POST", "https://monitoring.googleapis.com/mcp"),
    ]


@pytest.mark.parametrize(
    "response_factory,expected_code",
    [
        (
            lambda rid: mcp_json_response(
                request_id=rid,
                error={"code": -32602, "message": "Invalid PromQL syntax"},
            ),
            GuidedErrorCode.VALIDATION_ERROR,
        ),
        (
            lambda rid: mcp_json_response(
                request_id=rid,
                result=mcp_tool_content_result(
                    "PERMISSION_DENIED: caller lacks monitoring.timeSeries.list",
                    is_error=True,
                ),
            ),
            GuidedErrorCode.PERMISSION_DENIED,
        ),
        (
            lambda rid: mcp_sse_response(
                request_id=rid,
                result=mcp_tool_content_result(
                    "SERVICE_DISABLED: API has not been used in project demo-project-001",
                    is_error=True,
                ),
            ),
            GuidedErrorCode.API_DISABLED,
        ),
    ],
)
def test_streamable_http_mcp_client_translates_jsonrpc_and_is_error_payloads(
    response_factory: Any,
    expected_code: GuidedErrorCode,
) -> None:
    """HTTP 200 JSON-RPC errors and MCP result.isError=true must raise structured McpToolError."""

    def _handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        return response_factory(int(body["id"]))

    client = StreamableHttpMcpClient(
        server_url="https://monitoring.googleapis.com/mcp",
        auth_provider=make_fake_auth_provider(),
        transport=httpx.MockTransport(_handler),
        retry_base_delay_seconds=0.0,
    )
    with pytest.raises(McpToolError) as exc_info:
        client.call_tool("query_range", {"name": "projects/demo-project-001"}, project_id="demo-project-001")
    assert exc_info.value.error_code == expected_code
    assert exc_info.value.recovery_steps


def test_streamable_http_mcp_client_retries_transient_429_and_503() -> None:
    """Transient HTTP 429/503 responses must retry and succeed within max_retries."""
    attempts = 0

    def _handler(request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        body = json.loads(request.content.decode("utf-8"))
        if attempts == 1:
            return httpx.Response(status_code=429, text="rate limited")
        if attempts == 2:
            return httpx.Response(status_code=503, text="service unavailable")
        return mcp_json_response(
            request_id=int(body["id"]),
            result=mcp_tool_content_result({"data": {"result": [{"metric": {"job": "api"}}]}}),
        )

    client = CloudMonitoringMcpClient(
        auth_provider=make_fake_auth_provider(),
        transport=httpx.MockTransport(_handler),
        max_retries=2,
        retry_base_delay_seconds=0.0,
    )
    series = client.query_range(
        "demo-project-001",
        query="up",
        start="2026-12-27T19:00:00Z",
        end="2026-12-27T19:30:00Z",
    )
    assert attempts == 3
    assert len(series) == 1
    assert series[0]["metric"]["job"] == "api"


def test_developer_knowledge_and_cloud_monitoring_mcp_clients_parse_responses() -> None:
    """DeveloperKnowledgeMcpClient and CloudMonitoringMcpClient must normalize tool outputs."""

    def _dev_handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        tool_name = body["params"]["name"]
        rid = int(body["id"])
        if tool_name == "search_documents":
            return mcp_json_response(
                request_id=rid,
                result=mcp_tool_content_result(
                    {
                        "results": [
                            {
                                "parent": "documents/docs.cloud.google.com/run/docs/troubleshooting",
                                "id": "chunk-1",
                                "content": "503 errors occur when Serverless NEG backend closes connections.",
                            }
                        ]
                    }
                ),
            )
        if tool_name == "get_documents":
            return mcp_sse_response(
                request_id=rid,
                result=mcp_tool_content_result(
                    {
                        "documents": [
                            {
                                "name": "documents/docs.cloud.google.com/run/docs/troubleshooting",
                                "content": "# Troubleshooting Cloud Run\nCheck concurrency and SQL pools.",
                            }
                        ]
                    }
                ),
            )
        return mcp_json_response(
            request_id=rid,
            result=mcp_tool_content_result(
                {
                    "answerText": "Use query_range with start, end, and step.",
                    "citedDocuments": [
                        {"document": "documents/docs.cloud.google.com/monitoring/docs/use-monitoring-mcp"}
                    ],
                }
            ),
        )

    dev_client = DeveloperKnowledgeMcpClient(
        auth_provider=make_fake_auth_provider(),
        transport=httpx.MockTransport(_dev_handler),
        retry_base_delay_seconds=0.0,
    )
    chunks = dev_client.search_documents("Cloud Run 503 Serverless NEG", project_id="demo-project-001")
    assert len(chunks) == 1
    assert chunks[0]["parent"] == "documents/docs.cloud.google.com/run/docs/troubleshooting"

    docs = dev_client.get_documents(
        ["documents/docs.cloud.google.com/run/docs/troubleshooting"],
        project_id="demo-project-001",
    )
    assert len(docs) == 1
    assert "Troubleshooting Cloud Run" in docs[0]["content"]

    answer, citations = dev_client.answer_query("How does query_range work?", project_id="demo-project-001")
    assert answer == "Use query_range with start, end, and step."
    assert "answerText" not in answer
    assert "documents/docs.cloud.google.com/monitoring/docs/use-monitoring-mcp" in citations

    def _mon_handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        tool_name = body["params"]["name"]
        rid = int(body["id"])
        if tool_name == "list_alert_policies":
            return mcp_json_response(
                request_id=rid,
                result=mcp_tool_content_result(
                    {"alertPolicies": [{"name": "projects/demo-project-001/alertPolicies/1", "displayName": "Container Uptime"}]}
                ),
            )
        return mcp_json_response(
            request_id=rid,
            result=mcp_tool_content_result(
                {"alerts": [{"name": "projects/demo-project-001/alerts/99", "state": "OPEN"}]}
            ),
        )

    mon_client = CloudMonitoringMcpClient(
        auth_provider=make_fake_auth_provider(),
        transport=httpx.MockTransport(_mon_handler),
        retry_base_delay_seconds=0.0,
    )
    policies = mon_client.list_alert_policies("demo-project-001")
    alerts = mon_client.list_alerts("demo-project-001")
    assert policies[0]["displayName"] == "Container Uptime"
    assert alerts[0]["state"] == "OPEN"


def test_build_adk_mcp_toolset_attaches_dynamic_oauth2_header_provider() -> None:
    """build_adk_mcp_toolset must return an ADK McpToolset with ADC Bearer header_provider."""
    fake_auth = make_fake_auth_provider(token="adk-mcp-oauth-token-42")
    toolset = build_adk_mcp_toolset(
        server_url="https://monitoring.googleapis.com/mcp",
        project_id="demo-project-001",
        tool_filter=["query_range", "list_alert_policies", "list_alerts"],
        auth_provider=fake_auth,
    )
    assert isinstance(toolset, McpToolset)
    header_provider = getattr(toolset, "_header_provider", None)
    assert callable(header_provider)
    headers = header_provider(SimpleNamespace())
    assert headers["Authorization"] == "Bearer adk-mcp-oauth-token-42"
    assert headers["X-Goog-User-Project"] == "demo-project-001"
    assert headers["MCP-Protocol-Version"] == "2025-03-26"
    assert "x-goog-api-key" not in {k.lower() for k in headers}
