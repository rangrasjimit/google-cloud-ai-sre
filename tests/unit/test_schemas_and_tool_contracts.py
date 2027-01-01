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

"""Unit tests verifying tool docstrings, descriptive naming, strict JSON schemas, and guided error contracts."""

from __future__ import annotations

import inspect
import re
from collections.abc import Callable
from typing import Any

import httpx
import pytest
from pydantic import BaseModel

from app.auth import AuthError
from app.core.tool_wrapper import (
    execute_governed_tool,
    execute_governed_tool_async,
)
from app.mcp_clients.base import McpToolError
from app.schemas.common import GuidedErrorCode, ToolErrorResponse
from app.schemas.tools import (
    TOOL_SCHEMA_REGISTRY,
    ListSkillsInput,
    ListSkillsOutput,
    PromqlMcpQueryInput,
    PromqlMcpQueryOutput,
    RemediationActionInput,
    export_all_tool_json_schemas,
)
from app.skills_runtime.tools import (
    list_available_troubleshooting_skills,
    load_troubleshooting_skill_playbook,
)
from app.tools import (
    answer_gcp_developer_knowledge_query_mcp,
    get_gcp_developer_knowledge_documents_mcp,
    inspect_cloud_run_architecture,
    inspect_gce_instances_and_migs,
    inspect_gke_cluster_and_workloads,
    list_cloud_monitoring_alerts_mcp,
    list_open_gcp_support_cases,
    propose_high_stakes_remediation_action,
    query_cloud_logging_entries,
    query_cloud_monitoring_promql_mcp,
    search_gcp_developer_knowledge_mcp,
)

ALL_13_TOOLS: dict[str, Callable[..., Any]] = {
    "list_available_troubleshooting_skills": list_available_troubleshooting_skills,
    "load_troubleshooting_skill_playbook": load_troubleshooting_skill_playbook,
    "inspect_cloud_run_architecture": inspect_cloud_run_architecture,
    "inspect_gke_cluster_and_workloads": inspect_gke_cluster_and_workloads,
    "inspect_gce_instances_and_migs": inspect_gce_instances_and_migs,
    "query_cloud_monitoring_promql_mcp": query_cloud_monitoring_promql_mcp,
    "list_cloud_monitoring_alerts_mcp": list_cloud_monitoring_alerts_mcp,
    "query_cloud_logging_entries": query_cloud_logging_entries,
    "list_open_gcp_support_cases": list_open_gcp_support_cases,
    "search_gcp_developer_knowledge_mcp": search_gcp_developer_knowledge_mcp,
    "get_gcp_developer_knowledge_documents_mcp": get_gcp_developer_knowledge_documents_mcp,
    "answer_gcp_developer_knowledge_query_mcp": answer_gcp_developer_knowledge_query_mcp,
    "propose_high_stakes_remediation_action": propose_high_stakes_remediation_action,
}

BANNED_GENERIC_TOOL_NAMES: frozenset[str] = frozenset(
    {
        "search",
        "query",
        "get_data",
        "run",
        "check",
        "fetch",
        "execute",
        "list",
        "get",
        "tool",
    }
)

_SNAKE_CASE_RE = re.compile(r"^[a-z][a-z0-9]*(?:_[a-z0-9]+){2,}$")


def _extract_args_section(docstring: str) -> str:
    match = re.search(
        r"Args:\s*\n(.*?)(?:\n\s*(?:Returns|Raises|Yields|Notes|Examples):|\Z)",
        docstring,
        flags=re.DOTALL,
    )
    return match.group(1) if match else ""


def test_tool_inventory_matches_schema_registry() -> None:
    """All 13 governed SRE tools must be registered in TOOL_SCHEMA_REGISTRY."""
    assert len(ALL_13_TOOLS) == 13
    assert set(ALL_13_TOOLS.keys()) == set(TOOL_SCHEMA_REGISTRY.keys())


@pytest.mark.parametrize("tool_name,tool_fn", list(ALL_13_TOOLS.items()))
def test_tool_has_comprehensive_google_style_docstring(
    tool_name: str,
    tool_fn: Callable[..., Any],
) -> None:
    """Every tool must document its purpose, every non-tool_context parameter, and Returns."""
    doc = inspect.getdoc(tool_fn)
    assert doc is not None and len(doc) >= 120, f"{tool_name} has an overly brief docstring."
    assert "Args:" in doc, f"{tool_name} docstring missing `Args:` section."
    assert "Returns:" in doc, f"{tool_name} docstring missing `Returns:` section."

    args_section = _extract_args_section(doc)
    sig = inspect.signature(tool_fn)
    for param_name in sig.parameters:
        if param_name == "tool_context":
            continue
        assert re.search(rf"\b{re.escape(param_name)}\s*:", args_section), (
            f"{tool_name} docstring `Args:` missing parameter `{param_name}`."
        )


def test_hitl_tool_does_not_expose_confirmation_or_approver_params() -> None:
    """Security invariant: LLM must never receive human_confirmed or approver_identity parameters."""
    sig = inspect.signature(propose_high_stakes_remediation_action)
    forbidden = {"human_confirmed", "approver_identity", "approved", "bypass_hitl"}
    assert forbidden.isdisjoint(sig.parameters.keys())

    schema = RemediationActionInput.model_json_schema()
    assert forbidden.isdisjoint(schema.get("properties", {}).keys())
    assert schema.get("additionalProperties") is False


@pytest.mark.parametrize("tool_name", list(ALL_13_TOOLS.keys()))
def test_tool_name_is_specific_descriptive_snake_case(tool_name: str) -> None:
    """Tool names must use >= 3 snake_case segments and forbid generic names."""
    assert tool_name not in BANNED_GENERIC_TOOL_NAMES
    assert _SNAKE_CASE_RE.match(tool_name), f"{tool_name!r} is not >=3-segment snake_case."
    assert len(tool_name.split("_")) >= 3


def _assert_all_object_schemas_forbid_additional_properties(schema: dict[str, Any]) -> None:
    if schema.get("type") == "object" and "properties" in schema:
        assert schema.get("additionalProperties") is False
    for nested_def in schema.get("$defs", {}).values():
        if isinstance(nested_def, dict) and nested_def.get("type") == "object":
            assert nested_def.get("additionalProperties") is False


def test_export_all_tool_json_schemas_enforces_strict_contracts() -> None:
    """All 13 input and output JSON schemas must declare additionalProperties: false."""
    exported = export_all_tool_json_schemas()
    assert len(exported) == 13
    assert set(exported.keys()) == set(ALL_13_TOOLS.keys())

    for tool_name, pair in exported.items():
        assert "input_schema" in pair and "output_schema" in pair, tool_name
        _assert_all_object_schemas_forbid_additional_properties(pair["input_schema"])
        _assert_all_object_schemas_forbid_additional_properties(pair["output_schema"])


def test_extra_and_invalid_arguments_return_guided_validation_error() -> None:
    """Extra undeclared args and schema violations must return VALIDATION_ERROR without raising."""
    # Extra undeclared field via governed wrapper
    extra_err = execute_governed_tool(
        tool_name="list_available_troubleshooting_skills",
        input_model=ListSkillsInput,
        output_model=ListSkillsOutput,
        raw_args={"architecture_filter": "gke", "unexpected_extra_key": "boom"},
        handler=lambda _inp: ListSkillsOutput(skills=[], total_count=0),
        suggested_recovery_tools=["list_available_troubleshooting_skills"],
    )
    validated_extra = ToolErrorResponse.model_validate(extra_err)
    assert validated_extra.error_code == GuidedErrorCode.VALIDATION_ERROR
    assert validated_extra.recovery_steps
    assert validated_extra.next_suggested_tools

    # Invalid project_id via direct governed tool call
    invalid_project_err = inspect_cloud_run_architecture(project_id="INVALID_PROJECT!!")
    validated_proj = ToolErrorResponse.model_validate(invalid_project_err)
    assert validated_proj.error_code == GuidedErrorCode.VALIDATION_ERROR
    assert validated_proj.recovery_steps
    assert validated_proj.next_suggested_tools

    # Out-of-range lookback_minutes on PromQL tool
    invalid_range_err = query_cloud_monitoring_promql_mcp(
        project_id="demo-project-001",
        promql_query="up",
        lookback_minutes=0,
    )
    validated_range = ToolErrorResponse.model_validate(invalid_range_err)
    assert validated_range.error_code == GuidedErrorCode.VALIDATION_ERROR
    assert validated_range.recovery_steps


def _http_status_error(status_code: int, body: str) -> httpx.HTTPStatusError:
    request = httpx.Request("GET", "https://run.googleapis.com/v2/projects/demo-project-001/locations/us-central1/services")
    response = httpx.Response(status_code=status_code, text=body, request=request)
    return httpx.HTTPStatusError(f"HTTP {status_code}", request=request, response=response)


@pytest.mark.parametrize(
    "exc,expected_code,expected_http_status,expected_retryable",
    [
        (
            _http_status_error(401, '{"error":{"status":"UNAUTHENTICATED"}}'),
            GuidedErrorCode.AUTH_ERROR,
            401,
            False,
        ),
        (
            _http_status_error(403, '{"error":{"message":"Caller lacks run.services.list"}}'),
            GuidedErrorCode.PERMISSION_DENIED,
            403,
            False,
        ),
        (
            _http_status_error(
                403,
                '{"error":{"message":"Cloud Run Admin API has not been used in project demo-project-001 before or it is disabled.","details":[{"reason":"SERVICE_DISABLED"}]}}',
            ),
            GuidedErrorCode.API_DISABLED,
            403,
            False,
        ),
        (
            _http_status_error(404, '{"error":{"status":"NOT_FOUND"}}'),
            GuidedErrorCode.NOT_FOUND,
            404,
            False,
        ),
        (
            _http_status_error(429, '{"error":{"status":"RESOURCE_EXHAUSTED"}}'),
            GuidedErrorCode.RATE_LIMITED,
            429,
            True,
        ),
        (
            _http_status_error(503, '{"error":{"status":"UNAVAILABLE"}}'),
            GuidedErrorCode.UPSTREAM_ERROR,
            503,
            True,
        ),
        (
            TimeoutError("upstream deadline exceeded"),
            GuidedErrorCode.TIMEOUT,
            504,
            True,
        ),
        (
            AuthError("ADC RefreshError: token expired"),
            GuidedErrorCode.AUTH_ERROR,
            401,
            False,
        ),
        (
            McpToolError(
                "PromQL parse error in query_range",
                error_code=GuidedErrorCode.MCP_ERROR,
                http_status=200,
                next_suggested_tools=["query_cloud_logging_entries"],
            ),
            GuidedErrorCode.MCP_ERROR,
            200,
            False,
        ),
    ],
)
def test_governed_tool_converts_all_failure_classes_into_guided_recovery(
    exc: Exception,
    expected_code: GuidedErrorCode,
    expected_http_status: int,
    expected_retryable: bool,
) -> None:
    """Every failure class must yield a structured ToolErrorResponse instead of crashing."""

    def _failing_handler(_validated: BaseModel) -> Any:
        raise exc

    result = execute_governed_tool(
        tool_name="query_cloud_monitoring_promql_mcp",
        input_model=PromqlMcpQueryInput,
        output_model=PromqlMcpQueryOutput,
        raw_args={"project_id": "demo-project-001", "promql_query": "up"},
        handler=_failing_handler,
        suggested_recovery_tools=["query_cloud_logging_entries"],
    )
    err = ToolErrorResponse.model_validate(result)
    assert err.status == "error"
    assert err.error_code == expected_code
    assert err.http_status == expected_http_status
    assert err.retryable is expected_retryable
    assert len(err.recovery_steps) >= 1
    assert len(err.next_suggested_tools) >= 1
    assert err.correlation_id


@pytest.mark.asyncio
async def test_execute_governed_tool_async_enforces_schema_and_guided_error() -> None:
    """Async governed tool wrapper must also enforce strict schemas and guided recovery."""

    async def _async_fail(_validated: BaseModel) -> Any:
        raise TimeoutError("async upstream timeout")

    result = await execute_governed_tool_async(
        tool_name="query_cloud_monitoring_promql_mcp",
        input_model=PromqlMcpQueryInput,
        output_model=PromqlMcpQueryOutput,
        raw_args={"project_id": "demo-project-001", "promql_query": "up"},
        handler=_async_fail,
        suggested_recovery_tools=["list_cloud_monitoring_alerts_mcp"],
    )
    err = ToolErrorResponse.model_validate(result)
    assert err.error_code == GuidedErrorCode.TIMEOUT
    assert err.recovery_steps
    assert err.next_suggested_tools == ["list_cloud_monitoring_alerts_mcp"]
