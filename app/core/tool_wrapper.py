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

"""DRY governed tool execution wrapper enforcing schemas, audit, tracing, PII scrubbing, and guided errors."""

from __future__ import annotations

import asyncio
import time
from collections.abc import Awaitable, Callable, Mapping
from typing import Any, TypeVar

import httpx
from opentelemetry.trace import Status, StatusCode
from pydantic import BaseModel, ValidationError

from app.auth import AuthError
from app.observability.audit import get_audit_tracker
from app.observability.logging import get_logger
from app.observability.tracing import (
    get_current_trace_context,
    get_tracer,
    set_safe_span_attributes,
)
from app.schemas.common import GuidedErrorCode, ToolErrorResponse
from app.security.pii_redactor import get_pii_redactor

TInput = TypeVar("TInput", bound=BaseModel)
TOutput = TypeVar("TOutput", bound=BaseModel)

_logger = get_logger(__name__)


class GuidedToolError(Exception):
    """Structured exception carrying guided recovery metadata for the LLM."""

    def __init__(
        self,
        message: str,
        *,
        error_code: GuidedErrorCode = GuidedErrorCode.UPSTREAM_ERROR,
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
            "Inspect the error details and verify target project, region, and IAM viewer permissions."
        ]
        self.next_suggested_tools = next_suggested_tools or []


def map_http_status_to_error_code(status_code: int, response_text: str = "") -> GuidedErrorCode:
    """Classify an HTTP status code and body snippet into a ``GuidedErrorCode``."""
    lowered = response_text.lower()
    if status_code == 401:
        return GuidedErrorCode.AUTH_ERROR
    if status_code == 403:
        if (
            "service_disabled" in lowered
            or "api has not been used" in lowered
            or "has not been used in project" in lowered
            or "it is disabled" in lowered
            or "accessnotconfigured" in lowered
        ):
            return GuidedErrorCode.API_DISABLED
        return GuidedErrorCode.PERMISSION_DENIED
    if status_code == 404:
        return GuidedErrorCode.NOT_FOUND
    if status_code == 429:
        return GuidedErrorCode.RATE_LIMITED
    if 500 <= status_code < 600:
        return GuidedErrorCode.UPSTREAM_ERROR
    return GuidedErrorCode.UPSTREAM_ERROR


def _default_recovery_steps_for_code(
    error_code: GuidedErrorCode,
    *,
    tool_name: str,
    http_status: int | None = None,
) -> list[str]:
    if error_code == GuidedErrorCode.VALIDATION_ERROR:
        return [
            f"Correct the arguments passed to `{tool_name}` so they match its strict input schema.",
            "Ensure project IDs match ^[a-z][a-z0-9-]{4,28}[a-z0-9]$ and omit undeclared extra keys.",
        ]
    if error_code == GuidedErrorCode.AUTH_ERROR:
        return [
            "Verify Application Default Credentials (ADC) or the attached Vertex AI Service Account.",
            "For local development, run `gcloud auth application-default login` or configure GOOGLE_APPLICATION_CREDENTIALS.",
        ]
    if error_code == GuidedErrorCode.API_DISABLED:
        return [
            "The required Google Cloud API is not enabled in the target project.",
            "Continue troubleshooting with alternative observability signals (Cloud Monitoring MCP, Cloud Logging, or Developer Knowledge MCP).",
            "Do not mutate the project automatically; inform the operator which read-only API is disabled.",
        ]
    if error_code == GuidedErrorCode.PERMISSION_DENIED:
        return [
            "Verify the Service Account holds the required least-privilege read-only IAM viewer role on the target project.",
            "Cross-check active Cloud Monitoring alerts or Cloud Logging entries if a specific resource API is restricted.",
        ]
    if error_code == GuidedErrorCode.NOT_FOUND:
        return [
            "Verify the resource name, project ID, and region/zone scope.",
            "Retry with a broader wildcard or region scope (e.g., location='-' for GKE or omitting instance_name/service_name).",
        ]
    if error_code == GuidedErrorCode.RATE_LIMITED:
        return [
            "Reduce query lookback window or page size and retry after a short backoff.",
            "Narrow filters (e.g., specify resource.type or service/cluster name) to lower API quota consumption.",
        ]
    if error_code == GuidedErrorCode.TIMEOUT:
        return [
            "Retry with a shorter lookback window or narrower filter expression.",
            "Correlate symptoms using alternative read-only telemetry sources.",
        ]
    if error_code == GuidedErrorCode.MCP_ERROR:
        return [
            "Check MCP query syntax (e.g., valid PromQL expression or Developer Knowledge document name).",
            "Fallback to Cloud Logging or direct architecture inspection tools if the MCP backend returned an error.",
        ]
    if error_code == GuidedErrorCode.POLICY_BLOCKED:
        return [
            "Respect the SRE safety guardrail and avoid out-of-scope projects or mutating actions.",
            "Use read-only diagnostic tools or request out-of-band human confirmation via propose_high_stakes_remediation_action.",
        ]
    status_hint = f" (HTTP {http_status})" if http_status is not None else ""
    return [
        f"Upstream service returned an error{status_hint}; retry once or pivot to secondary observability signals.",
        "Record the error and explain the partial diagnostic coverage in the final Root Cause Analysis.",
    ]


def _extract_target_project(raw_args: Mapping[str, Any]) -> str | None:
    project_id = raw_args.get("project_id")
    if isinstance(project_id, str) and project_id.strip():
        return project_id.strip()
    project_ids = raw_args.get("project_ids")
    if isinstance(project_ids, list) and project_ids:
        first = project_ids[0]
        if isinstance(first, str) and first.strip():
            return first.strip()
    return None


def _coerce_error_code(raw_code: Any) -> GuidedErrorCode:
    if isinstance(raw_code, GuidedErrorCode):
        return raw_code
    if isinstance(raw_code, str):
        try:
            return GuidedErrorCode(raw_code)
        except ValueError:
            return GuidedErrorCode.UPSTREAM_ERROR
    return GuidedErrorCode.INTERNAL_ERROR


def _map_exception_to_error_response(
    exc: Exception,
    *,
    tool_name: str,
    correlation_id: str,
    trace_id: str,
    suggested_recovery_tools: list[str] | None = None,
) -> ToolErrorResponse:
    redactor = get_pii_redactor()
    fallback_tools = list(suggested_recovery_tools or [])

    if isinstance(exc, ValidationError):
        issues: list[str] = []
        for err in exc.errors()[:5]:
            loc = ".".join(str(part) for part in err.get("loc", ()))
            msg = str(err.get("msg", "invalid value"))
            issues.append(f"{loc}: {msg}" if loc else msg)
        summary = "; ".join(issues) or str(exc)
        return ToolErrorResponse(
            tool_name=tool_name,
            error_code=GuidedErrorCode.VALIDATION_ERROR,
            error_message=redactor.redact_text(f"Schema validation failed for {tool_name}: {summary}"),
            retryable=False,
            recovery_steps=_default_recovery_steps_for_code(
                GuidedErrorCode.VALIDATION_ERROR, tool_name=tool_name
            ),
            next_suggested_tools=fallback_tools,
            correlation_id=correlation_id,
            trace_id=trace_id,
        )

    if isinstance(exc, AuthError):
        return ToolErrorResponse(
            tool_name=tool_name,
            error_code=GuidedErrorCode.AUTH_ERROR,
            error_message=redactor.redact_text(str(exc)),
            http_status=exc.http_status,
            retryable=False,
            recovery_steps=[redactor.redact_text(s) for s in exc.recovery_steps],
            next_suggested_tools=fallback_tools,
            correlation_id=correlation_id,
            trace_id=trace_id,
        )

    if isinstance(exc, GuidedToolError):
        steps = [redactor.redact_text(s) for s in exc.recovery_steps] or _default_recovery_steps_for_code(
            exc.error_code, tool_name=tool_name, http_status=exc.http_status
        )
        return ToolErrorResponse(
            tool_name=tool_name,
            error_code=exc.error_code,
            error_message=redactor.redact_text(str(exc)),
            http_status=exc.http_status,
            retryable=exc.retryable,
            recovery_steps=steps,
            next_suggested_tools=list(exc.next_suggested_tools or fallback_tools),
            correlation_id=correlation_id,
            trace_id=trace_id,
        )

    if isinstance(exc, httpx.HTTPStatusError):
        status_code = exc.response.status_code
        body_snippet = exc.response.text[:400] if exc.response is not None else ""
        error_code = map_http_status_to_error_code(status_code, body_snippet)
        retryable = status_code in (429, 500, 502, 503, 504)
        message = f"HTTP {status_code} from upstream API during {tool_name}: {body_snippet or str(exc)}"
        return ToolErrorResponse(
            tool_name=tool_name,
            error_code=error_code,
            error_message=redactor.redact_text(message),
            http_status=status_code,
            retryable=retryable,
            recovery_steps=_default_recovery_steps_for_code(
                error_code, tool_name=tool_name, http_status=status_code
            ),
            next_suggested_tools=fallback_tools,
            correlation_id=correlation_id,
            trace_id=trace_id,
        )

    if isinstance(exc, (httpx.TimeoutException, TimeoutError, asyncio.TimeoutError)):
        return ToolErrorResponse(
            tool_name=tool_name,
            error_code=GuidedErrorCode.TIMEOUT,
            error_message=redactor.redact_text(f"Request timed out during {tool_name}: {exc}"),
            http_status=504,
            retryable=True,
            recovery_steps=_default_recovery_steps_for_code(
                GuidedErrorCode.TIMEOUT, tool_name=tool_name, http_status=504
            ),
            next_suggested_tools=fallback_tools,
            correlation_id=correlation_id,
            trace_id=trace_id,
        )

    if isinstance(exc, httpx.RequestError):
        return ToolErrorResponse(
            tool_name=tool_name,
            error_code=GuidedErrorCode.UPSTREAM_ERROR,
            error_message=redactor.redact_text(f"Network error during {tool_name}: {exc}"),
            retryable=True,
            recovery_steps=_default_recovery_steps_for_code(
                GuidedErrorCode.UPSTREAM_ERROR, tool_name=tool_name
            ),
            next_suggested_tools=fallback_tools,
            correlation_id=correlation_id,
            trace_id=trace_id,
        )

    # Duck-typed support for custom tool/MCP exceptions exposing error_code/recovery_steps.
    duck_code = getattr(exc, "error_code", None)
    if duck_code is not None:
        resolved_code = _coerce_error_code(duck_code)
        duck_steps = getattr(exc, "recovery_steps", None)
        resolved_steps = (
            [redactor.redact_text(str(s)) for s in duck_steps]
            if isinstance(duck_steps, list) and duck_steps
            else _default_recovery_steps_for_code(resolved_code, tool_name=tool_name)
        )
        duck_http = getattr(exc, "http_status", None)
        duck_retry = bool(getattr(exc, "retryable", False))
        duck_tools = getattr(exc, "next_suggested_tools", None)
        return ToolErrorResponse(
            tool_name=tool_name,
            error_code=resolved_code,
            error_message=redactor.redact_text(str(exc)),
            http_status=duck_http if isinstance(duck_http, int) else None,
            retryable=duck_retry,
            recovery_steps=resolved_steps,
            next_suggested_tools=list(duck_tools) if isinstance(duck_tools, list) else fallback_tools,
            correlation_id=correlation_id,
            trace_id=trace_id,
        )

    if isinstance(exc, (FileNotFoundError, KeyError)):
        return ToolErrorResponse(
            tool_name=tool_name,
            error_code=GuidedErrorCode.NOT_FOUND,
            error_message=redactor.redact_text(f"Requested resource not found in {tool_name}: {exc}"),
            retryable=False,
            recovery_steps=_default_recovery_steps_for_code(
                GuidedErrorCode.NOT_FOUND, tool_name=tool_name
            ),
            next_suggested_tools=fallback_tools,
            correlation_id=correlation_id,
            trace_id=trace_id,
        )

    if isinstance(exc, ValueError):
        return ToolErrorResponse(
            tool_name=tool_name,
            error_code=GuidedErrorCode.VALIDATION_ERROR,
            error_message=redactor.redact_text(f"Invalid argument for {tool_name}: {exc}"),
            retryable=False,
            recovery_steps=_default_recovery_steps_for_code(
                GuidedErrorCode.VALIDATION_ERROR, tool_name=tool_name
            ),
            next_suggested_tools=fallback_tools,
            correlation_id=correlation_id,
            trace_id=trace_id,
        )

    return ToolErrorResponse(
        tool_name=tool_name,
        error_code=GuidedErrorCode.INTERNAL_ERROR,
        error_message=redactor.redact_text(
            f"Unexpected error executing {tool_name}: {type(exc).__name__}: {exc}"
        ),
        retryable=False,
        recovery_steps=_default_recovery_steps_for_code(
            GuidedErrorCode.INTERNAL_ERROR, tool_name=tool_name
        ),
        next_suggested_tools=fallback_tools,
        correlation_id=correlation_id,
        trace_id=trace_id,
    )


def _finalize_success_payload(
    *,
    raw_result: Any,
    output_model: type[TOutput],
    tool_name: str,
    correlation_id: str,
    trace_id: str,
) -> tuple[dict[str, Any], str, str | None, bool]:
    """Scrub PII from handler output and strictly validate against ``output_model``."""
    redactor = get_pii_redactor()

    if isinstance(raw_result, ToolErrorResponse):
        dumped_err = redactor.redact_structure(raw_result.model_dump(mode="python"))
        dumped_err["correlation_id"] = dumped_err.get("correlation_id") or correlation_id
        dumped_err["trace_id"] = dumped_err.get("trace_id") or trace_id
        validated_err = ToolErrorResponse.model_validate(dumped_err)
        return (
            validated_err.model_dump(mode="json"),
            "error",
            validated_err.error_code.value,
            False,
        )

    if isinstance(raw_result, BaseModel):
        raw_dict: Any = raw_result.model_dump(mode="python")
    else:
        raw_dict = raw_result

    scrubbed = redactor.redact_structure(raw_dict)
    validated_output = output_model.model_validate(scrubbed)
    output_dict = validated_output.model_dump(mode="json")
    return output_dict, "success", None, True


def execute_governed_tool(
    tool_name: str,
    input_model: type[TInput],
    output_model: type[TOutput],
    raw_args: dict[str, Any],
    handler: Callable[[TInput], Any],
    *,
    suggested_recovery_tools: list[str] | None = None,
    agent_name: str = "sre_tool_runtime",
) -> dict[str, Any]:
    """Execute a synchronous SRE tool with strict schema validation, audit, tracing, PII scrubbing, and guided error recovery."""
    audit = get_audit_tracker()
    tracer = get_tracer("app.core.tool_wrapper")
    target_project = _extract_target_project(raw_args)
    start_time = time.perf_counter()

    with tracer.start_as_current_span(f"sre.tool.{tool_name}") as span:
        trace_ctx = get_current_trace_context()
        correlation_id = audit.record_intent(
            agent_name=agent_name,
            tool_name=tool_name,
            intended_action=f"Execute governed SRE tool {tool_name}",
            arguments=raw_args,
            target_project=target_project,
        )
        set_safe_span_attributes(
            span,
            {
                "sre.tool.name": tool_name,
                "sre.agent.name": agent_name,
                "sre.correlation_id": correlation_id,
                "gcp.project_id": target_project,
                "sre.tool.args": raw_args,
            },
        )

        try:
            validated_input = input_model.model_validate(raw_args)
            raw_result = handler(validated_input)
            payload, outcome_status, error_code, intent_matched = _finalize_success_payload(
                raw_result=raw_result,
                output_model=output_model,
                tool_name=tool_name,
                correlation_id=correlation_id,
                trace_id=trace_ctx["trace_id"],
            )
            latency_ms = (time.perf_counter() - start_time) * 1000.0
            set_safe_span_attributes(
                span,
                {
                    "sre.tool.outcome_status": outcome_status,
                    "sre.tool.latency_ms": round(latency_ms, 2),
                    "sre.tool.error_code": error_code,
                },
            )
            if outcome_status == "error":
                span.set_status(Status(StatusCode.ERROR, str(error_code or "error")))
            else:
                span.set_status(Status(StatusCode.OK))
            audit.record_outcome(
                correlation_id=correlation_id,
                agent_name=agent_name,
                tool_name=tool_name,
                outcome_status=outcome_status,
                latency_ms=latency_ms,
                result_summary=payload.get("summary") or payload.get("status"),
                error_code=error_code,
                intent_matched=intent_matched,
            )
            return payload
        except Exception as exc:
            latency_ms = (time.perf_counter() - start_time) * 1000.0
            error_resp = _map_exception_to_error_response(
                exc,
                tool_name=tool_name,
                correlation_id=correlation_id,
                trace_id=trace_ctx["trace_id"],
                suggested_recovery_tools=suggested_recovery_tools,
            )
            set_safe_span_attributes(
                span,
                {
                    "sre.tool.outcome_status": "error",
                    "sre.tool.error_code": error_resp.error_code.value,
                    "sre.tool.http_status": error_resp.http_status,
                    "sre.tool.latency_ms": round(latency_ms, 2),
                },
            )
            span.set_status(Status(StatusCode.ERROR, error_resp.error_code.value))
            _logger.warning(
                "governed_tool_error",
                tool_name=tool_name,
                correlation_id=correlation_id,
                error_code=error_resp.error_code.value,
                http_status=error_resp.http_status,
                error_message=error_resp.error_message,
            )
            audit.record_outcome(
                correlation_id=correlation_id,
                agent_name=agent_name,
                tool_name=tool_name,
                outcome_status="error",
                latency_ms=latency_ms,
                result_summary=error_resp.error_message,
                error_code=error_resp.error_code.value,
                intent_matched=False,
            )
            return error_resp.model_dump(mode="json")


async def execute_governed_tool_async(
    tool_name: str,
    input_model: type[TInput],
    output_model: type[TOutput],
    raw_args: dict[str, Any],
    handler: Callable[[TInput], Awaitable[Any]],
    *,
    suggested_recovery_tools: list[str] | None = None,
    agent_name: str = "sre_tool_runtime",
) -> dict[str, Any]:
    """Execute an asynchronous SRE tool with strict schema validation, audit, tracing, PII scrubbing, and guided error recovery."""
    audit = get_audit_tracker()
    tracer = get_tracer("app.core.tool_wrapper")
    target_project = _extract_target_project(raw_args)
    start_time = time.perf_counter()

    with tracer.start_as_current_span(f"sre.tool.{tool_name}") as span:
        trace_ctx = get_current_trace_context()
        correlation_id = audit.record_intent(
            agent_name=agent_name,
            tool_name=tool_name,
            intended_action=f"Execute governed async SRE tool {tool_name}",
            arguments=raw_args,
            target_project=target_project,
        )
        set_safe_span_attributes(
            span,
            {
                "sre.tool.name": tool_name,
                "sre.agent.name": agent_name,
                "sre.correlation_id": correlation_id,
                "gcp.project_id": target_project,
                "sre.tool.args": raw_args,
            },
        )

        try:
            validated_input = input_model.model_validate(raw_args)
            raw_result = await handler(validated_input)
            payload, outcome_status, error_code, intent_matched = _finalize_success_payload(
                raw_result=raw_result,
                output_model=output_model,
                tool_name=tool_name,
                correlation_id=correlation_id,
                trace_id=trace_ctx["trace_id"],
            )
            latency_ms = (time.perf_counter() - start_time) * 1000.0
            set_safe_span_attributes(
                span,
                {
                    "sre.tool.outcome_status": outcome_status,
                    "sre.tool.latency_ms": round(latency_ms, 2),
                    "sre.tool.error_code": error_code,
                },
            )
            if outcome_status == "error":
                span.set_status(Status(StatusCode.ERROR, str(error_code or "error")))
            else:
                span.set_status(Status(StatusCode.OK))
            audit.record_outcome(
                correlation_id=correlation_id,
                agent_name=agent_name,
                tool_name=tool_name,
                outcome_status=outcome_status,
                latency_ms=latency_ms,
                result_summary=payload.get("summary") or payload.get("status"),
                error_code=error_code,
                intent_matched=intent_matched,
            )
            return payload
        except Exception as exc:
            latency_ms = (time.perf_counter() - start_time) * 1000.0
            error_resp = _map_exception_to_error_response(
                exc,
                tool_name=tool_name,
                correlation_id=correlation_id,
                trace_id=trace_ctx["trace_id"],
                suggested_recovery_tools=suggested_recovery_tools,
            )
            set_safe_span_attributes(
                span,
                {
                    "sre.tool.outcome_status": "error",
                    "sre.tool.error_code": error_resp.error_code.value,
                    "sre.tool.http_status": error_resp.http_status,
                    "sre.tool.latency_ms": round(latency_ms, 2),
                },
            )
            span.set_status(Status(StatusCode.ERROR, error_resp.error_code.value))
            _logger.warning(
                "governed_tool_error",
                tool_name=tool_name,
                correlation_id=correlation_id,
                error_code=error_resp.error_code.value,
                http_status=error_resp.http_status,
                error_message=error_resp.error_message,
            )
            audit.record_outcome(
                correlation_id=correlation_id,
                agent_name=agent_name,
                tool_name=tool_name,
                outcome_status="error",
                latency_ms=latency_ms,
                result_summary=error_resp.error_message,
                error_code=error_resp.error_code.value,
                intent_matched=False,
            )
            return error_resp.model_dump(mode="json")
