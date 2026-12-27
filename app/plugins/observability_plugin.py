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

"""ADK v2.17 observability plugin for live compaction safety-net, paired intent/outcome logs, and OTel spans."""

from __future__ import annotations

import collections
import threading
import time
from dataclasses import dataclass
from typing import Any

from google.adk.agents.callback_context import CallbackContext
from google.adk.models.llm_request import LlmRequest
from google.adk.plugins.base_plugin import BasePlugin
from google.adk.tools.base_tool import BaseTool
from google.adk.tools.tool_context import ToolContext
from opentelemetry import trace
from opentelemetry.trace import Span, Status, StatusCode

from app.config import get_settings
from app.memory.compaction import TokenBudgetHistoryCompactor
from app.observability.audit import get_audit_tracker
from app.observability.logging import get_logger
from app.observability.tracing import (
    get_current_trace_context,
    get_tracer,
    set_safe_span_attributes,
)
from app.schemas.common import GuidedErrorCode, ToolErrorResponse
from app.schemas.tools import TOOL_SCHEMA_REGISTRY
from app.security.pii_redactor import get_pii_redactor

_logger = get_logger(__name__)
_MAX_INFLIGHT_TOOL_RECORDS = 512


@dataclass
class _InFlightToolCall:
    correlation_id: str
    start_time: float
    span: Span
    agent_name: str
    tool_name: str


def _extract_target_project(tool_args: dict[str, Any]) -> str | None:
    project_id = tool_args.get("project_id")
    if isinstance(project_id, str) and project_id.strip():
        return project_id.strip()
    project_ids = tool_args.get("project_ids")
    if isinstance(project_ids, list) and project_ids:
        first = project_ids[0]
        if isinstance(first, str) and first.strip():
            return first.strip()
    return None


class SreObservabilityPlugin(BasePlugin):
    """ADK plugin wiring live token-budget compaction, intent/outcome auditing, and OTel spans."""

    def __init__(
        self,
        *,
        compactor: TokenBudgetHistoryCompactor | None = None,
        name: str = "sre_observability",
    ) -> None:
        super().__init__(name=name)
        settings = get_settings()
        self._compactor = compactor or TokenBudgetHistoryCompactor(
            max_tokens=settings.compaction_token_threshold,
            retain_recent_turns=settings.compaction_event_retention_size,
        )
        self._lock = threading.Lock()
        self._inflight: collections.OrderedDict[str, _InFlightToolCall] = (
            collections.OrderedDict()
        )

    @property
    def compactor(self) -> TokenBudgetHistoryCompactor:
        """Return the active :class:`TokenBudgetHistoryCompactor` safety net."""
        return self._compactor

    def _make_inflight_key(self, tool_name: str, tool_context: ToolContext) -> str:
        invocation_id = str(getattr(tool_context, "invocation_id", "inv"))
        call_id = str(getattr(tool_context, "function_call_id", "") or "call")
        return f"{invocation_id}:{tool_name}:{call_id}"

    async def before_model_callback(
        self,
        *,
        callback_context: CallbackContext,
        llm_request: LlmRequest,
    ) -> None:
        """Compact oversized ``llm_request.contents`` live before invoking the Gemini API."""
        contents = list(llm_request.contents or [])
        if not contents:
            return None

        compacted_contents, result = self._compactor.compact_adk_contents(contents)
        llm_request.contents = compacted_contents
        if result.compacted:
            tracer = get_tracer("app.plugins.observability_plugin")
            with tracer.start_as_current_span("sre.plugin.history_compaction") as span:
                set_safe_span_attributes(
                    span,
                    {
                        "sre.agent.name": callback_context.agent_name,
                        "sre.compaction.original_tokens": result.original_token_estimate,
                        "sre.compaction.compacted_tokens": result.compacted_token_estimate,
                        "sre.compaction.dropped_turns": result.dropped_turn_count,
                        "sre.compaction.retained_turns": result.retained_turn_count,
                    },
                )
            _logger.info(
                "plugin_context_compacted",
                agent_name=callback_context.agent_name,
                original_tokens=result.original_token_estimate,
                compacted_tokens=result.compacted_token_estimate,
                dropped_turns=result.dropped_turn_count,
                retained_turns=result.retained_turn_count,
            )
        return None

    async def before_tool_callback(
        self,
        *,
        tool: BaseTool,
        tool_args: dict[str, Any],
        tool_context: ToolContext,
    ) -> dict[str, Any] | None:
        """Emit pre-execution ``agent_intent`` and OTel span for non-wrapped ADK tools."""
        tool_name = getattr(tool, "name", str(tool))
        # Governed SRE tools already emit canonical intent/outcome logs and child OTel spans
        # inside app.core.tool_wrapper.execute_governed_tool; avoid duplicate pairs/spans.
        if tool_name in TOOL_SCHEMA_REGISTRY:
            return None

        agent_name = str(getattr(tool_context, "agent_name", "sre_agent"))
        target_project = _extract_target_project(tool_args)

        tracer = get_tracer("app.plugins.observability_plugin")
        span = tracer.start_span(f"sre.plugin.tool.{tool_name}")

        with trace.use_span(span, end_on_exit=False):
            correlation_id = get_audit_tracker().record_intent(
                agent_name=agent_name,
                tool_name=tool_name,
                intended_action=f"Invoke tool {tool_name} from agent {agent_name}",
                arguments=tool_args,
                target_project=target_project,
            )
            set_safe_span_attributes(
                span,
                {
                    "sre.tool.name": tool_name,
                    "sre.agent.name": agent_name,
                    "sre.correlation_id": correlation_id,
                    "gcp.project_id": target_project,
                    "sre.tool.args": tool_args,
                },
            )

        key = self._make_inflight_key(tool_name, tool_context)
        record = _InFlightToolCall(
            correlation_id=correlation_id,
            start_time=time.perf_counter(),
            span=span,
            agent_name=agent_name,
            tool_name=tool_name,
        )
        with self._lock:
            previous = self._inflight.pop(key, None)
            if previous is not None:
                previous.span.end()
            while len(self._inflight) >= _MAX_INFLIGHT_TOOL_RECORDS:
                _evicted_key, evicted = self._inflight.popitem(last=False)
                evicted.span.end()
            self._inflight[key] = record

        return None

    async def after_tool_callback(
        self,
        *,
        tool: BaseTool,
        tool_args: dict[str, Any],
        tool_context: ToolContext,
        result: dict[str, Any],
    ) -> dict[str, Any] | None:
        """Emit post-execution ``agent_outcome`` for non-wrapped tools and defense-in-depth PII scrub."""
        _ = tool_args
        tool_name = getattr(tool, "name", str(tool))
        if tool_name in TOOL_SCHEMA_REGISTRY:
            scrubbed_governed = get_pii_redactor().redact_structure(result)
            if isinstance(scrubbed_governed, dict) and scrubbed_governed != result:
                return scrubbed_governed
            return None

        agent_name = str(getattr(tool_context, "agent_name", "sre_agent"))
        key = self._make_inflight_key(tool_name, tool_context)

        with self._lock:
            record = self._inflight.pop(key, None)

        latency_ms = (
            (time.perf_counter() - record.start_time) * 1000.0
            if record is not None
            else 0.0
        )
        correlation_id = record.correlation_id if record is not None else "uncorrelated"

        is_error = isinstance(result, dict) and result.get("status") == "error"
        outcome_status = "error" if is_error else "success"
        error_code = (
            str(result.get("error_code"))
            if is_error and result.get("error_code") is not None
            else None
        )
        result_summary = (
            result.get("error_message")
            or result.get("summary")
            or result.get("status")
            if isinstance(result, dict)
            else str(result)[:200]
        )

        if record is not None:
            with trace.use_span(record.span, end_on_exit=False):
                set_safe_span_attributes(
                    record.span,
                    {
                        "sre.tool.outcome_status": outcome_status,
                        "sre.tool.error_code": error_code,
                        "sre.tool.latency_ms": round(latency_ms, 2),
                    },
                )
                if is_error:
                    record.span.set_status(Status(StatusCode.ERROR, error_code or "error"))
                else:
                    record.span.set_status(Status(StatusCode.OK))
                get_audit_tracker().record_outcome(
                    correlation_id=correlation_id,
                    agent_name=agent_name,
                    tool_name=tool_name,
                    outcome_status=outcome_status,
                    latency_ms=latency_ms,
                    result_summary=result_summary,
                    error_code=error_code,
                    intent_matched=not is_error,
                )
            record.span.end()
        else:
            get_audit_tracker().record_outcome(
                correlation_id=correlation_id,
                agent_name=agent_name,
                tool_name=tool_name,
                outcome_status=outcome_status,
                latency_ms=latency_ms,
                result_summary=result_summary,
                error_code=error_code,
                intent_matched=not is_error,
            )

        scrubbed = get_pii_redactor().redact_structure(result)
        if isinstance(scrubbed, dict) and scrubbed != result:
            return scrubbed
        return None

    async def on_tool_error_callback(
        self,
        *,
        tool: BaseTool,
        tool_args: dict[str, Any],
        tool_context: ToolContext,
        error: Exception,
    ) -> dict[str, Any] | None:
        """Record paired error outcome for non-wrapped tools and return guided error recovery."""
        _ = tool_args
        tool_name = getattr(tool, "name", str(tool))
        agent_name = str(getattr(tool_context, "agent_name", "sre_agent"))
        key = self._make_inflight_key(tool_name, tool_context)

        with self._lock:
            record = self._inflight.pop(key, None)

        latency_ms = (
            (time.perf_counter() - record.start_time) * 1000.0
            if record is not None
            else 0.0
        )
        correlation_id = record.correlation_id if record is not None else "uncorrelated"
        safe_err = get_pii_redactor().redact_text(f"{type(error).__name__}: {error}")
        if record is not None:
            with trace.use_span(record.span, end_on_exit=False):
                trace_ctx = get_current_trace_context()
                set_safe_span_attributes(
                    record.span,
                    {
                        "sre.tool.outcome_status": "error",
                        "sre.tool.error_code": GuidedErrorCode.INTERNAL_ERROR.value,
                        "sre.tool.latency_ms": round(latency_ms, 2),
                    },
                )
                record.span.set_status(Status(StatusCode.ERROR, safe_err[:120]))
                get_audit_tracker().record_outcome(
                    correlation_id=correlation_id,
                    agent_name=agent_name,
                    tool_name=tool_name,
                    outcome_status="error",
                    latency_ms=latency_ms,
                    result_summary=safe_err,
                    error_code=GuidedErrorCode.INTERNAL_ERROR.value,
                    intent_matched=False,
                )
            record.span.end()
        elif tool_name not in TOOL_SCHEMA_REGISTRY:
            trace_ctx = get_current_trace_context()
            get_audit_tracker().record_outcome(
                correlation_id=correlation_id,
                agent_name=agent_name,
                tool_name=tool_name,
                outcome_status="error",
                latency_ms=latency_ms,
                result_summary=safe_err,
                error_code=GuidedErrorCode.INTERNAL_ERROR.value,
                intent_matched=False,
            )
        else:
            trace_ctx = get_current_trace_context()

        error_resp = ToolErrorResponse(
            tool_name=tool_name,
            error_code=GuidedErrorCode.INTERNAL_ERROR,
            error_message=safe_err,
            retryable=False,
            recovery_steps=[
                f"Tool `{tool_name}` raised an unhandled exception; inspect parameters and retry or pivot to alternative observability tools.",
                "Report partial telemetry coverage transparently in the Root Cause Analysis.",
            ],
            next_suggested_tools=[
                "list_cloud_monitoring_alerts_mcp",
                "query_cloud_logging_entries",
            ],
            correlation_id=correlation_id,
            trace_id=trace_ctx["trace_id"],
        )
        return error_resp.model_dump(mode="json")
