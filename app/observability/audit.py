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

"""Paired Intent vs. Outcome structured JSON audit tracker for SRE observability and auditability."""

from __future__ import annotations

import collections
import datetime
import threading
import uuid
from collections.abc import Mapping
from typing import Any

from app.observability.logging import get_logger
from app.observability.tracing import get_current_trace_context
from app.security.pii_redactor import get_pii_redactor

_MAX_RECENT_AUDIT_EVENTS = 500


class IntentOutcomeTracker:
    """Records paired pre-execution ``agent_intent`` and post-execution ``agent_outcome`` logs."""

    def __init__(self, *, max_recent_events: int = _MAX_RECENT_AUDIT_EVENTS) -> None:
        self._logger = get_logger("app.observability.audit")
        self._lock = threading.Lock()
        self._recent_events: collections.deque[dict[str, Any]] = collections.deque(
            maxlen=max_recent_events
        )

    def record_intent(
        self,
        agent_name: str,
        tool_name: str,
        intended_action: str,
        arguments: Mapping[str, Any],
        target_project: str | None = None,
    ) -> str:
        """Emit a structured ``agent_intent`` audit record BEFORE tool/action execution.

        Returns:
            Unique ``correlation_id`` to pass to :meth:`record_outcome`.
        """
        correlation_id = uuid.uuid4().hex
        trace_ctx = get_current_trace_context()
        redactor = get_pii_redactor()
        safe_args = redactor.redact_structure(dict(arguments))
        safe_action = redactor.redact_text(intended_action)
        timestamp = datetime.datetime.now(datetime.UTC).isoformat()

        record: dict[str, Any] = {
            "event_type": "agent_intent",
            "timestamp": timestamp,
            "correlation_id": correlation_id,
            "agent_name": agent_name,
            "tool_name": tool_name,
            "intended_action": safe_action,
            "target_project": target_project,
            "arguments": safe_args,
            "trace_id": trace_ctx["trace_id"],
            "span_id": trace_ctx["span_id"],
        }

        with self._lock:
            self._recent_events.append(record)

        self._logger.info(
            "agent_intent",
            event_type="agent_intent",
            correlation_id=correlation_id,
            agent_name=agent_name,
            tool_name=tool_name,
            intended_action=safe_action,
            target_project=target_project,
            arguments=safe_args,
            trace_id=trace_ctx["trace_id"],
            span_id=trace_ctx["span_id"],
        )
        return correlation_id

    def record_outcome(
        self,
        correlation_id: str,
        agent_name: str,
        tool_name: str,
        outcome_status: str,
        latency_ms: float,
        result_summary: Any = None,
        error_code: str | None = None,
        intent_matched: bool = True,
    ) -> None:
        """Emit a structured ``agent_outcome`` audit record AFTER tool/action execution."""
        trace_ctx = get_current_trace_context()
        redactor = get_pii_redactor()
        safe_summary = redactor.redact_structure(result_summary)
        rounded_latency = round(float(latency_ms), 2)
        timestamp = datetime.datetime.now(datetime.UTC).isoformat()

        record: dict[str, Any] = {
            "event_type": "agent_outcome",
            "timestamp": timestamp,
            "correlation_id": correlation_id,
            "agent_name": agent_name,
            "tool_name": tool_name,
            "outcome_status": outcome_status,
            "latency_ms": rounded_latency,
            "result_summary": safe_summary,
            "error_code": error_code,
            "intent_matched": intent_matched,
            "trace_id": trace_ctx["trace_id"],
            "span_id": trace_ctx["span_id"],
        }

        with self._lock:
            self._recent_events.append(record)

        self._logger.info(
            "agent_outcome",
            event_type="agent_outcome",
            correlation_id=correlation_id,
            agent_name=agent_name,
            tool_name=tool_name,
            outcome_status=outcome_status,
            latency_ms=rounded_latency,
            result_summary=safe_summary,
            error_code=error_code,
            intent_matched=intent_matched,
            trace_id=trace_ctx["trace_id"],
            span_id=trace_ctx["span_id"],
        )

    def get_recent_events(self) -> list[dict[str, Any]]:
        """Return a snapshot copy of recent sanitized intent/outcome audit records."""
        with self._lock:
            return list(self._recent_events)

    def clear_recent_events(self) -> None:
        """Clear the bounded in-memory ring buffer (primarily for unit tests)."""
        with self._lock:
            self._recent_events.clear()


_audit_lock = threading.Lock()
_audit_tracker_singleton: IntentOutcomeTracker | None = None


def get_audit_tracker() -> IntentOutcomeTracker:
    """Return the process-wide ``IntentOutcomeTracker`` singleton."""
    global _audit_tracker_singleton
    if _audit_tracker_singleton is None:
        with _audit_lock:
            if _audit_tracker_singleton is None:
                _audit_tracker_singleton = IntentOutcomeTracker()
    return _audit_tracker_singleton
