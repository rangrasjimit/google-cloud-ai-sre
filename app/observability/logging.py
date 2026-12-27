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

"""Structured JSON logging with automatic PII scrubbing and OTel trace correlation."""

from __future__ import annotations

import logging
import sys
import threading
from collections.abc import MutableMapping
from typing import Any, cast

import structlog

from app.config import get_settings
from app.observability.tracing import get_current_trace_context
from app.security.pii_redactor import get_pii_redactor

_logging_lock = threading.Lock()
_logging_configured = False


class _SreJsonStreamHandler(logging.StreamHandler[Any]):
    """Marker stream handler emitting structured JSON logs."""


def _inject_trace_context(
    _logger: Any,
    _method_name: str,
    event_dict: MutableMapping[str, Any],
) -> MutableMapping[str, Any]:
    trace_ctx = get_current_trace_context()
    event_dict.setdefault("trace_id", trace_ctx["trace_id"])
    event_dict.setdefault("span_id", trace_ctx["span_id"])
    return event_dict


def _redact_pii_processor(
    _logger: Any,
    _method_name: str,
    event_dict: MutableMapping[str, Any],
) -> MutableMapping[str, Any]:
    sanitized = get_pii_redactor().redact_structure(dict(event_dict))
    if isinstance(sanitized, dict):
        return sanitized
    return event_dict


def configure_logging(level: str | None = None) -> None:
    """Configure process-wide structured JSON logging via ``structlog``."""
    global _logging_configured

    resolved_level_name = (level or get_settings().sre_log_level or "INFO").upper()
    numeric_level = getattr(logging, resolved_level_name, logging.INFO)

    shared_processors: list[structlog.types.Processor] = [
        structlog.contextvars.merge_contextvars,
        structlog.stdlib.add_log_level,
        structlog.stdlib.add_logger_name,
        structlog.processors.TimeStamper(fmt="iso", utc=True),
        _inject_trace_context,
        structlog.processors.format_exc_info,
        _redact_pii_processor,
    ]

    with _logging_lock:
        structlog.configure(
            processors=[
                *shared_processors,
                structlog.stdlib.ProcessorFormatter.wrap_for_formatter,
            ],
            logger_factory=structlog.stdlib.LoggerFactory(),
            wrapper_class=structlog.stdlib.BoundLogger,
            cache_logger_on_first_use=True,
        )

        formatter = structlog.stdlib.ProcessorFormatter(
            foreign_pre_chain=shared_processors,
            processors=[
                structlog.stdlib.ProcessorFormatter.remove_processors_meta,
                structlog.processors.JSONRenderer(sort_keys=True),
            ],
        )

        root_logger = logging.getLogger()
        root_logger.setLevel(numeric_level)

        sre_handler_exists = False
        for handler in root_logger.handlers:
            if isinstance(handler, _SreJsonStreamHandler):
                handler.setFormatter(formatter)
                handler.setLevel(numeric_level)
                sre_handler_exists = True
                break

        if not sre_handler_exists:
            stream_handler = _SreJsonStreamHandler(sys.stdout)
            stream_handler.setFormatter(formatter)
            stream_handler.setLevel(numeric_level)
            # Replace default basicConfig handlers to avoid duplicate non-JSON output,
            # while preserving pytest caplog handlers.
            preserved_handlers = [
                h
                for h in root_logger.handlers
                if type(h).__name__ == "LogCaptureHandler"
            ]
            root_logger.handlers = [*preserved_handlers, stream_handler]

        _logging_configured = True


def get_logger(name: str) -> structlog.stdlib.BoundLogger:
    """Return a structured JSON logger bound to ``name``."""
    if not _logging_configured:
        configure_logging()
    return cast(structlog.stdlib.BoundLogger, structlog.get_logger(name))
