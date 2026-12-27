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

"""OpenTelemetry distributed tracing with PII-scrubbed span attributes."""

from __future__ import annotations

import json
import os
import threading
from collections.abc import Mapping
from typing import Any

from opentelemetry import trace
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import (
    BatchSpanProcessor,
    SimpleSpanProcessor,
    SpanExporter,
)
from opentelemetry.trace import Span, Tracer

from app.security.pii_redactor import get_pii_redactor

_MAX_SPAN_ATTR_LEN = 1024
_ZERO_TRACE_ID = "0" * 32
_ZERO_SPAN_ID = "0" * 16

_tracing_lock = threading.RLock()
_active_provider: TracerProvider | None = None
_global_provider_initialized = False


def configure_tracing(exporter: SpanExporter | None = None) -> TracerProvider:
    """Configure and return an OpenTelemetry ``TracerProvider``.

    When ``exporter`` is supplied (for example, ``InMemorySpanExporter`` in tests),
    spans are flushed synchronously via ``SimpleSpanProcessor``. Otherwise, when
    cloud telemetry env flags are enabled, Cloud Trace export is attached gracefully.
    """
    global _active_provider, _global_provider_initialized

    resource = Resource.create(
        {
            "service.name": "gcp-ai-sre-agent",
            "service.version": os.getenv("AGENT_VERSION", "0.1.0"),
        }
    )
    provider = TracerProvider(resource=resource)

    if exporter is not None:
        provider.add_span_processor(SimpleSpanProcessor(exporter))
    elif os.getenv("GOOGLE_CLOUD_AGENT_ENGINE_ENABLE_TELEMETRY", "").lower() in (
        "true",
        "1",
    ) or os.getenv("OTEL_EXPORT_TO_CLOUD_TRACE", "").lower() in ("true", "1"):
        try:
            from opentelemetry.exporter.cloud_trace import CloudTraceSpanExporter

            provider.add_span_processor(
                BatchSpanProcessor(CloudTraceSpanExporter())  # type: ignore[no-untyped-call]
            )
        except Exception:
            # Never fail startup if Cloud Trace exporter credentials are unavailable locally.
            pass

    with _tracing_lock:
        _active_provider = provider
        if not _global_provider_initialized:
            trace.set_tracer_provider(provider)
            _global_provider_initialized = True

    return provider


def get_tracer(name: str) -> Tracer:
    """Return an OpenTelemetry ``Tracer`` bound to the active provider."""
    with _tracing_lock:
        if _active_provider is None:
            configure_tracing()
        assert _active_provider is not None
        return _active_provider.get_tracer(name)


def get_current_trace_context() -> dict[str, str]:
    """Return hex-encoded ``trace_id`` and ``span_id`` for the active span."""
    span = trace.get_current_span()
    span_ctx = span.get_span_context() if span is not None else None
    if span_ctx is not None and span_ctx.is_valid:
        return {
            "trace_id": f"{span_ctx.trace_id:032x}",
            "span_id": f"{span_ctx.span_id:016x}",
        }
    return {"trace_id": _ZERO_TRACE_ID, "span_id": _ZERO_SPAN_ID}


def set_safe_span_attributes(span: Span, attrs: Mapping[str, Any]) -> None:
    """Attach PII-scrubbed, OTel-compatible attributes onto ``span``."""
    redactor = get_pii_redactor()
    sanitized = redactor.redact_structure(dict(attrs))
    if not isinstance(sanitized, Mapping):
        return
    for key, value in sanitized.items():
        if value is None:
            continue
        attr_key = str(key)
        if isinstance(value, (bool, int, float)):
            span.set_attribute(attr_key, value)
        elif isinstance(value, str):
            span.set_attribute(attr_key, value[:_MAX_SPAN_ATTR_LEN])
        else:
            serialized = json.dumps(value, default=str, sort_keys=True)
            span.set_attribute(attr_key, serialized[:_MAX_SPAN_ATTR_LEN])
