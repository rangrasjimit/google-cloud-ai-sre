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

"""Process-wide ADK session, artifact, and memory services plus shutdown hook registry.

Registered under ``shared://`` so the ADK web routes, the A2A path, and the
reasoning_engine adapter share one instance of session, artifact, and memory services.
"""

from __future__ import annotations

import functools
import os
import threading
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any, Literal

from google.adk.artifacts import (
    BaseArtifactService,
    GcsArtifactService,
    InMemoryArtifactService,
)
from google.adk.cli.service_registry import get_service_registry
from google.adk.cli.utils.service_factory import create_session_service_from_options
from google.adk.memory.base_memory_service import BaseMemoryService
from google.adk.sessions.base_session_service import BaseSessionService
from sqlalchemy import event

from app.config import get_settings
from app.memory.store import PersistentSqliteMemoryService, get_memory_store
from app.observability.logging import get_logger

SESSION_SERVICE_URI = "shared://session"
ARTIFACT_SERVICE_URI = "shared://artifact"
MEMORY_SERVICE_URI = "shared://memory"

ShutdownHook = Callable[[], Awaitable[None]]

_AGENT_DIR = os.path.dirname(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
)
_logger = get_logger(__name__)
_shutdown_lock = threading.Lock()
_flush_shutdown_hooks: list[ShutdownHook] = []
_close_shutdown_hooks: list[ShutdownHook] = []


def register_shutdown_hook(
    hook: ShutdownHook,
    *,
    phase: Literal["flush", "close"] = "flush",
) -> None:
    """Register an async shutdown hook invoked during FastAPI lifespan teardown.

    All ``"flush"`` phase hooks (such as ``AsyncMemoryConsolidator.flush``) run
    to completion BEFORE any ``"close"`` phase hooks (such as closing SQLite
    database handles or disposing SQLAlchemy engines).
    """
    with _shutdown_lock:
        if any(existing is hook for existing in _flush_shutdown_hooks) or any(
            existing is hook for existing in _close_shutdown_hooks
        ):
            return
        if phase == "close":
            _close_shutdown_hooks.append(hook)
        else:
            _flush_shutdown_hooks.append(hook)


async def run_shutdown_hooks() -> None:
    """Execute registered shutdown hooks in strict phase order: flush first, close second."""
    with _shutdown_lock:
        flush_hooks = list(reversed(_flush_shutdown_hooks))
        close_hooks = list(reversed(_close_shutdown_hooks))

    for phase_name, phase_hooks in (("flush", flush_hooks), ("close", close_hooks)):
        for hook in phase_hooks:
            try:
                await hook()
            except Exception as exc:
                _logger.warning(
                    "shutdown_hook_error",
                    phase=phase_name,
                    hook_name=getattr(hook, "__name__", repr(hook)),
                    error=str(exc),
                )


def _enable_sqlite_wal(dbapi_connection: Any, _connection_record: Any) -> None:
    cursor = dbapi_connection.cursor()
    try:
        cursor.execute("PRAGMA journal_mode=WAL;")
        cursor.execute("PRAGMA synchronous=NORMAL;")
        cursor.execute("PRAGMA busy_timeout=5000;")
    finally:
        cursor.close()


@functools.cache
def get_session_service() -> BaseSessionService:
    """Process-wide persistent session service shared across every serving surface.

    Resolution order:
    1. Explicit ``SESSION_SERVICE_URI`` env var (use ``memory://`` for ephemeral tests).
    2. ``VertexAiSessionService`` when deployed on Vertex AI Agent Engine.
    3. Local persistent SQLite WAL ``DatabaseSessionService`` at ``<sre_state_dir>/sessions.db``.
    """
    if uri := os.environ.get("SESSION_SERVICE_URI"):
        if uri.strip() == "memory://":
            from google.adk.sessions.in_memory_session_service import (
                InMemorySessionService,
            )

            return InMemorySessionService()
        return create_session_service_from_options(
            base_dir=_AGENT_DIR,
            session_service_uri=uri,
        )

    if agent_engine_id := os.environ.get("GOOGLE_CLOUD_AGENT_ENGINE_ID"):
        from google.adk.sessions.vertex_ai_session_service import (
            VertexAiSessionService,
        )

        return VertexAiSessionService(
            project=os.environ.get("GOOGLE_CLOUD_PROJECT"),
            location=os.environ.get("GOOGLE_CLOUD_AGENT_ENGINE_LOCATION")
            or os.environ.get("GOOGLE_CLOUD_LOCATION"),
            agent_engine_id=agent_engine_id,
        )

    from google.adk.sessions.database_session_service import DatabaseSessionService

    state_dir = Path(get_settings().sre_state_dir)
    state_dir.mkdir(parents=True, exist_ok=True)
    sessions_db = (state_dir / "sessions.db").resolve()
    session_service = DatabaseSessionService(
        db_url=f"sqlite+aiosqlite:///{sessions_db}"
    )
    event.listen(session_service.db_engine.sync_engine, "connect", _enable_sqlite_wal)

    async def _dispose_session_engine() -> None:
        await session_service.db_engine.dispose()

    register_shutdown_hook(_dispose_session_engine, phase="close")
    return session_service


@functools.cache
def get_artifact_service() -> BaseArtifactService:
    """Process-wide artifact service: GCS when ``LOGS_BUCKET_NAME`` is set, else in-memory."""
    if bucket := os.environ.get("LOGS_BUCKET_NAME"):
        return GcsArtifactService(bucket_name=bucket)
    return InMemoryArtifactService()


@functools.cache
def get_memory_service() -> BaseMemoryService:
    """Process-wide persistent memory service shared across ADK Runner, web, A2A, and Reasoning Engine.

    Uses ``VertexAiMemoryBankService`` in Vertex AI Agent Engine and
    ``PersistentSqliteMemoryService`` (backed by ``<sre_state_dir>/memory.db``) locally.
    """
    if agent_engine_id := os.environ.get("GOOGLE_CLOUD_AGENT_ENGINE_ID"):
        from google.adk.memory.vertex_ai_memory_bank_service import (
            VertexAiMemoryBankService,
        )

        return VertexAiMemoryBankService(
            project=os.environ.get("GOOGLE_CLOUD_PROJECT"),
            location=os.environ.get("GOOGLE_CLOUD_AGENT_ENGINE_LOCATION")
            or os.environ.get("GOOGLE_CLOUD_LOCATION"),
            agent_engine_id=agent_engine_id,
        )

    store = get_memory_store()

    async def _close_memory_store() -> None:
        store.close()

    register_shutdown_hook(_close_memory_store, phase="close")
    return PersistentSqliteMemoryService(store=store)


def _shared_session_factory(uri: str, **kwargs: Any) -> BaseSessionService:
    _ = (uri, kwargs)
    return get_session_service()


def _shared_artifact_factory(uri: str, **kwargs: Any) -> BaseArtifactService:
    _ = (uri, kwargs)
    return get_artifact_service()


def _shared_memory_factory(uri: str, **kwargs: Any) -> BaseMemoryService:
    _ = (uri, kwargs)
    return get_memory_service()


_registry = get_service_registry()
_registry.register_session_service("shared", _shared_session_factory)
_registry.register_artifact_service("shared", _shared_artifact_factory)
_registry.register_memory_service("shared", _shared_memory_factory)
