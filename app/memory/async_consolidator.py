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

"""Non-blocking asyncio background memory consolidation with bounded concurrency and PII scrubbing."""

from __future__ import annotations

import asyncio
import datetime
import threading
import uuid
import weakref
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from app.memory.compaction import extract_turn_text
from app.memory.store import PersistentMemoryStore
from app.observability.logging import get_logger
from app.observability.tracing import get_tracer, set_safe_span_attributes
from app.security.pii_redactor import get_pii_redactor

_logger = get_logger(__name__)


@dataclass(frozen=True)
class ConsolidationHandle:
    """Immediate handle returned when background memory consolidation is scheduled."""

    task_id: str
    session_id: str
    user_id: str
    queued_at: str
    event_count: int
    scheduled_in_background: bool = True


def _build_consolidated_memory_entry(
    events: Sequence[Mapping[str, Any]],
) -> tuple[str, dict[str, Any]] | None:
    """Distill SRE incident facts from session events and scrub PII prior to persistence."""
    redactor = get_pii_redactor()
    snippets: list[str] = []
    authors: list[str] = []
    seen_authors: set[str] = set()

    for event in events:
        raw_text = extract_turn_text(event)
        if not raw_text:
            continue
        clean_text = redactor.redact_text(raw_text).strip()
        if not clean_text:
            continue
        author = str(event.get("author") or event.get("role") or "sre_agent").strip()
        if author and author not in seen_authors:
            seen_authors.add(author)
            authors.append(author)
        compact_line = " ".join(clean_text.split())
        snippets.append(f"[{author}] {compact_line[:400]}")

    if not snippets:
        return None

    consolidated_text = redactor.redact_text("\n".join(snippets[-12:]))
    metadata: dict[str, Any] = {
        "source": "async_memory_consolidator",
        "event_count": len(events),
        "authors": authors[:10],
        "consolidated_at": datetime.datetime.now(datetime.UTC).isoformat(),
    }
    clean_meta_raw = redactor.redact_structure(metadata)
    clean_meta: dict[str, Any] = clean_meta_raw if isinstance(clean_meta_raw, dict) else {}
    return consolidated_text, clean_meta


class AsyncMemoryConsolidator:
    """Dispatches expensive incident memory consolidation as non-blocking background tasks.

    Maintains strong task references in ``_pending_tasks`` (preventing premature GC),
    logs background errors via done-callbacks, bounds concurrency with a per-loop
    ``asyncio.Semaphore``, scrubs PII before persistence, and exposes ``flush()``
    for clean FastAPI lifespan shutdown and deterministic tests.
    """

    def __init__(
        self,
        store: PersistentMemoryStore,
        max_concurrency: int = 4,
        delay_simulator: Callable[[], Awaitable[None]] | None = None,
    ) -> None:
        if max_concurrency < 1:
            raise ValueError("max_concurrency must be at least 1.")
        self._store = store
        self._max_concurrency = max_concurrency
        self._delay_simulator = delay_simulator

        self._pending_tasks: set[asyncio.Task[None]] = set()
        self._pending_threads: set[threading.Thread] = set()
        self._lock = threading.RLock()
        self._loop_semaphores: weakref.WeakKeyDictionary[
            asyncio.AbstractEventLoop, asyncio.Semaphore
        ] = weakref.WeakKeyDictionary()
        self._completed_count = 0
        self._failed_count = 0

    @property
    def pending_count(self) -> int:
        """Return total number of currently active background consolidation jobs."""
        with self._lock:
            return len(self._pending_tasks) + len(self._pending_threads)

    @property
    def completed_count(self) -> int:
        """Return number of background consolidations completed successfully."""
        with self._lock:
            return self._completed_count

    @property
    def failed_count(self) -> int:
        """Return number of background consolidations that raised an error."""
        with self._lock:
            return self._failed_count

    def _get_loop_semaphore(self, loop: asyncio.AbstractEventLoop) -> asyncio.Semaphore:
        sem = self._loop_semaphores.get(loop)
        if sem is None:
            sem = asyncio.Semaphore(self._max_concurrency)
            self._loop_semaphores[loop] = sem
        return sem

    def _on_task_done(self, task: asyncio.Task[None]) -> None:
        with self._lock:
            self._pending_tasks.discard(task)

        if task.cancelled():
            _logger.warning("async_memory_consolidation_cancelled", task_name=task.get_name())
            return

        exc = task.exception()
        if exc is not None:
            with self._lock:
                self._failed_count += 1
            _logger.error(
                "async_memory_consolidation_failed",
                task_name=task.get_name(),
                error=get_pii_redactor().redact_text(str(exc)),
            )
            return

        with self._lock:
            self._completed_count += 1

    async def _consolidate_worker(
        self,
        *,
        task_id: str,
        session_id: str,
        user_id: str,
        events: list[dict[str, Any]],
        semaphore: asyncio.Semaphore,
    ) -> None:
        tracer = get_tracer("app.memory.async_consolidator")
        async with semaphore:
            with tracer.start_as_current_span("sre.memory.async_consolidate") as span:
                set_safe_span_attributes(
                    span,
                    {
                        "sre.memory.task_id": task_id,
                        "sre.memory.session_id": session_id,
                        "sre.memory.event_count": len(events),
                    },
                )
                if self._delay_simulator is not None:
                    await self._delay_simulator()

                distilled = _build_consolidated_memory_entry(events)
                if distilled is None:
                    return

                clean_text, clean_meta = distilled
                clean_meta["task_id"] = task_id

                record_id = await asyncio.to_thread(
                    self._store.upsert_memory,
                    session_id,
                    user_id,
                    clean_text,
                    clean_meta,
                )
                set_safe_span_attributes(span, {"sre.memory.record_id": record_id})
                _logger.info(
                    "async_memory_consolidated",
                    task_id=task_id,
                    session_id=session_id,
                    record_id=record_id,
                    event_count=len(events),
                )

    def _consolidate_thread_fallback(
        self,
        *,
        task_id: str,
        session_id: str,
        user_id: str,
        events: list[dict[str, Any]],
    ) -> None:
        try:
            distilled = _build_consolidated_memory_entry(events)
            if distilled is not None:
                clean_text, clean_meta = distilled
                clean_meta["task_id"] = task_id
                self._store.upsert_memory(
                    session_id=session_id,
                    user_id=user_id,
                    text=clean_text,
                    metadata=clean_meta,
                )
            with self._lock:
                self._completed_count += 1
        except Exception as exc:
            with self._lock:
                self._failed_count += 1
            _logger.error(
                "async_memory_consolidation_thread_failed",
                task_id=task_id,
                error=get_pii_redactor().redact_text(str(exc)),
            )
        finally:
            current = threading.current_thread()
            with self._lock:
                self._pending_threads.discard(current)

    def schedule_consolidation(
        self,
        session_id: str,
        user_id: str,
        events: list[dict[str, Any]],
    ) -> ConsolidationHandle:
        """Schedule memory consolidation in the background and return immediately."""
        task_id = f"mem-{uuid.uuid4().hex[:12]}"
        queued_at = datetime.datetime.now(datetime.UTC).isoformat()
        event_snapshot = [dict(ev) for ev in events]

        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            loop = None

        if loop is not None and loop.is_running():
            semaphore = self._get_loop_semaphore(loop)
            task = loop.create_task(
                self._consolidate_worker(
                    task_id=task_id,
                    session_id=session_id,
                    user_id=user_id,
                    events=event_snapshot,
                    semaphore=semaphore,
                ),
                name=f"sre-consolidate-{task_id}",
            )
            with self._lock:
                self._pending_tasks.add(task)
            task.add_done_callback(self._on_task_done)
        else:
            thread = threading.Thread(
                target=self._consolidate_thread_fallback,
                kwargs={
                    "task_id": task_id,
                    "session_id": session_id,
                    "user_id": user_id,
                    "events": event_snapshot,
                },
                name=f"sre-consolidate-{task_id}",
                daemon=True,
            )
            with self._lock:
                self._pending_threads.add(thread)
            thread.start()

        return ConsolidationHandle(
            task_id=task_id,
            session_id=session_id,
            user_id=user_id,
            queued_at=queued_at,
            event_count=len(event_snapshot),
            scheduled_in_background=True,
        )

    async def flush(self, timeout_seconds: float = 10.0) -> None:
        """Await completion of all pending background consolidation tasks cleanly."""
        deadline = asyncio.get_running_loop().time() + max(0.1, timeout_seconds)

        while True:
            with self._lock:
                current_loop = asyncio.get_running_loop()
                tasks = [t for t in self._pending_tasks if t.get_loop() is current_loop]
                threads = list(self._pending_threads)

            if not tasks and not threads:
                return

            remaining = deadline - asyncio.get_running_loop().time()
            if remaining <= 0:
                _logger.warning(
                    "async_memory_flush_timeout",
                    remaining_tasks=len(tasks),
                    remaining_threads=len(threads),
                )
                return

            if tasks:
                try:
                    await asyncio.wait_for(
                        asyncio.gather(*tasks, return_exceptions=True),
                        timeout=remaining,
                    )
                except TimeoutError:
                    _logger.warning(
                        "async_memory_flush_task_timeout",
                        remaining_tasks=len(tasks),
                    )
                    return

            if threads:
                for thread in threads:
                    join_wait = max(0.05, deadline - asyncio.get_running_loop().time())
                    await asyncio.to_thread(thread.join, join_wait)
