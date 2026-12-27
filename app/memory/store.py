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

"""Persistent SQLite WAL memory store (vector cosine + FTS5), ADK BaseMemoryService, and Vertex AI Search adapter."""

from __future__ import annotations

import asyncio
import datetime
import hashlib
import json
import math
import re
import sqlite3
import threading
import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx
from google.adk.events.event import Event
from google.adk.memory.base_memory_service import (
    BaseMemoryService,
    SearchMemoryResponse,
)
from google.adk.memory.memory_entry import MemoryEntry
from google.adk.sessions.session import Session
from google.genai import types

from app.auth import GcpAuthProvider, get_auth_provider
from app.config import SreAgentSettings, get_settings
from app.observability.logging import get_logger
from app.security.pii_redactor import get_pii_redactor

_EMBEDDING_DIMS = 128
_TOKEN_RE = re.compile(r"[a-z0-9]+")
_logger = get_logger(__name__)


@dataclass(frozen=True)
class MemoryRecord:
    """Single persisted SRE troubleshooting memory item."""

    record_id: str
    session_id: str
    user_id: str
    text: str
    metadata: dict[str, Any] = field(default_factory=dict)
    created_at: str = ""
    score: float = 0.0


def _tokenize(text: str) -> list[str]:
    return _TOKEN_RE.findall(text.lower())


def _compute_local_embedding(text: str, dims: int = _EMBEDDING_DIMS) -> list[float]:
    """Compute a deterministic L2-normalized hashed unigram+bigram embedding vector."""
    tokens = _tokenize(text)
    if not tokens:
        return [0.0] * dims

    features = list(tokens)
    if len(tokens) >= 2:
        features.extend(f"{tokens[i]}_{tokens[i + 1]}" for i in range(len(tokens) - 1))

    vector = [0.0] * dims
    for feature in features:
        digest = hashlib.sha256(feature.encode("utf-8")).digest()
        bucket = int.from_bytes(digest[:4], "big") % dims
        sign = 1.0 if (digest[4] & 1) == 0 else -1.0
        vector[bucket] += sign

    norm = math.sqrt(sum(v * v for v in vector))
    if norm <= 0.0:
        return vector
    return [v / norm for v in vector]


def _cosine_similarity(vec_a: Sequence[float], vec_b: Sequence[float]) -> float:
    if len(vec_a) != len(vec_b) or not vec_a:
        return 0.0
    dot = sum(a * b for a, b in zip(vec_a, vec_b, strict=True))
    return max(0.0, min(1.0, (dot + 1.0) / 2.0)) if dot < 0.0 else min(1.0, dot)


class PersistentMemoryStore:
    """Thread-safe SQLite WAL persistent memory store with cosine similarity + FTS5 search.

    All text and metadata are scrubbed through :class:`PiiRedactor` BEFORE storage.
    All SQL statements use strictly parameterized ``?`` placeholders.
    """

    def __init__(self, db_path: Path) -> None:
        self._db_path = Path(db_path)
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(
            str(self._db_path),
            check_same_thread=False,
            timeout=10.0,
        )
        self._conn.row_factory = sqlite3.Row
        self._fts_enabled = False
        self._initialize_schema()

    @property
    def db_path(self) -> Path:
        """Return the resolved filesystem path of the SQLite memory database."""
        return self._db_path

    def _initialize_schema(self) -> None:
        with self._lock:
            cur = self._conn.cursor()
            cur.execute("PRAGMA journal_mode=WAL;")
            cur.execute("PRAGMA synchronous=NORMAL;")
            cur.execute("PRAGMA busy_timeout=5000;")
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS memories (
                    record_id TEXT PRIMARY KEY,
                    session_id TEXT NOT NULL,
                    user_id TEXT NOT NULL,
                    text TEXT NOT NULL,
                    metadata_json TEXT NOT NULL,
                    embedding_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
            cur.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_memories_user_created
                ON memories (user_id, created_at DESC)
                """
            )
            try:
                cur.execute(
                    """
                    CREATE VIRTUAL TABLE IF NOT EXISTS memories_fts
                    USING fts5(record_id UNINDEXED, user_id UNINDEXED, text, tokenize='porter unicode61')
                    """
                )
                self._fts_enabled = True
            except sqlite3.OperationalError:
                self._fts_enabled = False
            self._conn.commit()

    def upsert_memory(
        self,
        session_id: str,
        user_id: str,
        text: str,
        metadata: dict[str, Any] | None = None,
        *,
        record_id: str | None = None,
    ) -> str:
        """Redact PII, embed, and persist a memory entry to SQLite WAL storage."""
        redactor = get_pii_redactor()
        clean_text = redactor.redact_text(text).strip()
        if not clean_text:
            clean_text = "[EMPTY_MEMORY]"

        clean_metadata_raw = redactor.redact_structure(dict(metadata or {}))
        clean_metadata: dict[str, Any] = (
            clean_metadata_raw if isinstance(clean_metadata_raw, dict) else {}
        )

        rec_id = record_id or uuid.uuid4().hex
        created_at = datetime.datetime.now(datetime.UTC).isoformat()
        embedding = _compute_local_embedding(clean_text)

        metadata_json = json.dumps(clean_metadata, sort_keys=True, default=str)
        embedding_json = json.dumps(embedding)

        with self._lock:
            cur = self._conn.cursor()
            cur.execute(
                """
                INSERT OR REPLACE INTO memories (
                    record_id, session_id, user_id, text, metadata_json, embedding_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rec_id,
                    session_id,
                    user_id,
                    clean_text,
                    metadata_json,
                    embedding_json,
                    created_at,
                ),
            )
            if self._fts_enabled:
                cur.execute(
                    "DELETE FROM memories_fts WHERE record_id = ?",
                    (rec_id,),
                )
                cur.execute(
                    "INSERT INTO memories_fts (record_id, user_id, text) VALUES (?, ?, ?)",
                    (rec_id, user_id, clean_text),
                )
            self._conn.commit()
        return rec_id

    def search(
        self,
        user_id: str,
        query: str,
        limit: int = 5,
    ) -> list[MemoryRecord]:
        """Hybrid semantic cosine-similarity + FTS5 full-text recall scoped to ``user_id``."""
        bounded_limit = max(1, min(int(limit), 100))
        redacted_query = get_pii_redactor().redact_text(query).strip()
        query_tokens = _tokenize(redacted_query)
        query_vec = _compute_local_embedding(redacted_query)

        with self._lock:
            cur = self._conn.cursor()
            fts_scores: dict[str, float] = {}
            if self._fts_enabled and query_tokens:
                fts_match = " OR ".join(dict.fromkeys(query_tokens[:16]))
                try:
                    fts_rows = cur.execute(
                        """
                        SELECT record_id, bm25(memories_fts) AS rank
                        FROM memories_fts
                        WHERE memories_fts MATCH ? AND user_id = ?
                        ORDER BY rank ASC
                        LIMIT ?
                        """,
                        (fts_match, user_id, bounded_limit * 4),
                    ).fetchall()
                    for row in fts_rows:
                        # SQLite bm25 returns negative values (more negative = better match).
                        raw_rank = float(row["rank"])
                        fts_scores[str(row["record_id"])] = 1.0 / (1.0 + max(0.0, raw_rank + 10.0))
                except sqlite3.OperationalError:
                    fts_scores = {}

            rows = cur.execute(
                """
                SELECT record_id, session_id, user_id, text, metadata_json, embedding_json, created_at
                FROM memories
                WHERE user_id = ?
                ORDER BY created_at DESC
                LIMIT 500
                """,
                (user_id,),
            ).fetchall()

        scored: list[MemoryRecord] = []
        query_token_set = set(query_tokens)

        for row in rows:
            rec_id = str(row["record_id"])
            text_val = str(row["text"])
            try:
                stored_vec = json.loads(str(row["embedding_json"]))
            except json.JSONDecodeError:
                stored_vec = []
            try:
                meta = json.loads(str(row["metadata_json"]))
                if not isinstance(meta, dict):
                    meta = {}
            except json.JSONDecodeError:
                meta = {}

            if not query_tokens:
                combined_score = 1.0
            else:
                cosine = _cosine_similarity(query_vec, stored_vec)
                fts_score = fts_scores.get(rec_id, 0.0)
                text_tokens = set(_tokenize(text_val))
                overlap = (
                    len(query_token_set & text_tokens) / max(1, len(query_token_set))
                    if query_token_set
                    else 0.0
                )
                combined_score = (0.5 * cosine) + (0.35 * fts_score) + (0.15 * overlap)

            if not query_tokens or combined_score > 0.05:
                scored.append(
                    MemoryRecord(
                        record_id=rec_id,
                        session_id=str(row["session_id"]),
                        user_id=str(row["user_id"]),
                        text=text_val,
                        metadata=meta,
                        created_at=str(row["created_at"]),
                        score=round(combined_score, 4),
                    )
                )

        scored.sort(key=lambda r: (r.score, r.created_at), reverse=True)
        return scored[:bounded_limit]

    def delete_memory(self, user_id: str, record_id: str | None = None) -> int:
        """Delete a single memory item or all memories for ``user_id``."""
        with self._lock:
            cur = self._conn.cursor()
            if record_id is not None:
                cur.execute(
                    "DELETE FROM memories WHERE user_id = ? AND record_id = ?",
                    (user_id, record_id),
                )
                deleted = cur.rowcount
                if self._fts_enabled:
                    cur.execute(
                        "DELETE FROM memories_fts WHERE user_id = ? AND record_id = ?",
                        (user_id, record_id),
                    )
            else:
                cur.execute("DELETE FROM memories WHERE user_id = ?", (user_id,))
                deleted = cur.rowcount
                if self._fts_enabled:
                    cur.execute("DELETE FROM memories_fts WHERE user_id = ?", (user_id,))
            self._conn.commit()
        return max(0, int(deleted))

    def close(self) -> None:
        """Checkpoint WAL and close the underlying SQLite connection."""
        with self._lock:
            try:
                self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
            except sqlite3.Error:
                pass
            self._conn.close()


def _extract_text_from_content(content: types.Content | None) -> str:
    if content is None or not content.parts:
        return ""
    texts: list[str] = []
    for part in content.parts:
        part_text = getattr(part, "text", None)
        if isinstance(part_text, str) and part_text.strip():
            texts.append(part_text.strip())
    return "\n".join(texts)


class PersistentSqliteMemoryService(BaseMemoryService):
    """ADK ``BaseMemoryService`` implementation backed by :class:`PersistentMemoryStore`.

    When ``SreAgentSettings.vertex_ai_search_datastore_id`` is configured (or an explicit
    ``vertex_ai_search_adapter`` is supplied), :meth:`search_memory` also queries
    :class:`VertexAiSearchMemoryAdapter`, scrubs PII on returned snippets, and merges/deduplicates
    them with local SQLite WAL recall results.
    """

    def __init__(
        self,
        store: PersistentMemoryStore,
        *,
        vertex_ai_search_adapter: VertexAiSearchMemoryAdapter | None = None,
        settings: SreAgentSettings | None = None,
    ) -> None:
        self._store = store
        self._vertex_ai_search_adapter = vertex_ai_search_adapter
        self._settings = settings

    @property
    def store(self) -> PersistentMemoryStore:
        """Return the underlying :class:`PersistentMemoryStore`."""
        return self._store

    async def add_session_to_memory(self, session: Session) -> None:
        """Persist textual events from an ADK ``Session`` into SQLite memory."""
        events = list(getattr(session, "events", []) or [])
        await self.add_events_to_memory(
            app_name=session.app_name,
            user_id=session.user_id,
            events=events,
            session_id=session.id,
        )

    async def add_events_to_memory(
        self,
        *,
        app_name: str,
        user_id: str,
        events: Sequence[Event],
        session_id: str | None = None,
        custom_metadata: Mapping[str, object] | None = None,
    ) -> None:
        """Persist incremental ADK events into SQLite memory without blocking the event loop."""
        resolved_session_id = session_id or "default_session"
        base_meta: dict[str, Any] = {"app_name": app_name}
        if custom_metadata:
            base_meta.update({str(k): v for k, v in custom_metadata.items()})

        def _persist() -> None:
            for event in events:
                text = _extract_text_from_content(getattr(event, "content", None))
                if not text:
                    continue
                author = str(getattr(event, "author", "unknown"))
                meta = {**base_meta, "author": author}
                self._store.upsert_memory(
                    session_id=resolved_session_id,
                    user_id=user_id,
                    text=text,
                    metadata=meta,
                )

        await asyncio.to_thread(_persist)

    async def add_memory(
        self,
        *,
        app_name: str,
        user_id: str,
        memories: Sequence[MemoryEntry],
        custom_metadata: Mapping[str, object] | None = None,
    ) -> None:
        """Persist explicit ADK ``MemoryEntry`` objects into SQLite memory."""
        base_meta: dict[str, Any] = {"app_name": app_name}
        if custom_metadata:
            base_meta.update({str(k): v for k, v in custom_metadata.items()})

        def _persist() -> None:
            for entry in memories:
                text = _extract_text_from_content(entry.content)
                if not text:
                    continue
                meta = {
                    **base_meta,
                    **(entry.custom_metadata or {}),
                    "author": entry.author or "sre_memory",
                }
                self._store.upsert_memory(
                    session_id=str(meta.get("session_id", "direct_memory")),
                    user_id=user_id,
                    text=text,
                    metadata=meta,
                    record_id=entry.id,
                )

        await asyncio.to_thread(_persist)

    async def search_memory(
        self,
        *,
        app_name: str,
        user_id: str,
        query: str,
    ) -> SearchMemoryResponse:
        """Search persisted memories for ``user_id`` and return ADK ``SearchMemoryResponse``.

        Queries local SQLite WAL storage and, when ``vertex_ai_search_datastore_id`` is
        configured, merges deduplicated PII-scrubbed results from Vertex AI Search.
        """
        redactor = get_pii_redactor()
        local_records = await asyncio.to_thread(
            self._store.search,
            user_id,
            query,
            8,
        )

        remote_records: list[MemoryRecord] = []
        resolved_settings = self._settings or get_settings()
        if self._vertex_ai_search_adapter is not None or resolved_settings.vertex_ai_search_datastore_id:
            adapter = self._vertex_ai_search_adapter or VertexAiSearchMemoryAdapter(
                settings=resolved_settings,
                fallback_store=self._store,
            )
            try:
                raw_remote = await asyncio.to_thread(
                    adapter.search_incidents,
                    user_id=user_id,
                    query=query,
                    limit=8,
                )
                for rec in raw_remote:
                    scrubbed_meta_raw = redactor.redact_structure(dict(rec.metadata))
                    scrubbed_meta: dict[str, Any] = (
                        scrubbed_meta_raw if isinstance(scrubbed_meta_raw, dict) else {}
                    )
                    remote_records.append(
                        MemoryRecord(
                            record_id=rec.record_id,
                            session_id=rec.session_id,
                            user_id=rec.user_id,
                            text=redactor.redact_text(rec.text),
                            metadata=scrubbed_meta,
                            created_at=rec.created_at,
                            score=rec.score,
                        )
                    )
            except Exception as exc:
                _logger.warning(
                    "vertex_ai_search_memory_service_fallback",
                    user_id=user_id,
                    error=redactor.redact_text(str(exc)),
                )

        # Merge and deduplicate local + remote records, keeping highest score per unique record/text.
        merged_by_key: dict[str, MemoryRecord] = {}
        for rec in (*local_records, *remote_records):
            if rec.metadata.get("app_name") not in (None, app_name):
                continue
            dedup_key = f"text:{rec.text.strip().lower()}" if rec.text.strip() else f"id:{rec.record_id}"
            existing = merged_by_key.get(dedup_key)
            if existing is None or rec.score > existing.score:
                merged_by_key[dedup_key] = rec

        ranked = sorted(
            merged_by_key.values(),
            key=lambda r: (r.score, r.created_at),
            reverse=True,
        )[:8]

        entries: list[MemoryEntry] = []
        for rec in ranked:
            entries.append(
                MemoryEntry(
                    id=rec.record_id,
                    author=str(rec.metadata.get("author", "sre_memory")),
                    timestamp=rec.created_at,
                    content=types.Content(
                        role="model",
                        parts=[types.Part.from_text(text=rec.text)],
                    ),
                    custom_metadata={**rec.metadata, "score": rec.score},
                )
            )
        return SearchMemoryResponse(memories=entries)

    async def delete_memory(
        self,
        *,
        app_name: str,
        user_id: str,
        memory_id: str | None = None,
    ) -> None:
        """Delete one or all memories for ``user_id``."""
        _ = app_name
        await asyncio.to_thread(self._store.delete_memory, user_id, memory_id)


class VertexAiSearchMemoryAdapter:
    """Optional Vertex AI Search (Discovery Engine) memory retrieval adapter with local fallback."""

    def __init__(
        self,
        *,
        settings: SreAgentSettings | None = None,
        fallback_store: PersistentMemoryStore | None = None,
        auth_provider: GcpAuthProvider | None = None,
        http_client: httpx.Client | None = None,
    ) -> None:
        self._settings = settings or get_settings()
        self._fallback_store = fallback_store
        self._auth_provider = auth_provider or get_auth_provider()
        self._http_client = http_client

    def search_incidents(
        self,
        *,
        user_id: str,
        query: str,
        limit: int = 5,
    ) -> list[MemoryRecord]:
        """Query Vertex AI Search datastore when configured, else fall back to local SQLite store."""
        redactor = get_pii_redactor()
        safe_query = redactor.redact_text(query)
        datastore_id = self._settings.vertex_ai_search_datastore_id
        project_id = self._settings.google_cloud_project.strip()

        if datastore_id and project_id:
            try:
                url = (
                    f"https://discoveryengine.googleapis.com/v1/projects/{project_id}"
                    f"/locations/global/collections/default_collection/dataStores/{datastore_id}"
                    "/servingConfigs/default_search:search"
                )
                headers = self._auth_provider.get_auth_headers(
                    project_id=project_id,
                    scopes=("https://www.googleapis.com/auth/cloud-platform",),
                )
                payload = {"query": safe_query, "pageSize": max(1, min(limit, 20))}
                if self._http_client is not None:
                    resp = self._http_client.post(url, headers=headers, json=payload)
                else:
                    with httpx.Client(timeout=self._settings.sre_http_timeout_seconds) as client:
                        resp = client.post(url, headers=headers, json=payload)
                if resp.status_code == 200:
                    data = resp.json()
                    results = data.get("results", [])
                    records: list[MemoryRecord] = []
                    for idx, item in enumerate(results):
                        doc = item.get("document", {})
                        derived = doc.get("derivedStructData", {})
                        snippets = derived.get("snippets", [])
                        snippet_text = (
                            snippets[0].get("snippet", "")
                            if snippets and isinstance(snippets[0], dict)
                            else str(derived.get("title", ""))
                        )
                        records.append(
                            MemoryRecord(
                                record_id=str(doc.get("id") or f"vais-{idx}"),
                                session_id="vertex_ai_search",
                                user_id=user_id,
                                text=redactor.redact_text(str(snippet_text)),
                                metadata={"source": "vertex_ai_search", "datastore_id": datastore_id},
                                created_at=datetime.datetime.now(datetime.UTC).isoformat(),
                                score=1.0 / (idx + 1),
                            )
                        )
                    return records
            except Exception as exc:
                _logger.warning(
                    "vertex_ai_search_fallback",
                    reason=redactor.redact_text(str(exc)),
                )

        store = self._fallback_store or get_memory_store()
        return store.search(user_id=user_id, query=safe_query, limit=limit)


_memory_store_lock = threading.Lock()
_memory_store_singleton: PersistentMemoryStore | None = None


def get_memory_store() -> PersistentMemoryStore:
    """Return the process-wide SQLite WAL ``PersistentMemoryStore`` singleton."""
    global _memory_store_singleton
    if _memory_store_singleton is None:
        with _memory_store_lock:
            if _memory_store_singleton is None:
                state_dir = Path(get_settings().sre_state_dir)
                _memory_store_singleton = PersistentMemoryStore(
                    db_path=(state_dir / "memory.db").resolve()
                )
    return _memory_store_singleton


def reset_memory_store(store: PersistentMemoryStore | None = None) -> None:
    """Close and reset the global ``PersistentMemoryStore`` singleton (primarily for tests)."""
    global _memory_store_singleton
    with _memory_store_lock:
        if _memory_store_singleton is not None and _memory_store_singleton is not store:
            _memory_store_singleton.close()
        _memory_store_singleton = store
