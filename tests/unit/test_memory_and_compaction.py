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

"""Unit tests verifying AgentOps Category 2: History Compaction, Persistent Memory & Async Consolidation."""

from __future__ import annotations

import asyncio
import sqlite3
import time
from pathlib import Path

import httpx
import pytest
from google.adk.events.event import Event
from google.adk.models.llm_request import LlmRequest
from google.adk.sessions.session import Session
from google.genai import types

from app.config import SreAgentSettings
from app.memory.async_consolidator import AsyncMemoryConsolidator
from app.memory.compaction import TokenBudgetHistoryCompactor
from app.memory.store import (
    MemoryRecord,
    PersistentMemoryStore,
    PersistentSqliteMemoryService,
    VertexAiSearchMemoryAdapter,
)
from app.plugins.observability_plugin import SreObservabilityPlugin
from tests.unit.conftest import make_fake_auth_provider, make_mock_callback_context


def test_token_budget_history_compactor_shrinks_retains_facts_and_redacts_pii() -> None:
    """Oversized history must compact within budget, keep newest turns, preserve SRE facts, and scrub PII."""
    compactor = TokenBudgetHistoryCompactor(max_tokens=450, retain_recent_turns=2)
    filler = "Detailed Kubernetes event stream diagnostics and telemetry trace analysis. " * 18
    synthetic_oauth = "ya29." + "a0AfH6SecretToken999"
    turns = [
        {
            "role": "user",
            "content": (
                f"Investigate HTTP 503 on Cloud Run in projects/prod-checkout-99. "
                f"Operator email oncall@example.com with token {synthetic_oauth}. {filler}"
            ),
        },
        {
            "role": "model",
            "content": (
                f"Checked documents/docs.cloud.google.com/run/docs/troubleshooting and found "
                f"OOMKilled + max_connections exhaustion on Cloud SQL. {filler}"
            ),
        },
        {
            "role": "user",
            "content": f"Also inspect GKE Regional cluster PodDisruptionBudget stall. {filler}",
        },
        {
            "role": "model",
            "content": f"Reviewed active Cloud Monitoring alerts and Cloud Logging errors. {filler}",
        },
        {
            "role": "user",
            "content": "Recent turn A: Check latest PromQL 5xx rate for checkout-api.",
        },
        {
            "role": "model",
            "content": "Recent turn B: Current 5xx rate is 14.2% on revision checkout-api-00012.",
        },
    ]

    result = compactor.compact(turns)
    assert result.compacted is True
    assert result.compacted_token_estimate < result.original_token_estimate
    assert result.compacted_token_estimate <= compactor.max_tokens
    assert result.dropped_turn_count == 4
    assert result.retained_turn_count == 2
    assert len(result.compacted_turns) == 3  # summary + 2 recent turns

    # Newest turns preserved verbatim
    assert "Recent turn A" in result.compacted_turns[-2]["content"]
    assert "Recent turn B" in result.compacted_turns[-1]["content"]

    # Key SRE facts preserved in summary
    assert "prod-checkout-99" in result.summary_text
    assert "documents/docs.cloud.google.com/run/docs/troubleshooting" in result.summary_text
    assert any("Projects:" in fact for fact in result.preserved_sre_facts)
    assert any("Docs cited:" in fact for fact in result.preserved_sre_facts)

    # PII scrubbed before summary storage
    assert "oncall@example.com" not in result.summary_text
    assert synthetic_oauth not in result.summary_text


@pytest.mark.asyncio
async def test_observability_plugin_before_model_callback_triggers_live_compaction() -> None:
    """SreObservabilityPlugin.before_model_callback must compact oversized LlmRequest.contents live."""
    compactor = TokenBudgetHistoryCompactor(max_tokens=220, retain_recent_turns=2)
    plugin = SreObservabilityPlugin(compactor=compactor)

    big_chunk = "Cloud Run Serverless NEG backend latency diagnostics in projects/demo-project-001. " * 20
    contents = [
        types.Content(role="user", parts=[types.Part.from_text(text=f"Turn {idx}: {big_chunk}")])
        for idx in range(6)
    ]
    llm_request = LlmRequest(contents=contents)
    cb_ctx = make_mock_callback_context(agent_name="root_cause_synthesizer_agent")

    await plugin.before_model_callback(callback_context=cb_ctx, llm_request=llm_request)
    assert len(llm_request.contents) == 3
    first_text = llm_request.contents[0].parts[0].text
    assert first_text is not None and "[COMPACTED SRE HISTORY" in first_text
    assert "demo-project-001" in first_text


@pytest.mark.asyncio
async def test_persistent_memory_store_and_adk_service_survive_restart_with_pii_redaction(
    tmp_path: Path,
) -> None:
    """SQLite WAL memory store + ADK BaseMemoryService must redact PII and recall across restarts."""
    db_file = tmp_path / "memory.db"
    store1 = PersistentMemoryStore(db_path=db_file)

    # Verify SQLite WAL mode is active
    with sqlite3.connect(str(db_file)) as conn:
        journal_mode = conn.execute("PRAGMA journal_mode;").fetchone()[0]
    assert str(journal_mode).lower() == "wal"

    synthetic_api_key = "AIza" + "SySecretKey1234567890"
    store1.upsert_memory(
        session_id="sess-001",
        user_id="sre-user-1",
        text=(
            "Incident RCA in projects/prod-shop-01: Cloud Run Serverless NEG returned 503 due to "
            f"Cloud SQL max_connections exhaustion. Contact bob@example.com with key {synthetic_api_key}."
        ),
        metadata={"architecture": "cloud_run", "api_key": "raw-secret-should-redact"},
    )
    store1.upsert_memory(
        session_id="sess-002",
        user_id="sre-user-1",
        text="GKE regional cluster PodDisruptionBudget blocked node pool upgrade drain.",
        metadata={"architecture": "gke"},
    )

    service1 = PersistentSqliteMemoryService(store=store1)
    adk_session = Session(
        id="sess-003",
        app_name="app",
        user_id="sre-user-1",
        events=[
            Event(
                author="root_cause_synthesizer_agent",
                content=types.Content(
                    role="model",
                    parts=[
                        types.Part.from_text(
                            text="GCE Managed Instance Group health check blocked 130.211.0.0/22 prober range."
                        )
                    ],
                ),
            )
        ],
    )
    await service1.add_session_to_memory(adk_session)
    store1.close()

    # Re-open a brand-new PersistentMemoryStore & ADK service on the same SQLite file
    store2 = PersistentMemoryStore(db_path=db_file)
    try:
        recalled = store2.search(
            user_id="sre-user-1",
            query="Cloud Run Serverless NEG 503 Cloud SQL max_connections",
            limit=5,
        )
        assert recalled
        top = recalled[0]
        assert "Serverless NEG" in top.text
        assert "projects/prod-shop-01" in top.text
        # Pre-write PII redaction verified directly in recalled text & metadata
        assert "bob@example.com" not in top.text
        assert synthetic_api_key not in top.text
        assert top.metadata["api_key"] == "[REDACTED_SECRET]"

        service2 = PersistentSqliteMemoryService(store=store2)
        adk_resp = await service2.search_memory(
            app_name="app",
            user_id="sre-user-1",
            query="GCE Managed Instance Group health check 130.211.0.0/22",
        )
        assert adk_resp.memories
        assert any("130.211.0.0/22" in (m.content.parts[0].text or "") for m in adk_resp.memories)
    finally:
        store2.close()


def test_vertex_ai_search_memory_adapter_live_and_sqlite_fallback(tmp_path: Path) -> None:
    """VertexAiSearchMemoryAdapter queries Discovery Engine when configured and falls back cleanly."""
    store = PersistentMemoryStore(db_path=tmp_path / "fallback.db")
    try:
        store.upsert_memory(
            session_id="sess-fb",
            user_id="sre-user-1",
            text="Local fallback record: GKE Config Sync RootSync drift detected.",
        )

        # Case 1: Configured datastore -> hits Discovery Engine mock & redacts PII
        def _vais_handler(_request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                json={
                    "results": [
                        {
                            "document": {
                                "id": "doc-42",
                                "derivedStructData": {
                                    "snippets": [
                                        {
                                            "snippet": "Past RCA: Cloud SQL PSC timeout notified admin@example.com"
                                        }
                                    ]
                                },
                            }
                        }
                    ]
                },
            )

        with httpx.Client(transport=httpx.MockTransport(_vais_handler)) as mock_client:
            adapter = VertexAiSearchMemoryAdapter(
                settings=SreAgentSettings(
                    google_cloud_project="demo-project-001",
                    vertex_ai_search_datastore_id="sre-incidents-ds",
                ),
                fallback_store=store,
                auth_provider=make_fake_auth_provider(),
                http_client=mock_client,
            )
            vais_hits = adapter.search_incidents(user_id="sre-user-1", query="Cloud SQL PSC timeout")
            assert len(vais_hits) == 1
            assert vais_hits[0].metadata["source"] == "vertex_ai_search"
            assert "admin@example.com" not in vais_hits[0].text
            assert "[REDACTED_EMAIL]" in vais_hits[0].text

        # Case 2: No datastore configured -> falls back to local SQLite store
        fallback_adapter = VertexAiSearchMemoryAdapter(
            settings=SreAgentSettings(google_cloud_project="demo-project-001"),
            fallback_store=store,
        )
        fb_hits = fallback_adapter.search_incidents(user_id="sre-user-1", query="Config Sync RootSync")
        assert fb_hits
        assert "RootSync" in fb_hits[0].text
    finally:
        store.close()


@pytest.mark.asyncio
async def test_persistent_sqlite_memory_service_merges_vertex_ai_search_and_falls_back_on_error(
    tmp_path: Path,
) -> None:
    """PersistentSqliteMemoryService.search_memory queries VertexAiSearchMemoryAdapter, scrubs PII, deduplicates, and falls back gracefully."""
    store = PersistentMemoryStore(db_path=tmp_path / "merged_mem.db")
    try:
        shared_text = "Cloud Run checkout-api 503 caused by Cloud SQL max_connections saturation."
        store.upsert_memory(
            session_id="local-sess-1",
            user_id="sre-user-1",
            text=shared_text,
            metadata={"app_name": "app"},
        )

        # 1. Mocked Vertex AI Search adapter returning a duplicate + a unique record with raw PII
        class _FakeVaisAdapter(VertexAiSearchMemoryAdapter):
            def __init__(self) -> None:
                self.calls: list[str] = []

            def search_incidents(
                self,
                *,
                user_id: str,
                query: str,
                limit: int = 5,
            ) -> list[MemoryRecord]:
                _ = (user_id, limit)
                self.calls.append(query)
                return [
                    MemoryRecord(
                        record_id="vais-dup",
                        session_id="vertex_ai_search",
                        user_id="sre-user-1",
                        text=shared_text,
                        metadata={"source": "vertex_ai_search"},
                        created_at="2026-12-27T20:00:00Z",
                        score=0.95,
                    ),
                    MemoryRecord(
                        record_id="vais-unique",
                        session_id="vertex_ai_search",
                        user_id="sre-user-1",
                        text="Vertex Search hit: Cloud SQL PSC timeout alerted oncall-human@example.com.",
                        metadata={"source": "vertex_ai_search", "api_key": "raw-key-secret"},
                        created_at="2026-12-27T20:05:00Z",
                        score=0.90,
                    ),
                ]

        adapter = _FakeVaisAdapter()
        service = PersistentSqliteMemoryService(
            store=store,
            vertex_ai_search_adapter=adapter,
            settings=SreAgentSettings(
                google_cloud_project="demo-project-001",
                vertex_ai_search_datastore_id="sre-datastore-01",
            ),
        )
        resp = await service.search_memory(
            app_name="app",
            user_id="sre-user-1",
            query="Cloud SQL saturation timeout",
        )
        assert adapter.calls == ["Cloud SQL saturation timeout"]
        texts = [m.content.parts[0].text or "" for m in resp.memories]
        # Duplicate text deduplicated to single entry, unique remote hit merged & PII-scrubbed
        assert texts.count(shared_text) == 1
        assert len(texts) == 2
        remote_entry = next(m for m in resp.memories if "Vertex Search hit" in (m.content.parts[0].text or ""))
        assert "oncall-human@example.com" not in (remote_entry.content.parts[0].text or "")
        assert "[REDACTED_EMAIL]" in (remote_entry.content.parts[0].text or "")
        assert remote_entry.custom_metadata is not None
        assert remote_entry.custom_metadata["api_key"] == "[REDACTED_SECRET]"

        # 2. Adapter exception falls back cleanly to local SQLite WAL records
        class _BrokenVaisAdapter(VertexAiSearchMemoryAdapter):
            def __init__(self) -> None:
                pass

            def search_incidents(
                self,
                *,
                user_id: str,
                query: str,
                limit: int = 5,
            ) -> list[MemoryRecord]:
                _ = (user_id, query, limit)
                raise RuntimeError("Discovery Engine temporary outage")

        resilient_service = PersistentSqliteMemoryService(
            store=store,
            vertex_ai_search_adapter=_BrokenVaisAdapter(),
            settings=SreAgentSettings(
                google_cloud_project="demo-project-001",
                vertex_ai_search_datastore_id="sre-datastore-01",
            ),
        )
        fallback_resp = await resilient_service.search_memory(
            app_name="app",
            user_id="sre-user-1",
            query="Cloud SQL max_connections",
        )
        assert len(fallback_resp.memories) == 1
        assert shared_text in (fallback_resp.memories[0].content.parts[0].text or "")
    finally:
        store.close()


@pytest.mark.asyncio
async def test_async_memory_consolidator_is_non_blocking_and_flushes_redacted_records(
    tmp_path: Path,
) -> None:
    """schedule_consolidation must return in <30ms despite 150ms work, then flush cleanly."""
    store = PersistentMemoryStore(db_path=tmp_path / "async_mem.db")

    async def _simulated_150ms_work() -> None:
        await asyncio.sleep(0.15)

    consolidator = AsyncMemoryConsolidator(
        store=store,
        max_concurrency=2,
        delay_simulator=_simulated_150ms_work,
    )
    try:
        start = time.perf_counter()
        handle = consolidator.schedule_consolidation(
            session_id="sess-async-1",
            user_id="sre-user-async",
            events=[
                {
                    "author": "user",
                    "content": "Troubleshoot GKE OOMKilled for jane@example.com with SSN 123-45-6789.",
                },
                {
                    "author": "root_cause_synthesizer_agent",
                    "content": "Confirmed container memory limit 256Mi exceeded in namespace payments.",
                },
            ],
        )
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        assert elapsed_ms < 30.0, f"schedule_consolidation blocked for {elapsed_ms:.1f}ms!"
        assert handle.scheduled_in_background is True
        assert consolidator.pending_count >= 1

        await consolidator.flush(timeout_seconds=5.0)
        assert consolidator.pending_count == 0
        assert consolidator.completed_count == 1
        assert consolidator.failed_count == 0

        stored = store.search(user_id="sre-user-async", query="GKE OOMKilled payments")
        assert len(stored) == 1
        assert "payments" in stored[0].text
        assert "jane@example.com" not in stored[0].text
        assert "123-45-6789" not in stored[0].text
        assert "[REDACTED_EMAIL]" in stored[0].text
        assert "[REDACTED_SSN]" in stored[0].text
    finally:
        store.close()
