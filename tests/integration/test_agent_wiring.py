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

"""Integration tests verifying FastAPI lifespan, A2A, Reasoning Engine, shared:// services, and ADK Runner + PreloadMemoryTool."""

from __future__ import annotations

import asyncio
import base64
import json
from collections.abc import AsyncGenerator, Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient
from google.adk.agents import LlmAgent
from google.adk.apps.app import App, ResumabilityConfig
from google.adk.cli.service_registry import get_service_registry
from google.adk.models.base_llm import BaseLlm
from google.adk.models.llm_request import LlmRequest
from google.adk.models.llm_response import LlmResponse
from google.adk.runners import Runner
from google.adk.sessions.database_session_service import DatabaseSessionService
from google.adk.tools.preload_memory_tool import PreloadMemoryTool
from google.genai import types
from pydantic import Field

from app.agent import app as production_adk_app
from app.agent import build_sre_app
from app.agent import root_agent as production_root_agent
from app.app_utils import services
from app.auth import GcpAuthProvider, reset_auth_provider
from app.config import SreAgentSettings, reset_settings_cache
from app.memory.async_consolidator import AsyncMemoryConsolidator
from app.memory.store import (
    PersistentMemoryStore,
    PersistentSqliteMemoryService,
    reset_memory_store,
)
from app.plugins import (
    SreObservabilityPlugin,
    SreSecurityGuardrailPlugin,
    SreSelfEvaluationGuardrailPlugin,
)
from app.security.pii_redactor import get_pii_redactor, reset_pii_redactor
from app.security.secrets import (
    SecretManagerProvider,
    load_runtime_secret_config,
    reset_secret_provider,
)


class _DeterministicFakeLlm(BaseLlm):
    """Offline deterministic BaseLlm capturing system instructions to verify PreloadMemoryTool."""

    model: str = "fake-sre-gemini"
    recorded_requests: list[LlmRequest] = Field(default_factory=list)

    async def generate_content_async(
        self,
        llm_request: LlmRequest,
        stream: bool = False,
    ) -> AsyncGenerator[LlmResponse, None]:
        _ = stream
        self.recorded_requests.append(llm_request)
        yield LlmResponse(
            content=types.Content(
                role="model",
                parts=[
                    types.Part.from_text(
                        text=(
                            "Root Cause Analysis: Observed HTTP 503 on Cloud Run checkout-api "
                            "correlated with Cloud SQL connection pool exhaustion in Cloud Logging "
                            "and verified via documents/docs.cloud.google.com/run/docs/troubleshooting."
                        )
                    )
                ],
            )
        )


def _clear_service_caches() -> None:
    services.get_session_service.cache_clear()
    services.get_artifact_service.cache_clear()
    services.get_memory_service.cache_clear()
    reset_settings_cache()
    reset_memory_store(None)
    reset_secret_provider(None)
    reset_pii_redactor(None)
    reset_auth_provider(None)


@pytest.fixture
def isolated_services_env(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> Iterator[Path]:
    """Point shared:// session and memory SQLite WAL databases into tmp_path."""
    state_dir = tmp_path / "integration_state"
    monkeypatch.setenv("SRE_STATE_DIR", str(state_dir))
    monkeypatch.setenv("SRE_READ_ONLY_MODE", "true")
    monkeypatch.delenv("SESSION_SERVICE_URI", raising=False)
    monkeypatch.delenv("GOOGLE_CLOUD_AGENT_ENGINE_ID", raising=False)
    monkeypatch.delenv("LOGS_BUCKET_NAME", raising=False)

    _clear_service_caches()
    try:
        yield state_dir
    finally:
        _clear_service_caches()


def test_production_app_and_fastapi_lifespan_a2a_reasoning_engine_and_shutdown_hooks(
    isolated_services_env: Path,
) -> None:
    """FastAPI lifespan boots shared Runner + A2A + Reasoning Engine routes and flushes shutdown hooks."""
    _ = isolated_services_env
    assert production_adk_app.name == "app"
    assert production_root_agent.name == "sre_triage_coordinator"

    shutdown_invoked: list[str] = []

    async def _test_shutdown_hook() -> None:
        shutdown_invoked.append("flushed")

    services.register_shutdown_hook(_test_shutdown_hook)

    from app.fast_api_app import app as fastapi_app

    with TestClient(fastapi_app) as client:
        assert hasattr(fastapi_app.state, "runner")
        assert isinstance(fastapi_app.state.runner, Runner)
        assert fastapi_app.state.runner.memory_service is services.get_memory_service()
        assert fastapi_app.state.runner.session_service is services.get_session_service()

        # Verify A2A Agent Card endpoint is mounted and responds 200
        card_resp = client.get("/a2a/app/.well-known/agent-card.json")
        assert card_resp.status_code == 200
        card_json = card_resp.json()
        assert card_json["name"] == "sre_triage_coordinator"

        # Verify A2A JSON-RPC and Reasoning Engine routes are registered on FastAPI
        route_paths = {getattr(r, "path", "") for r in fastapi_app.routes}
        assert "/a2a/app" in route_paths
        assert "/api/reasoning_engine" in route_paths
        assert "/api/stream_reasoning_engine" in route_paths

    # Lifespan teardown must have executed registered shutdown hooks
    assert shutdown_invoked == ["flushed"]


@pytest.mark.asyncio
async def test_shared_session_and_memory_services_persist_via_sqlite_wal(
    isolated_services_env: Path,
) -> None:
    """shared://session (DatabaseSessionService) and shared://memory (PersistentSqliteMemoryService) resolve cleanly."""
    registry = get_service_registry()
    session_svc = registry.create_session_service(services.SESSION_SERVICE_URI)
    memory_svc = registry.create_memory_service(services.MEMORY_SERVICE_URI)

    assert session_svc is services.get_session_service()
    assert memory_svc is services.get_memory_service()
    assert isinstance(session_svc, DatabaseSessionService)
    assert isinstance(memory_svc, PersistentSqliteMemoryService)

    created = await session_svc.create_session(
        app_name="app",
        user_id="sre-integration-user",
        session_id="sess-persist-001",
        state={"investigation_plan": "Check Cloud Run 503"},
    )
    fetched = await session_svc.get_session(
        app_name="app",
        user_id="sre-integration-user",
        session_id=created.id,
    )
    assert fetched is not None
    assert fetched.state["investigation_plan"] == "Check Cloud Run 503"
    assert (isolated_services_env / "sessions.db").exists()
    assert (isolated_services_env / "memory.db").exists()
    await session_svc.db_engine.dispose()


@pytest.mark.asyncio
async def test_adk_runner_with_preload_memory_tool_and_plugins_executes_without_memory_error(
    isolated_services_env: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Running ADK Runner + PreloadMemoryTool() with shared SQLite services must recall memory with zero errors."""
    mem_store = PersistentMemoryStore(db_path=isolated_services_env / "runner_memory.db")
    mem_service = PersistentSqliteMemoryService(store=mem_store)
    session_svc = services.get_session_service()
    consolidator = AsyncMemoryConsolidator(store=mem_store)

    # Seed prior incident memory so PreloadMemoryTool retrieves it into the LLM system instruction
    mem_store.upsert_memory(
        session_id="prior-incident-01",
        user_id="sre-runner-user",
        text="Prior incident: checkout-api Cloud Run Serverless NEG 503 caused by Cloud SQL pool saturation.",
        metadata={"app_name": "app", "architecture": "cloud_run"},
    )

    fake_llm = _DeterministicFakeLlm(recorded_requests=[])

    def _after_agent(callback_context: Any) -> None:
        consolidator.schedule_consolidation(
            session_id="runner-sess-01",
            user_id="sre-runner-user",
            events=[{"author": "sre_test_coordinator", "content": "Completed Cloud Run 503 RCA."}],
        )
        _ = callback_context

    test_agent = LlmAgent(
        name="sre_runner_test_coordinator",
        model=fake_llm,
        instruction="You are an AI SRE coordinator with preloaded incident memory.",
        tools=[PreloadMemoryTool()],
        after_agent_callback=_after_agent,
    )
    test_app = App(
        name="app",
        root_agent=test_agent,
        plugins=[
            SreSecurityGuardrailPlugin(),
            SreObservabilityPlugin(),
            SreSelfEvaluationGuardrailPlugin(),
        ],
        resumability_config=ResumabilityConfig(is_resumable=True),
    )

    runner = Runner(
        app=test_app,
        session_service=session_svc,
        artifact_service=services.get_artifact_service(),
        memory_service=mem_service,
        auto_create_session=True,
    )

    try:
        events_out = []
        async for ev in runner.run_async(
            user_id="sre-runner-user",
            session_id="runner-sess-01",
            new_message=types.Content(
                role="user",
                parts=[types.Part.from_text(text="Investigate checkout-api Cloud Run 503 incident")],
            ),
        ):
            events_out.append(ev)

        assert events_out, "Expected at least one model event from ADK Runner."
        assert len(fake_llm.recorded_requests) == 1
        assert "Memory service is not available" not in caplog.text
        all_request_texts = "\n".join(
            part.text
            for content in (fake_llm.recorded_requests[0].contents or [])
            for part in (content.parts or [])
            if isinstance(getattr(part, "text", None), str)
        )
        assert "<PAST_CONVERSATIONS>" in all_request_texts
        assert "Serverless NEG 503" in all_request_texts, (
            "PreloadMemoryTool did not inject recalled persistent memory into llm_request.contents."
        )

        await consolidator.flush(timeout_seconds=5.0)
        assert consolidator.pending_count == 0
        assert consolidator.completed_count == 1
    finally:
        await services.run_shutdown_hooks()
        mem_store.close()


def test_fastapi_lifespan_shutdown_flushes_async_consolidation_before_closing_memory_db(
    isolated_services_env: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Shutdown phase ordering must flush delayed background consolidation BEFORE closing SQLite memory.db."""
    from app.fast_api_app import app as fastapi_app

    async def _delay_80ms() -> None:
        await asyncio.sleep(0.08)

    consolidator: AsyncMemoryConsolidator | None = None

    with TestClient(fastapi_app):
        mem_svc = services.get_memory_service()
        assert isinstance(mem_svc, PersistentSqliteMemoryService)
        # Register flush hook AFTER get_memory_service() registered _close_memory_store
        # (and also verify phase="flush" beats phase="close" regardless of registration order).
        consolidator = AsyncMemoryConsolidator(
            store=mem_svc.store,
            delay_simulator=_delay_80ms,
        )
        services.register_shutdown_hook(consolidator.flush, phase="flush")
        consolidator.schedule_consolidation(
            session_id="lifespan-flush-sess",
            user_id="lifespan-flush-user",
            events=[
                {
                    "author": "root_cause_synthesizer_agent",
                    "content": "Lifespan shutdown phase ordering persisted GKE OOMKilled incident cleanly.",
                }
            ],
        )
        assert consolidator.pending_count >= 1

    # Exiting TestClient ran FastAPI lifespan shutdown -> flush phase THEN close phase
    assert consolidator is not None
    assert consolidator.pending_count == 0
    assert consolidator.failed_count == 0
    assert consolidator.completed_count == 1
    assert "Cannot operate on a closed database" not in caplog.text

    # Reopen memory.db fresh to prove the flushed record survived SQLite close cleanly
    reopened = PersistentMemoryStore(db_path=isolated_services_env / "memory.db")
    try:
        recalled = reopened.search(
            user_id="lifespan-flush-user",
            query="GKE OOMKilled incident cleanly",
            limit=5,
        )
        assert len(recalled) >= 1
        assert any("GKE OOMKilled incident cleanly" in r.text for r in recalled)
    finally:
        reopened.close()


def test_runtime_secret_config_loaded_on_build_and_lifespan_startup_and_registered_for_redaction(
    isolated_services_env: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SRE_RUNTIME_CONFIG_SECRET_ID + SRE_SECRET_MANAGER_ENABLED loads secrets via SecretManagerProvider and scrubs them."""
    _ = isolated_services_env
    secret_api_token = "runtime-webhook-secret-xyz-998877"
    secret_payload = {
        "webhook_signing_token": secret_api_token,
        "sre_allowed_projects": ["jimit-testproj-001", "prod-sre-01"],
        "model_armor_template_id": "projects/jimit-testproj-001/locations/us-central1/templates/sre-armor",
    }
    encoded_secret = base64.b64encode(json.dumps(secret_payload).encode("utf-8")).decode("ascii")
    fetched_urls: list[str] = []

    def _sm_handler(request: httpx.Request) -> httpx.Response:
        fetched_urls.append(str(request.url))
        return httpx.Response(200, json={"payload": {"data": encoded_secret}})

    class _FakeCreds:
        token = "fake-sm-oauth-token"
        valid = True
        service_account_email = "sre-agent@jimit-testproj-001.iam.gserviceaccount.com"

        def refresh(self, _req: Any) -> None:
            self.valid = True

    monkeypatch.setenv("GOOGLE_CLOUD_PROJECT", "jimit-testproj-001")
    monkeypatch.setenv("SRE_SECRET_MANAGER_ENABLED", "true")
    monkeypatch.setenv("SRE_RUNTIME_CONFIG_SECRET_ID", "sre-agent-runtime-config")
    reset_settings_cache()

    fake_auth = GcpAuthProvider(credentials_loader=lambda _s: (_FakeCreds(), "jimit-testproj-001"))
    reset_auth_provider(fake_auth)

    with httpx.Client(transport=httpx.MockTransport(_sm_handler)) as mock_client:
        provider = SecretManagerProvider(
            settings=SreAgentSettings(
                google_cloud_project="jimit-testproj-001",
                sre_secret_manager_enabled=True,
                sre_runtime_config_secret_id="sre-agent-runtime-config",
            ),
            auth_provider=fake_auth,
            pii_redactor=get_pii_redactor(),
            http_client=mock_client,
        )
        reset_secret_provider(provider)

        # 1. Verify build_sre_app consumes runtime secret config & propagates guardrail settings
        adk_app, _coord, _comp, _cons, _router = build_sre_app(register_shutdown=False)
        sec_plugin = next(p for p in adk_app.plugins if isinstance(p, SreSecurityGuardrailPlugin))
        assert sec_plugin._settings.sre_allowed_projects == ("jimit-testproj-001", "prod-sre-01")
        assert (
            sec_plugin._settings.model_armor_template_id
            == "projects/jimit-testproj-001/locations/us-central1/templates/sre-armor"
        )

        # 2. Verify FastAPI lifespan startup loads runtime secret keys and registers PII redaction
        from app.fast_api_app import app as fastapi_app

        with TestClient(fastapi_app):
            assert sorted(secret_payload.keys()) == fastapi_app.state.runtime_secret_keys

        assert any("secrets/sre-agent-runtime-config/versions/latest:access" in u for u in fetched_urls)
        redactor = get_pii_redactor()
        redacted = redactor.redact_text(f"leaked={secret_api_token}")
        assert secret_api_token not in redacted
        assert "[REDACTED_SECRET]" in redacted

        # 3. Verify non-secret operational keys (project IDs, GCP paths, Model Armor template) are NOT mangled
        gcp_resource = "projects/jimit-testproj-001/locations/us-central1/services/checkout-api"
        armor_tpl = "projects/jimit-testproj-001/locations/us-central1/templates/sre-armor"
        op_sample = f"project=jimit-testproj-001 resource={gcp_resource} armor={armor_tpl}"
        assert redactor.redact_text(op_sample) == op_sample

        # 4. Verify explicit enabled settings override works on a cached singleton initialized with enabled=False
        fetched_urls.clear()
        disabled_singleton = SecretManagerProvider(
            settings=SreAgentSettings(
                google_cloud_project="jimit-testproj-001",
                sre_secret_manager_enabled=False,
            ),
            auth_provider=fake_auth,
            pii_redactor=redactor,
            http_client=mock_client,
        )
        reset_secret_provider(disabled_singleton)
        explicit_enabled_settings = SreAgentSettings(
            google_cloud_project="jimit-testproj-001",
            sre_secret_manager_enabled=True,
            sre_runtime_config_secret_id="sre-agent-runtime-config",
        )
        loaded_override = load_runtime_secret_config(settings=explicit_enabled_settings)
        assert loaded_override["webhook_signing_token"] == secret_api_token
        assert any("secrets/sre-agent-runtime-config/versions/latest:access" in u for u in fetched_urls)
