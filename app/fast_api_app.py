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

"""FastAPI serving entrypoint wiring ADK web API, A2A, Reasoning Engine, and shared services."""

from __future__ import annotations

import contextlib
import os
from collections.abc import AsyncIterator

from a2a.server.tasks import InMemoryTaskStore
from dotenv import load_dotenv
from fastapi import FastAPI
from google.adk.cli.fast_api import get_fast_api_app
from google.adk.runners import Runner

from app.app_utils import services
from app.app_utils.a2a import attach_a2a_routes
from app.app_utils.reasoning_engine_adapter import attach_reasoning_engine_routes
from app.observability.logging import configure_logging, get_logger
from app.observability.tracing import configure_tracing
from app.security.secrets import load_runtime_secret_config

load_dotenv()
configure_logging()
configure_tracing()

_logger = get_logger(__name__)

otel_to_cloud = os.environ.get(
    "GOOGLE_CLOUD_AGENT_ENGINE_ENABLE_TELEMETRY", ""
).lower() in ("true", "1")
allow_origins = (
    [origin.strip() for origin in os.getenv("ALLOW_ORIGINS", "").split(",") if origin.strip()]
    if os.getenv("ALLOW_ORIGINS")
    else None
)

AGENT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


@contextlib.asynccontextmanager
async def lifespan(fastapi_app: FastAPI) -> AsyncIterator[None]:
    """Initialize shared Runner + A2A routes on startup and flush shutdown hooks on teardown."""
    from app.agent import app as adk_app
    from app.agent import root_agent

    runtime_secret_cfg = load_runtime_secret_config()
    fastapi_app.state.runtime_secret_keys = sorted(runtime_secret_cfg.keys())

    runner = Runner(
        app=adk_app,
        session_service=services.get_session_service(),
        artifact_service=services.get_artifact_service(),
        memory_service=services.get_memory_service(),
        auto_create_session=True,
    )
    fastapi_app.state.runner = runner
    fastapi_app.state.agent_app_name = adk_app.name

    await attach_a2a_routes(
        fastapi_app,
        agent=root_agent,
        runner=runner,
        task_store=InMemoryTaskStore(),
        rpc_path=f"/a2a/{adk_app.name}",
    )
    _logger.info(
        "sre_fastapi_lifespan_started",
        app_name=adk_app.name,
        session_service_uri=services.SESSION_SERVICE_URI,
        memory_service_uri=services.MEMORY_SERVICE_URI,
        artifact_service_uri=services.ARTIFACT_SERVICE_URI,
    )
    try:
        yield
    finally:
        await services.run_shutdown_hooks()
        _logger.info("sre_fastapi_lifespan_stopped", app_name=adk_app.name)


app: FastAPI = get_fast_api_app(
    agents_dir=AGENT_DIR,
    web=True,
    artifact_service_uri=services.ARTIFACT_SERVICE_URI,
    allow_origins=allow_origins,
    session_service_uri=services.SESSION_SERVICE_URI,
    memory_service_uri=services.MEMORY_SERVICE_URI,
    otel_to_cloud=otel_to_cloud,
    lifespan=lifespan,
)
app.title = "gcp-ai-sre-agent"
app.description = (
    "Production Python ADK AI SRE Agent troubleshooting Cloud Run, GKE, and GCE architectures."
)

attach_reasoning_engine_routes(app)


if __name__ == "__main__":
    import uvicorn

    host = os.getenv("HOST", "127.0.0.1")
    port = int(os.getenv("PORT", "8000"))
    uvicorn.run(app, host=host, port=port)
