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

"""Production ADK multi-agent assembly for the Google Cloud AI SRE Agent."""

from __future__ import annotations

from google.adk.agents import LlmAgent
from google.adk.agents.context_cache_config import ContextCacheConfig
from google.adk.apps.app import App, EventsCompactionConfig, ResumabilityConfig
from google.adk.apps.llm_event_summarizer import LlmEventSummarizer

from app.agent_factories import SreToolBundle, build_sre_agent_hierarchy
from app.app_utils.services import register_shutdown_hook
from app.config import SreAgentSettings, get_settings
from app.memory.async_consolidator import AsyncMemoryConsolidator
from app.memory.compaction import TokenBudgetHistoryCompactor
from app.memory.store import get_memory_store
from app.model_router import ModelRouter, TaskType, get_model_router
from app.observability.logging import configure_logging, get_logger
from app.plugins import (
    SreObservabilityPlugin,
    SreSecurityGuardrailPlugin,
    SreSelfEvaluationGuardrailPlugin,
)
from app.security.secrets import load_runtime_secret_config
from app.skills_runtime.tools import (
    list_available_troubleshooting_skills,
    load_troubleshooting_skill_playbook,
)
from app.tools import (
    answer_gcp_developer_knowledge_query_mcp,
    get_gcp_developer_knowledge_documents_mcp,
    inspect_cloud_run_architecture,
    inspect_gce_instances_and_migs,
    inspect_gke_cluster_and_workloads,
    list_cloud_monitoring_alerts_mcp,
    list_open_gcp_support_cases,
    propose_high_stakes_remediation_action,
    query_cloud_logging_entries,
    query_cloud_monitoring_promql_mcp,
    search_gcp_developer_knowledge_mcp,
)

configure_logging()
_logger = get_logger(__name__)


def build_default_tool_bundle() -> SreToolBundle:
    """Return the typed bundle of all 13 governed SRE tools."""
    return SreToolBundle(
        list_available_troubleshooting_skills=list_available_troubleshooting_skills,
        load_troubleshooting_skill_playbook=load_troubleshooting_skill_playbook,
        inspect_cloud_run_architecture=inspect_cloud_run_architecture,
        inspect_gke_cluster_and_workloads=inspect_gke_cluster_and_workloads,
        inspect_gce_instances_and_migs=inspect_gce_instances_and_migs,
        query_cloud_monitoring_promql_mcp=query_cloud_monitoring_promql_mcp,
        list_cloud_monitoring_alerts_mcp=list_cloud_monitoring_alerts_mcp,
        query_cloud_logging_entries=query_cloud_logging_entries,
        list_open_gcp_support_cases=list_open_gcp_support_cases,
        search_gcp_developer_knowledge_mcp=search_gcp_developer_knowledge_mcp,
        get_gcp_developer_knowledge_documents_mcp=get_gcp_developer_knowledge_documents_mcp,
        answer_gcp_developer_knowledge_query_mcp=answer_gcp_developer_knowledge_query_mcp,
        propose_high_stakes_remediation_action=propose_high_stakes_remediation_action,
    )


def build_sre_app(
    *,
    settings: SreAgentSettings | None = None,
    router: ModelRouter | None = None,
    compactor: TokenBudgetHistoryCompactor | None = None,
    consolidator: AsyncMemoryConsolidator | None = None,
    tools: SreToolBundle | None = None,
    register_shutdown: bool = True,
) -> tuple[App, LlmAgent, TokenBudgetHistoryCompactor, AsyncMemoryConsolidator, ModelRouter]:
    """Assemble the complete ADK ``App``, root coordinator, compactor, consolidator, and router."""
    resolved_settings = settings or get_settings()
    runtime_secret_config = load_runtime_secret_config(settings=resolved_settings)
    guardrail_settings = settings
    if runtime_secret_config:
        secret_updates: dict[str, object] = {}
        if (
            not resolved_settings.model_armor_template_id
            and isinstance(runtime_secret_config.get("model_armor_template_id"), str)
            and runtime_secret_config["model_armor_template_id"].strip()
        ):
            secret_updates["model_armor_template_id"] = runtime_secret_config[
                "model_armor_template_id"
            ].strip()
        if (
            not resolved_settings.sre_allowed_projects
            and runtime_secret_config.get("sre_allowed_projects")
        ):
            secret_updates["sre_allowed_projects"] = SreAgentSettings._parse_allowed_projects(
                runtime_secret_config["sre_allowed_projects"]
            )
        if secret_updates:
            resolved_settings = resolved_settings.model_copy(update=secret_updates)
            guardrail_settings = resolved_settings
        _logger.info(
            "runtime_secret_config_loaded",
            secret_id=resolved_settings.sre_runtime_config_secret_id,
            loaded_keys=sorted(runtime_secret_config.keys()),
        )

    resolved_router = router or get_model_router()
    resolved_compactor = compactor or TokenBudgetHistoryCompactor(
        max_tokens=resolved_settings.compaction_token_threshold,
        retain_recent_turns=resolved_settings.compaction_event_retention_size,
    )
    resolved_consolidator = consolidator or AsyncMemoryConsolidator(
        store=get_memory_store(),
    )
    resolved_tools = tools or build_default_tool_bundle()

    if register_shutdown:
        register_shutdown_hook(resolved_consolidator.flush, phase="flush")

    coordinator = build_sre_agent_hierarchy(
        tools=resolved_tools,
        model_router=resolved_router,
        consolidator=resolved_consolidator,
    )

    adk_app = App(
        name="app",
        root_agent=coordinator,
        plugins=[
            SreSecurityGuardrailPlugin(settings=guardrail_settings),
            SreObservabilityPlugin(compactor=resolved_compactor),
            SreSelfEvaluationGuardrailPlugin(),
        ],
        events_compaction_config=EventsCompactionConfig(
            token_threshold=resolved_settings.compaction_token_threshold,
            event_retention_size=resolved_settings.compaction_event_retention_size,
            summarizer=LlmEventSummarizer(
                llm=resolved_router.build_gemini_model(TaskType.HISTORY_COMPACTION)
            ),
        ),
        context_cache_config=ContextCacheConfig(
            min_tokens=2048,
            ttl_seconds=1800,
            cache_intervals=10,
        ),
        resumability_config=ResumabilityConfig(is_resumable=True),
    )

    _logger.info(
        "sre_adk_app_assembled",
        app_name=adk_app.name,
        root_agent=coordinator.name,
        pro_model=resolved_router.pro_model_id,
        flash_model=resolved_router.flash_model_id,
        read_only_mode=resolved_settings.sre_read_only_mode,
        plugin_count=len(adk_app.plugins),
    )
    return (
        adk_app,
        coordinator,
        resolved_compactor,
        resolved_consolidator,
        resolved_router,
    )


(
    app,
    root_agent,
    history_compactor,
    memory_consolidator,
    model_router,
) = build_sre_app()

__all__ = [
    "app",
    "build_default_tool_bundle",
    "build_sre_app",
    "history_compactor",
    "memory_consolidator",
    "model_router",
    "root_agent",
]
