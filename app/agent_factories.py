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

"""Typed ADK multi-agent hierarchy factories (Coordinator, Sequential, Parallel, Specialists)."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from google.adk.agents import LlmAgent, ParallelAgent, SequentialAgent
from google.adk.agents.callback_context import CallbackContext
from google.adk.tools.base_tool import BaseTool
from google.adk.tools.function_tool import FunctionTool
from google.adk.tools.preload_memory_tool import PreloadMemoryTool
from google.genai import types

from app.memory.async_consolidator import AsyncMemoryConsolidator
from app.model_router import ModelRouter, TaskType
from app.observability.logging import get_logger
from app.prompts import (
    ARCHITECTURE_PLANNER_INSTRUCTION,
    COORDINATOR_INSTRUCTION,
    DOCS_GROUNDING_INSTRUCTION,
    OBSERVABILITY_SUPPORT_INSTRUCTION,
    ROOT_CAUSE_SYNTHESIZER_INSTRUCTION,
    RUNTIME_DIAGNOSTICS_INSTRUCTION,
)

_logger = get_logger(__name__)

ToolRef = Callable[..., Any] | BaseTool

DEFAULT_SESSION_STATE_KEYS: dict[str, Any] = {
    "investigation_plan": "No investigation plan generated yet.",
    "selected_skills": [],
    "runtime_diagnostics_findings": "No runtime diagnostics collected yet.",
    "observability_support_findings": "No observability or support case findings collected yet.",
    "docs_grounding_findings": "No official documentation grounding collected yet.",
    "root_cause_report": "",
    "hitl_pending_approvals": [],
}


@dataclass(frozen=True)
class SreToolBundle:
    """Typed container of all 13 governed SRE tools injected into ADK agent factories."""

    list_available_troubleshooting_skills: ToolRef
    load_troubleshooting_skill_playbook: ToolRef
    inspect_cloud_run_architecture: ToolRef
    inspect_gke_cluster_and_workloads: ToolRef
    inspect_gce_instances_and_migs: ToolRef
    query_cloud_monitoring_promql_mcp: ToolRef
    list_cloud_monitoring_alerts_mcp: ToolRef
    query_cloud_logging_entries: ToolRef
    list_open_gcp_support_cases: ToolRef
    search_gcp_developer_knowledge_mcp: ToolRef
    get_gcp_developer_knowledge_documents_mcp: ToolRef
    answer_gcp_developer_knowledge_query_mcp: ToolRef
    propose_high_stakes_remediation_action: ToolRef


def _wrap_hitl_remediation_tool(tool_ref: ToolRef) -> BaseTool:
    """Wrap the high-stakes remediation callable in a fresh ADK ``FunctionTool`` with HITL confirmation."""
    if isinstance(tool_ref, FunctionTool):
        return FunctionTool(func=tool_ref.func, require_confirmation=True)
    if isinstance(tool_ref, BaseTool):
        return tool_ref
    return FunctionTool(func=tool_ref, require_confirmation=True)


def build_runtime_diagnostics_agent(
    *,
    name_prefix: str,
    tools: SreToolBundle,
    model_router: ModelRouter,
) -> LlmAgent:
    """Build a Flash-routed specialist agent inspecting Cloud Run, GKE, and GCE runtime state."""
    return LlmAgent(
        name=f"{name_prefix}_runtime_diagnostics_agent",
        model=model_router.build_gemini_model(TaskType.RUNTIME_DIAGNOSTICS),
        description=(
            "Read-only specialist inspecting Cloud Run Services/Jobs/NEGs, GKE "
            "Zonal/Regional/Multi-Regional/Hybrid clusters, GCE VMs/MIGs/LBs, "
            "Pub/Sub, and backing databases."
        ),
        instruction=RUNTIME_DIAGNOSTICS_INSTRUCTION,
        tools=[
            tools.inspect_cloud_run_architecture,
            tools.inspect_gke_cluster_and_workloads,
            tools.inspect_gce_instances_and_migs,
        ],
        output_key="runtime_diagnostics_findings",
    )


def build_observability_support_agent(
    *,
    name_prefix: str,
    tools: SreToolBundle,
    model_router: ModelRouter,
) -> LlmAgent:
    """Build a Flash-routed specialist querying Cloud Monitoring MCP, Cloud Logging, and Support cases."""
    return LlmAgent(
        name=f"{name_prefix}_observability_support_agent",
        model=model_router.build_gemini_model(TaskType.OBSERVABILITY_QUERY),
        description=(
            "Read-only specialist executing Cloud Monitoring MCP PromQL and alerts, "
            "Cloud Logging error filters, and multi-project Google Cloud Support case "
            "lookups (user-filed and proactive)."
        ),
        instruction=OBSERVABILITY_SUPPORT_INSTRUCTION,
        tools=[
            tools.query_cloud_monitoring_promql_mcp,
            tools.list_cloud_monitoring_alerts_mcp,
            tools.query_cloud_logging_entries,
            tools.list_open_gcp_support_cases,
        ],
        output_key="observability_support_findings",
    )


def build_docs_grounding_agent(
    *,
    name_prefix: str,
    tools: SreToolBundle,
    model_router: ModelRouter,
) -> LlmAgent:
    """Build a Flash-routed specialist verifying facts via the Developer Knowledge MCP server."""
    return LlmAgent(
        name=f"{name_prefix}_docs_grounding_agent",
        model=model_router.build_gemini_model(TaskType.DOCS_GROUNDING),
        description=(
            "Read-only specialist querying the Google Cloud Developer Knowledge MCP "
            "server to verify official documentation, limits, and error guidance."
        ),
        instruction=DOCS_GROUNDING_INSTRUCTION,
        tools=[
            tools.search_gcp_developer_knowledge_mcp,
            tools.get_gcp_developer_knowledge_documents_mcp,
            tools.answer_gcp_developer_knowledge_query_mcp,
        ],
        output_key="docs_grounding_findings",
    )


def build_sre_investigation_pipeline(
    *,
    tools: SreToolBundle,
    model_router: ModelRouter,
) -> SequentialAgent:
    """Build the 3-stage Sequential + Parallel ADK SRE investigation pipeline."""
    architecture_planner = LlmAgent(
        name="architecture_planner_agent",
        model=model_router.build_gemini_model(TaskType.ARCHITECTURE_PLANNING),
        description=(
            "Identifies target GCP projects, locations, and architectures, then "
            "discovers and loads matching runtime troubleshooting Agent Skills."
        ),
        instruction=ARCHITECTURE_PLANNER_INSTRUCTION,
        tools=[
            tools.list_available_troubleshooting_skills,
            tools.load_troubleshooting_skill_playbook,
        ],
        output_key="investigation_plan",
    )

    parallel_gatherer = ParallelAgent(
        name="parallel_evidence_gatherer",
        description=(
            "Runs Runtime Diagnostics, Observability & Support Correlation, and "
            "Developer Knowledge Documentation Grounding specialists concurrently."
        ),
        sub_agents=[
            build_runtime_diagnostics_agent(
                name_prefix="pipeline",
                tools=tools,
                model_router=model_router,
            ),
            build_observability_support_agent(
                name_prefix="pipeline",
                tools=tools,
                model_router=model_router,
            ),
            build_docs_grounding_agent(
                name_prefix="pipeline",
                tools=tools,
                model_router=model_router,
            ),
        ],
    )

    root_cause_synthesizer = LlmAgent(
        name="root_cause_synthesizer_agent",
        model=model_router.build_gemini_model(TaskType.ROOT_CAUSE_SYNTHESIS),
        description=(
            "Synthesizes investigation plan, runtime diagnostics, monitoring/logging/support "
            "signals, and official docs citations into a Root Cause Analysis, enforcing "
            "HITL confirmation before any high-stakes remediation."
        ),
        instruction=ROOT_CAUSE_SYNTHESIZER_INSTRUCTION,
        tools=[_wrap_hitl_remediation_tool(tools.propose_high_stakes_remediation_action)],
        output_key="root_cause_report",
    )

    return SequentialAgent(
        name="sre_investigation_pipeline",
        description=(
            "Structured 3-stage SRE pipeline: Architecture Planner (Pro + runtime skills) "
            "-> Parallel Evidence Gatherer (3 Flash specialists) -> Root Cause Synthesizer (Pro + HITL)."
        ),
        sub_agents=[
            architecture_planner,
            parallel_gatherer,
            root_cause_synthesizer,
        ],
    )


def _extract_consolidation_events(callback_context: CallbackContext) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []

    user_content = getattr(callback_context, "user_content", None)
    if user_content is not None and getattr(user_content, "parts", None):
        user_texts = [
            part.text
            for part in user_content.parts
            if isinstance(getattr(part, "text", None), str) and part.text.strip()
        ]
        if user_texts:
            events.append({"role": "user", "author": "user", "content": "\n".join(user_texts)})

    state = getattr(callback_context, "state", None)
    if state is not None:
        for state_key in (
            "investigation_plan",
            "runtime_diagnostics_findings",
            "observability_support_findings",
            "docs_grounding_findings",
            "root_cause_report",
        ):
            val = state.get(state_key)
            if isinstance(val, str) and val.strip() and val != DEFAULT_SESSION_STATE_KEYS.get(state_key):
                events.append(
                    {
                        "role": "model",
                        "author": state_key,
                        "content": val,
                    }
                )

    session = getattr(callback_context, "session", None)
    session_events = getattr(session, "events", None) if session is not None else None
    if not events and isinstance(session_events, list):
        for ev in session_events[-6:]:
            ev_content = getattr(ev, "content", None)
            if ev_content is None or not getattr(ev_content, "parts", None):
                continue
            ev_texts = [
                part.text
                for part in ev_content.parts
                if isinstance(getattr(part, "text", None), str) and part.text.strip()
            ]
            if ev_texts:
                events.append(
                    {
                        "role": getattr(ev_content, "role", "model") or "model",
                        "author": str(getattr(ev, "author", "sre_agent")),
                        "content": "\n".join(ev_texts),
                    }
                )

    return events


def build_sre_agent_hierarchy(
    tools: SreToolBundle,
    model_router: ModelRouter,
    consolidator: AsyncMemoryConsolidator,
) -> LlmAgent:
    """Build the complete ADK multi-agent SRE hierarchy rooted at ``sre_triage_coordinator``.

    Guarantees distinct ``LlmAgent`` instances for pipeline vs. direct coordinator
    specialists (satisfying ADK's strict single-parent agent tree invariant).
    """

    def _initialize_session_state(callback_context: CallbackContext) -> types.Content | None:
        state = callback_context.state
        for key, default_val in DEFAULT_SESSION_STATE_KEYS.items():
            if key not in state or state.get(key) is None:
                state[key] = list(default_val) if isinstance(default_val, list) else default_val
        return None

    def _schedule_post_turn_memory_consolidation(
        callback_context: CallbackContext,
    ) -> types.Content | None:
        try:
            events = _extract_consolidation_events(callback_context)
            if not events:
                return None

            session = getattr(callback_context, "session", None)
            session_id = str(getattr(session, "id", "") or "default_session")
            user_id = str(
                getattr(callback_context, "user_id", "")
                or getattr(session, "user_id", "")
                or "default_user"
            )
            handle = consolidator.schedule_consolidation(
                session_id=session_id,
                user_id=user_id,
                events=events,
            )
            _logger.info(
                "post_turn_consolidation_scheduled",
                task_id=handle.task_id,
                session_id=handle.session_id,
                event_count=handle.event_count,
            )
        except Exception as exc:
            _logger.warning(
                "post_turn_consolidation_schedule_failed",
                error=str(exc),
            )
        return None

    investigation_pipeline = build_sre_investigation_pipeline(
        tools=tools,
        model_router=model_router,
    )

    direct_runtime_agent = build_runtime_diagnostics_agent(
        name_prefix="direct",
        tools=tools,
        model_router=model_router,
    )
    direct_observability_agent = build_observability_support_agent(
        name_prefix="direct",
        tools=tools,
        model_router=model_router,
    )
    direct_docs_agent = build_docs_grounding_agent(
        name_prefix="direct",
        tools=tools,
        model_router=model_router,
    )

    return LlmAgent(
        name="sre_triage_coordinator",
        model=model_router.build_gemini_model(TaskType.COORDINATOR_TRIAGE),
        description=(
            "Google Cloud AI SRE Triage Coordinator orchestrating runtime Agent Skills, "
            "multi-agent parallel diagnostics, official documentation grounding, HITL "
            "remediation confirmation, and async incident memory consolidation."
        ),
        instruction=COORDINATOR_INSTRUCTION,
        tools=[
            tools.list_available_troubleshooting_skills,
            tools.load_troubleshooting_skill_playbook,
            PreloadMemoryTool(),
            _wrap_hitl_remediation_tool(tools.propose_high_stakes_remediation_action),
        ],
        sub_agents=[
            investigation_pipeline,
            direct_runtime_agent,
            direct_observability_agent,
            direct_docs_agent,
        ],
        before_agent_callback=_initialize_session_state,
        after_agent_callback=_schedule_post_turn_memory_consolidation,
    )
