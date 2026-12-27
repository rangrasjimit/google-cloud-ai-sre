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

"""Unit tests verifying ADK Multi-Agent Topology, SRE Constitution & Strategic Model Routing."""

from __future__ import annotations

from pathlib import Path

import pytest
from google.adk.agents import BaseAgent, LlmAgent, ParallelAgent, SequentialAgent
from google.adk.models import Gemini
from google.adk.tools.function_tool import FunctionTool

from app.agent import build_sre_app
from app.config import SreAgentSettings
from app.memory.async_consolidator import AsyncMemoryConsolidator
from app.memory.store import PersistentMemoryStore
from app.model_router import ModelRouter, ModelTier, TaskType
from app.plugins import (
    SreObservabilityPlugin,
    SreSecurityGuardrailPlugin,
    SreSelfEvaluationGuardrailPlugin,
)
from app.prompts import SRE_CONSTITUTION_PROMPT


def _collect_agent_tree(root: BaseAgent) -> list[BaseAgent]:
    nodes: list[BaseAgent] = []

    def _walk(agent: BaseAgent) -> None:
        nodes.append(agent)
        for child in agent.sub_agents:
            _walk(child)

    _walk(root)
    return nodes


def _extract_model_name(agent: LlmAgent) -> str:
    model = agent.model
    if isinstance(model, Gemini):
        return str(model.model)
    return str(model)


def test_adk_multi_agent_hierarchy_topology_plugins_and_app_config(tmp_path: Path) -> None:
    """App assembly must enforce Sequential+Parallel ADK topology, 11 unique agents, and configs."""
    store = PersistentMemoryStore(db_path=tmp_path / "topology_mem.db")
    try:
        adk_app, coordinator, _compactor, _consolidator, _router = build_sre_app(
            settings=SreAgentSettings(sre_state_dir=str(tmp_path)),
            consolidator=AsyncMemoryConsolidator(store=store),
            register_shutdown=False,
        )

        assert adk_app.name == "app"
        assert adk_app.root_agent is coordinator
        assert coordinator.name == "sre_triage_coordinator"

        # Verify all 11 unique agent instances and single-parent ownership
        all_agents = _collect_agent_tree(coordinator)
        assert len(all_agents) == 11
        assert len({id(a) for a in all_agents}) == 11
        assert len({a.name for a in all_agents}) == 11
        for agent in all_agents:
            for child in agent.sub_agents:
                assert child.parent_agent is agent

        # Verify SequentialAgent -> Planner + ParallelAgent (3 specialists) + Synthesizer
        pipeline = next(a for a in coordinator.sub_agents if isinstance(a, SequentialAgent))
        assert pipeline.name == "sre_investigation_pipeline"
        assert len(pipeline.sub_agents) == 3

        planner, parallel_gatherer, synthesizer = pipeline.sub_agents
        assert isinstance(planner, LlmAgent) and planner.name == "architecture_planner_agent"
        assert isinstance(parallel_gatherer, ParallelAgent)
        assert parallel_gatherer.name == "parallel_evidence_gatherer"
        assert isinstance(synthesizer, LlmAgent) and synthesizer.name == "root_cause_synthesizer_agent"

        # Disjoint parallel output_keys
        parallel_specialists = [a for a in parallel_gatherer.sub_agents if isinstance(a, LlmAgent)]
        assert len(parallel_specialists) == 3
        output_keys = [a.output_key for a in parallel_specialists]
        assert output_keys == [
            "runtime_diagnostics_findings",
            "observability_support_findings",
            "docs_grounding_findings",
        ]
        assert len(set(output_keys)) == 3

        # Verify Pro vs Flash strategic model assignments across agents
        assert _extract_model_name(coordinator) == "gemini-2.5-pro"
        assert _extract_model_name(planner) == "gemini-2.5-pro"
        assert _extract_model_name(synthesizer) == "gemini-2.5-pro"
        for specialist in parallel_specialists:
            assert _extract_model_name(specialist) == "gemini-2.5-flash"

        # Verify HITL FunctionTool require_confirmation=True on coordinator & synthesizer
        for hitl_agent in (coordinator, synthesizer):
            remediation_tools = [
                t
                for t in hitl_agent.tools
                if isinstance(t, FunctionTool)
                and getattr(t, "name", "") == "propose_high_stakes_remediation_action"
            ]
            assert len(remediation_tools) == 1
            assert remediation_tools[0]._require_confirmation is True

        # Verify App configs: compaction, context caching, resumability, and 3 plugins
        assert adk_app.events_compaction_config is not None
        assert adk_app.context_cache_config is not None
        assert adk_app.resumability_config is not None
        assert adk_app.resumability_config.is_resumable is True

        plugin_types = {type(p) for p in adk_app.plugins}
        assert plugin_types == {
            SreSecurityGuardrailPlugin,
            SreObservabilityPlugin,
            SreSelfEvaluationGuardrailPlugin,
        }

        # Verify full SRE Constitution sections are embedded in coordinator & specialist prompts
        required_constitution_markers = [
            "## 1. Persona & Mission",
            "## 2. Domain Knowledge Scope",
            "## 3. Operating Protocol",
            "## 4. Safety, Read-Only & Human-in-the-Loop (HITL) Constraints",
            "## 5. Guided Error Recovery Policy",
            "Cloud Run",
            "Google Kubernetes Engine (GKE)",
            "Google Compute Engine (GCE)",
            "propose_high_stakes_remediation_action",
        ]
        for marker in required_constitution_markers:
            assert marker in SRE_CONSTITUTION_PROMPT
            assert marker in str(coordinator.instruction)
            assert marker in str(synthesizer.instruction)
    finally:
        store.close()


def test_model_router_baseline_tiers_env_overrides_and_dynamic_escalation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """ModelRouter routes Pro vs Flash cleanly, honors env overrides, and escalates complex prompts."""
    router = ModelRouter()
    assert router.tier_for_task(TaskType.COORDINATOR_TRIAGE) == ModelTier.PLANNING_PRO
    assert router.tier_for_task(TaskType.ARCHITECTURE_PLANNING) == ModelTier.PLANNING_PRO
    assert router.tier_for_task(TaskType.ROOT_CAUSE_SYNTHESIS) == ModelTier.PLANNING_PRO
    assert router.tier_for_task(TaskType.RUNTIME_DIAGNOSTICS) == ModelTier.FAST_FLASH
    assert router.tier_for_task(TaskType.OBSERVABILITY_QUERY) == ModelTier.FAST_FLASH
    assert router.tier_for_task(TaskType.DOCS_GROUNDING) == ModelTier.FAST_FLASH
    assert router.tier_for_task(TaskType.HISTORY_COMPACTION) == ModelTier.FAST_FLASH
    assert router.tier_for_task(TaskType.MEMORY_CONSOLIDATION) == ModelTier.FAST_FLASH

    # Simple observability prompt stays Flash
    simple = router.route_request("Fetch PromQL metric `up` for project demo-project-001")
    assert simple.tier == ModelTier.FAST_FLASH
    assert simple.model_id == "gemini-2.5-flash"
    assert simple.escalated is False

    # Complex multi-architecture / hybrid RCA prompt escalates to Pro
    complex_dec = router.route_request(
        "Perform root cause analysis for cascading outage across multi-regional GKE hybrid Fleet and Cloud SQL",
        task_type=TaskType.RUNTIME_DIAGNOSTICS,
    )
    assert complex_dec.tier == ModelTier.PLANNING_PRO
    assert complex_dec.model_id == "gemini-2.5-pro"
    assert complex_dec.escalated is True

    # Non-escalatable compaction/consolidation stays Flash even on complex text
    compaction_dec = router.route_request(
        "Root cause cascading outage across hybrid multi-regional GKE and Cloud Run",
        task_type=TaskType.HISTORY_COMPACTION,
    )
    assert compaction_dec.tier == ModelTier.FAST_FLASH
    assert compaction_dec.escalated is False

    # Env overrides SRE_PRO_MODEL and SRE_FLASH_MODEL
    monkeypatch.setenv("SRE_PRO_MODEL", "gemini-2.5-pro-custom")
    monkeypatch.setenv("SRE_FLASH_MODEL", "gemini-2.5-flash-custom")
    from app.config import reset_settings_cache

    reset_settings_cache()
    override_router = ModelRouter()
    assert override_router.model_for_task(TaskType.ROOT_CAUSE_SYNTHESIS) == "gemini-2.5-pro-custom"
    assert override_router.model_for_task(TaskType.DOCS_GROUNDING) == "gemini-2.5-flash-custom"
