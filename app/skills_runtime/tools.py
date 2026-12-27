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

"""Governed ADK runtime tools (#1 and #2) for discovering and loading Agent Skills."""

from __future__ import annotations

from typing import Any

from app.core.tool_wrapper import execute_governed_tool
from app.schemas.tools import (
    ListSkillsInput,
    ListSkillsOutput,
    LoadSkillInput,
    LoadSkillOutput,
)
from app.skills_runtime.loader import get_skill_registry


def list_available_troubleshooting_skills(
    architecture_filter: str | None = None,
) -> dict[str, Any]:
    """List installed read-only SRE troubleshooting Agent Skills and their triggers.

    Discovers standalone ``skills/*/SKILL.md`` playbooks available to the AI SRE agent
    at runtime so the planner or coordinator can select the exact skill matching the
    target Google Cloud architecture (Cloud Run, GKE Zonal/Regional/Multi-Regional/Hybrid,
    or GCE Standalone VM/MIG). Strictly read-only.

    Args:
        architecture_filter: Optional architecture domain filter to narrow results,
            such as ``"cloud_run"``, ``"gke"``, ``"gce"``, or ``"hybrid_multicloud"``.
            Omit or pass ``None`` to list every installed troubleshooting skill.

    Returns:
        A strict schema-validated dictionary conforming to ``ListSkillsOutput`` with
        ``status="ok"``, ``skills`` (list of ``SkillMetadata`` entries including
        ``name``, ``description``, ``architecture``, ``triggers``, ``version``,
        ``author``, and ``reference_files``), and ``total_count``, or a structured
        ``ToolErrorResponse`` containing guided recovery steps on failure.
    """

    def _handler(validated: ListSkillsInput) -> ListSkillsOutput:
        skills = get_skill_registry().list_skills(
            architecture_filter=validated.architecture_filter
        )
        return ListSkillsOutput(
            skills=skills,
            total_count=len(skills),
        )

    return execute_governed_tool(
        tool_name="list_available_troubleshooting_skills",
        input_model=ListSkillsInput,
        output_model=ListSkillsOutput,
        raw_args={"architecture_filter": architecture_filter},
        handler=_handler,
        suggested_recovery_tools=["load_troubleshooting_skill_playbook"],
    )


def load_troubleshooting_skill_playbook(
    skill_name: str,
    include_references: bool = True,
) -> dict[str, Any]:
    """Load a runtime troubleshooting Agent Skill playbook and modular reference guides.

    Reads the validated ``SKILL.md`` instructions and optional ``references/*.md``
    checklists, PromQL queries, and Cloud Logging filters for the requested Google
    Cloud architecture skill. Strictly read-only. If ``skill_name`` is unknown,
    returns a guided ``ToolErrorResponse`` listing all valid skill names.

    Args:
        skill_name: Exact runtime troubleshooting skill identifier (for example,
            ``"cloud-run-troubleshooting"``, ``"gke-troubleshooting"``, or
            ``"gce-troubleshooting"``).
        include_references: When ``True`` (default), also loads and returns all
            modular markdown files under the skill's ``references/`` directory
            (architecture checklist, PromQL queries, and Cloud Logging filters).

    Returns:
        A strict schema-validated dictionary conforming to ``LoadSkillOutput`` with
        ``status="ok"``, ``metadata`` (``SkillMetadata``), ``instructions_markdown``,
        and ``references`` (mapping relative file path to Markdown content), or a
        structured ``ToolErrorResponse`` with available skills and recovery steps.
    """

    def _handler(validated: LoadSkillInput) -> LoadSkillOutput:
        loaded = get_skill_registry().load_skill(
            skill_name=validated.skill_name,
            include_references=validated.include_references,
        )
        return LoadSkillOutput(
            metadata=loaded.metadata,
            instructions_markdown=loaded.instructions_markdown,
            references=loaded.references,
        )

    return execute_governed_tool(
        tool_name="load_troubleshooting_skill_playbook",
        input_model=LoadSkillInput,
        output_model=LoadSkillOutput,
        raw_args={
            "skill_name": skill_name,
            "include_references": include_references,
        },
        handler=_handler,
        suggested_recovery_tools=["list_available_troubleshooting_skills"],
    )
