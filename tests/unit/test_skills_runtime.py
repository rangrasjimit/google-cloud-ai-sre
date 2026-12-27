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

"""Unit tests for runtime Agent Skills discovery, architecture filtering, and loading."""

from __future__ import annotations

import pytest

from app.schemas.common import ArchitectureType, GuidedErrorCode, ToolErrorResponse
from app.schemas.tools import ListSkillsOutput, LoadSkillOutput
from app.skills_runtime.loader import SkillRegistry, get_skill_registry
from app.skills_runtime.tools import (
    list_available_troubleshooting_skills,
    load_troubleshooting_skill_playbook,
)

EXPECTED_SKILL_NAMES = {
    "cloud-run-troubleshooting",
    "gke-troubleshooting",
    "gce-troubleshooting",
}
EXPECTED_REFERENCE_KEYS = {
    "references/architecture_checklist.md",
    "references/logging_filters.md",
    "references/promql_queries.md",
}


def test_all_three_skills_and_nine_reference_docs_load_cleanly() -> None:
    """All 3 standalone skills and their 9 modular references must load via registry & tools."""
    listed = list_available_troubleshooting_skills()
    validated_list = ListSkillsOutput.model_validate(listed)
    assert validated_list.total_count == 3
    discovered_names = {s.name for s in validated_list.skills}
    assert discovered_names == EXPECTED_SKILL_NAMES

    total_refs = 0
    for skill_name in sorted(EXPECTED_SKILL_NAMES):
        loaded_raw = load_troubleshooting_skill_playbook(skill_name, include_references=True)
        loaded = LoadSkillOutput.model_validate(loaded_raw)
        assert loaded.metadata.name == skill_name
        assert len(loaded.instructions_markdown) > 400
        assert set(loaded.references.keys()) == EXPECTED_REFERENCE_KEYS
        for ref_key, content in loaded.references.items():
            assert len(content.strip()) > 100, f"{skill_name}/{ref_key} is unexpectedly empty."
        total_refs += len(loaded.references)

    assert total_refs == 9


def test_load_skill_without_references_omits_reference_bodies() -> None:
    """Passing include_references=False must return SKILL.md body with empty references dict."""
    loaded_raw = load_troubleshooting_skill_playbook(
        "cloud-run-troubleshooting",
        include_references=False,
    )
    loaded = LoadSkillOutput.model_validate(loaded_raw)
    assert loaded.metadata.architecture == ArchitectureType.CLOUD_RUN
    assert loaded.instructions_markdown
    assert loaded.references == {}


@pytest.mark.parametrize(
    "arch_filter,expected_names",
    [
        ("cloud_run", ["cloud-run-troubleshooting"]),
        ("serverless", ["cloud-run-troubleshooting"]),
        ("gke", ["gke-troubleshooting"]),
        ("kubernetes", ["gke-troubleshooting"]),
        ("hybrid_multicloud", ["gke-troubleshooting"]),
        ("on-prem", ["gke-troubleshooting"]),
        ("gce", ["gce-troubleshooting"]),
        ("mig", ["gce-troubleshooting"]),
        ("nonexistent_arch", []),
    ],
)
def test_architecture_filtering_maps_cloud_run_gke_hybrid_and_gce(
    arch_filter: str,
    expected_names: list[str],
) -> None:
    """Architecture filter must resolve canonical domains, aliases, and hybrid_multicloud -> GKE."""
    listed = ListSkillsOutput.model_validate(
        list_available_troubleshooting_skills(architecture_filter=arch_filter)
    )
    assert [s.name for s in listed.skills] == expected_names


@pytest.mark.parametrize(
    "query,expected_top_skill",
    [
        (
            "Cloud Run service behind External HTTPS Load Balancer Serverless NEG returning 503 with Cloud SQL pool exhaustion",
            "cloud-run-troubleshooting",
        ),
        (
            "Cloud Run Job failing with non-zero exit code and Eventarc Pub/Sub DLQ backlog",
            "cloud-run-troubleshooting",
        ),
        (
            "Zonal cluster GKE pods in CrashLoopBackOff and OOMKilled across multiple namespaces with NetworkPolicy drops",
            "gke-troubleshooting",
        ),
        (
            "Regional cluster PodDisruptionBudget drain stall with CoreDNS errors and Pub/Sub lag",
            "gke-troubleshooting",
        ),
        (
            "Multi-regional GKE Multi-Cluster Ingress failover latency spike",
            "gke-troubleshooting",
        ),
        (
            "Hybrid on-prem GKE Enterprise Fleet Connect Gateway disconnect and Config Sync RootSync error",
            "gke-troubleshooting",
        ),
        (
            "Legacy standalone VM on Compute Engine showing host error, Ops Agent disk 100%, and serial console OOM",
            "gce-troubleshooting",
        ),
        (
            "Autoscaling Managed Instance Group behind External Load Balancer 502 with health check failures",
            "gce-troubleshooting",
        ),
    ],
)
def test_runtime_query_to_skill_selection_across_all_architectures(
    query: str,
    expected_top_skill: str,
) -> None:
    """SkillRegistry.match_skills_for_query must select the right top playbook at runtime."""
    registry: SkillRegistry = get_skill_registry()
    matched = registry.match_skills_for_query(query)
    assert matched, f"No skill matched query: {query!r}"
    assert matched[0].name == expected_top_skill


@pytest.mark.parametrize(
    "bad_skill_name",
    ["unknown-architecture-skill", "../etc/passwd", "cloud_run_missing"],
)
def test_unknown_or_unsafe_skill_name_returns_guided_not_found_recovery(
    bad_skill_name: str,
) -> None:
    """Unknown or path-traversal skill names must return guided NOT_FOUND listing valid skills."""
    result = load_troubleshooting_skill_playbook(bad_skill_name)
    err = ToolErrorResponse.model_validate(result)
    assert err.error_code == GuidedErrorCode.NOT_FOUND
    assert err.next_suggested_tools == ["list_available_troubleshooting_skills"]
    combined_steps = " ".join(err.recovery_steps)
    for valid_name in EXPECTED_SKILL_NAMES:
        assert valid_name in combined_steps
