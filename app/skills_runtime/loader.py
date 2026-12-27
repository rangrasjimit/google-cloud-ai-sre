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

"""Runtime Agent Skill discovery, YAML frontmatter parsing, and architecture-based selection."""

from __future__ import annotations

import re
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from app.core.tool_wrapper import GuidedToolError
from app.observability.logging import get_logger
from app.schemas.common import ArchitectureType, GuidedErrorCode, SkillMetadata

_logger = get_logger(__name__)

_DEFAULT_SKILLS_DIR = Path(__file__).resolve().parents[2] / "skills"
_FRONTMATTER_RE = re.compile(r"\A---\s*\r?\n(.*?)\r?\n---\s*(?:\r?\n(.*))?\Z", re.DOTALL)
_SAFE_SKILL_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,127}$")

_ARCHITECTURE_ALIASES: dict[str, ArchitectureType] = {
    "cloud_run": ArchitectureType.CLOUD_RUN,
    "cloud-run": ArchitectureType.CLOUD_RUN,
    "cloudrun": ArchitectureType.CLOUD_RUN,
    "serverless": ArchitectureType.CLOUD_RUN,
    "gke": ArchitectureType.GKE,
    "kubernetes": ArchitectureType.GKE,
    "k8s": ArchitectureType.GKE,
    "gce": ArchitectureType.GCE,
    "compute": ArchitectureType.GCE,
    "compute_engine": ArchitectureType.GCE,
    "compute-engine": ArchitectureType.GCE,
    "vm": ArchitectureType.GCE,
    "mig": ArchitectureType.GCE,
    "hybrid": ArchitectureType.HYBRID_MULTICLOUD,
    "hybrid_multicloud": ArchitectureType.HYBRID_MULTICLOUD,
    "hybrid-multicloud": ArchitectureType.HYBRID_MULTICLOUD,
    "multicloud": ArchitectureType.HYBRID_MULTICLOUD,
    "multi-cloud": ArchitectureType.HYBRID_MULTICLOUD,
    "on-prem": ArchitectureType.HYBRID_MULTICLOUD,
    "on_prem": ArchitectureType.HYBRID_MULTICLOUD,
    "anthos": ArchitectureType.HYBRID_MULTICLOUD,
    "fleet": ArchitectureType.HYBRID_MULTICLOUD,
    "cross_cutting": ArchitectureType.CROSS_CUTTING,
    "cross-cutting": ArchitectureType.CROSS_CUTTING,
}

_HYBRID_KEYWORDS: frozenset[str] = frozenset(
    {
        "hybrid",
        "multi-cloud",
        "multicloud",
        "on-prem",
        "on_prem",
        "anthos",
        "fleet",
        "connect gateway",
        "config sync",
        "rootsync",
        "reposync",
    }
)


@dataclass(frozen=True)
class LoadedSkill:
    """Parsed Agent Skill including validated metadata, markdown body, and optional references."""

    metadata: SkillMetadata
    instructions_markdown: str
    references: dict[str, str] = field(default_factory=dict)
    skill_dir: Path = field(default_factory=Path)


def _normalize_architecture_filter(raw_filter: str | None) -> ArchitectureType | None:
    if raw_filter is None:
        return None
    cleaned = raw_filter.strip().lower().replace(" ", "_")
    if not cleaned:
        return None
    if cleaned in _ARCHITECTURE_ALIASES:
        return _ARCHITECTURE_ALIASES[cleaned]
    try:
        return ArchitectureType(cleaned)
    except ValueError:
        return None


def _parse_skill_file(skill_md_path: Path) -> tuple[SkillMetadata, str, list[Path]]:
    """Parse YAML frontmatter and markdown body from a ``SKILL.md`` file."""
    raw_content = skill_md_path.read_text(encoding="utf-8")
    match = _FRONTMATTER_RE.match(raw_content)
    if match is None:
        raise ValueError(f"Skill file {skill_md_path} is missing valid YAML frontmatter.")

    frontmatter_raw, body = match.group(1), (match.group(2) or "").strip()
    parsed = yaml.safe_load(frontmatter_raw)
    if not isinstance(parsed, dict):
        raise ValueError(f"Skill frontmatter in {skill_md_path} must be a YAML mapping.")

    meta_block: dict[str, Any] = parsed.get("metadata") or {}
    if not isinstance(meta_block, dict):
        meta_block = {}

    raw_arch = str(meta_block.get("architecture") or parsed.get("architecture") or "").strip()
    resolved_arch = _normalize_architecture_filter(raw_arch)
    if resolved_arch is None:
        raise ValueError(
            f"Skill {skill_md_path} has invalid or missing metadata.architecture={raw_arch!r}."
        )

    raw_triggers = meta_block.get("triggers") or parsed.get("triggers") or []
    triggers = [str(item).strip() for item in raw_triggers if str(item).strip()]

    skill_dir = skill_md_path.parent.resolve()
    refs_dir = skill_dir / "references"
    ref_paths: list[Path] = []
    ref_names: list[str] = []
    if refs_dir.is_dir():
        for ref_file in sorted(refs_dir.glob("*.md")):
            resolved_ref = ref_file.resolve()
            if resolved_ref.is_file() and skill_dir in resolved_ref.parents:
                ref_paths.append(resolved_ref)
                ref_names.append(resolved_ref.relative_to(skill_dir).as_posix())

    metadata = SkillMetadata(
        name=str(parsed.get("name") or skill_dir.name).strip(),
        description=str(parsed.get("description") or "").strip(),
        architecture=resolved_arch,
        triggers=triggers,
        version=str(meta_block.get("version") or "1.0.0").strip(),
        author=str(meta_block.get("author") or "Google Cloud AI SRE").strip(),
        reference_files=ref_names,
    )
    return metadata, body, ref_paths


class SkillRegistry:
    """Runtime registry for discovering, matching, and loading standalone Agent Skills."""

    def __init__(self, skills_dir: Path | None = None) -> None:
        self._skills_dir = (skills_dir or _DEFAULT_SKILLS_DIR).resolve()
        self._lock = threading.RLock()
        self._index: dict[str, tuple[SkillMetadata, Path, list[Path]]] = {}
        self.refresh()

    @property
    def skills_dir(self) -> Path:
        """Return the resolved root directory containing standalone skill folders."""
        return self._skills_dir

    def refresh(self) -> None:
        """Scan ``skills/*/SKILL.md`` and rebuild the validated skill metadata index."""
        discovered: dict[str, tuple[SkillMetadata, Path, list[Path]]] = {}
        if self._skills_dir.is_dir():
            for skill_md in sorted(self._skills_dir.glob("*/SKILL.md")):
                resolved_md = skill_md.resolve()
                if self._skills_dir not in resolved_md.parents:
                    continue
                try:
                    metadata, _body, ref_paths = _parse_skill_file(resolved_md)
                    discovered[metadata.name] = (metadata, resolved_md, ref_paths)
                except Exception as exc:
                    _logger.warning(
                        "skill_parse_failed",
                        skill_path=str(resolved_md),
                        error=str(exc),
                    )
        with self._lock:
            self._index = discovered

    def list_skills(self, architecture_filter: str | None = None) -> list[SkillMetadata]:
        """List available skills, optionally filtered by Google Cloud architecture domain."""
        with self._lock:
            all_meta = [entry[0] for entry in self._index.values()]

        if architecture_filter is None or not architecture_filter.strip():
            return sorted(all_meta, key=lambda m: m.name)

        normalized = _normalize_architecture_filter(architecture_filter)
        if normalized is None:
            return []

        matched: list[SkillMetadata] = []
        for meta in all_meta:
            if meta.architecture == normalized:
                matched.append(meta)
            elif normalized == ArchitectureType.HYBRID_MULTICLOUD:
                lower_triggers = {t.lower() for t in meta.triggers}
                if lower_triggers & _HYBRID_KEYWORDS:
                    matched.append(meta)
        return sorted(matched, key=lambda m: m.name)

    def load_skill(
        self,
        skill_name: str,
        *,
        include_references: bool = True,
    ) -> LoadedSkill:
        """Load a skill playbook and optional ``references/*.md`` documents by exact name.

        Raises:
            GuidedToolError: When ``skill_name`` is invalid or not found in the registry.
        """
        cleaned = skill_name.strip()
        with self._lock:
            available_names = sorted(self._index.keys())
            entry = self._index.get(cleaned) if _SAFE_SKILL_NAME_RE.match(cleaned) else None

        if entry is None:
            available_str = ", ".join(available_names) if available_names else "(none installed)"
            raise GuidedToolError(
                f"Troubleshooting skill {skill_name!r} was not found.",
                error_code=GuidedErrorCode.NOT_FOUND,
                retryable=False,
                recovery_steps=[
                    f"Use one of the available troubleshooting skills: {available_str}.",
                    "Call `list_available_troubleshooting_skills` to inspect skill names, architectures, and triggers.",
                ],
                next_suggested_tools=["list_available_troubleshooting_skills"],
            )

        _cached_meta, skill_md_path, ref_paths = entry
        metadata, body, fresh_ref_paths = _parse_skill_file(skill_md_path)

        references: dict[str, str] = {}
        if include_references:
            skill_dir = skill_md_path.parent.resolve()
            for ref_path in fresh_ref_paths or ref_paths:
                resolved_ref = ref_path.resolve()
                if resolved_ref.is_file() and skill_dir in resolved_ref.parents:
                    rel_key = resolved_ref.relative_to(skill_dir).as_posix()
                    references[rel_key] = resolved_ref.read_text(encoding="utf-8")

        return LoadedSkill(
            metadata=metadata,
            instructions_markdown=body,
            references=references,
            skill_dir=skill_md_path.parent.resolve(),
        )

    def match_skills_for_query(self, query: str) -> list[SkillMetadata]:
        """Deterministically rank and return troubleshooting skills matching ``query``."""
        text = query.strip().lower()
        if not text:
            return []

        with self._lock:
            all_meta = [entry[0] for entry in self._index.values()]

        scored: list[tuple[int, str, SkillMetadata]] = []
        for meta in all_meta:
            score = 0
            if meta.name.lower() in text:
                score += 10

            arch_phrase = meta.architecture.value.replace("_", " ")
            if re.search(rf"\b{re.escape(arch_phrase)}\b", text):
                score += 6

            for trigger in meta.triggers:
                trig = trigger.lower().strip()
                if not trig:
                    continue
                if " " in trig or "-" in trig:
                    if trig in text:
                        score += 5
                else:
                    if re.search(rf"\b{re.escape(trig)}\b", text):
                        score += 3

            if score > 0:
                scored.append((score, meta.name, meta))

        scored.sort(key=lambda item: (-item[0], item[1]))
        return [item[2] for item in scored]


_registry_lock = threading.Lock()
_registry_singleton: SkillRegistry | None = None


def get_skill_registry() -> SkillRegistry:
    """Return the process-wide ``SkillRegistry`` singleton."""
    global _registry_singleton
    if _registry_singleton is None:
        with _registry_lock:
            if _registry_singleton is None:
                _registry_singleton = SkillRegistry()
    return _registry_singleton


def reset_skill_registry(registry: SkillRegistry | None = None) -> None:
    """Reset or replace the process-wide ``SkillRegistry`` singleton (primarily for tests)."""
    global _registry_singleton
    with _registry_lock:
        _registry_singleton = registry
