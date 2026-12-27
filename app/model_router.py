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

"""Strategic Gemini Pro vs. Flash model router for ADK multi-agent SRE orchestration."""

from __future__ import annotations

import re
import threading
from dataclasses import dataclass
from enum import StrEnum

from google.adk.models import Gemini
from google.genai import types

from app.config import SreAgentSettings, get_settings
from app.observability.logging import get_logger
from app.observability.tracing import get_tracer, set_safe_span_attributes

_logger = get_logger(__name__)


class TaskType(StrEnum):
    """Logical SRE agent task categories routed across Gemini model tiers."""

    COORDINATOR_TRIAGE = "coordinator_triage"
    ARCHITECTURE_PLANNING = "architecture_planning"
    ROOT_CAUSE_SYNTHESIS = "root_cause_synthesis"
    RUNTIME_DIAGNOSTICS = "runtime_diagnostics"
    OBSERVABILITY_QUERY = "observability_query"
    DOCS_GROUNDING = "docs_grounding"
    HISTORY_COMPACTION = "history_compaction"
    MEMORY_CONSOLIDATION = "memory_consolidation"


class ModelTier(StrEnum):
    """Gemini model capability tiers balanced for reasoning depth vs. latency/cost."""

    PLANNING_PRO = "planning_pro"
    FAST_FLASH = "fast_flash"


@dataclass(frozen=True)
class ModelRoutingDecision:
    """Auditable routing decision returned by :class:`ModelRouter`."""

    task_type: TaskType
    tier: ModelTier
    model_id: str
    escalated: bool
    rationale: str


_DEFAULT_TASK_TIERS: dict[TaskType, ModelTier] = {
    TaskType.COORDINATOR_TRIAGE: ModelTier.PLANNING_PRO,
    TaskType.ARCHITECTURE_PLANNING: ModelTier.PLANNING_PRO,
    TaskType.ROOT_CAUSE_SYNTHESIS: ModelTier.PLANNING_PRO,
    TaskType.RUNTIME_DIAGNOSTICS: ModelTier.FAST_FLASH,
    TaskType.OBSERVABILITY_QUERY: ModelTier.FAST_FLASH,
    TaskType.DOCS_GROUNDING: ModelTier.FAST_FLASH,
    TaskType.HISTORY_COMPACTION: ModelTier.FAST_FLASH,
    TaskType.MEMORY_CONSOLIDATION: ModelTier.FAST_FLASH,
}

_NON_ESCALATABLE_TASKS: frozenset[TaskType] = frozenset(
    {
        TaskType.HISTORY_COMPACTION,
        TaskType.MEMORY_CONSOLIDATION,
    }
)

_HIGH_COMPLEXITY_RE = re.compile(
    r"\b("
    r"root\s+cause|rca|postmortem|cascading\s+outage|multi-?region|multi-?regional|"
    r"multi-?projects?|cross-?projects?|across\s+(?:multiple\s+)?projects|multiple\s+projects|"
    r"hybrid|multi-?cloud|on-?prem|failover|"
    r"architecture\s+review|correlate\s+across|incident\s+triage|remediation\s+plan"
    r")\b",
    re.IGNORECASE,
)

_ARCH_DOMAIN_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\b(?:cloud\s*run|serverless\s+neg)\b", re.IGNORECASE),
    re.compile(r"\b(?:gke|kubernetes|k8s|anthos|config\s*sync|fleet)\b", re.IGNORECASE),
    re.compile(r"\b(?:gce|compute\s*engine|managed\s+instance\s+group|\bmig\b|standalone\s+vm)\b", re.IGNORECASE),
    re.compile(r"\b(?:cloud\s*sql|alloydb|firestore|memorystore|spanner)\b", re.IGNORECASE),
)

_DOCS_LOOKUP_RE = re.compile(
    r"\b(?:docs?|documentation|reference|developer\s+knowledge|official\s+guide|quota\s+limit)\b",
    re.IGNORECASE,
)
_OBSERVABILITY_LOOKUP_RE = re.compile(
    r"\b(?:promql|metric|alert|alerts|log\s+filter|cloud\s+logging|monitoring|support\s+case)\b",
    re.IGNORECASE,
)


class ModelRouter:
    """Routes SRE orchestration roles and ad-hoc requests between Gemini Pro and Flash."""

    def __init__(self, settings: SreAgentSettings | None = None) -> None:
        self._explicit_settings = settings

    @property
    def _settings(self) -> SreAgentSettings:
        return self._explicit_settings or get_settings()

    @property
    def pro_model_id(self) -> str:
        """Configured reasoning model ID (default ``gemini-2.5-pro``)."""
        return self._settings.sre_pro_model

    @property
    def flash_model_id(self) -> str:
        """Configured low-latency model ID (default ``gemini-2.5-flash``)."""
        return self._settings.sre_flash_model

    def tier_for_task(self, task_type: TaskType) -> ModelTier:
        """Return the baseline :class:`ModelTier` assigned to ``task_type``."""
        return _DEFAULT_TASK_TIERS[task_type]

    def model_for_tier(self, tier: ModelTier) -> str:
        """Resolve a :class:`ModelTier` to its configured Gemini model identifier."""
        if tier == ModelTier.PLANNING_PRO:
            return self.pro_model_id
        return self.flash_model_id

    def model_for_task(self, task_type: TaskType) -> str:
        """Resolve ``task_type`` directly to its configured Gemini model identifier."""
        return self.model_for_tier(self.tier_for_task(task_type))

    def _detect_high_complexity(self, prompt_text: str) -> tuple[bool, str]:
        text = prompt_text.strip()
        if not text:
            return False, "empty_prompt"

        matched_domains = sum(1 for pat in _ARCH_DOMAIN_PATTERNS if pat.search(text))
        if matched_domains >= 2:
            return True, f"multi_tier_architecture_domains={matched_domains}"

        if _HIGH_COMPLEXITY_RE.search(text):
            return True, "high_complexity_sre_reasoning_keywords"

        if len(text) >= 600:
            return True, "long_multi_signal_incident_context"

        return False, "single_domain_low_latency_query"

    def _infer_task_type(self, prompt_text: str, *, is_complex: bool) -> TaskType:
        if is_complex:
            return TaskType.ARCHITECTURE_PLANNING
        if _DOCS_LOOKUP_RE.search(prompt_text):
            return TaskType.DOCS_GROUNDING
        if _OBSERVABILITY_LOOKUP_RE.search(prompt_text):
            return TaskType.OBSERVABILITY_QUERY
        return TaskType.RUNTIME_DIAGNOSTICS

    def route_request(
        self,
        prompt_text: str,
        task_type: TaskType | None = None,
    ) -> ModelRoutingDecision:
        """Select the optimal Gemini tier & model ID with dynamic complexity escalation."""
        tracer = get_tracer("app.model_router")
        with tracer.start_as_current_span("sre.model_router.route") as span:
            is_complex, complexity_reason = self._detect_high_complexity(prompt_text)

            if task_type is None:
                resolved_task = self._infer_task_type(prompt_text, is_complex=is_complex)
                tier = (
                    ModelTier.PLANNING_PRO
                    if is_complex
                    else self.tier_for_task(resolved_task)
                )
                escalated = is_complex
                rationale = (
                    f"Inferred {resolved_task.value} -> {tier.value} ({complexity_reason})."
                )
            else:
                resolved_task = task_type
                baseline_tier = self.tier_for_task(task_type)
                if (
                    baseline_tier == ModelTier.FAST_FLASH
                    and task_type not in _NON_ESCALATABLE_TASKS
                    and is_complex
                ):
                    tier = ModelTier.PLANNING_PRO
                    escalated = True
                    rationale = (
                        f"Escalated {task_type.value} from FAST_FLASH to PLANNING_PRO "
                        f"due to {complexity_reason}."
                    )
                else:
                    tier = baseline_tier
                    escalated = False
                    rationale = (
                        f"Assigned baseline tier {tier.value} for {task_type.value}."
                    )

            model_id = self.model_for_tier(tier)
            decision = ModelRoutingDecision(
                task_type=resolved_task,
                tier=tier,
                model_id=model_id,
                escalated=escalated,
                rationale=rationale,
            )

            set_safe_span_attributes(
                span,
                {
                    "sre.router.task_type": decision.task_type.value,
                    "sre.router.tier": decision.tier.value,
                    "sre.router.model_id": decision.model_id,
                    "sre.router.escalated": decision.escalated,
                },
            )
            _logger.info(
                "model_routing_decision",
                task_type=decision.task_type.value,
                tier=decision.tier.value,
                model_id=decision.model_id,
                escalated=decision.escalated,
                rationale=decision.rationale,
            )
            return decision

    def build_gemini_model(self, task_type: TaskType) -> Gemini:
        """Instantiate an ADK ``Gemini`` model configured for ``task_type`` with HTTP retries."""
        return Gemini(
            model=self.model_for_task(task_type),
            retry_options=types.HttpRetryOptions(attempts=3),
        )


_router_lock = threading.Lock()
_router_singleton: ModelRouter | None = None


def get_model_router() -> ModelRouter:
    """Return the process-wide ``ModelRouter`` singleton."""
    global _router_singleton
    if _router_singleton is None:
        with _router_lock:
            if _router_singleton is None:
                _router_singleton = ModelRouter()
    return _router_singleton


def reset_model_router(router: ModelRouter | None = None) -> None:
    """Reset or replace the global ``ModelRouter`` singleton (primarily for tests)."""
    global _router_singleton
    with _router_lock:
        _router_singleton = router
