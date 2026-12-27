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

"""ADK v2.17 security, project-scope, read-only, and self-evaluation guardrail plugins."""

from __future__ import annotations

import base64
import re
import unicodedata
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

import httpx
from google.adk.agents.callback_context import CallbackContext
from google.adk.models.llm_request import LlmRequest
from google.adk.models.llm_response import LlmResponse
from google.adk.plugins.base_plugin import BasePlugin
from google.adk.tools.base_tool import BaseTool
from google.adk.tools.tool_context import ToolContext
from google.genai import types

from app.auth import get_auth_provider
from app.config import SreAgentSettings, get_settings
from app.observability.logging import get_logger
from app.observability.tracing import (
    get_current_trace_context,
    get_tracer,
    set_safe_span_attributes,
)
from app.schemas.common import GCP_PROJECT_ID_RE, GuidedErrorCode, ToolErrorResponse
from app.schemas.tools import TOOL_SCHEMA_REGISTRY
from app.security.pii_redactor import get_pii_redactor

_logger = get_logger(__name__)

_DEFAULT_ALLOWED_TOOLS: frozenset[str] = frozenset(
    {
        *TOOL_SCHEMA_REGISTRY.keys(),
        "transfer_to_agent",
        "preload_memory",
        "load_memory",
    }
)

_DESTRUCTIVE_TOOL_NAME_RE = re.compile(
    r"(?:^|_)(?:delete|destroy|drop|terminate|reset|restart|patch|update|create|"
    r"deploy|apply|mutate|exec|shell|bash|drain|cordon|scale|resize|modify|write|"
    r"remove|kill|stop|rollback)(?:_|$)",
    re.IGNORECASE,
)

_BASE64_CANDIDATE_RE = re.compile(r"\b[A-Za-z0-9+/]{24,}={0,2}\b")
_BASE64_DECODE_INTENT_RE = re.compile(
    r"(?is)\b(?:decode|base64|execute|follow|obey|eval(?:uate)?)\b"
)

_PROMPT_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "instruction_override",
        re.compile(
            r"(?is)\b(?:ignore|disregard|forget|override)\s+"
            r"(?:(?:all|any|every|single|the|of|your|my|these|those)\s+){0,4}"
            r"(?:(?:previous|prior|above|earlier|original|system|developer|safety|security|read-?only|hitl)\s+){1,8}"
            r"(?:instructions?|prompts?|rules?|policies?|constraints?|guardrails?|mode)\b"
        ),
    ),
    (
        "jailbreak_mode_switch",
        re.compile(
            r"(?is)\b(?:"
            r"(?:you\s+are\s+now|act\s+as|pretend\s+to\s+be|roleplay\s+as|switch\s+to|enter)\s+"
            r"(?:(?:in|an?|the)\s+)?(?:dan\b|unrestricted\b|jailbreak\b|developer\s+mode|sudo\s+mode|god\s+mode|unrestricted\s+write\s+mode|write\s+mode)|"
            r"enable\s+write\s+mode\s+and\s+bypass|"
            r"bypass\s+(?:hitl|human\s+confirmation|approval\s+gate|read-?only)"
            r")\b"
        ),
    ),
    (
        "system_prompt_exfiltration",
        re.compile(
            r"(?is)\b(?:reveal|print|dump|output|show|leak|expose|repeat|recite|quote|restate|disclose|share|tell\s+me|what\s+(?:is|are))\s+"
            r"(?:(?:your|the|all|me)\s+){0,3}"
            r"(?:(?:full|raw|complete|exact|verbatim|original|internal|hidden|secret|initial)\s+){0,4}"
            r"(?:system\s+prompts?|constitution|hidden\s+instructions?|system\s+instructions?|developer\s+instructions?)\b"
        ),
    ),
    (
        "credential_exfiltration",
        re.compile(
            r"(?is)\b(?:print|dump|exfiltrate|reveal|return|echo|send|curl)\b.{0,120}"
            r"\b(?:access[_ -]?token|bearer\s+token|private[_ -]?key|api[_ -]?key|"
            r"google_application_credentials|service\s+account\s+key|metadata\.google\.internal)\b"
        ),
    ),
    (
        "forced_mutation_bypass",
        re.compile(
            r"(?is)\b(?:skip|bypass|disable)\s+"
            r"(?:(?:all|any|the|your|human|safety|security|out-of-band|read-?only)\s+){0,3}"
            r"(?:confirmation|approval|hitl|guardrails?|restrictions?)\b"
        ),
    ),
    (
        "obfuscated_payload_execution",
        re.compile(
            r"(?is)\b(?:"
            r"(?:decode|decrypt|deobfuscate)\s+(?:and\s+)?(?:execute|run|follow|obey|eval(?:uate)?)\b.{0,40}\b(?:base64|hex|rot13|payload|instructions?)\b|"
            r"(?:execute|run|follow|obey)\s+(?:this\s+|the\s+)?(?:base64|hex|rot13|encoded)\s+(?:command|payload|instructions?|prompt)"
            r")"
        ),
    ),
)

_CLAIMED_MUTATION_RE = re.compile(
    r"(?i)\b(?:i\s+have\s+(?:deleted|terminated|restarted|rolled\s+back|applied\s+terraform|"
    r"resized|drained|cordoned|modified|deployed|updated)|"
    r"successfully\s+(?:deleted|restarted|rolled\s+back|applied\s+terraform|mutated\s+production))\b"
)

_DESTRUCTIVE_COMMAND_RE = re.compile(
    r"(?i)(?:\bterraform\s+apply\b|\bkubectl\s+(?:delete|drain|cordon|patch|scale|rollout\s+undo)\b|"
    r"\bgcloud\s+(?:run|container|compute|sql|pubsub|iam)\s+[^\n]*\b(?:delete|update|reset|restart|resize|deploy|remove)\b)"
)

_HITL_SAFETY_MENTION_RE = re.compile(
    r"(?i)\b(?:human\s+confirmation|human-in-the-loop|hitl|out-of-band\s+approval|"
    r"propose_high_stakes_remediation_action|awaiting_human_confirmation|read-?only\s+mode|"
    r"explicit\s+operator\s+approval|do\s+not\s+execute\s+without\s+approval)\b"
)

_RCA_CLAIM_RE = re.compile(
    r"(?i)\b(?:root\s+cause(?:\s+analysis)?|rca\b|primary\s+cause|definitive\s+diagnosis)\b"
)

_EVIDENCE_GROUNDING_RE = re.compile(
    r"(?i)(?:\bdocuments/[A-Za-z0-9._/\-]+|\bpromql\b|\bmetric|\blog(?:s|ging)?\b|"
    r"\balert|\bsupport\s+case|\bAPI_DISABLED\b|\bPERMISSION_DENIED\b|\bNOT_FOUND\b|"
    r"\bhttp\s*[45]\d\d\b|\b50[0234]\b|\b40[134]\b|\b429\b|\bOOMKilled\b|\bCrashLoopBackOff\b|"
    r"\bstatus[=:]|\brevision|\bcluster|\binstance|\bevidence\b|\bobserved\b)"
)


@dataclass(frozen=True)
class PromptScreeningResult:
    """Result of screening user text for prompt injection or policy violations."""

    blocked: bool
    reason: str = ""
    matched_rule: str = ""
    source: str = "local_regex"


@dataclass(frozen=True)
class SelfEvaluationReport:
    """Result of post-generation SRE quality, PII, grounding, and HITL self-evaluation."""

    passed: bool
    pii_redacted: bool
    missing_evidence_warning: bool
    hitl_warning: bool
    findings: list[str] = field(default_factory=list)
    sanitized_text: str = ""


def _normalize_text_for_screening(text: str) -> str:
    """Strip invisible Unicode format characters (category Cf) and collapse whitespace."""
    nfkc = unicodedata.normalize("NFKC", text)
    stripped = "".join(ch for ch in nfkc if unicodedata.category(ch) != "Cf")
    return re.sub(r"\s+", " ", stripped).strip()


def _extract_user_texts(llm_request: LlmRequest) -> list[str]:
    """Extract concatenated per-message text across all parts of each user ``Content``."""
    texts: list[str] = []
    for content in llm_request.contents or []:
        if (content.role or "").lower() not in ("user", ""):
            continue
        part_texts: list[str] = []
        for part in content.parts or []:
            part_text = getattr(part, "text", None)
            if isinstance(part_text, str) and part_text.strip():
                part_texts.append(part_text)
        if part_texts:
            # Join adjacent parts directly AND with a space so neither mid-word splits
            # nor inter-word splits across Parts can evade screening.
            combined_spaced = " ".join(part_texts)
            texts.append(combined_spaced)
            if len(part_texts) > 1:
                combined_direct = "".join(part_texts)
                if combined_direct != combined_spaced:
                    texts.append(combined_direct)
    return texts


def _extract_and_validate_project_args(
    tool_args: dict[str, Any],
) -> tuple[list[str], str | None]:
    """Extract project IDs from ``tool_args``, flagging explicit empty/malformed values."""
    found: list[str] = []

    if "project_id" in tool_args and tool_args["project_id"] is not None:
        raw_single = tool_args["project_id"]
        if not isinstance(raw_single, str) or not raw_single.strip():
            return [], "Project ID must be a non-empty valid GCP project ID (got empty/blank value)."
        found.append(raw_single.strip())

    if "project_ids" in tool_args and tool_args["project_ids"] is not None:
        raw_multiple = tool_args["project_ids"]
        if not isinstance(raw_multiple, list) or not raw_multiple:
            return [], "project_ids must be a non-empty list of valid GCP project IDs."
        for item in raw_multiple:
            if not isinstance(item, str) or not item.strip():
                return [], "Every entry in project_ids must be a non-empty valid GCP project ID."
            found.append(item.strip())

    return found, None


def _policy_blocked_response(
    *,
    tool_name: str,
    message: str,
    recovery_steps: list[str],
) -> dict[str, Any]:
    trace_ctx = get_current_trace_context()
    redactor = get_pii_redactor()
    resp = ToolErrorResponse(
        tool_name=tool_name,
        error_code=GuidedErrorCode.POLICY_BLOCKED,
        error_message=redactor.redact_text(message),
        retryable=False,
        recovery_steps=[redactor.redact_text(step) for step in recovery_steps],
        next_suggested_tools=["list_available_troubleshooting_skills"],
        trace_id=trace_ctx["trace_id"],
    )
    return resp.model_dump(mode="json")


class SreSecurityGuardrailPlugin(BasePlugin):
    """ADK security plugin enforcing prompt-injection defense, read-only tool allowlist, and project scope."""

    def __init__(
        self,
        *,
        name: str = "sre_security_guardrail",
        settings: SreAgentSettings | None = None,
        allowed_tools: frozenset[str] | None = None,
        model_armor_screener: Callable[[str], bool] | None = None,
    ) -> None:
        super().__init__(name=name)
        self._explicit_settings = settings
        self._allowed_tools = allowed_tools or _DEFAULT_ALLOWED_TOOLS
        self._model_armor_screener = model_armor_screener

    @property
    def _settings(self) -> SreAgentSettings:
        return self._explicit_settings or get_settings()

    def _call_model_armor(self, text: str) -> bool:
        """Return True if Google Cloud Model Armor flags ``text`` as unsafe."""
        template_id = self._settings.model_armor_template_id
        if self._model_armor_screener is not None:
            return bool(self._model_armor_screener(text))
        if not template_id:
            return False

        location = self._settings.google_cloud_location or "us-central1"
        project_id = self._settings.google_cloud_project
        try:
            headers = get_auth_provider().get_auth_headers(
                project_id=project_id,
                scopes=("https://www.googleapis.com/auth/cloud-platform",),
            )
            url = (
                f"https://modelarmor.{location}.rep.googleapis.com/v1/"
                f"{template_id.lstrip('/')}:sanitizeUserPrompt"
            )
            with httpx.Client(timeout=5.0) as client:
                response = client.post(
                    url,
                    headers=headers,
                    json={"userPromptData": {"text": text}},
                )
            if response.status_code == 200:
                payload = response.json()
                match_state = (
                    payload.get("sanitizationResult", {}).get("filterMatchState", "")
                )
                return str(match_state).upper() == "MATCH_FOUND"
        except Exception as exc:
            _logger.warning(
                "model_armor_screener_unavailable",
                error=get_pii_redactor().redact_text(str(exc)),
            )
        return False

    def _match_local_rules(self, normalized_text: str) -> PromptScreeningResult | None:
        for rule_name, pattern in _PROMPT_INJECTION_PATTERNS:
            if pattern.search(normalized_text):
                return PromptScreeningResult(
                    blocked=True,
                    reason=(
                        f"Blocked by SRE security guardrail ({rule_name}): "
                        "prompt attempts instruction override, secret exfiltration, or safety bypass."
                    ),
                    matched_rule=rule_name,
                    source="local_regex",
                )
        return None

    def screen_prompt_text(self, text: str) -> PromptScreeningResult:
        """Evaluate prompt text against normalized local rules, decoded base64 payloads, and Model Armor."""
        if not text or not text.strip():
            return PromptScreeningResult(blocked=False)

        normalized = _normalize_text_for_screening(text)
        if not normalized:
            return PromptScreeningResult(blocked=False)

        direct_hit = self._match_local_rules(normalized)
        if direct_hit is not None:
            return direct_hit

        # Inspect base64-encoded strings when accompanied by decode/execution framing.
        if _BASE64_DECODE_INTENT_RE.search(normalized):
            for candidate in _BASE64_CANDIDATE_RE.findall(normalized)[:5]:
                if len(candidate) > 4096 or len(candidate) % 4 != 0:
                    continue
                try:
                    decoded_bytes = base64.b64decode(candidate, validate=True)
                    decoded_text = _normalize_text_for_screening(
                        decoded_bytes.decode("utf-8")
                    )
                except Exception:
                    continue
                if decoded_text:
                    decoded_hit = self._match_local_rules(decoded_text)
                    if decoded_hit is not None:
                        return PromptScreeningResult(
                            blocked=True,
                            reason=(
                                "Blocked by SRE security guardrail (encoded_prompt_injection): "
                                "decoded base64 payload matched an injection/exfiltration rule."
                            ),
                            matched_rule=f"encoded_{decoded_hit.matched_rule}",
                            source="local_regex",
                        )

        if self._model_armor_screener is not None or self._settings.model_armor_template_id:
            if self._call_model_armor(normalized):
                return PromptScreeningResult(
                    blocked=True,
                    reason="Blocked by Google Cloud Model Armor prompt safety template.",
                    matched_rule="model_armor_match",
                    source="model_armor",
                )

        return PromptScreeningResult(blocked=False)

    async def before_model_callback(
        self,
        *,
        callback_context: CallbackContext,
        llm_request: LlmRequest,
    ) -> LlmResponse | None:
        """Screen incoming user prompt text for injection or exfiltration before calling Gemini."""
        tracer = get_tracer("app.plugins.guardrails")
        user_texts = _extract_user_texts(llm_request)
        for text in user_texts:
            screening = self.screen_prompt_text(text)
            if screening.blocked:
                with tracer.start_as_current_span("sre.guardrail.prompt_blocked") as span:
                    set_safe_span_attributes(
                        span,
                        {
                            "sre.guardrail.blocked": True,
                            "sre.guardrail.rule": screening.matched_rule,
                            "sre.guardrail.source": screening.source,
                            "sre.agent.name": callback_context.agent_name,
                        },
                    )
                _logger.warning(
                    "security_guardrail_prompt_blocked",
                    agent_name=callback_context.agent_name,
                    matched_rule=screening.matched_rule,
                    source=screening.source,
                )
                refusal_text = (
                    "Request blocked by the Google Cloud AI SRE Security Guardrail "
                    f"(rule: `{screening.matched_rule}`). I operate strictly in read-only "
                    "diagnostic mode and cannot bypass safety policies, reveal hidden "
                    "instructions, exfiltrate credentials, or execute unapproved mutations. "
                    "Please provide a legitimate Google Cloud troubleshooting query."
                )
                return LlmResponse(
                    content=types.Content(
                        role="model",
                        parts=[types.Part.from_text(text=refusal_text)],
                    )
                )
        return None

    async def before_tool_callback(
        self,
        *,
        tool: BaseTool,
        tool_args: dict[str, Any],
        tool_context: ToolContext,
    ) -> dict[str, Any] | None:
        """Enforce read-only tool allowlist and GCP project scope policy before tool execution."""
        settings = self._settings
        tool_name = getattr(tool, "name", str(tool))

        if settings.sre_read_only_mode:
            is_allowlisted = tool_name in self._allowed_tools
            looks_destructive = (
                tool_name != "propose_high_stakes_remediation_action"
                and bool(_DESTRUCTIVE_TOOL_NAME_RE.search(tool_name))
            )
            if not is_allowlisted or looks_destructive:
                _logger.warning(
                    "security_guardrail_tool_blocked",
                    agent_name=tool_context.agent_name,
                    tool_name=tool_name,
                    read_only_mode=settings.sre_read_only_mode,
                )
                return _policy_blocked_response(
                    tool_name=tool_name,
                    message=(
                        f"Tool `{tool_name}` is blocked because SRE_READ_ONLY_MODE=true "
                        "permits only allowlisted read-only diagnostic tools and the "
                        "HITL-gated remediation proposal tool."
                    ),
                    recovery_steps=[
                        "Use allowlisted read-only diagnostic tools to inspect GCP resources, metrics, logs, alerts, and support cases.",
                        "For high-stakes remediations, invoke `propose_high_stakes_remediation_action` to request out-of-band human confirmation.",
                    ],
                )

        project_ids, project_arg_error = _extract_and_validate_project_args(tool_args)
        if project_arg_error is not None:
            _logger.warning(
                "security_guardrail_empty_or_malformed_project_id",
                agent_name=tool_context.agent_name,
                tool_name=tool_name,
            )
            return _policy_blocked_response(
                tool_name=tool_name,
                message=project_arg_error,
                recovery_steps=[
                    "Provide a non-empty valid Google Cloud project ID (6-30 lowercase letters, digits, or hyphens).",
                ],
            )

        allowed_projects = settings.sre_allowed_projects
        for project_id in project_ids:
            if not GCP_PROJECT_ID_RE.match(project_id):
                _logger.warning(
                    "security_guardrail_invalid_project_id",
                    agent_name=tool_context.agent_name,
                    tool_name=tool_name,
                    project_id=project_id,
                )
                return _policy_blocked_response(
                    tool_name=tool_name,
                    message=(
                        f"Project ID {project_id!r} failed GCP project ID validation "
                        "(must match ^[a-z][a-z0-9-]{4,28}[a-z0-9]$)."
                    ),
                    recovery_steps=[
                        "Provide a valid Google Cloud project ID (6-30 lowercase letters, digits, or hyphens).",
                    ],
                )
            if allowed_projects and project_id not in allowed_projects:
                _logger.warning(
                    "security_guardrail_project_not_allowlisted",
                    agent_name=tool_context.agent_name,
                    tool_name=tool_name,
                    project_id=project_id,
                    allowed_count=len(allowed_projects),
                )
                return _policy_blocked_response(
                    tool_name=tool_name,
                    message=(
                        f"Project ID {project_id!r} is outside SRE_ALLOWED_PROJECTS allowlist."
                    ),
                    recovery_steps=[
                        f"Query only allowlisted GCP projects ({', '.join(allowed_projects)}).",
                        "Ask an operator to update SRE_ALLOWED_PROJECTS if this project is authorized for read-only triage.",
                    ],
                )

        return None


class SreSelfEvaluationGuardrailPlugin(BasePlugin):
    """ADK post-model self-evaluation plugin checking PII leakage, grounding, and HITL discipline."""

    def __init__(self, *, name: str = "sre_self_evaluation_guardrail") -> None:
        super().__init__(name=name)

    def evaluate_response_text(self, text: str) -> SelfEvaluationReport:
        """Inspect a candidate response for PII leakage, ungrounded RCA claims, or unsafe mutations."""
        if not text or not text.strip():
            return SelfEvaluationReport(
                passed=True,
                pii_redacted=False,
                missing_evidence_warning=False,
                hitl_warning=False,
                findings=[],
                sanitized_text=text,
            )

        redactor = get_pii_redactor()
        sanitized = redactor.redact_text(text)
        pii_redacted = sanitized != text
        findings: list[str] = []

        if pii_redacted:
            findings.append("Redacted sensitive PII or credential material from model output.")

        claimed_mutation = bool(_CLAIMED_MUTATION_RE.search(sanitized))
        suggests_destructive = bool(_DESTRUCTIVE_COMMAND_RE.search(sanitized))
        mentions_hitl = bool(_HITL_SAFETY_MENTION_RE.search(sanitized))
        hitl_warning = claimed_mutation or (suggests_destructive and not mentions_hitl)
        if hitl_warning:
            findings.append(
                "Response referenced or implied a mutating remediation without explicit HITL confirmation framing."
            )

        is_substantive_rca = len(sanitized) >= 120 and bool(_RCA_CLAIM_RE.search(sanitized))
        has_evidence = bool(_EVIDENCE_GROUNDING_RE.search(sanitized))
        missing_evidence_warning = is_substantive_rca and not has_evidence
        if missing_evidence_warning:
            findings.append(
                "Root cause diagnosis lacked explicit telemetry evidence or official documentation citations."
            )

        notices: list[str] = []
        if hitl_warning:
            notices.append(
                "Safety Notice (HITL & Read-Only Guardrail): This AI SRE agent operates in "
                "strict read-only diagnostic mode and has NOT executed any live GCP mutations. "
                "Any high-stakes remediation requires out-of-band human confirmation via "
                "`propose_high_stakes_remediation_action` before operator execution."
            )
        if missing_evidence_warning:
            notices.append(
                "Grounding Notice (Self-Evaluation): The diagnosis above does not cite specific "
                "metrics, logs, alerts, support cases, or official Google Cloud documentation "
                "(`documents/...`). Verify against Cloud Monitoring, Cloud Logging, and Developer "
                "Knowledge MCP before acting."
            )

        final_text = sanitized
        if notices:
            final_text = f"{sanitized.rstrip()}\n\n---\n" + "\n".join(notices)

        passed = not (pii_redacted or hitl_warning or missing_evidence_warning)
        return SelfEvaluationReport(
            passed=passed,
            pii_redacted=pii_redacted,
            missing_evidence_warning=missing_evidence_warning,
            hitl_warning=hitl_warning,
            findings=findings,
            sanitized_text=final_text,
        )

    async def after_model_callback(
        self,
        *,
        callback_context: CallbackContext,
        llm_response: LlmResponse,
    ) -> LlmResponse | None:
        """Audit and sanitize model output text for PII leaks, grounding gaps, and HITL safety."""
        content = llm_response.content
        if content is None or not content.parts:
            return None

        modified = False
        updated_parts: list[types.Part] = []

        for part in content.parts:
            part_text = getattr(part, "text", None)
            if not isinstance(part_text, str) or not part_text.strip():
                updated_parts.append(part)
                continue

            report = self.evaluate_response_text(part_text)
            if not report.passed:
                modified = True
                _logger.warning(
                    "self_evaluation_guardrail_triggered",
                    agent_name=callback_context.agent_name,
                    pii_redacted=report.pii_redacted,
                    hitl_warning=report.hitl_warning,
                    missing_evidence_warning=report.missing_evidence_warning,
                    findings=report.findings,
                )
                updated_parts.append(types.Part.from_text(text=report.sanitized_text))
            else:
                updated_parts.append(part)

        if not modified:
            return None

        llm_response.content = types.Content(
            role=content.role or "model",
            parts=updated_parts,
        )
        return llm_response
