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

"""Token-budget conversation history compaction with SRE fact retention and PII redaction."""

from __future__ import annotations

import json
import math
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from google.genai import types

from app.observability.logging import get_logger
from app.security.pii_redactor import get_pii_redactor

_logger = get_logger(__name__)

_CHARS_PER_TOKEN = 4
_PER_TURN_OVERHEAD_TOKENS = 8

_PROJECT_REF_RE = re.compile(
    r"(?:projects/|project(?:_id)?\s*[:=]\s*['\"]?)([a-z][a-z0-9-]{4,28}[a-z0-9])",
    re.IGNORECASE,
)
_DOC_CITATION_RE = re.compile(r"\bdocuments/[A-Za-z0-9._/\-]+\b")
_SUPPORT_CASE_RE = re.compile(r"\bprojects/[a-z][a-z0-9-]{4,28}[a-z0-9]/cases/[A-Za-z0-9_-]+\b")
_ERROR_SIGNAL_RE = re.compile(
    r"\b("
    r"CrashLoopBackOff|OOMKilled|ImagePullBackOff|FailedScheduling|Pending|"
    r"API_DISABLED|PERMISSION_DENIED|VALIDATION_ERROR|AUTH_ERROR|RATE_LIMITED|"
    r"HTTP\s*50[0234]|HTTP\s*40[134]|HTTP\s*429|502|503|504|"
    r"max_connections|too many connections|dead-letter|DLQ|"
    r"PodDisruptionBudget|NetworkPolicy|RootSync|RepoSync|hostError|"
    r"130\.211\.0\.0/22|35\.191\.0\.0/16|ZONE_RESOURCE_POOL_EXHAUSTED"
    r")\b",
    re.IGNORECASE,
)
_ARCH_SIGNAL_RE = re.compile(
    r"\b("
    r"Cloud Run|Serverless NEG|GKE|Kubernetes|Anthos|Fleet|Config Sync|"
    r"GCE|Compute Engine|Managed Instance Group|MIG|Autoscaler|"
    r"Cloud SQL|AlloyDB|Firestore|Memorystore|Pub/Sub|Eventarc|"
    r"Cloud Monitoring|PromQL|Cloud Logging|Cloud Armor|Load Balancer"
    r")\b",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class CompactionResult:
    """Structured outcome of a conversation history compaction pass."""

    compacted: bool
    original_token_estimate: int
    compacted_token_estimate: int
    original_turn_count: int
    retained_turn_count: int
    dropped_turn_count: int
    summary_text: str = ""
    compacted_turns: list[dict[str, Any]] = field(default_factory=list)
    preserved_sre_facts: list[str] = field(default_factory=list)


def estimate_text_tokens(text: str) -> int:
    """Estimate token count for a string using a deterministic 4-char/token heuristic."""
    stripped = text.strip()
    if not stripped:
        return 0
    return max(1, math.ceil(len(stripped) / _CHARS_PER_TOKEN))


def extract_turn_text(turn: Mapping[str, Any]) -> str:
    """Extract normalized textual representation from a generic conversation turn dict."""
    parts: list[str] = []

    for key in ("content", "text", "message"):
        val = turn.get(key)
        if isinstance(val, str) and val.strip():
            parts.append(val.strip())
        elif isinstance(val, list):
            for item in val:
                if isinstance(item, str) and item.strip():
                    parts.append(item.strip())
                elif isinstance(item, Mapping):
                    nested_text = item.get("text")
                    if isinstance(nested_text, str) and nested_text.strip():
                        parts.append(nested_text.strip())

    raw_parts = turn.get("parts")
    if isinstance(raw_parts, list):
        for item in raw_parts:
            if isinstance(item, str) and item.strip():
                parts.append(item.strip())
            elif isinstance(item, Mapping):
                part_text = item.get("text")
                if isinstance(part_text, str) and part_text.strip():
                    parts.append(part_text.strip())
                elif "function_call" in item or "function_response" in item:
                    parts.append(json.dumps(item, default=str, sort_keys=True)[:512])

    if not parts:
        fallback = {
            k: v
            for k, v in turn.items()
            if k not in ("role", "author", "timestamp") and v not in (None, "")
        }
        if fallback:
            parts.append(json.dumps(fallback, default=str, sort_keys=True))

    return "\n".join(parts).strip()


def _extract_sre_facts(
    dropped_turns: Sequence[Mapping[str, Any]],
    *,
    max_summary_chars: int | None = None,
) -> tuple[list[str], str]:
    """Deterministically extract key SRE facts and build a bounded redacted summary."""
    redactor = get_pii_redactor()

    projects: list[str] = []
    architectures: list[str] = []
    error_signals: list[str] = []
    citations: list[str] = []
    support_cases: list[str] = []
    highlights: list[str] = []

    seen_projects: set[str] = set()
    seen_archs: set[str] = set()
    seen_errors: set[str] = set()
    seen_citations: set[str] = set()
    seen_cases: set[str] = set()

    for idx, turn in enumerate(dropped_turns):
        role = str(turn.get("role") or turn.get("author") or "turn").strip()
        raw_text = extract_turn_text(turn)
        if not raw_text:
            continue
        clean_text = redactor.redact_text(raw_text)

        for proj_match in _PROJECT_REF_RE.findall(clean_text):
            proj_lower = proj_match.lower()
            if proj_lower not in seen_projects:
                seen_projects.add(proj_lower)
                projects.append(proj_lower)

        for arch_match in _ARCH_SIGNAL_RE.findall(clean_text):
            key = arch_match.lower()
            if key not in seen_archs:
                seen_archs.add(key)
                architectures.append(arch_match)

        for err_match in _ERROR_SIGNAL_RE.findall(clean_text):
            key = err_match.lower()
            if key not in seen_errors:
                seen_errors.add(key)
                error_signals.append(err_match)

        for cite_match in _DOC_CITATION_RE.findall(clean_text):
            if cite_match not in seen_citations:
                seen_citations.add(cite_match)
                citations.append(cite_match)

        for case_match in _SUPPORT_CASE_RE.findall(clean_text):
            if case_match not in seen_cases:
                seen_cases.add(case_match)
                support_cases.append(case_match)

        first_line = " ".join(clean_text.splitlines()[0].split())
        if first_line and len(highlights) < 6:
            snippet = first_line[:160] + ("..." if len(first_line) > 160 else "")
            highlights.append(f"[{idx + 1}:{role}] {snippet}")

    facts: list[str] = []
    if projects:
        facts.append(f"Projects: {', '.join(projects[:8])}")
    if architectures:
        facts.append(f"Architectures: {', '.join(architectures[:10])}")
    if error_signals:
        facts.append(f"Error signals: {', '.join(error_signals[:12])}")
    if support_cases:
        facts.append(f"Support cases: {', '.join(support_cases[:5])}")
    if citations:
        facts.append(f"Docs cited: {', '.join(citations[:6])}")

    clean_facts = [redactor.redact_text(fact) for fact in facts]
    base_lines: list[str] = [
        f"[COMPACTED SRE HISTORY — {len(dropped_turns)} earlier turns summarized]",
    ]
    if clean_facts:
        base_lines.append("Key SRE Facts:")
        base_lines.extend(f"- {fact}" for fact in clean_facts)

    base_block = "\n".join(base_lines)
    final_lines = list(base_lines)

    if highlights:
        budget = max_summary_chars if max_summary_chars is not None else 4000
        # Preserve all structured SRE facts first; add highlights only within remaining budget.
        current_len = len(base_block)
        header = "Earlier Turn Highlights:"
        added_highlights: list[str] = []
        if current_len + len(header) + 2 < budget:
            current_len += len(header) + 1
            for item in highlights:
                candidate = f"- {item}"
                if current_len + len(candidate) + 1 > budget:
                    break
                added_highlights.append(candidate)
                current_len += len(candidate) + 1
        if added_highlights:
            final_lines.append(header)
            final_lines.extend(added_highlights)

    summary_text = redactor.redact_text("\n".join(final_lines))
    if max_summary_chars is not None and len(summary_text) > max(len(base_block), max_summary_chars):
        cap = max(len(base_block), max_summary_chars)
        summary_text = summary_text[: max(64, cap - 24)] + "\n...[SUMMARY_TRIMMED]"
    return clean_facts, summary_text


def _content_has_function_response(content: types.Content) -> bool:
    for part in content.parts or []:
        if getattr(part, "function_response", None) is not None:
            return True
    return False


def _redact_adk_content(content: types.Content) -> types.Content:
    """Return a PII-scrubbed copy of an ADK/GenAI ``types.Content`` message."""
    redactor = get_pii_redactor()
    scrubbed_parts: list[types.Part] = []

    for part in content.parts or []:
        part_text = getattr(part, "text", None)
        if isinstance(part_text, str):
            clean_text = redactor.redact_text(part_text)
            if clean_text != part_text:
                scrubbed_parts.append(part.model_copy(update={"text": clean_text}))
            else:
                scrubbed_parts.append(part)
            continue

        fc = getattr(part, "function_call", None)
        if fc is not None and isinstance(getattr(fc, "args", None), Mapping):
            scrubbed_args = redactor.redact_structure(dict(fc.args))
            if isinstance(scrubbed_args, dict) and scrubbed_args != fc.args:
                scrubbed_fc = fc.model_copy(update={"args": scrubbed_args})
                scrubbed_parts.append(part.model_copy(update={"function_call": scrubbed_fc}))
            else:
                scrubbed_parts.append(part)
            continue

        fr = getattr(part, "function_response", None)
        if fr is not None and isinstance(getattr(fr, "response", None), Mapping):
            scrubbed_resp = redactor.redact_structure(dict(fr.response))
            if isinstance(scrubbed_resp, dict) and scrubbed_resp != fr.response:
                scrubbed_fr = fr.model_copy(update={"response": scrubbed_resp})
                scrubbed_parts.append(part.model_copy(update={"function_response": scrubbed_fr}))
            else:
                scrubbed_parts.append(part)
            continue

        scrubbed_parts.append(part)

    return types.Content(role=content.role, parts=scrubbed_parts)


def _content_to_turn_dict(content: types.Content) -> dict[str, Any]:
    texts: list[str] = []
    for part in content.parts or []:
        part_text = getattr(part, "text", None)
        if isinstance(part_text, str) and part_text.strip():
            texts.append(part_text.strip())
        elif getattr(part, "function_call", None) is not None:
            fc = part.function_call
            fc_name = getattr(fc, "name", "tool")
            fc_args = getattr(fc, "args", {})
            texts.append(f"[function_call:{fc_name}] {json.dumps(fc_args, default=str)[:300]}")
        elif getattr(part, "function_response", None) is not None:
            fr = part.function_response
            fr_name = getattr(fr, "name", "tool")
            fr_resp = getattr(fr, "response", {})
            texts.append(
                f"[function_response:{fr_name}] {json.dumps(fr_resp, default=str)[:300]}"
            )
    return {
        "role": content.role or "user",
        "content": "\n".join(texts),
    }


class TokenBudgetHistoryCompactor:
    """Sliding-window + structured SRE summarization compactor enforcing a token budget."""

    def __init__(self, max_tokens: int = 24000, retain_recent_turns: int = 6) -> None:
        if max_tokens < 64:
            raise ValueError("max_tokens must be at least 64.")
        if retain_recent_turns < 1:
            raise ValueError("retain_recent_turns must be at least 1.")
        self._max_tokens = max_tokens
        self._retain_recent_turns = retain_recent_turns

    @property
    def max_tokens(self) -> int:
        """Maximum estimated token budget before compaction triggers."""
        return self._max_tokens

    @property
    def retain_recent_turns(self) -> int:
        """Target count of most recent turns retained verbatim."""
        return self._retain_recent_turns

    def estimate_turn_tokens(self, turn: Mapping[str, Any]) -> int:
        """Estimate token footprint of a single turn dict."""
        return estimate_text_tokens(extract_turn_text(turn)) + _PER_TURN_OVERHEAD_TOKENS

    def estimate_turns_tokens(self, turns: Sequence[Mapping[str, Any]]) -> int:
        """Estimate total token footprint across a sequence of turns."""
        return sum(self.estimate_turn_tokens(turn) for turn in turns)

    def compact(self, turns: Sequence[Mapping[str, Any]]) -> CompactionResult:
        """Compact ``turns`` when estimated tokens exceed ``max_tokens``.

        PII is scrubbed from the summary and retained turns via ``get_pii_redactor()``
        before returning.
        """
        redactor = get_pii_redactor()
        original_count = len(turns)
        original_tokens = self.estimate_turns_tokens(turns)

        if original_count == 0:
            return CompactionResult(
                compacted=False,
                original_token_estimate=0,
                compacted_token_estimate=0,
                original_turn_count=0,
                retained_turn_count=0,
                dropped_turn_count=0,
                summary_text="",
                compacted_turns=[],
                preserved_sre_facts=[],
            )

        scrubbed_turns: list[dict[str, Any]] = []
        for turn in turns:
            sanitized = redactor.redact_structure(dict(turn))
            scrubbed_turns.append(sanitized if isinstance(sanitized, dict) else dict(turn))

        if original_tokens <= self._max_tokens:
            return CompactionResult(
                compacted=False,
                original_token_estimate=original_tokens,
                compacted_token_estimate=self.estimate_turns_tokens(scrubbed_turns),
                original_turn_count=original_count,
                retained_turn_count=original_count,
                dropped_turn_count=0,
                summary_text="",
                compacted_turns=scrubbed_turns,
                preserved_sre_facts=[],
            )

        retain_count = min(self._retain_recent_turns, original_count)
        if original_count > 1 and retain_count == original_count:
            retain_count = original_count - 1

        # Shrink retained window further if retained turns alone exceed 75% of budget.
        retained_budget = max(32, int(self._max_tokens * 0.75))
        while retain_count > 1:
            candidate_retained = scrubbed_turns[-retain_count:]
            if self.estimate_turns_tokens(candidate_retained) <= retained_budget:
                break
            retain_count -= 1

        dropped_turns = scrubbed_turns[:-retain_count] if retain_count < original_count else []
        retained_turns = list(scrubbed_turns[-retain_count:])

        # If a single retained turn still exceeds max_tokens, trim its content cleanly.
        if not dropped_turns and retained_turns:
            only_turn = dict(retained_turns[0])
            text = extract_turn_text(only_turn)
            max_chars = max(128, (self._max_tokens - _PER_TURN_OVERHEAD_TOKENS) * _CHARS_PER_TOKEN)
            if len(text) > max_chars:
                only_turn["content"] = text[:max_chars] + "\n...[TRUNCATED_TO_TOKEN_BUDGET]"
                retained_turns = [only_turn]
                facts, summary_text = _extract_sre_facts(scrubbed_turns)
                compacted_tokens = self.estimate_turns_tokens(retained_turns)
                return CompactionResult(
                    compacted=True,
                    original_token_estimate=original_tokens,
                    compacted_token_estimate=compacted_tokens,
                    original_turn_count=original_count,
                    retained_turn_count=len(retained_turns),
                    dropped_turn_count=0,
                    summary_text=summary_text,
                    compacted_turns=retained_turns,
                    preserved_sre_facts=facts,
                )

        retained_tokens = self.estimate_turns_tokens(retained_turns)
        remaining_summary_tokens = max(
            96, self._max_tokens - retained_tokens - _PER_TURN_OVERHEAD_TOKENS
        )
        max_summary_chars = remaining_summary_tokens * _CHARS_PER_TOKEN
        facts, summary_text = _extract_sre_facts(
            dropped_turns,
            max_summary_chars=max_summary_chars,
        )

        summary_turn: dict[str, Any] = {
            "role": "user",
            "content": summary_text,
            "compacted_summary": True,
            "dropped_turn_count": len(dropped_turns),
        }
        compacted_turns = [summary_turn, *retained_turns]
        compacted_tokens = self.estimate_turns_tokens(compacted_turns)

        _logger.info(
            "history_compacted",
            original_tokens=original_tokens,
            compacted_tokens=compacted_tokens,
            dropped_turns=len(dropped_turns),
            retained_turns=len(retained_turns),
            facts_preserved=len(facts),
        )

        return CompactionResult(
            compacted=True,
            original_token_estimate=original_tokens,
            compacted_token_estimate=compacted_tokens,
            original_turn_count=original_count,
            retained_turn_count=len(retained_turns),
            dropped_turn_count=len(dropped_turns),
            summary_text=summary_text,
            compacted_turns=compacted_turns,
            preserved_sre_facts=facts,
        )

    def compact_adk_contents(
        self,
        contents: Sequence[types.Content],
    ) -> tuple[list[types.Content], CompactionResult]:
        """Compact and PII-scrub a list of ADK/GenAI ``types.Content`` messages safely.

        Scrubs PII from all retained and under-budget content parts (text, function_call
        args, and function_response payloads) and preserves tool ``function_call`` /
        ``function_response`` pairing at the compaction split boundary.
        """
        scrubbed_contents = [_redact_adk_content(item) for item in contents]
        turn_dicts = [_content_to_turn_dict(item) for item in scrubbed_contents]
        original_tokens = self.estimate_turns_tokens(turn_dicts)
        original_count = len(scrubbed_contents)

        if original_count == 0 or original_tokens <= self._max_tokens:
            result = CompactionResult(
                compacted=False,
                original_token_estimate=original_tokens,
                compacted_token_estimate=original_tokens,
                original_turn_count=original_count,
                retained_turn_count=original_count,
                dropped_turn_count=0,
                summary_text="",
                compacted_turns=turn_dicts,
                preserved_sre_facts=[],
            )
            return scrubbed_contents, result

        retain_count = min(self._retain_recent_turns, max(1, original_count - 1))
        split_idx = original_count - retain_count

        # Avoid splitting immediately before a function_response without its paired function_call.
        while split_idx > 1 and _content_has_function_response(scrubbed_contents[split_idx]):
            split_idx -= 1

        dropped_dicts = turn_dicts[:split_idx]
        retained_contents = list(scrubbed_contents[split_idx:])
        facts, summary_text = _extract_sre_facts(dropped_dicts)

        summary_content = types.Content(
            role="user",
            parts=[types.Part.from_text(text=summary_text)],
        )
        new_contents = [summary_content, *retained_contents]
        compacted_dicts = [_content_to_turn_dict(item) for item in new_contents]
        compacted_tokens = self.estimate_turns_tokens(compacted_dicts)

        result = CompactionResult(
            compacted=True,
            original_token_estimate=original_tokens,
            compacted_token_estimate=compacted_tokens,
            original_turn_count=original_count,
            retained_turn_count=len(retained_contents),
            dropped_turn_count=len(dropped_dicts),
            summary_text=summary_text,
            compacted_turns=compacted_dicts,
            preserved_sre_facts=facts,
        )
        return new_contents, result
