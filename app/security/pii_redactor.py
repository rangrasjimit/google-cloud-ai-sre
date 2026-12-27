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

"""Active PII and secret scrubbing for logging, memory, tracing, and tool payloads.

Preserves legitimate Google Cloud resource paths (e.g., ``projects/...``),
Developer Knowledge document names (``documents/docs.cloud.google.com/...``),
GCP project IDs, and PromQL expressions unmangled.
"""

from __future__ import annotations

import re
import threading
from collections.abc import Callable, Mapping
from typing import Any

import httpx
from pydantic import BaseModel

from app.config import SreAgentSettings, get_settings

_MAX_DYNAMIC_SECRETS = 256
_MAX_REDACTION_DEPTH = 16

_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)
_GCP_API_KEY_RE = re.compile(r"\bAIza[0-9A-Za-z\-_]{16,}\b")
_OAUTH_TOKEN_RE = re.compile(r"\bya29\.[0-9A-Za-z\-_\.]{8,}")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
_BEARER_HEADER_RE = re.compile(
    r"(?i)((?:authorization\s*[:=]\s*)?bearer\s+)(?!\[REDACTED)[A-Za-z0-9\-._~+/]{8,}=*"
)
_BASIC_AUTH_RE = re.compile(
    r"(?i)((?:authorization\s*[:=]\s*)?basic\s+)(?!\[REDACTED)[A-Za-z0-9+/]{8,}=*"
)
_KNOWN_CLOUD_SECRET_RE = re.compile(
    r"\b(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|"
    r"sk-[A-Za-z0-9\-_]{20,}|AKIA[0-9A-Z]{16})\b"
)
_KEY_VALUE_SECRET_RE = re.compile(
    r"(?i)(['\"]?)\b(x-goog-api-key|x-api-key|api[_-]?key|access[_-]?token|refresh[_-]?token|"
    r"id[_-]?token|client[_-]?secret|password|passwd|secret[_-]?key|secret|token)\b(\1\s*[:=]\s*)"
    r"(?:\"((?!\[REDACTED)[^\"\r\n]{6,})\"|'((?!\[REDACTED)[^'\r\n]{6,})'|((?!\[REDACTED)[^\s'\",;}{]{6,}))"
)
# Redact human email addresses while preserving non-human GCP Service Accounts (*.gserviceaccount.com).
_EMAIL_RE = re.compile(
    r"\b[A-Za-z0-9._%+-]+@(?!(?:[A-Za-z0-9-]+\.)+gserviceaccount\.com(?![A-Za-z0-9-]|\.[A-Za-z0-9-]))"
    r"[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
    re.IGNORECASE,
)
_SSN_RE = re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")
_PHONE_RE = re.compile(
    r"(?<![A-Za-z0-9/._-])(?:\+1[-.\s]?)?(?:\(\d{3}\)[-.\s]?|\d{3}[-.\s])\d{3}[-.\s]\d{4}(?![A-Za-z0-9/._-])"
)
_CREDIT_CARD_CANDIDATE_RE = re.compile(
    r"(?<![0-9A-Za-z/_-])"
    r"(?:3[47]\d{2}[ -]?\d{6}[ -]?\d{5}|(?:[3456]\d{3}|2[2-7]\d{2})(?:[ -]?\d{3,4}){2,4})"
    r"(?![0-9A-Za-z/_-])"
)
_HEX_TELEMETRY_ID_RE = re.compile(r"^[0-9a-fA-F]{16,64}$")

_TELEMETRY_ID_FIELD_NAMES: frozenset[str] = frozenset(
    {
        "trace_id",
        "span_id",
        "parent_span_id",
        "correlation_id",
    }
)

_SENSITIVE_FIELD_NAMES: frozenset[str] = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "x-goog-api-key",
        "x-api-key",
        "api_key",
        "apikey",
        "access_token",
        "refresh_token",
        "id_token",
        "client_secret",
        "password",
        "passwd",
        "private_key",
        "private_key_id",
        "secret",
        "secret_key",
        "secret_value",
        "cookie",
        "set-cookie",
    }
)


def _passes_luhn(digits: str) -> bool:
    """Validate credit card digit sequence via ISO/IEC 7812 prefix and Luhn checksum."""
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    if digits[0] == "0" or len(set(digits)) <= 1:
        return False
    total = 0
    parity = len(digits) % 2
    for idx, ch in enumerate(digits):
        d = int(ch)
        if idx % 2 == parity:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _redact_credit_cards(text: str) -> str:
    def _replace(match: re.Match[str]) -> str:
        raw = match.group(0)
        digits = re.sub(r"[ -]", "", raw)
        if _passes_luhn(digits):
            return "[REDACTED_CREDIT_CARD]"
        return raw

    return _CREDIT_CARD_CANDIDATE_RE.sub(_replace, text)


def _redact_key_value_secret(match: re.Match[str]) -> str:
    prefix = f"{match.group(1)}{match.group(2)}{match.group(3)}"
    if match.group(4) is not None:
        return f'{prefix}"[REDACTED_SECRET]"'
    if match.group(5) is not None:
        return f"{prefix}'[REDACTED_SECRET]'"
    return f"{prefix}[REDACTED_SECRET]"


class PiiRedactor:
    """Scrubs PII, credentials, and dynamically registered secrets from text and structures."""

    def __init__(
        self,
        *,
        settings: SreAgentSettings | None = None,
        use_cloud_dlp: bool | None = None,
        project_id: str | None = None,
        dlp_deidentify_fn: Callable[[str], str] | None = None,
    ) -> None:
        resolved = settings or get_settings()
        self._use_cloud_dlp = (
            resolved.sre_use_cloud_dlp if use_cloud_dlp is None else use_cloud_dlp
        )
        self._project_id = (
            resolved.google_cloud_project if project_id is None else project_id
        )
        self._dlp_deidentify_fn = dlp_deidentify_fn
        self._lock = threading.RLock()
        self._dynamic_secrets: list[str] = []

    def register_dynamic_secret(self, secret_value: str) -> None:
        """Register a runtime secret so it is always scrubbed from subsequent outputs."""
        cleaned = secret_value.strip()
        if len(cleaned) < 6:
            return
        with self._lock:
            if cleaned in self._dynamic_secrets:
                return
            if len(self._dynamic_secrets) >= _MAX_DYNAMIC_SECRETS:
                self._dynamic_secrets.pop(0)
            self._dynamic_secrets.append(cleaned)
            # Longest-first ordering prevents partial redaction artifacts.
            self._dynamic_secrets.sort(key=len, reverse=True)

    def clear_dynamic_secrets(self) -> None:
        """Clear dynamically registered secrets (primarily for test isolation)."""
        with self._lock:
            self._dynamic_secrets.clear()

    def _apply_cloud_dlp(self, text: str) -> str:
        """Optionally apply Google Cloud DLP content:deidentify after regex scrubbing."""
        if not self._use_cloud_dlp or not text:
            return text
        if self._dlp_deidentify_fn is not None:
            try:
                return self._dlp_deidentify_fn(text)
            except Exception:
                return text
        if not self._project_id:
            return text
        try:
            # Late import to avoid circular dependency between auth and security.
            from app.auth import get_auth_provider

            headers = get_auth_provider().get_auth_headers(
                project_id=self._project_id,
                scopes=("https://www.googleapis.com/auth/cloud-platform",),
            )
            url = (
                f"https://dlp.googleapis.com/v2/projects/{self._project_id}"
                "/content:deidentify"
            )
            payload: dict[str, Any] = {
                "deidentifyConfig": {
                    "infoTypeTransformations": {
                        "transformations": [
                            {
                                "primitiveTransformation": {
                                    "replaceWithInfoTypeConfig": {}
                                }
                            }
                        ]
                    }
                },
                "inspectConfig": {
                    "infoTypes": [
                        {"name": "EMAIL_ADDRESS"},
                        {"name": "US_SOCIAL_SECURITY_NUMBER"},
                        {"name": "CREDIT_CARD_NUMBER"},
                        {"name": "PHONE_NUMBER"},
                        {"name": "GCP_API_KEY"},
                        {"name": "AUTH_TOKEN"},
                    ]
                },
                "item": {"value": text},
            }
            with httpx.Client(timeout=5.0) as client:
                response = client.post(url, headers=headers, json=payload)
                if response.status_code == 200:
                    data = response.json()
                    item = data.get("item", {})
                    value = item.get("value")
                    if isinstance(value, str):
                        return value
        except Exception:
            # Fail-safe: local regex scrubbing already ran; never leak raw text or crash.
            return text
        return text

    def redact_text(self, text: str) -> str:
        """Scrub PII, tokens, credentials, and dynamic secrets from a single string."""
        if not text:
            return text

        redacted = text
        with self._lock:
            dynamic_snapshot = list(self._dynamic_secrets)

        for secret in dynamic_snapshot:
            if secret in redacted:
                redacted = redacted.replace(secret, "[REDACTED_SECRET]")

        redacted = _PRIVATE_KEY_RE.sub("[REDACTED_PRIVATE_KEY]", redacted)
        redacted = _GCP_API_KEY_RE.sub("[REDACTED_GCP_API_KEY]", redacted)
        redacted = _OAUTH_TOKEN_RE.sub("[REDACTED_OAUTH_TOKEN]", redacted)
        redacted = _JWT_RE.sub("[REDACTED_JWT]", redacted)
        redacted = _BEARER_HEADER_RE.sub(r"\1[REDACTED_TOKEN]", redacted)
        redacted = _BASIC_AUTH_RE.sub(r"\1[REDACTED_TOKEN]", redacted)
        redacted = _KNOWN_CLOUD_SECRET_RE.sub("[REDACTED_TOKEN]", redacted)
        redacted = _KEY_VALUE_SECRET_RE.sub(_redact_key_value_secret, redacted)
        redacted = _EMAIL_RE.sub("[REDACTED_EMAIL]", redacted)
        redacted = _SSN_RE.sub("[REDACTED_SSN]", redacted)
        redacted = _redact_credit_cards(redacted)
        redacted = _PHONE_RE.sub("[REDACTED_PHONE]", redacted)

        if self._use_cloud_dlp:
            redacted = self._apply_cloud_dlp(redacted)

        return redacted

    def redact_structure(self, value: Any, *, _depth: int = 0) -> Any:
        """Recursively scrub PII and secrets from dicts, lists, tuples, models, and strings."""
        if _depth >= _MAX_REDACTION_DEPTH:
            return "[TRUNCATED_MAX_DEPTH]"
        if value is None or isinstance(value, (bool, int, float)):
            return value
        if isinstance(value, str):
            return self.redact_text(value)
        if isinstance(value, BaseModel):
            return self.redact_structure(value.model_dump(mode="python"), _depth=_depth + 1)
        if isinstance(value, Mapping):
            sanitized: dict[str, Any] = {}
            for raw_key, raw_val in value.items():
                key_str = str(raw_key)
                lower_key = key_str.lower()
                safe_key = (
                    key_str
                    if lower_key in _SENSITIVE_FIELD_NAMES or lower_key in _TELEMETRY_ID_FIELD_NAMES
                    else self.redact_text(key_str)
                )
                if lower_key in _SENSITIVE_FIELD_NAMES and raw_val not in (None, ""):
                    sanitized[safe_key] = "[REDACTED_SECRET]"
                elif (
                    lower_key in _TELEMETRY_ID_FIELD_NAMES
                    and isinstance(raw_val, str)
                    and _HEX_TELEMETRY_ID_RE.match(raw_val)
                ):
                    sanitized[safe_key] = raw_val
                else:
                    sanitized[safe_key] = self.redact_structure(raw_val, _depth=_depth + 1)
            return sanitized
        if isinstance(value, list):
            return [self.redact_structure(item, _depth=_depth + 1) for item in value]
        if isinstance(value, tuple):
            return tuple(self.redact_structure(item, _depth=_depth + 1) for item in value)
        if isinstance(value, (set, frozenset)):
            return [self.redact_structure(item, _depth=_depth + 1) for item in value]
        return self.redact_text(str(value))


_redactor_lock = threading.Lock()
_redactor_singleton: PiiRedactor | None = None


def get_pii_redactor() -> PiiRedactor:
    """Return the process-wide ``PiiRedactor`` singleton."""
    global _redactor_singleton
    if _redactor_singleton is None:
        with _redactor_lock:
            if _redactor_singleton is None:
                _redactor_singleton = PiiRedactor()
    return _redactor_singleton


def reset_pii_redactor(redactor: PiiRedactor | None = None) -> None:
    """Reset or replace the global ``PiiRedactor`` singleton (primarily for tests)."""
    global _redactor_singleton
    with _redactor_lock:
        _redactor_singleton = redactor
