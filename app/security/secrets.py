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

"""Secure secret resolution backed by Google Cloud Secret Manager with env fallback."""

from __future__ import annotations

import base64
import json
import os
import re
import threading
from typing import Any

import httpx

from app.auth import GcpAuthProvider, get_auth_provider
from app.config import SreAgentSettings, get_settings
from app.security.pii_redactor import PiiRedactor, get_pii_redactor

_SECRET_NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,255}$")
_MAX_SECRET_CACHE_SIZE = 128

_NON_SECRET_RUNTIME_CONFIG_KEYS: frozenset[str] = frozenset(
    {
        "sre_allowed_projects",
        "model_armor_template_id",
        "vertex_ai_search_datastore_id",
        "google_cloud_project",
        "google_cloud_location",
        "sre_flash_model",
        "sre_pro_model",
        "sre_log_level",
        "sre_state_dir",
        "sre_read_only_mode",
        "sre_use_cloud_dlp",
        "sre_impersonate_service_account",
        "dev_knowledge_mcp_url",
        "monitoring_mcp_url",
    }
)


class SecretManagerProvider:
    """Resolves runtime secrets via Google Cloud Secret Manager (ADC) or environment variables.

    Every resolved secret value is automatically registered with :class:`PiiRedactor`
    so it can never leak into structured logs, traces, memory, or tool outputs.
    """

    def __init__(
        self,
        *,
        settings: SreAgentSettings | None = None,
        auth_provider: GcpAuthProvider | None = None,
        pii_redactor: PiiRedactor | None = None,
        http_client: httpx.Client | None = None,
    ) -> None:
        self._explicit_settings = settings
        self._explicit_auth_provider = auth_provider
        self._explicit_pii_redactor = pii_redactor
        self._http_client = http_client
        self._lock = threading.RLock()
        self._cache: dict[str, str] = {}

    def _get_settings(self) -> SreAgentSettings:
        return self._explicit_settings if self._explicit_settings is not None else get_settings()

    def _get_auth_provider(self) -> GcpAuthProvider:
        return (
            self._explicit_auth_provider
            if self._explicit_auth_provider is not None
            else get_auth_provider()
        )

    def _get_pii_redactor(self) -> PiiRedactor:
        return (
            self._explicit_pii_redactor
            if self._explicit_pii_redactor is not None
            else get_pii_redactor()
        )

    def _fetch_from_secret_manager(
        self,
        secret_name: str,
        version: str = "latest",
        *,
        settings: SreAgentSettings | None = None,
    ) -> str | None:
        active_settings = settings or self._get_settings()
        project_id = active_settings.google_cloud_project.strip()
        if not project_id:
            return None
        if not _SECRET_NAME_RE.match(secret_name):
            raise ValueError(
                f"Invalid Secret Manager secret_name {secret_name!r}; "
                "must match ^[A-Za-z0-9_-]{1,255}$."
            )

        url = (
            f"https://secretmanager.googleapis.com/v1/projects/{project_id}"
            f"/secrets/{secret_name}/versions/{version}:access"
        )
        headers = self._get_auth_provider().get_auth_headers(
            project_id=project_id,
            scopes=("https://www.googleapis.com/auth/cloud-platform",),
        )

        if self._http_client is not None:
            response = self._http_client.get(url, headers=headers)
        else:
            with httpx.Client(timeout=active_settings.sre_http_timeout_seconds) as client:
                response = client.get(url, headers=headers)

        if response.status_code != 200:
            return None
        body: dict[str, Any] = response.json()
        encoded_data = body.get("payload", {}).get("data")
        if not isinstance(encoded_data, str) or not encoded_data:
            return None
        decoded = base64.b64decode(encoded_data).decode("utf-8")
        return decoded

    def get_secret(
        self,
        secret_name: str,
        env_var: str | None = None,
        default: str | None = None,
        *,
        settings: SreAgentSettings | None = None,
    ) -> str | None:
        """Resolve a secret from Secret Manager (when enabled) or environment variable fallback.

        Args:
            secret_name: Secret Manager secret identifier (alphanumeric, underscores, hyphens).
            env_var: Optional environment variable name to check as fallback.
            default: Value returned when secret is unavailable in both Secret Manager and env.
            settings: Optional per-call ``SreAgentSettings`` override.

        Returns:
            Resolved secret string (registered with PiiRedactor), or ``default``.
        """
        active_settings = settings if settings is not None else self._get_settings()
        cache_key = (
            f"{active_settings.google_cloud_project}:"
            f"{int(active_settings.sre_secret_manager_enabled)}:"
            f"{secret_name}:{env_var or ''}"
        )
        with self._lock:
            if cache_key in self._cache:
                return self._cache[cache_key]

        resolved_value: str | None = None
        if active_settings.sre_secret_manager_enabled:
            try:
                resolved_value = self._fetch_from_secret_manager(
                    secret_name,
                    settings=active_settings,
                )
            except Exception:
                # Fall through safely to environment variable fallback without exposing details.
                resolved_value = None

        if not resolved_value:
            env_candidates: list[str] = []
            if env_var:
                env_candidates.append(env_var)
            derived_env = secret_name.upper().replace("-", "_")
            if derived_env not in env_candidates:
                env_candidates.append(derived_env)
            for candidate in env_candidates:
                candidate_val = os.environ.get(candidate)
                if candidate_val:
                    resolved_value = candidate_val
                    break

        if resolved_value:
            self._get_pii_redactor().register_dynamic_secret(resolved_value)
            with self._lock:
                if len(self._cache) >= _MAX_SECRET_CACHE_SIZE:
                    first_key = next(iter(self._cache))
                    del self._cache[first_key]
                self._cache[cache_key] = resolved_value
            return resolved_value

        return default

    def clear_cache(self) -> None:
        """Clear cached secret values (primarily for unit tests)."""
        with self._lock:
            self._cache.clear()


_secret_provider_lock = threading.Lock()
_secret_provider_singleton: SecretManagerProvider | None = None


def get_secret_provider() -> SecretManagerProvider:
    """Return the process-wide ``SecretManagerProvider`` singleton."""
    global _secret_provider_singleton
    if _secret_provider_singleton is None:
        with _secret_provider_lock:
            if _secret_provider_singleton is None:
                _secret_provider_singleton = SecretManagerProvider()
    return _secret_provider_singleton


def reset_secret_provider(provider: SecretManagerProvider | None = None) -> None:
    """Reset or replace the global ``SecretManagerProvider`` singleton (primarily for tests)."""
    global _secret_provider_singleton
    with _secret_provider_lock:
        _secret_provider_singleton = provider


def _register_nested_secret_strings(
    value: Any,
    redactor: PiiRedactor,
    *,
    parent_key: str | None = None,
) -> None:
    if parent_key is not None and parent_key.strip().lower() in _NON_SECRET_RUNTIME_CONFIG_KEYS:
        return
    if isinstance(value, str):
        redactor.register_dynamic_secret(value)
    elif isinstance(value, dict):
        for key, nested in value.items():
            _register_nested_secret_strings(nested, redactor, parent_key=str(key))
    elif isinstance(value, list):
        for item in value:
            _register_nested_secret_strings(item, redactor, parent_key=parent_key)


def load_runtime_secret_config(
    settings: SreAgentSettings | None = None,
    *,
    secret_provider: SecretManagerProvider | None = None,
    pii_redactor: PiiRedactor | None = None,
) -> dict[str, Any]:
    """Load optional JSON runtime configuration from Secret Manager when enabled.

    Invoked at runtime startup to consume the Terraform-provisioned
    ``SRE_RUNTIME_CONFIG_SECRET_ID`` secret container via :class:`SecretManagerProvider`.
    Registers sensitive string leaf values with :class:`PiiRedactor` while preserving
    non-secret operational configuration keys (such as ``sre_allowed_projects`` and
    ``model_armor_template_id``) so legitimate GCP identifiers are never mangled.
    Fails safe (returning ``{}``) when Secret Manager is disabled or empty.
    """
    resolved_settings = settings or get_settings()
    secret_id = resolved_settings.sre_runtime_config_secret_id
    if not resolved_settings.sre_secret_manager_enabled or not secret_id:
        return {}

    provider = secret_provider or get_secret_provider()
    redactor = pii_redactor or get_pii_redactor()
    if isinstance(provider, SecretManagerProvider):
        raw_secret = provider.get_secret(
            secret_id,
            env_var="SRE_RUNTIME_CONFIG_JSON",
            settings=resolved_settings,
        )
    else:
        raw_secret = provider.get_secret(secret_id, env_var="SRE_RUNTIME_CONFIG_JSON")
    if not raw_secret:
        return {}

    try:
        parsed = json.loads(raw_secret)
    except json.JSONDecodeError:
        return {}
    if not isinstance(parsed, dict):
        return {}

    _register_nested_secret_strings(parsed, redactor)
    return {str(k): v for k, v in parsed.items()}
