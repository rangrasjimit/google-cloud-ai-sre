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

"""Typed application settings for the Google Cloud AI SRE Agent."""

from __future__ import annotations

import functools
import json
from typing import Annotated, Any

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict


class SreAgentSettings(BaseSettings):
    """Runtime configuration loaded from environment variables and optional ``.env``."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    google_cloud_project: str = Field(
        default="",
        description="Default Google Cloud project ID for Vertex AI and SRE diagnostics.",
    )
    google_cloud_location: str = Field(
        default="us-central1",
        description="Default Google Cloud region for Vertex AI models and diagnostics.",
    )
    sre_flash_model: str = Field(
        default="gemini-2.5-flash",
        description="Fast Gemini model used for tool execution, compaction, and consolidation.",
    )
    sre_pro_model: str = Field(
        default="gemini-2.5-pro",
        description="Reasoning Gemini model used for triage, planning, and RCA synthesis.",
    )
    sre_read_only_mode: bool = Field(
        default=True,
        description="Enforces strict read-only GCP diagnostics (never mutates live resources).",
    )
    sre_allowed_projects: Annotated[tuple[str, ...], NoDecode] = Field(
        default=(),
        description=(
            "Optional allowlist of GCP project IDs. Empty tuple allows any valid GCP project ID."
        ),
    )
    sre_state_dir: str = Field(
        default=".sre_state",
        description="Local directory for persistent SQLite WAL session and memory databases.",
    )
    sre_secret_manager_enabled: bool = Field(
        default=False,
        description="When True, SecretManagerProvider queries Google Cloud Secret Manager via ADC.",
    )
    sre_runtime_config_secret_id: str | None = Field(
        default=None,
        description=(
            "Optional Google Cloud Secret Manager secret ID holding runtime JSON configuration "
            "(injected by Terraform via SRE_RUNTIME_CONFIG_SECRET_ID)."
        ),
    )
    sre_use_cloud_dlp: bool = Field(
        default=False,
        description="When True, PiiRedactor additionally invokes Cloud DLP deidentify API.",
    )
    sre_impersonate_service_account: str | None = Field(
        default=None,
        description="Optional GCP Service Account email to impersonate via ADC.",
    )
    sre_allow_gcloud_cli_token_fallback: bool = Field(
        default=False,
        description=(
            "Opt-in local-only fallback to `gcloud auth print-access-token` when ADC refresh fails. "
            "Must remain False in production."
        ),
    )
    model_armor_template_id: str | None = Field(
        default=None,
        description="Optional Google Cloud Model Armor template resource name for prompt screening.",
    )
    compaction_token_threshold: int = Field(
        default=24000,
        ge=512,
        description="Approximate token threshold that triggers conversation history compaction.",
    )
    compaction_event_retention_size: int = Field(
        default=6,
        ge=1,
        description="Minimum number of most recent conversation turns preserved verbatim.",
    )
    dev_knowledge_mcp_url: str = Field(
        default="https://developerknowledge.googleapis.com/mcp",
        description="Verified Streamable HTTP endpoint for Developer Knowledge MCP server.",
    )
    monitoring_mcp_url: str = Field(
        default="https://monitoring.googleapis.com/mcp",
        description="Verified Streamable HTTP endpoint for Cloud Monitoring MCP server.",
    )
    vertex_ai_search_datastore_id: str | None = Field(
        default=None,
        description="Optional Vertex AI Search / Discovery Engine datastore ID for memory retrieval.",
    )
    sre_log_level: str = Field(
        default="INFO",
        description="Structured JSON logger minimum severity level.",
    )
    sre_http_timeout_seconds: float = Field(
        default=30.0,
        gt=0.0,
        description="Default timeout in seconds for outbound GCP REST and MCP HTTP requests.",
    )

    @field_validator("sre_allowed_projects", mode="before")
    @classmethod
    def _parse_allowed_projects(cls, value: Any) -> tuple[str, ...]:
        if value is None or value == "":
            return ()
        if isinstance(value, str):
            stripped = value.strip()
            if not stripped:
                return ()
            if stripped.startswith("["):
                parsed = json.loads(stripped)
                if isinstance(parsed, list):
                    return tuple(str(item).strip() for item in parsed if str(item).strip())
            return tuple(part.strip() for part in stripped.split(",") if part.strip())
        if isinstance(value, (list, tuple, set)):
            return tuple(str(item).strip() for item in value if str(item).strip())
        return ()

    @field_validator(
        "sre_runtime_config_secret_id",
        "sre_impersonate_service_account",
        "model_armor_template_id",
        "vertex_ai_search_datastore_id",
        mode="before",
    )
    @classmethod
    def _empty_str_to_none(cls, value: Any) -> str | None:
        if value is None:
            return None
        text = str(value).strip()
        return text if text else None


@functools.lru_cache(maxsize=1)
def get_settings() -> SreAgentSettings:
    """Return the cached singleton ``SreAgentSettings`` instance."""
    return SreAgentSettings()


def reset_settings_cache() -> None:
    """Clear the cached settings instance (primarily for unit tests)."""
    get_settings.cache_clear()
