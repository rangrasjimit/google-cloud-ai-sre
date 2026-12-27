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

"""Common enums and strict Pydantic v2 models shared across all SRE modules."""

from __future__ import annotations

import re
from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

GCP_PROJECT_ID_PATTERN = r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$"
GCP_PROJECT_ID_RE = re.compile(GCP_PROJECT_ID_PATTERN)


class StrictSchemaModel(BaseModel):
    """Base model forbidding undeclared extra fields on all tool contracts."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class ArchitectureType(StrEnum):
    """Supported Google Cloud application architecture domains."""

    CLOUD_RUN = "cloud_run"
    GKE = "gke"
    GCE = "gce"
    HYBRID_MULTICLOUD = "hybrid_multicloud"
    CROSS_CUTTING = "cross_cutting"


class GuidedErrorCode(StrEnum):
    """Machine-readable error taxonomy for guided LLM error recovery."""

    VALIDATION_ERROR = "VALIDATION_ERROR"
    AUTH_ERROR = "AUTH_ERROR"
    PERMISSION_DENIED = "PERMISSION_DENIED"
    API_DISABLED = "API_DISABLED"
    NOT_FOUND = "NOT_FOUND"
    RATE_LIMITED = "RATE_LIMITED"
    TIMEOUT = "TIMEOUT"
    MCP_ERROR = "MCP_ERROR"
    UPSTREAM_ERROR = "UPSTREAM_ERROR"
    POLICY_BLOCKED = "POLICY_BLOCKED"
    INTERNAL_ERROR = "INTERNAL_ERROR"


class ToolErrorResponse(StrictSchemaModel):
    """Structured error payload returning actionable recovery instructions to the LLM."""

    status: Literal["error"] = "error"
    tool_name: str = Field(description="Name of the governed tool that encountered the error.")
    error_code: GuidedErrorCode = Field(description="Normalized machine-readable error code.")
    error_message: str = Field(description="PII-redacted human-readable explanation of the error.")
    http_status: int | None = Field(
        default=None,
        description="Upstream HTTP status code if the error originated from a REST or MCP call.",
    )
    retryable: bool = Field(
        default=False,
        description="Indicates whether retrying with backoff or adjusted parameters may succeed.",
    )
    recovery_steps: list[str] = Field(
        min_length=1,
        description="Ordered, actionable recovery instructions for the agent or operator.",
    )
    next_suggested_tools: list[str] = Field(
        default_factory=list,
        description="Alternative read-only SRE tools to invoke to continue the investigation.",
    )
    correlation_id: str | None = Field(
        default=None,
        description="Audit correlation ID pairing this outcome with its pre-execution intent log.",
    )
    trace_id: str | None = Field(
        default=None,
        description="OpenTelemetry trace ID for end-to-end span correlation.",
    )


class SkillMetadata(StrictSchemaModel):
    """Parsed metadata from a runtime troubleshooting Agent Skill ``SKILL.md``."""

    name: str = Field(min_length=1, max_length=128)
    description: str = Field(min_length=1, max_length=2048)
    architecture: ArchitectureType
    triggers: list[str] = Field(default_factory=list)
    version: str = Field(default="1.0.0")
    author: str = Field(default="Google Cloud AI SRE")
    reference_files: list[str] = Field(default_factory=list)


class HumanApprovalDecision(StrictSchemaModel):
    """Out-of-band server-verified human decision for a high-stakes remediation proposal."""

    approval_request_id: str = Field(min_length=1)
    approved: bool
    approver_identity: str = Field(min_length=1)
    reason: str = Field(default="")
    decided_at: str = Field(min_length=1, description="ISO-8601 UTC decision timestamp.")


class SubcheckWarning(StrictSchemaModel):
    """Non-fatal sub-check degradation warning (e.g., disabled optional backing API)."""

    subcheck: str = Field(min_length=1)
    error_code: GuidedErrorCode
    message: str = Field(min_length=1)
    recovery_steps: list[str] = Field(default_factory=list)


class ProjectScopedError(StrictSchemaModel):
    """Per-project error entry for multi-project read-only queries such as Support cases."""

    project_id: str = Field(pattern=GCP_PROJECT_ID_PATTERN)
    error_code: GuidedErrorCode
    http_status: int | None = None
    message: str = Field(min_length=1)
    recovery_steps: list[str] = Field(min_length=1)
