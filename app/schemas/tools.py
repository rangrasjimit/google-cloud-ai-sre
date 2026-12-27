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

"""Strict Pydantic v2 Input/Output schemas for all 13 governed SRE agent tools."""

from __future__ import annotations

import re
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator

from app.schemas.common import (
    GCP_PROJECT_ID_PATTERN,
    GCP_PROJECT_ID_RE,
    ArchitectureType,
    HumanApprovalDecision,
    ProjectScopedError,
    SkillMetadata,
    StrictSchemaModel,
    SubcheckWarning,
)

# Strict single-segment GCP path-parameter regexes preventing URL path traversal.
GCP_REGION_PATTERN = r"^[a-z]+-[a-z0-9]+[0-9]$"
GCP_ZONE_OR_REGION_PATTERN = r"^[a-z]+-[a-z0-9]+[0-9](-[a-z])?$"
GCP_LOCATION_OR_WILDCARD_PATTERN = r"^(-|[a-z]+-[a-z0-9]+[0-9](-[a-z])?)$"
CLOUD_RUN_RESOURCE_NAME_PATTERN = r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$"
GKE_CLUSTER_NAME_PATTERN = r"^[a-z]([a-z0-9-]{0,38}[a-z0-9])?$"
K8S_NAMESPACE_PATTERN = r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$"
GCE_RESOURCE_NAME_PATTERN = r"^[a-z]([a-z0-9-]{0,61}[a-z0-9])?$"
_K8S_NAMESPACE_RE = re.compile(K8S_NAMESPACE_PATTERN)

# ---------------------------------------------------------------------------
# Tools 1 & 2: Runtime Agent Skills Discovery & Playbook Loading
# ---------------------------------------------------------------------------


class ListSkillsInput(StrictSchemaModel):
    """Input schema for ``list_available_troubleshooting_skills``."""

    architecture_filter: str | None = Field(
        default=None,
        max_length=64,
        description="Optional architecture filter (e.g., cloud_run, gke, gce, hybrid_multicloud).",
    )


class ListSkillsOutput(StrictSchemaModel):
    """Output schema for ``list_available_troubleshooting_skills``."""

    status: Literal["ok"] = "ok"
    skills: list[SkillMetadata] = Field(default_factory=list)
    total_count: int = Field(ge=0)


class LoadSkillInput(StrictSchemaModel):
    """Input schema for ``load_troubleshooting_skill_playbook``."""

    skill_name: str = Field(
        min_length=1,
        max_length=128,
        description="Exact runtime troubleshooting skill name (e.g., cloud-run-troubleshooting).",
    )
    include_references: bool = Field(
        default=True,
        description="When True, also loads modular markdown playbooks from references/*.md.",
    )


class LoadSkillOutput(StrictSchemaModel):
    """Output schema for ``load_troubleshooting_skill_playbook``."""

    status: Literal["ok"] = "ok"
    metadata: SkillMetadata
    instructions_markdown: str
    references: dict[str, str] = Field(default_factory=dict)


# ---------------------------------------------------------------------------
# Tool 3: Cloud Run Inspection (Services, Jobs, NEGs/LBs, Pub/Sub, Backing DBs)
# ---------------------------------------------------------------------------


class InspectCloudRunInput(StrictSchemaModel):
    """Input schema for ``inspect_cloud_run_architecture``."""

    project_id: str = Field(
        pattern=GCP_PROJECT_ID_PATTERN,
        description="Target Google Cloud project ID.",
    )
    region: str = Field(
        default="us-central1",
        min_length=2,
        max_length=64,
        pattern=GCP_REGION_PATTERN,
        description="Google Cloud region hosting Cloud Run Services and Jobs.",
    )
    service_name: str | None = Field(
        default=None,
        max_length=63,
        pattern=CLOUD_RUN_RESOURCE_NAME_PATTERN,
        description="Optional Cloud Run Service name filter.",
    )
    job_name: str | None = Field(
        default=None,
        max_length=63,
        pattern=CLOUD_RUN_RESOURCE_NAME_PATTERN,
        description="Optional Cloud Run Job name filter.",
    )
    include_networking: bool = Field(
        default=True,
        description="Inspect Serverless NEGs and Internal/External Load Balancer backends.",
    )
    include_pubsub: bool = Field(
        default=True,
        description="Inspect Pub/Sub push/pull subscriptions associated with the project.",
    )
    include_databases: bool = Field(
        default=True,
        description="Inspect Cloud SQL instances and Cloud SQL revision annotations.",
    )


class InspectCloudRunOutput(StrictSchemaModel):
    """Output schema for ``inspect_cloud_run_architecture``."""

    status: Literal["ok"] = "ok"
    project_id: str
    region: str
    services: list[dict[str, Any]] = Field(default_factory=list)
    revisions: list[dict[str, Any]] = Field(default_factory=list)
    jobs: list[dict[str, Any]] = Field(default_factory=list)
    executions: list[dict[str, Any]] = Field(default_factory=list)
    serverless_negs: list[dict[str, Any]] = Field(default_factory=list)
    load_balancer_backends: list[dict[str, Any]] = Field(default_factory=list)
    pubsub_subscriptions: list[dict[str, Any]] = Field(default_factory=list)
    backing_databases: list[dict[str, Any]] = Field(default_factory=list)
    subcheck_warnings: list[SubcheckWarning] = Field(default_factory=list)
    summary: str


# ---------------------------------------------------------------------------
# Tool 4: GKE Inspection (Zonal/Regional/Multi-Regional/Hybrid + DBs + Pub/Sub)
# ---------------------------------------------------------------------------


class InspectGkeInput(StrictSchemaModel):
    """Input schema for ``inspect_gke_cluster_and_workloads``."""

    project_id: str = Field(
        pattern=GCP_PROJECT_ID_PATTERN,
        description="Target Google Cloud project ID.",
    )
    location: str = Field(
        default="-",
        min_length=1,
        max_length=64,
        pattern=GCP_LOCATION_OR_WILDCARD_PATTERN,
        description="Region, zone, or '-' wildcard. Region values also match child zones.",
    )
    cluster_name: str | None = Field(
        default=None,
        max_length=40,
        pattern=GKE_CLUSTER_NAME_PATTERN,
        description="Optional GKE cluster name filter.",
    )
    namespaces: list[str] | None = Field(
        default=None,
        max_length=50,
        description="Optional list of Kubernetes namespaces for workload error-log correlation.",
    )
    include_fleet_hybrid: bool = Field(
        default=True,
        description="Inspect GKE Hub / Fleet memberships for hybrid and multi-cloud clusters.",
    )
    include_pubsub: bool = Field(
        default=True,
        description="Inspect Pub/Sub subscriptions used by GKE workloads.",
    )
    include_databases: bool = Field(
        default=True,
        description="Inspect backing Cloud SQL instances in the project.",
    )

    @field_validator("namespaces")
    @classmethod
    def _validate_namespaces(cls, value: list[str] | None) -> list[str] | None:
        if value is None:
            return None
        cleaned: list[str] = []
        for raw_ns in value:
            ns = raw_ns.strip()
            if not _K8S_NAMESPACE_RE.match(ns):
                raise ValueError(
                    f"Invalid Kubernetes namespace {raw_ns!r}; must match {K8S_NAMESPACE_PATTERN}."
                )
            cleaned.append(ns)
        return cleaned


class InspectGkeOutput(StrictSchemaModel):
    """Output schema for ``inspect_gke_cluster_and_workloads``."""

    status: Literal["ok"] = "ok"
    project_id: str
    location_filter: str
    topology_classification: Literal[
        "none",
        "zonal",
        "regional",
        "multi_regional",
        "hybrid_multicloud",
    ] = "none"
    clusters: list[dict[str, Any]] = Field(default_factory=list)
    fleet_memberships: list[dict[str, Any]] = Field(default_factory=list)
    namespace_error_logs: list[dict[str, Any]] = Field(default_factory=list)
    pubsub_subscriptions: list[dict[str, Any]] = Field(default_factory=list)
    backing_databases: list[dict[str, Any]] = Field(default_factory=list)
    subcheck_warnings: list[SubcheckWarning] = Field(default_factory=list)
    summary: str


# ---------------------------------------------------------------------------
# Tool 5: GCE Inspection (Standalone VMs, Autoscaling MIGs, LBs, Backing DBs)
# ---------------------------------------------------------------------------


class InspectGceInput(StrictSchemaModel):
    """Input schema for ``inspect_gce_instances_and_migs``."""

    project_id: str = Field(
        pattern=GCP_PROJECT_ID_PATTERN,
        description="Target Google Cloud project ID.",
    )
    zone_or_region: str | None = Field(
        default=None,
        max_length=64,
        pattern=GCP_ZONE_OR_REGION_PATTERN,
        description="Optional zone (e.g., us-central1-a) or region (e.g., us-central1).",
    )
    instance_name: str | None = Field(
        default=None,
        max_length=63,
        pattern=GCE_RESOURCE_NAME_PATTERN,
        description="Optional Compute Engine VM instance name filter.",
    )
    mig_name: str | None = Field(
        default=None,
        max_length=63,
        pattern=GCE_RESOURCE_NAME_PATTERN,
        description="Optional Managed Instance Group name filter.",
    )
    include_load_balancers: bool = Field(
        default=True,
        description="Inspect Compute backend services and global/regional health checks.",
    )
    include_databases: bool = Field(
        default=True,
        description="Inspect backing Cloud SQL instances in the project.",
    )


class InspectGceOutput(StrictSchemaModel):
    """Output schema for ``inspect_gce_instances_and_migs``."""

    status: Literal["ok"] = "ok"
    project_id: str
    scope_filter: str
    architecture_pattern: Literal[
        "none",
        "standalone_vm",
        "autoscaling_mig",
        "mixed",
    ] = "none"
    instances: list[dict[str, Any]] = Field(default_factory=list)
    managed_instance_groups: list[dict[str, Any]] = Field(default_factory=list)
    autoscalers: list[dict[str, Any]] = Field(default_factory=list)
    load_balancer_backends: list[dict[str, Any]] = Field(default_factory=list)
    health_checks: list[dict[str, Any]] = Field(default_factory=list)
    backing_databases: list[dict[str, Any]] = Field(default_factory=list)
    subcheck_warnings: list[SubcheckWarning] = Field(default_factory=list)
    summary: str


# ---------------------------------------------------------------------------
# Tools 6, 7 & 8: Cloud Monitoring MCP (PromQL + Alerts) & Cloud Logging
# ---------------------------------------------------------------------------


class PromqlMcpQueryInput(StrictSchemaModel):
    """Input schema for ``query_cloud_monitoring_promql_mcp``."""

    project_id: str = Field(
        pattern=GCP_PROJECT_ID_PATTERN,
        description="Target Google Cloud project ID.",
    )
    promql_query: str = Field(
        min_length=1,
        max_length=4096,
        description="Read-only PromQL expression executed against Cloud Monitoring MCP query_range.",
    )
    lookback_minutes: int = Field(
        default=30,
        ge=1,
        le=10080,
        description="Lookback window in minutes ending at current UTC time.",
    )
    step_seconds: int = Field(
        default=60,
        ge=10,
        le=3600,
        description="PromQL range query step resolution in seconds.",
    )


class PromqlMcpQueryOutput(StrictSchemaModel):
    """Output schema for ``query_cloud_monitoring_promql_mcp``."""

    status: Literal["ok"] = "ok"
    project_id: str
    promql_query: str
    start_time: str
    end_time: str
    step: str
    series_count: int = Field(ge=0)
    series: list[dict[str, Any]] = Field(default_factory=list)
    mcp_server: str = "monitoring.googleapis.com/mcp"
    auth_mode: str = "service_account_adc"
    summary: str


class AlertsMcpInput(StrictSchemaModel):
    """Input schema for ``list_cloud_monitoring_alerts_mcp``."""

    project_id: str = Field(
        pattern=GCP_PROJECT_ID_PATTERN,
        description="Target Google Cloud project ID.",
    )
    include_policies: bool = Field(
        default=True,
        description="Fetch configured alert policies via list_alert_policies.",
    )
    include_active_alerts: bool = Field(
        default=True,
        description="Fetch active alert incidents via list_alerts.",
    )
    filter_expression: str | None = Field(
        default=None,
        max_length=1024,
        description="Optional Cloud Monitoring alert filter expression.",
    )
    page_size: int = Field(
        default=50,
        ge=1,
        le=200,
        description="Maximum number of alert policies/incidents returned per call.",
    )


class AlertsMcpOutput(StrictSchemaModel):
    """Output schema for ``list_cloud_monitoring_alerts_mcp``."""

    status: Literal["ok"] = "ok"
    project_id: str
    alert_policies: list[dict[str, Any]] = Field(default_factory=list)
    active_alerts: list[dict[str, Any]] = Field(default_factory=list)
    subcheck_warnings: list[SubcheckWarning] = Field(default_factory=list)
    mcp_server: str = "monitoring.googleapis.com/mcp"
    auth_mode: str = "service_account_adc"
    summary: str


class CloudLoggingQueryInput(StrictSchemaModel):
    """Input schema for ``query_cloud_logging_entries``."""

    project_id: str = Field(
        pattern=GCP_PROJECT_ID_PATTERN,
        description="Target Google Cloud project ID.",
    )
    log_filter: str = Field(
        default="",
        max_length=4096,
        description="Optional Cloud Logging filter clause combined with lookback and severity.",
    )
    lookback_minutes: int = Field(
        default=30,
        ge=1,
        le=10080,
        description="Lookback window in minutes.",
    )
    max_entries: int = Field(
        default=50,
        ge=1,
        le=200,
        description="Maximum number of log entries to return.",
    )
    min_severity: Literal[
        "DEFAULT",
        "DEBUG",
        "INFO",
        "NOTICE",
        "WARNING",
        "ERROR",
        "CRITICAL",
        "ALERT",
        "EMERGENCY",
    ] = Field(
        default="ERROR",
        description="Minimum Cloud Logging severity threshold.",
    )


class CloudLoggingQueryOutput(StrictSchemaModel):
    """Output schema for ``query_cloud_logging_entries``."""

    status: Literal["ok"] = "ok"
    project_id: str
    effective_filter: str
    entry_count: int = Field(ge=0)
    entries: list[dict[str, Any]] = Field(default_factory=list)
    summary: str


# ---------------------------------------------------------------------------
# Tool 9: Google Cloud Support Cases (User-Filed + Proactive)
# ---------------------------------------------------------------------------


class SupportCasesInput(StrictSchemaModel):
    """Input schema for ``list_open_gcp_support_cases``."""

    project_ids: list[str] = Field(
        min_length=1,
        max_length=25,
        description="List of Google Cloud project IDs to query for open Support cases.",
    )
    include_user_filed: bool = Field(
        default=True,
        description="Include customer/user-filed open support cases.",
    )
    include_proactive: bool = Field(
        default=True,
        description="Include proactive cases created by Google Support (creator.googleSupport=true).",
    )
    priority_filter: list[Literal["P0", "P1", "P2", "P3", "P4"]] | None = Field(
        default=None,
        description="Optional list of support priorities to include (e.g., ['P1', 'P2']).",
    )

    @field_validator("project_ids")
    @classmethod
    def _validate_project_ids(cls, value: list[str]) -> list[str]:
        cleaned: list[str] = []
        for raw_pid in value:
            pid = raw_pid.strip()
            if not GCP_PROJECT_ID_RE.match(pid):
                raise ValueError(
                    f"Invalid GCP project ID {raw_pid!r}; must match {GCP_PROJECT_ID_PATTERN}."
                )
            cleaned.append(pid)
        return cleaned


class SupportCaseItem(StrictSchemaModel):
    """Normalized open Google Cloud Support case record."""

    name: str
    project_id: str
    display_name: str
    state: str
    priority: str = ""
    classification_origin: Literal["user_filed", "proactive"]
    google_support_created: bool
    create_time: str = ""
    update_time: str = ""
    description_snippet: str = ""


class SupportCasesOutput(StrictSchemaModel):
    """Output schema for ``list_open_gcp_support_cases``."""

    status: Literal["ok"] = "ok"
    queried_projects: list[str]
    cases: list[SupportCaseItem] = Field(default_factory=list)
    user_filed_count: int = Field(default=0, ge=0)
    proactive_count: int = Field(default=0, ge=0)
    per_project_errors: list[ProjectScopedError] = Field(default_factory=list)
    summary: str


# ---------------------------------------------------------------------------
# Tools 10, 11 & 12: Developer Knowledge MCP Server
# ---------------------------------------------------------------------------


class DevKnowledgeSearchInput(StrictSchemaModel):
    """Input schema for ``search_gcp_developer_knowledge_mcp``."""

    query: str = Field(
        min_length=2,
        max_length=1024,
        description="Search query against official Google Cloud Developer Knowledge documentation.",
    )
    project_id: str | None = Field(
        default=None,
        pattern=GCP_PROJECT_ID_PATTERN,
        description="Optional GCP billing/quota project ID header override.",
    )


class DevKnowledgeSearchOutput(StrictSchemaModel):
    """Output schema for ``search_gcp_developer_knowledge_mcp``."""

    status: Literal["ok"] = "ok"
    query: str
    chunks: list[dict[str, Any]] = Field(default_factory=list)
    mcp_server: str = "developerknowledge.googleapis.com/mcp"
    auth_mode: str = "service_account_adc"
    summary: str


class DevKnowledgeGetDocsInput(StrictSchemaModel):
    """Input schema for ``get_gcp_developer_knowledge_documents_mcp``."""

    document_names: list[str] = Field(
        min_length=1,
        max_length=10,
        description="List of Developer Knowledge document resource names (e.g., documents/docs.cloud.google.com/...).",
    )
    project_id: str | None = Field(
        default=None,
        pattern=GCP_PROJECT_ID_PATTERN,
        description="Optional GCP billing/quota project ID header override.",
    )


class DevKnowledgeGetDocsOutput(StrictSchemaModel):
    """Output schema for ``get_gcp_developer_knowledge_documents_mcp``."""

    status: Literal["ok"] = "ok"
    requested_names: list[str]
    documents: list[dict[str, Any]] = Field(default_factory=list)
    mcp_server: str = "developerknowledge.googleapis.com/mcp"
    auth_mode: str = "service_account_adc"
    summary: str


class DevKnowledgeAnswerInput(StrictSchemaModel):
    """Input schema for ``answer_gcp_developer_knowledge_query_mcp``."""

    query: str = Field(
        min_length=2,
        max_length=2048,
        description="Question to answer with grounded citations from Google Cloud Developer Knowledge.",
    )
    project_id: str | None = Field(
        default=None,
        pattern=GCP_PROJECT_ID_PATTERN,
        description="Optional GCP billing/quota project ID header override.",
    )


class DevKnowledgeAnswerOutput(StrictSchemaModel):
    """Output schema for ``answer_gcp_developer_knowledge_query_mcp``."""

    status: Literal["ok"] = "ok"
    query: str
    answer: str
    citations: list[str] = Field(default_factory=list)
    mcp_server: str = "developerknowledge.googleapis.com/mcp"
    auth_mode: str = "service_account_adc"


# ---------------------------------------------------------------------------
# Tool 13: Out-of-Band HITL-Gated High-Stakes Remediation Proposal
# ---------------------------------------------------------------------------


class RemediationActionInput(StrictSchemaModel):
    """Input schema for ``propose_high_stakes_remediation_action``.

    Security invariant: intentionally exposes NO ``human_confirmed`` or
    ``approver_identity`` parameters to the LLM. Approval can ONLY originate
    out-of-band via ADK ``tool_confirmation`` or server-side ``HitlApprovalGate``.
    """

    project_id: str = Field(
        pattern=GCP_PROJECT_ID_PATTERN,
        description="Target Google Cloud project ID.",
    )
    architecture: ArchitectureType = Field(
        description="Architecture domain affected by the proposed remediation.",
    )
    resource_name: str = Field(
        min_length=1,
        max_length=512,
        description="Fully qualified or regional resource identifier targeted for remediation.",
    )
    action_type: str = Field(
        min_length=2,
        max_length=128,
        description="Specific remediation action (e.g., rollback_cloud_run_revision, cordon_gke_node).",
    )
    justification: str = Field(
        min_length=5,
        max_length=2048,
        description="Evidence-backed rationale explaining why this remediation is recommended.",
    )
    rollback_plan: str = Field(
        min_length=5,
        max_length=2048,
        description="Explicit step-by-step rollback procedure if the remediation degrades health.",
    )
    approval_request_id: str | None = Field(
        default=None,
        max_length=128,
        description="Optional existing server-issued approval request ID to re-check out-of-band status.",
    )


class RemediationActionOutput(StrictSchemaModel):
    """Output schema for ``propose_high_stakes_remediation_action``."""

    status: Literal[
        "awaiting_human_confirmation",
        "approved_dry_run_ready",
        "rejected_by_human",
    ]
    approval_request_id: str
    project_id: str
    architecture: ArchitectureType
    resource_name: str
    action_type: str
    read_only_mode: bool
    mutation_executed: bool = False
    blast_radius: str
    dry_run_commands: list[str] = Field(default_factory=list)
    rollback_plan: str
    approval_decision: HumanApprovalDecision | None = None
    next_steps: list[str] = Field(min_length=1)


# ---------------------------------------------------------------------------
# Central Tool Schema Registry & JSON Schema Exporter
# ---------------------------------------------------------------------------


TOOL_SCHEMA_REGISTRY: dict[str, tuple[type[BaseModel], type[BaseModel]]] = {
    "list_available_troubleshooting_skills": (ListSkillsInput, ListSkillsOutput),
    "load_troubleshooting_skill_playbook": (LoadSkillInput, LoadSkillOutput),
    "inspect_cloud_run_architecture": (InspectCloudRunInput, InspectCloudRunOutput),
    "inspect_gke_cluster_and_workloads": (InspectGkeInput, InspectGkeOutput),
    "inspect_gce_instances_and_migs": (InspectGceInput, InspectGceOutput),
    "query_cloud_monitoring_promql_mcp": (PromqlMcpQueryInput, PromqlMcpQueryOutput),
    "list_cloud_monitoring_alerts_mcp": (AlertsMcpInput, AlertsMcpOutput),
    "query_cloud_logging_entries": (CloudLoggingQueryInput, CloudLoggingQueryOutput),
    "list_open_gcp_support_cases": (SupportCasesInput, SupportCasesOutput),
    "search_gcp_developer_knowledge_mcp": (
        DevKnowledgeSearchInput,
        DevKnowledgeSearchOutput,
    ),
    "get_gcp_developer_knowledge_documents_mcp": (
        DevKnowledgeGetDocsInput,
        DevKnowledgeGetDocsOutput,
    ),
    "answer_gcp_developer_knowledge_query_mcp": (
        DevKnowledgeAnswerInput,
        DevKnowledgeAnswerOutput,
    ),
    "propose_high_stakes_remediation_action": (
        RemediationActionInput,
        RemediationActionOutput,
    ),
}


def export_all_tool_json_schemas() -> dict[str, dict[str, Any]]:
    """Export strict JSON Schemas (input & output) for every registered SRE tool."""
    exported: dict[str, dict[str, Any]] = {}
    for tool_name, (input_model, output_model) in TOOL_SCHEMA_REGISTRY.items():
        exported[tool_name] = {
            "input_schema": input_model.model_json_schema(),
            "output_schema": output_model.model_json_schema(),
        }
    return exported
