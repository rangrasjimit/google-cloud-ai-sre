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

"""Strict Pydantic v2 schemas for all SRE agent tools and shared contracts."""

from app.schemas.common import (
    GCP_PROJECT_ID_PATTERN,
    ArchitectureType,
    GuidedErrorCode,
    HumanApprovalDecision,
    ProjectScopedError,
    SkillMetadata,
    StrictSchemaModel,
    SubcheckWarning,
    ToolErrorResponse,
)
from app.schemas.tools import (
    TOOL_SCHEMA_REGISTRY,
    AlertsMcpInput,
    AlertsMcpOutput,
    CloudLoggingQueryInput,
    CloudLoggingQueryOutput,
    DevKnowledgeAnswerInput,
    DevKnowledgeAnswerOutput,
    DevKnowledgeGetDocsInput,
    DevKnowledgeGetDocsOutput,
    DevKnowledgeSearchInput,
    DevKnowledgeSearchOutput,
    InspectCloudRunInput,
    InspectCloudRunOutput,
    InspectGceInput,
    InspectGceOutput,
    InspectGkeInput,
    InspectGkeOutput,
    ListSkillsInput,
    ListSkillsOutput,
    LoadSkillInput,
    LoadSkillOutput,
    PromqlMcpQueryInput,
    PromqlMcpQueryOutput,
    RemediationActionInput,
    RemediationActionOutput,
    SupportCaseItem,
    SupportCasesInput,
    SupportCasesOutput,
    export_all_tool_json_schemas,
)

__all__ = [
    "GCP_PROJECT_ID_PATTERN",
    "TOOL_SCHEMA_REGISTRY",
    "AlertsMcpInput",
    "AlertsMcpOutput",
    "ArchitectureType",
    "CloudLoggingQueryInput",
    "CloudLoggingQueryOutput",
    "DevKnowledgeAnswerInput",
    "DevKnowledgeAnswerOutput",
    "DevKnowledgeGetDocsInput",
    "DevKnowledgeGetDocsOutput",
    "DevKnowledgeSearchInput",
    "DevKnowledgeSearchOutput",
    "GuidedErrorCode",
    "HumanApprovalDecision",
    "InspectCloudRunInput",
    "InspectCloudRunOutput",
    "InspectGceInput",
    "InspectGceOutput",
    "InspectGkeInput",
    "InspectGkeOutput",
    "ListSkillsInput",
    "ListSkillsOutput",
    "LoadSkillInput",
    "LoadSkillOutput",
    "ProjectScopedError",
    "PromqlMcpQueryInput",
    "PromqlMcpQueryOutput",
    "RemediationActionInput",
    "RemediationActionOutput",
    "SkillMetadata",
    "StrictSchemaModel",
    "SubcheckWarning",
    "SupportCaseItem",
    "SupportCasesInput",
    "SupportCasesOutput",
    "ToolErrorResponse",
    "export_all_tool_json_schemas",
]
