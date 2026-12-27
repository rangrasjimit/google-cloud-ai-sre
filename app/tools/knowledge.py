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

"""Read-only Google Cloud Developer Knowledge MCP documentation grounding tools."""

from __future__ import annotations

from typing import Any

from app.config import get_settings
from app.core.tool_wrapper import execute_governed_tool
from app.mcp_clients.developer_knowledge import DeveloperKnowledgeMcpClient
from app.schemas.tools import (
    DevKnowledgeAnswerInput,
    DevKnowledgeAnswerOutput,
    DevKnowledgeGetDocsInput,
    DevKnowledgeGetDocsOutput,
    DevKnowledgeSearchInput,
    DevKnowledgeSearchOutput,
)

_KNOWLEDGE_RECOVERY_TOOLS = [
    "load_troubleshooting_skill_playbook",
    "query_cloud_logging_entries",
    "list_cloud_monitoring_alerts_mcp",
]


def _resolve_quota_project(project_id: str | None) -> str | None:
    if project_id and project_id.strip():
        return project_id.strip()
    configured = get_settings().google_cloud_project.strip()
    return configured or None


def _handle_search_dev_knowledge(params: DevKnowledgeSearchInput) -> DevKnowledgeSearchOutput:
    quota_project = _resolve_quota_project(params.project_id)
    client = DeveloperKnowledgeMcpClient(default_project_id=quota_project)
    chunks = client.search_documents(params.query, project_id=quota_project)
    summary = (
        f"Developer Knowledge MCP search for {params.query!r} returned {len(chunks)} "
        f"official documentation chunk(s)."
    )
    return DevKnowledgeSearchOutput(
        query=params.query,
        chunks=chunks,
        auth_mode=client.last_auth_mode,
        summary=summary,
    )


def _handle_get_dev_knowledge_docs(
    params: DevKnowledgeGetDocsInput,
) -> DevKnowledgeGetDocsOutput:
    quota_project = _resolve_quota_project(params.project_id)
    client = DeveloperKnowledgeMcpClient(default_project_id=quota_project)
    documents = client.get_documents(params.document_names, project_id=quota_project)
    summary = (
        f"Developer Knowledge MCP retrieved {len(documents)} of "
        f"{len(params.document_names)} requested official documentation page(s)."
    )
    return DevKnowledgeGetDocsOutput(
        requested_names=list(params.document_names),
        documents=documents,
        auth_mode=client.last_auth_mode,
        summary=summary,
    )


def _handle_answer_dev_knowledge(params: DevKnowledgeAnswerInput) -> DevKnowledgeAnswerOutput:
    quota_project = _resolve_quota_project(params.project_id)
    client = DeveloperKnowledgeMcpClient(default_project_id=quota_project)
    answer, citations = client.answer_query(params.query, project_id=quota_project)
    return DevKnowledgeAnswerOutput(
        query=params.query,
        answer=answer,
        citations=citations,
        auth_mode=client.last_auth_mode,
    )


def search_gcp_developer_knowledge_mcp(
    query: str,
    project_id: str | None = None,
) -> dict[str, Any]:
    """Search official Google Cloud documentation read-only via Developer Knowledge MCP.

    Authenticates using ADC / Service Account OAuth2 Bearer credentials against
    ``https://developerknowledge.googleapis.com/mcp`` (``search_documents`` tool) to
    retrieve authoritative document chunks and resource names for factual grounding.

    Args:
        query: Search query describing the Google Cloud product, error, or concept to verify.
        project_id: Optional Google Cloud billing/quota project ID override sent in
            ``X-Goog-User-Project``.

    Returns:
        Dictionary validated against ``DevKnowledgeSearchOutput`` containing matched chunks,
        mcp_server, auth_mode, and summary — or a ``ToolErrorResponse`` with guided recovery
        steps on failure.
    """
    return execute_governed_tool(
        tool_name="search_gcp_developer_knowledge_mcp",
        input_model=DevKnowledgeSearchInput,
        output_model=DevKnowledgeSearchOutput,
        raw_args={
            "query": query,
            "project_id": project_id,
        },
        handler=_handle_search_dev_knowledge,
        suggested_recovery_tools=_KNOWLEDGE_RECOVERY_TOOLS,
    )


def get_gcp_developer_knowledge_documents_mcp(
    document_names: list[str],
    project_id: str | None = None,
) -> dict[str, Any]:
    """Fetch full official Google Cloud Markdown documents read-only via Developer Knowledge MCP.

    Authenticates using ADC / Service Account OAuth2 Bearer credentials against
    ``https://developerknowledge.googleapis.com/mcp`` (``get_documents`` tool) using
    document resource names previously discovered via ``search_gcp_developer_knowledge_mcp``.

    Args:
        document_names: List of 1 to 10 Developer Knowledge document resource names
            (for example, ``["documents/docs.cloud.google.com/run/docs/troubleshooting"]``).
        project_id: Optional Google Cloud billing/quota project ID override sent in
            ``X-Goog-User-Project``.

    Returns:
        Dictionary validated against ``DevKnowledgeGetDocsOutput`` containing requested_names,
        full documents, mcp_server, auth_mode, and summary — or a ``ToolErrorResponse`` with
        actionable recovery instructions on failure.
    """
    return execute_governed_tool(
        tool_name="get_gcp_developer_knowledge_documents_mcp",
        input_model=DevKnowledgeGetDocsInput,
        output_model=DevKnowledgeGetDocsOutput,
        raw_args={
            "document_names": document_names,
            "project_id": project_id,
        },
        handler=_handle_get_dev_knowledge_docs,
        suggested_recovery_tools=_KNOWLEDGE_RECOVERY_TOOLS,
    )


def answer_gcp_developer_knowledge_query_mcp(
    query: str,
    project_id: str | None = None,
) -> dict[str, Any]:
    """Answer a Google Cloud technical question with citations read-only via Developer Knowledge MCP.

    Authenticates using ADC / Service Account OAuth2 Bearer credentials against
    ``https://developerknowledge.googleapis.com/mcp`` (``answer_query`` tool) to obtain
    a synthesized answer grounded in official Google Cloud documentation with citations.

    Args:
        query: Specific technical question about Google Cloud behavior, limits, or troubleshooting.
        project_id: Optional Google Cloud billing/quota project ID override sent in
            ``X-Goog-User-Project``.

    Returns:
        Dictionary validated against ``DevKnowledgeAnswerOutput`` containing answer,
        citations, mcp_server, and auth_mode — or a ``ToolErrorResponse`` with guided
        recovery instructions on failure.
    """
    return execute_governed_tool(
        tool_name="answer_gcp_developer_knowledge_query_mcp",
        input_model=DevKnowledgeAnswerInput,
        output_model=DevKnowledgeAnswerOutput,
        raw_args={
            "query": query,
            "project_id": project_id,
        },
        handler=_handle_answer_dev_knowledge,
        suggested_recovery_tools=_KNOWLEDGE_RECOVERY_TOOLS,
    )
