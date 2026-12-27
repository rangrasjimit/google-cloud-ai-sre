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

"""Client for the Google Cloud Developer Knowledge MCP server."""

from __future__ import annotations

import re
from typing import Any

import httpx

from app.auth import GcpAuthProvider
from app.config import get_settings
from app.mcp_clients.base import (
    HttpAuditHook,
    StreamableHttpMcpClient,
    unpack_mcp_tool_result,
)

DEVELOPER_KNOWLEDGE_MCP_SCOPES: tuple[str, ...] = (
    "https://www.googleapis.com/auth/cloud-platform",
)

_CITATION_DOC_RE = re.compile(r"documents/[A-Za-z0-9._~/%-]+")
_CITATION_URL_RE = re.compile(r"https://(?:docs\.cloud\.google\.com|cloud\.google\.com|developers\.google\.com)/[^\s)\]>\"']+")


def _normalize_chunks(unpacked: Any) -> list[dict[str, Any]]:
    """Normalize Developer Knowledge ``search_documents`` output into chunk dicts."""
    candidates: list[Any]
    if isinstance(unpacked, dict):
        for key in ("results", "documentChunks", "chunks", "documents", "items"):
            val = unpacked.get(key)
            if isinstance(val, list):
                candidates = val
                break
        else:
            candidates = [unpacked] if unpacked else []
    elif isinstance(unpacked, list):
        candidates = unpacked
    elif isinstance(unpacked, str) and unpacked.strip():
        return [{"content": unpacked.strip()}]
    else:
        return []

    normalized: list[dict[str, Any]] = []
    for item in candidates:
        if isinstance(item, dict):
            normalized.append(dict(item))
        elif isinstance(item, str) and item.strip():
            normalized.append({"content": item.strip()})
    return normalized


def _normalize_documents(unpacked: Any) -> list[dict[str, Any]]:
    """Normalize Developer Knowledge ``get_documents`` output into document dicts."""
    candidates: list[Any]
    if isinstance(unpacked, dict):
        for key in ("documents", "results", "items"):
            val = unpacked.get(key)
            if isinstance(val, list):
                candidates = val
                break
        else:
            candidates = [unpacked] if unpacked else []
    elif isinstance(unpacked, list):
        candidates = unpacked
    elif isinstance(unpacked, str) and unpacked.strip():
        return [{"content": unpacked.strip()}]
    else:
        return []

    normalized: list[dict[str, Any]] = []
    for item in candidates:
        if isinstance(item, dict):
            normalized.append(dict(item))
        elif isinstance(item, str) and item.strip():
            normalized.append({"content": item.strip()})
    return normalized


def _extract_answer_and_citations(unpacked: Any) -> tuple[str, list[str]]:
    """Extract synthesized answer text and deduplicated source citations."""
    answer_text = ""
    citations: list[str] = []

    def _add_citation(raw: Any) -> None:
        if isinstance(raw, str):
            cleaned = raw.strip().rstrip(".,;:")
            if cleaned and cleaned not in citations:
                citations.append(cleaned)
        elif isinstance(raw, dict):
            for field in ("document", "parent", "name", "uri", "url", "source"):
                val = raw.get(field)
                if isinstance(val, str) and val.strip():
                    _add_citation(val)
                    break

    if isinstance(unpacked, dict):
        for key in (
            "answerText",
            "answer_text",
            "answer",
            "text",
            "response",
            "content",
            "summary",
        ):
            val = unpacked.get(key)
            if isinstance(val, str) and val.strip():
                answer_text = val.strip()
                break
        for cite_key in (
            "citations",
            "citedDocuments",
            "sources",
            "references",
            "documents",
            "groundingChunks",
        ):
            raw_cites = unpacked.get(cite_key)
            if isinstance(raw_cites, list):
                for entry in raw_cites:
                    _add_citation(entry)
        if not answer_text:
            answer_text = str(unpacked)
    elif isinstance(unpacked, list):
        parts: list[str] = []
        for entry in unpacked:
            if isinstance(entry, dict):
                sub_ans, sub_cites = _extract_answer_and_citations(entry)
                if sub_ans:
                    parts.append(sub_ans)
                for cite in sub_cites:
                    _add_citation(cite)
            elif isinstance(entry, str) and entry.strip():
                parts.append(entry.strip())
        answer_text = "\n\n".join(parts)
    elif isinstance(unpacked, str):
        answer_text = unpacked.strip()

    for match in _CITATION_DOC_RE.findall(answer_text):
        _add_citation(match)
    for match in _CITATION_URL_RE.findall(answer_text):
        _add_citation(match)

    return answer_text, citations


class DeveloperKnowledgeMcpClient(StreamableHttpMcpClient):
    """Streamable HTTP client for ``https://developerknowledge.googleapis.com/mcp``."""

    def __init__(
        self,
        *,
        server_url: str | None = None,
        default_project_id: str | None = None,
        auth_provider: GcpAuthProvider | None = None,
        timeout_seconds: float | None = None,
        max_retries: int = 2,
        retry_base_delay_seconds: float = 0.3,
        transport: httpx.BaseTransport | None = None,
        request_audit_hook: HttpAuditHook | None = None,
    ) -> None:
        settings = get_settings()
        super().__init__(
            server_url=server_url or settings.dev_knowledge_mcp_url,
            scopes=DEVELOPER_KNOWLEDGE_MCP_SCOPES,
            default_project_id=default_project_id,
            auth_provider=auth_provider,
            timeout_seconds=timeout_seconds,
            max_retries=max_retries,
            retry_base_delay_seconds=retry_base_delay_seconds,
            transport=transport,
            request_audit_hook=request_audit_hook,
            suggested_recovery_tools=[
                "load_troubleshooting_skill_playbook",
                "query_cloud_logging_entries",
            ],
        )

    def search_documents(
        self,
        query: str,
        *,
        project_id: str | None = None,
    ) -> list[dict[str, Any]]:
        """Invoke Developer Knowledge MCP ``search_documents`` and return document chunks."""
        raw_result = self.call_tool(
            "search_documents",
            {"query": query},
            project_id=project_id,
        )
        return _normalize_chunks(unpack_mcp_tool_result(raw_result))

    def get_documents(
        self,
        names: list[str],
        *,
        project_id: str | None = None,
    ) -> list[dict[str, Any]]:
        """Invoke Developer Knowledge MCP ``get_documents`` for full Markdown documentation."""
        raw_result = self.call_tool(
            "get_documents",
            {"names": list(names)},
            project_id=project_id,
        )
        return _normalize_documents(unpack_mcp_tool_result(raw_result))

    def answer_query(
        self,
        query: str,
        *,
        project_id: str | None = None,
    ) -> tuple[str, list[str]]:
        """Invoke Developer Knowledge MCP ``answer_query`` and return ``(answer, citations)``."""
        raw_result = self.call_tool(
            "answer_query",
            {"query": query},
            project_id=project_id,
        )
        return _extract_answer_and_citations(unpack_mcp_tool_result(raw_result))
