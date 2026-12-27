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

"""Read-only multi-project Google Cloud Support case lookup (user-filed & proactive)."""

from __future__ import annotations

from typing import Any, Literal

from app.auth import AuthError
from app.core.tool_wrapper import GuidedToolError, execute_governed_tool
from app.schemas.common import GuidedErrorCode, ProjectScopedError
from app.schemas.tools import (
    SupportCaseItem,
    SupportCasesInput,
    SupportCasesOutput,
)
from app.tools._gcp_http import as_dict, build_gcp_recovery_steps, gcp_rest_get

_SUPPORT_API = "cloudsupport.googleapis.com"
_SUPPORT_RECOVERY_TOOLS = [
    "list_cloud_monitoring_alerts_mcp",
    "query_cloud_logging_entries",
    "search_gcp_developer_knowledge_mcp",
]


def _project_error_from_exception(project_id: str, exc: Exception) -> ProjectScopedError:
    if isinstance(exc, GuidedToolError):
        return ProjectScopedError(
            project_id=project_id,
            error_code=exc.error_code,
            http_status=exc.http_status,
            message=str(exc),
            recovery_steps=list(exc.recovery_steps),
        )
    if isinstance(exc, AuthError):
        return ProjectScopedError(
            project_id=project_id,
            error_code=GuidedErrorCode.AUTH_ERROR,
            http_status=exc.http_status,
            message=str(exc),
            recovery_steps=list(exc.recovery_steps),
        )
    return ProjectScopedError(
        project_id=project_id,
        error_code=GuidedErrorCode.UPSTREAM_ERROR,
        message=f"Support case query failed for project `{project_id}`: {type(exc).__name__}: {exc}",
        recovery_steps=build_gcp_recovery_steps(
            GuidedErrorCode.UPSTREAM_ERROR,
            api_name=_SUPPORT_API,
            project_id=project_id,
            resource_hint="open Google Cloud Support cases",
        ),
    )


def _normalize_support_case(raw_case: dict[str, Any], project_id: str) -> SupportCaseItem:
    creator = as_dict(raw_case.get("creator"))
    google_support_created = bool(creator.get("googleSupport", False))
    origin: Literal["user_filed", "proactive"] = (
        "proactive" if google_support_created else "user_filed"
    )
    description = str(raw_case.get("description") or "").strip()
    snippet = description[:500]
    return SupportCaseItem(
        name=str(raw_case.get("name") or ""),
        project_id=project_id,
        display_name=str(raw_case.get("displayName") or ""),
        state=str(raw_case.get("state") or "OPEN"),
        priority=str(raw_case.get("priority") or ""),
        classification_origin=origin,
        google_support_created=google_support_created,
        create_time=str(raw_case.get("createTime") or ""),
        update_time=str(raw_case.get("updateTime") or ""),
        description_snippet=snippet,
    )


def _handle_list_support_cases(params: SupportCasesInput) -> SupportCasesOutput:
    cases: list[SupportCaseItem] = []
    per_project_errors: list[ProjectScopedError] = []
    user_filed_count = 0
    proactive_count = 0
    allowed_priorities = set(params.priority_filter) if params.priority_filter else None

    for project_id in params.project_ids:
        url = f"https://cloudsupport.googleapis.com/v2/projects/{project_id}/cases"
        try:
            data = gcp_rest_get(
                url,
                project_id,
                api_name=_SUPPORT_API,
                params={"filter": "state=OPEN"},
                resource_hint="open Google Cloud Support cases",
                suggested_recovery_tools=_SUPPORT_RECOVERY_TOOLS,
            )
        except Exception as exc:
            per_project_errors.append(_project_error_from_exception(project_id, exc))
            continue

        raw_cases = data.get("cases")
        if not isinstance(raw_cases, list):
            continue

        for raw_case in raw_cases:
            if not isinstance(raw_case, dict):
                continue
            item = _normalize_support_case(raw_case, project_id)
            if item.classification_origin == "proactive" and not params.include_proactive:
                continue
            if item.classification_origin == "user_filed" and not params.include_user_filed:
                continue
            if allowed_priorities is not None and item.priority not in allowed_priorities:
                continue
            cases.append(item)
            if item.classification_origin == "proactive":
                proactive_count += 1
            else:
                user_filed_count += 1

    summary = (
        f"Google Cloud Support case lookup across {len(params.project_ids)} project(s): "
        f"{len(cases)} open case(s) ({user_filed_count} user-filed, {proactive_count} proactive), "
        f"{len(per_project_errors)} project error(s)."
    )
    return SupportCasesOutput(
        queried_projects=list(params.project_ids),
        cases=cases,
        user_filed_count=user_filed_count,
        proactive_count=proactive_count,
        per_project_errors=per_project_errors,
        summary=summary,
    )


def list_open_gcp_support_cases(
    project_ids: list[str],
    include_user_filed: bool = True,
    include_proactive: bool = True,
    priority_filter: list[str] | None = None,
) -> dict[str, Any]:
    """List open Google Cloud Support cases across one or more projects strictly read-only.

    Queries ``GET https://cloudsupport.googleapis.com/v2/projects/{project}/cases?filter=state=OPEN``
    for each project and classifies every open case using Cloud Support API v2
    ``case.creator.googleSupport`` (``True`` → ``proactive``, ``False`` → ``user_filed``).
    Per-project 403/404/``API_DISABLED`` errors (such as missing support tier or disabled
    API) are isolated into ``per_project_errors`` with guided recovery steps without
    interrupting queries for the remaining projects.

    Args:
        project_ids: List of one or more Google Cloud project IDs to inspect (1 to 25 projects).
        include_user_filed: When True, include customer/user-filed open support cases.
        include_proactive: When True, include proactive cases opened by Google Support
            (``creator.googleSupport=true``).
        priority_filter: Optional list of support priority levels to retain (subset of
            ``["P0", "P1", "P2", "P3", "P4"]``).

    Returns:
        Dictionary validated against ``SupportCasesOutput`` containing queried_projects,
        normalized cases, user_filed_count, proactive_count, per_project_errors, and
        summary — or a ``ToolErrorResponse`` if input validation fails.
    """
    return execute_governed_tool(
        tool_name="list_open_gcp_support_cases",
        input_model=SupportCasesInput,
        output_model=SupportCasesOutput,
        raw_args={
            "project_ids": project_ids,
            "include_user_filed": include_user_filed,
            "include_proactive": include_proactive,
            "priority_filter": priority_filter,
        },
        handler=_handle_list_support_cases,
        suggested_recovery_tools=_SUPPORT_RECOVERY_TOOLS,
    )
