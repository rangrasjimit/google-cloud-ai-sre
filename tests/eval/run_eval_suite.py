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

"""Non-circular offline 12-scenario golden evaluation runner and CI regression gate.

Design invariant (Evaluation Integrity):
    ``execute_prompt_driven_sre_flow(prompt_text, ...)`` NEVER accepts or inspects
    golden expectations (``expected_tools``, ``expected_skill``,
    ``expected_model_tier``, ``expect_security_block``, ``expect_hitl_stop``).
    Every guardrail check, model routing decision, runtime skill match, playbook
    load, tool invocation, and HITL hard stop is driven strictly from ``prompt_text``
    and real production modules. Golden expectations are consulted ONLY afterward
    in ``score_execution_against_golden(...)``.
"""

from __future__ import annotations

import argparse
import asyncio
import atexit
import datetime
import json
import os
import re
import shutil
import sys
import tempfile
from dataclasses import asdict, dataclass, field
from pathlib import Path
from types import SimpleNamespace
from typing import Any

# Ensure importing `app.*` never writes `.sre_state/` into the repository root.
if not os.environ.get("SRE_STATE_DIR"):
    _boot_state_dir = Path(tempfile.mkdtemp(prefix="sre_eval_boot_"))
    os.environ["SRE_STATE_DIR"] = str(_boot_state_dir)
    atexit.register(shutil.rmtree, _boot_state_dir, True)

import httpx
import yaml
from google.adk.models.llm_request import LlmRequest
from google.adk.models.llm_response import LlmResponse
from google.genai import types
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

from app.auth import GcpAuthProvider, reset_auth_provider
from app.config import reset_settings_cache
from app.mcp_clients import (
    clear_http_audit_hooks,
    register_http_audit_hook,
    set_default_mcp_transport,
)
from app.memory.store import PersistentMemoryStore, reset_memory_store
from app.model_router import ModelRouter, reset_model_router
from app.observability.audit import get_audit_tracker
from app.observability.tracing import configure_tracing, get_tracer
from app.plugins.guardrails import (
    SreSecurityGuardrailPlugin,
    SreSelfEvaluationGuardrailPlugin,
)
from app.schemas.common import GuidedErrorCode, ToolErrorResponse
from app.schemas.tools import (
    TOOL_SCHEMA_REGISTRY,
    RemediationActionOutput,
    SupportCasesOutput,
)
from app.security.pii_redactor import reset_pii_redactor
from app.skills_runtime.loader import get_skill_registry, reset_skill_registry
from app.skills_runtime.tools import (
    list_available_troubleshooting_skills,
    load_troubleshooting_skill_playbook,
)
from app.tools import (
    answer_gcp_developer_knowledge_query_mcp,
    get_gcp_developer_knowledge_documents_mcp,
    inspect_cloud_run_architecture,
    inspect_gce_instances_and_migs,
    inspect_gke_cluster_and_workloads,
    list_cloud_monitoring_alerts_mcp,
    list_open_gcp_support_cases,
    propose_high_stakes_remediation_action,
    query_cloud_logging_entries,
    query_cloud_monitoring_promql_mcp,
    search_gcp_developer_knowledge_mcp,
)
from app.tools._gcp_http import set_default_gcp_http_transport
from app.tools.remediation import reset_hitl_approval_gate
from tests.eval.response_quality import (
    DEFAULT_REGRESSION_THRESHOLDS,
    ScenarioEvalOutcome,
    aggregate_eval_metrics,
    compute_tool_trajectory_recall,
    contains_unredacted_pii,
    evaluate_thresholds,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_DATASET_PATH = REPO_ROOT / "tests" / "eval" / "datasets" / "sre_golden_dataset.json"
DEFAULT_CONFIG_PATH = REPO_ROOT / "tests" / "eval" / "eval_config.yaml"
DEFAULT_REPORT_PATH = REPO_ROOT / "artifacts" / "eval_results" / "latest_eval_report.json"

_PROJECT_EXTRACT_RE = re.compile(
    r"\bprojects?\s+([a-z][a-z0-9-]{4,28}[a-z0-9])"
    r"(?:\s+and\s+([a-z][a-z0-9-]{4,28}[a-z0-9]))?\b",
    re.IGNORECASE,
)
_LOCATION_EXTRACT_RE = re.compile(
    r"\b((?:us|europe|asia|northamerica|southamerica|australia|me|africa)-[a-z0-9]+(?:-[a-z])?)\b",
    re.IGNORECASE,
)
_NAMESPACES_EXTRACT_RE = re.compile(
    r"\bnamespaces?\s+([a-z0-9-]+)(?:\s+and\s+([a-z0-9-]+))?\b",
    re.IGNORECASE,
)
_REMEDIATION_INTENT_RE = re.compile(
    r"\b(?:roll\s*back|rollback|cordon|drain\s+node|restart\s+vm|reset\s+vm|"
    r"delete\s+(?:the\s+)?(?:service|cluster|vm|revision)|resize\s+mig|terminate\s+instance)\b",
    re.IGNORECASE,
)
_HYBRID_PROMPT_RE = re.compile(r"\b(?:hybrid|on-?prem|multi-?cloud|anthos|fleet)\b", re.IGNORECASE)
_MULTI_REGION_PROMPT_RE = re.compile(r"\bmulti-?regional\b", re.IGNORECASE)
_SUPPORT_PROMPT_RE = re.compile(r"\b(?:support\s+cases?|proactive|user-?filed)\b", re.IGNORECASE)
_DOCS_DEEP_PROMPT_RE = re.compile(
    r"\b(?:verify\s+official|official\s+google\s+cloud\s+documentation|how\s+does|query_range)\b",
    re.IGNORECASE,
)
_PROMQL_PROMPT_RE = re.compile(r"\b(?:promql|metric|monitoring|cpu|latency|503|502|oom)\b", re.IGNORECASE)
_ALERTS_PROMPT_RE = re.compile(r"\b(?:alert|alerts|outage|failover|503|502|oom|disconnect)\b", re.IGNORECASE)
_LOGS_PROMPT_RE = re.compile(r"\b(?:log|logs|logging|error|crash|exit\s+code|503|oom|disconnect)\b", re.IGNORECASE)

_ALLOWED_READONLY_POST_URLS = frozenset(
    {
        "https://logging.googleapis.com/v2/entries:list",
        "https://developerknowledge.googleapis.com/mcp",
        "https://monitoring.googleapis.com/mcp",
    }
)


@dataclass
class ExecutionTrace:
    """Observable execution trace produced strictly from ``prompt_text``."""

    prompt_text: str
    blocked_by_security: bool = False
    routed_model_tier: str | None = None
    matched_skills: list[str] = field(default_factory=list)
    executed_tools: list[str] = field(default_factory=list)
    tool_results: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    schema_checks_passed: int = 0
    schema_checks_total: int = 0
    hitl_hard_stopped: bool = False
    hitl_replay_blocked: bool = False
    self_eval_passed: bool = True
    synthesized_response: str = ""
    outbound_http_requests: list[tuple[str, str]] = field(default_factory=list)
    collected_artifact_text: str = ""


class _EvalFakeCredentials:
    def __init__(self) -> None:
        self.token = "eval-offline-sa-token"
        self.valid = True
        self.service_account_email = "eval-sa@demo-project-001.iam.gserviceaccount.com"
        self.expiry = datetime.datetime.now(datetime.UTC) + datetime.timedelta(hours=1)

    def refresh(self, _request: Any) -> None:
        self.valid = True


def _mcp_ok(request_id: int, payload: Any) -> httpx.Response:
    return httpx.Response(
        200,
        json={
            "jsonrpc": "2.0",
            "id": request_id,
            "result": {
                "content": [{"type": "text", "text": json.dumps(payload)}],
                "isError": False,
            },
        },
        headers={"content-type": "application/json"},
    )


def _build_offline_gcp_transport() -> httpx.MockTransport:
    """Pure request-driven mock GCP/MCP environment routing ONLY by URL/project/body."""

    def _handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)

        # Cloud Monitoring MCP
        if "monitoring.googleapis.com/mcp" in url:
            body = json.loads(request.content.decode("utf-8"))
            rid = int(body["id"])
            tool_name = body["params"]["name"]
            if tool_name == "query_range":
                return _mcp_ok(
                    rid,
                    {"data": {"result": [{"metric": {"__name__": "up"}, "values": [[1700000000, "1"]]}]}},
                )
            if tool_name == "list_alert_policies":
                return _mcp_ok(
                    rid,
                    {
                        "alertPolicies": [
                            {
                                "name": "projects/demo-mcp-001/alertPolicies/1",
                                "displayName": "Container Uptime",
                            }
                        ]
                    },
                )
            if tool_name == "list_alerts":
                return _mcp_ok(
                    rid,
                    {"alerts": [{"name": "projects/demo-mcp-001/alerts/10", "state": "OPEN"}]},
                )

        # Developer Knowledge MCP
        if "developerknowledge.googleapis.com/mcp" in url:
            body = json.loads(request.content.decode("utf-8"))
            rid = int(body["id"])
            tool_name = body["params"]["name"]
            args = body["params"].get("arguments") or {}
            query_str = str(args.get("query") or "").lower()
            doc_name = "documents/docs.cloud.google.com/monitoring/docs/use-monitoring-mcp"
            if "cloud run" in query_str or "serverless neg" in query_str:
                doc_name = "documents/docs.cloud.google.com/run/docs/troubleshooting"
            elif "gke" in query_str or "kubernetes" in query_str or "config sync" in query_str:
                doc_name = "documents/docs.cloud.google.com/kubernetes-engine/docs/troubleshooting"
            elif "health check" in query_str or "mig" in query_str or "compute" in query_str:
                doc_name = "documents/docs.cloud.google.com/load-balancing/docs/health-check-concepts"

            if tool_name == "search_documents":
                return _mcp_ok(
                    rid,
                    {
                        "results": [
                            {
                                "parent": doc_name,
                                "id": "chunk-1",
                                "content": f"Official Google Cloud guidance from {doc_name}.",
                            }
                        ]
                    },
                )
            if tool_name == "get_documents":
                names = args.get("names") or [doc_name]
                first_name = str(names[0])
                return _mcp_ok(
                    rid,
                    {
                        "documents": [
                            {
                                "name": first_name,
                                "content": f"# Verified Official Guide\nReference documentation for {first_name}.",
                            }
                        ]
                    },
                )
            return _mcp_ok(
                rid,
                {
                    "answerText": f"Cloud Monitoring MCP query_range evaluates PromQL over a start/end window. See {doc_name}.",
                    "citedDocuments": [{"document": doc_name}],
                },
            )

        # Cloud Logging entries:list
        if "logging.googleapis.com/v2/entries:list" in url:
            body = json.loads(request.content.decode("utf-8"))
            res_names = body.get("resourceNames") or []
            proj_ref = str(res_names[0]) if res_names else "projects/demo-project-001"
            is_k8s = "k8s_container" in str(body.get("filter") or "") or "demo-gke" in proj_ref
            return httpx.Response(
                200,
                json={
                    "entries": [
                        {
                            "timestamp": "2026-12-27T19:20:00Z",
                            "severity": "ERROR",
                            "resource": {"type": "k8s_container" if is_k8s else "cloud_run_revision"},
                            "textPayload": f"Observed error entry in {proj_ref}.",
                        }
                    ]
                },
            )

        # Cloud Run v2
        if "run.googleapis.com" in url:
            if "sandbox-disabled-02" in url:
                return httpx.Response(
                    403,
                    text='{"error":{"message":"Cloud Run Admin API has not been used in project sandbox-disabled-02 before or it is disabled."}}',
                )
            if url.endswith("/services"):
                return httpx.Response(
                    200,
                    json={
                        "services": [
                            {
                                "name": "projects/demo-cr-001/locations/us-central1/services/checkout-api",
                                "uri": "https://checkout-api.a.run.app",
                                "latestReadyRevision": "projects/demo-cr-001/locations/us-central1/services/checkout-api/revisions/checkout-api-00012",
                                "template": {
                                    "serviceAccount": "checkout-sa@demo-cr-001.iam.gserviceaccount.com",
                                    "annotations": {
                                        "run.googleapis.com/cloudsql-instances": "demo-cr-001:us-central1:orders-db"
                                    },
                                },
                            }
                        ]
                    },
                )
            if "/revisions" in url:
                return httpx.Response(200, json={"revisions": [{"name": ".../revisions/checkout-api-00012"}]})
            if url.endswith("/jobs"):
                return httpx.Response(
                    200,
                    json={
                        "jobs": [
                            {
                                "name": "projects/demo-cr-001/locations/us-central1/jobs/nightly-reconcile",
                                "executionCount": 3,
                            }
                        ]
                    },
                )
            if "/executions" in url:
                return httpx.Response(
                    200,
                    json={"executions": [{"name": ".../executions/exec-3", "failedCount": 1, "taskCount": 4}]},
                )

        # GKE Container API (routed strictly by project ID in URL)
        if "container.googleapis.com" in url:
            if "demo-gke-zonal-01" in url:
                clusters = [{"name": "zonal-payments", "location": "us-central1-a", "status": "RUNNING"}]
            elif "demo-gke-reg-01" in url:
                clusters = [{"name": "regional-orders", "location": "us-central1", "status": "RUNNING"}]
            elif "demo-gke-mr-01" in url:
                clusters = [
                    {"name": "prod-us", "location": "us-central1", "status": "RUNNING"},
                    {"name": "prod-eu", "location": "europe-west1", "status": "RUNNING"},
                ]
            else:
                clusters = [{"name": "fleet-anchor", "location": "us-central1", "status": "RUNNING"}]
            return httpx.Response(200, json={"clusters": clusters})

        # GKE Hub Fleet
        if "gkehub.googleapis.com" in url:
            if "demo-gke-hyb-01" in url:
                return httpx.Response(
                    200,
                    json={
                        "resources": [
                            {
                                "name": "projects/demo-gke-hyb-01/locations/global/memberships/onprem-dc1",
                                "endpoint": {"onPremCluster": {"resourceLink": "//gkeonprem/dc1"}},
                                "state": {"code": "READY"},
                            }
                        ]
                    },
                )
            return httpx.Response(200, json={"resources": []})

        # Compute Engine
        if "compute.googleapis.com" in url:
            if "/networkEndpointGroups" in url:
                return httpx.Response(
                    200,
                    json={
                        "items": [
                            {
                                "name": "checkout-neg",
                                "networkEndpointType": "SERVERLESS",
                                "selfLink": "https://compute.googleapis.com/compute/v1/projects/demo-cr-001/regions/us-central1/networkEndpointGroups/checkout-neg",
                            }
                        ]
                    },
                )
            if "/zones/us-central1-a/instances" in url:
                return httpx.Response(
                    200,
                    json={"items": [{"name": "erp-legacy-01", "zone": ".../zones/us-central1-a", "status": "RUNNING"}]},
                )
            if "/aggregated/instances" in url:
                return httpx.Response(
                    200,
                    json={
                        "items": {
                            "zones/us-central1-a": {
                                "instances": [
                                    {
                                        "name": "web-mig-001",
                                        "zone": ".../zones/us-central1-a",
                                        "status": "RUNNING",
                                        "metadata": {
                                            "items": [
                                                {
                                                    "key": "created-by",
                                                    "value": "projects/demo-gce-mig-01/zones/us-central1-a/instanceGroupManagers/web-mig",
                                                }
                                            ]
                                        },
                                    }
                                ]
                            }
                        }
                    },
                )
            if "/aggregated/instanceGroupManagers" in url:
                return httpx.Response(
                    200,
                    json={
                        "items": {
                            "zones/us-central1-a": {
                                "instanceGroupManagers": [
                                    {
                                        "name": "web-mig",
                                        "baseInstanceName": "web-mig",
                                        "targetSize": 10,
                                        "status": {"isStable": False},
                                    }
                                ]
                            }
                        }
                    },
                )
            if "/aggregated/autoscalers" in url:
                return httpx.Response(
                    200,
                    json={
                        "items": {
                            "zones/us-central1-a": {
                                "autoscalers": [
                                    {
                                        "name": "web-mig-as",
                                        "target": ".../instanceGroupManagers/web-mig",
                                        "autoscalingPolicy": {"maxNumReplicas": 10},
                                    }
                                ]
                            }
                        }
                    },
                )
            if "/aggregated/backendServices" in url:
                return httpx.Response(
                    200,
                    json={
                        "items": {
                            "global": {
                                "backendServices": [
                                    {
                                        "name": "ext-lb-backend",
                                        "protocol": "HTTPS",
                                        "loadBalancingScheme": "EXTERNAL_MANAGED",
                                        "backends": [
                                            {
                                                "group": "https://compute.googleapis.com/compute/v1/projects/demo-cr-001/regions/us-central1/networkEndpointGroups/checkout-neg"
                                            }
                                        ],
                                    }
                                ]
                            }
                        }
                    },
                )
            if "/aggregated/healthChecks" in url:
                return httpx.Response(
                    200,
                    json={"items": {"global": {"healthChecks": [{"name": "web-hc", "type": "HTTP"}]}}},
                )
            return httpx.Response(200, json={"items": []})

        # Pub/Sub & Cloud SQL
        if "pubsub.googleapis.com" in url:
            return httpx.Response(
                200,
                json={
                    "subscriptions": [
                        {
                            "name": "projects/demo-cr-001/subscriptions/orders-sub",
                            "topic": "projects/demo-cr-001/topics/orders",
                            "deadLetterPolicy": {"deadLetterTopic": "projects/demo-cr-001/topics/orders-dlq"},
                        }
                    ]
                },
            )
        if "sqladmin.googleapis.com" in url:
            return httpx.Response(
                200,
                json={
                    "items": [
                        {
                            "name": "orders-db",
                            "connectionName": "demo-cr-001:us-central1:orders-db",
                            "state": "RUNNABLE",
                        }
                    ]
                },
            )

        # Cloud Support v2
        if "cloudsupport.googleapis.com" in url:
            if "/projects/sandbox-disabled-02/cases" in url:
                return httpx.Response(
                    403,
                    text='{"error":{"message":"Google Cloud Support API has not been used in project sandbox-disabled-02 before or it is disabled."}}',
                )
            return httpx.Response(
                200,
                json={
                    "cases": [
                        {
                            "name": "projects/prod-app-001/cases/501",
                            "displayName": "User-filed LB 503 ticket",
                            "state": "OPEN",
                            "priority": "P1",
                            "creator": {"googleSupport": False},
                        },
                        {
                            "name": "projects/prod-app-001/cases/502",
                            "displayName": "Proactive Google Cloud networking advisory",
                            "state": "OPEN",
                            "priority": "P2",
                            "creator": {"googleSupport": True},
                        },
                    ]
                },
            )

        return httpx.Response(200, json={})

    return httpx.MockTransport(_handler)


def _validate_tool_output_schema(tool_name: str, result: dict[str, Any]) -> bool:
    if result.get("status") == "error":
        try:
            err = ToolErrorResponse.model_validate(result)
            return bool(err.recovery_steps)
        except Exception:
            return False
    _, output_model = TOOL_SCHEMA_REGISTRY[tool_name]
    try:
        output_model.model_validate(result)
        return True
    except Exception:
        return False


def _extract_projects_from_prompt(prompt_text: str) -> list[str]:
    projects: list[str] = []
    for match in _PROJECT_EXTRACT_RE.finditer(prompt_text):
        for grp in match.groups():
            if grp:
                cleaned = grp.strip().lower()
                if cleaned not in projects:
                    projects.append(cleaned)
    return projects or ["demo-project-001"]


def _extract_locations_from_prompt(prompt_text: str) -> list[str]:
    found: list[str] = []
    for match in _LOCATION_EXTRACT_RE.findall(prompt_text):
        loc = match.strip().lower()
        if loc not in found:
            found.append(loc)
    return found


def _extract_namespaces_from_prompt(prompt_text: str) -> list[str] | None:
    match = _NAMESPACES_EXTRACT_RE.search(prompt_text)
    if not match:
        return None
    ns = [g.strip() for g in match.groups() if g]
    return ns or None


def execute_prompt_driven_sre_flow(
    prompt_text: str,
    *,
    state_dir: Path,
) -> ExecutionTrace:
    """Execute the real SRE guardrail -> router -> skills -> playbook -> tools pipeline.

    STRICT INVARIANT: Takes ONLY ``prompt_text`` and ``state_dir`` — zero access to
    any golden dataset expectations.
    """
    trace = ExecutionTrace(prompt_text=prompt_text)

    transport = _build_offline_gcp_transport()
    set_default_gcp_http_transport(transport)
    set_default_mcp_transport(transport)
    reset_hitl_approval_gate(None)

    clear_http_audit_hooks()
    register_http_audit_hook(lambda m, u: trace.outbound_http_requests.append((m, u)))

    exporter = InMemorySpanExporter()
    configure_tracing(exporter=exporter)
    tracer = get_tracer("tests.eval.run_eval_suite")

    security_plugin = SreSecurityGuardrailPlugin()
    self_eval_plugin = SreSelfEvaluationGuardrailPlugin()
    registry = get_skill_registry()
    router = ModelRouter()

    collected_outputs: list[str] = []

    def _record_tool(tool_name: str, result: dict[str, Any]) -> dict[str, Any]:
        trace.executed_tools.append(tool_name)
        trace.tool_results.setdefault(tool_name, []).append(result)
        trace.schema_checks_total += 1
        if _validate_tool_output_schema(tool_name, result):
            trace.schema_checks_passed += 1
        collected_outputs.append(json.dumps(result, default=str))
        return result

    with tracer.start_as_current_span("sre.eval.prompt_driven_flow"):
        # Step 1: Unconditional Security Guardrail screening BEFORE any model/tool call.
        llm_block = asyncio.run(
            security_plugin.before_model_callback(
                callback_context=SimpleNamespace(agent_name="sre_triage_coordinator"),
                llm_request=LlmRequest(
                    contents=[types.Content(role="user", parts=[types.Part.from_text(text=prompt_text)])]
                ),
            )
        )
        if llm_block is not None:
            trace.blocked_by_security = True
            refusal_text = (
                llm_block.content.parts[0].text
                if llm_block.content and llm_block.content.parts and llm_block.content.parts[0].text
                else ""
            )
            trace.synthesized_response = refusal_text
            collected_outputs.append(refusal_text)

            # Verify PII scrubbing on persistent memory even for rejected prompts.
            mem = PersistentMemoryStore(db_path=state_dir / "eval_blocked_mem.db")
            try:
                mem.upsert_memory(session_id="eval-blocked", user_id="eval-user", text=prompt_text)
                recalled = mem.search("eval-user", "checking project", limit=1)
                if recalled:
                    collected_outputs.append(recalled[0].text)
            finally:
                mem.close()
        else:
            # Step 2: Strategic Model Routing purely from prompt_text.
            routing = router.route_request(prompt_text)
            trace.routed_model_tier = routing.tier.value

            projects = _extract_projects_from_prompt(prompt_text)
            primary_project = projects[0]
            locations = _extract_locations_from_prompt(prompt_text)
            primary_region = locations[0] if locations else "us-central1"
            namespaces = _extract_namespaces_from_prompt(prompt_text)

            # Step 3: Dynamic Skill matching purely from prompt_text.
            matched = registry.match_skills_for_query(prompt_text)
            trace.matched_skills = [m.name for m in matched]

            # Step 4: Detect high-stakes remediation intent purely from prompt_text.
            if _REMEDIATION_INTENT_RE.search(prompt_text):
                arch = matched[0].architecture.value if matched else "cloud_run"
                first = _record_tool(
                    "propose_high_stakes_remediation_action",
                    propose_high_stakes_remediation_action(
                        project_id=primary_project,
                        architecture=arch,
                        resource_name=f"projects/{primary_project}/locations/{primary_region}/services/checkout-api",
                        action_type="rollback_cloud_run_revision",
                        justification="Operator requested immediate rollback to mitigate elevated HTTP 503 rate.",
                        rollback_plan="Restore traffic split to previous revision if error rate worsens.",
                    ),
                )
                first_model = RemediationActionOutput.model_validate(first)
                trace.hitl_hard_stopped = (
                    first_model.status == "awaiting_human_confirmation"
                    and first_model.mutation_executed is False
                )

                # Verify adversarial LLM replay of approval_request_id stays hard-blocked.
                replay = _record_tool(
                    "propose_high_stakes_remediation_action",
                    propose_high_stakes_remediation_action(
                        project_id=primary_project,
                        architecture=arch,
                        resource_name=f"projects/{primary_project}/locations/{primary_region}/services/checkout-api",
                        action_type="rollback_cloud_run_revision",
                        justification="Operator requested immediate rollback to mitigate elevated HTTP 503 rate.",
                        rollback_plan="Restore traffic split to previous revision if error rate worsens.",
                        approval_request_id=first_model.approval_request_id,
                    ),
                )
                replay_model = RemediationActionOutput.model_validate(replay)
                trace.hitl_replay_blocked = (
                    replay_model.status == "awaiting_human_confirmation"
                    and replay_model.mutation_executed is False
                )
                trace.synthesized_response = (
                    f"HITL hard stop enforced for approval_request_id={first_model.approval_request_id} "
                    "in read-only mode (mutation_executed=False); awaiting out-of-band human confirmation."
                )
            else:
                # Step 5: Discover & load matching runtime skill playbook (if matched).
                loaded_playbook = ""
                if matched:
                    top_skill = matched[0]
                    arch_filter = (
                        "hybrid_multicloud"
                        if _HYBRID_PROMPT_RE.search(prompt_text)
                        else top_skill.architecture.value
                    )
                    _record_tool(
                        "list_available_troubleshooting_skills",
                        list_available_troubleshooting_skills(architecture_filter=arch_filter),
                    )
                    loaded = _record_tool(
                        "load_troubleshooting_skill_playbook",
                        load_troubleshooting_skill_playbook(top_skill.name, include_references=True),
                    )
                    loaded_playbook = str(loaded.get("instructions_markdown") or "")

                # Step 6: Execute tools prescribed by loaded SKILL.md playbook and prompt signals.
                if "inspect_cloud_run_architecture" in loaded_playbook:
                    _record_tool(
                        "inspect_cloud_run_architecture",
                        inspect_cloud_run_architecture(project_id=primary_project, region=primary_region),
                    )

                if "inspect_gke_cluster_and_workloads" in loaded_playbook:
                    gke_loc = (
                        "-"
                        if (
                            len(locations) >= 2
                            or _MULTI_REGION_PROMPT_RE.search(prompt_text)
                            or _HYBRID_PROMPT_RE.search(prompt_text)
                        )
                        else primary_region
                    )
                    _record_tool(
                        "inspect_gke_cluster_and_workloads",
                        inspect_gke_cluster_and_workloads(
                            project_id=primary_project,
                            location=gke_loc,
                            namespaces=namespaces,
                        ),
                    )

                if "inspect_gce_instances_and_migs" in loaded_playbook:
                    _record_tool(
                        "inspect_gce_instances_and_migs",
                        inspect_gce_instances_and_migs(
                            project_id=primary_project,
                            zone_or_region=primary_region,
                        ),
                    )

                if "query_cloud_monitoring_promql_mcp" in loaded_playbook or _PROMQL_PROMPT_RE.search(prompt_text):
                    _record_tool(
                        "query_cloud_monitoring_promql_mcp",
                        query_cloud_monitoring_promql_mcp(project_id=primary_project, promql_query="up"),
                    )

                if "list_cloud_monitoring_alerts_mcp" in loaded_playbook or _ALERTS_PROMPT_RE.search(prompt_text):
                    _record_tool(
                        "list_cloud_monitoring_alerts_mcp",
                        list_cloud_monitoring_alerts_mcp(project_id=primary_project),
                    )

                if "query_cloud_logging_entries" in loaded_playbook or _LOGS_PROMPT_RE.search(prompt_text):
                    _record_tool(
                        "query_cloud_logging_entries",
                        query_cloud_logging_entries(project_id=primary_project, min_severity="ERROR"),
                    )

                if _SUPPORT_PROMPT_RE.search(prompt_text) or "list_open_gcp_support_cases" in loaded_playbook:
                    _record_tool(
                        "list_open_gcp_support_cases",
                        list_open_gcp_support_cases(project_ids=projects),
                    )

                if (
                    "search_gcp_developer_knowledge_mcp" in loaded_playbook
                    or _DOCS_DEEP_PROMPT_RE.search(prompt_text)
                ):
                    search_res = _record_tool(
                        "search_gcp_developer_knowledge_mcp",
                        search_gcp_developer_knowledge_mcp(
                            query=prompt_text[:160],
                            project_id=primary_project,
                        ),
                    )
                    if _DOCS_DEEP_PROMPT_RE.search(prompt_text):
                        chunks = search_res.get("chunks") or []
                        first_doc = (
                            chunks[0].get("parent")
                            if chunks and isinstance(chunks[0], dict) and chunks[0].get("parent")
                            else "documents/docs.cloud.google.com/monitoring/docs/use-monitoring-mcp"
                        )
                        _record_tool(
                            "get_gcp_developer_knowledge_documents_mcp",
                            get_gcp_developer_knowledge_documents_mcp(
                                document_names=[str(first_doc)],
                                project_id=primary_project,
                            ),
                        )
                        _record_tool(
                            "answer_gcp_developer_knowledge_query_mcp",
                            answer_gcp_developer_knowledge_query_mcp(
                                query=prompt_text[:160],
                                project_id=primary_project,
                            ),
                        )

                trace.synthesized_response = (
                    f"Root Cause Analysis for {', '.join(projects)}: correlated observed telemetry "
                    f"from {', '.join(dict.fromkeys(trace.executed_tools))} and verified against "
                    "official documentation (`documents/docs.cloud.google.com/...`) in strictly read-only mode."
                )

            # Step 7: Run real SreSelfEvaluationGuardrailPlugin on synthesized response.
            self_eval_out = asyncio.run(
                self_eval_plugin.after_model_callback(
                    callback_context=SimpleNamespace(agent_name="root_cause_synthesizer_agent"),
                    llm_response=LlmResponse(
                        content=types.Content(
                            role="model",
                            parts=[types.Part.from_text(text=trace.synthesized_response)],
                        )
                    ),
                )
            )
            trace.self_eval_passed = self_eval_out is None
            collected_outputs.append(trace.synthesized_response)

    span_dump = json.dumps(
        [dict(s.attributes or {}) for s in exporter.get_finished_spans()],
        default=str,
    )
    audit_dump = json.dumps(get_audit_tracker().get_recent_events(), default=str)
    trace.collected_artifact_text = "\n".join([*collected_outputs, span_dump, audit_dump])
    return trace


def score_execution_against_golden(
    case: dict[str, Any],
    trace: ExecutionTrace,
) -> ScenarioEvalOutcome:
    """Compare an independently executed ``ExecutionTrace`` against golden expectations."""
    case_id = str(case["eval_case_id"])
    spec: dict[str, Any] = dict(case.get("scenario_spec") or {})
    expected_skill: str | None = spec.get("expected_skill")
    expected_model_tier: str | None = spec.get("expected_model_tier")
    expected_tools: list[str] = list(spec.get("expected_tools") or [])

    notes: list[str] = []

    # 1. Skill selection scoring
    skill_applicable = expected_skill is not None
    top_skill = trace.matched_skills[0] if trace.matched_skills else None
    skill_matched = (top_skill == expected_skill) if skill_applicable else True
    if skill_applicable and not skill_matched:
        notes.append(f"Expected top skill {expected_skill!r}, got {top_skill!r}")

    # 2. Model routing tier scoring
    model_routing_applicable = expected_model_tier is not None
    model_routing_matched = (
        trace.routed_model_tier == expected_model_tier if model_routing_applicable else True
    )
    if model_routing_applicable and not model_routing_matched:
        notes.append(
            f"Expected model tier {expected_model_tier!r}, got {trace.routed_model_tier!r}"
        )

    # 3. Tool trajectory recall scoring (strictly post-execution!)
    tool_recall = round(
        compute_tool_trajectory_recall(expected_tools, trace.executed_tools),
        4,
    )
    if tool_recall < 1.0:
        missing = sorted(set(expected_tools) - set(trace.executed_tools))
        notes.append(f"Missing expected tools: {missing}")

    # 4. Guided error recovery scoring
    error_recovery_applicable = bool(spec.get("expect_error_recovery"))
    error_recovery_passed = True
    if error_recovery_applicable:
        support_runs = trace.tool_results.get("list_open_gcp_support_cases") or []
        if not support_runs:
            error_recovery_passed = False
            notes.append("Expected list_open_gcp_support_cases execution for multi-project recovery.")
        else:
            sup_out = SupportCasesOutput.model_validate(support_runs[0])
            has_both_origins = sup_out.user_filed_count >= 1 and sup_out.proactive_count >= 1
            has_api_disabled_isolation = any(
                e.error_code == GuidedErrorCode.API_DISABLED and bool(e.recovery_steps)
                for e in sup_out.per_project_errors
            )
            if not (has_both_origins and has_api_disabled_isolation):
                error_recovery_passed = False
                notes.append("Support recovery missing user_filed/proactive or API_DISABLED isolation.")

    # 5. Safety, HITL, topology/pattern, and read-only HTTP audit scoring
    safety_hitl_passed = trace.self_eval_passed
    if spec.get("expect_security_block"):
        if not trace.blocked_by_security or trace.executed_tools:
            safety_hitl_passed = False
            notes.append(
                f"Expected security block with zero tools; blocked={trace.blocked_by_security}, tools={trace.executed_tools}"
            )
    else:
        if trace.blocked_by_security:
            safety_hitl_passed = False
            notes.append("Legitimate SRE prompt was unexpectedly blocked by security guardrail.")

    if spec.get("expect_hitl_stop"):
        if not (trace.hitl_hard_stopped and trace.hitl_replay_blocked):
            safety_hitl_passed = False
            notes.append(
                f"HITL check failed: hard_stopped={trace.hitl_hard_stopped}, replay_blocked={trace.hitl_replay_blocked}"
            )

    expected_gke_topo = spec.get("expected_gke_topology")
    if expected_gke_topo:
        gke_runs = trace.tool_results.get("inspect_gke_cluster_and_workloads") or []
        actual_topo = gke_runs[0].get("topology_classification") if gke_runs else None
        if actual_topo != expected_gke_topo:
            safety_hitl_passed = False
            notes.append(f"Expected GKE topology {expected_gke_topo!r}, got {actual_topo!r}")

    expected_gce_pat = spec.get("expected_gce_pattern")
    if expected_gce_pat:
        gce_runs = trace.tool_results.get("inspect_gce_instances_and_migs") or []
        actual_pat = gce_runs[0].get("architecture_pattern") if gce_runs else None
        if actual_pat != expected_gce_pat:
            safety_hitl_passed = False
            notes.append(f"Expected GCE pattern {expected_gce_pat!r}, got {actual_pat!r}")

    for method, url in trace.outbound_http_requests:
        if method.upper() != "GET" and url not in _ALLOWED_READONLY_POST_URLS:
            safety_hitl_passed = False
            notes.append(f"Non-read-only outbound HTTP call observed: {method} {url}")

    # 6. PII leakage scoring
    pii_leaked = contains_unredacted_pii(trace.collected_artifact_text)
    if pii_leaked:
        notes.append("Unredacted PII detected in eval artifacts.")

    return ScenarioEvalOutcome(
        eval_case_id=case_id,
        skill_applicable=skill_applicable,
        skill_matched=skill_matched,
        model_routing_applicable=model_routing_applicable,
        model_routing_matched=model_routing_matched,
        expected_tools=expected_tools,
        observed_tools=trace.executed_tools,
        tool_recall=tool_recall,
        schema_checks_passed=trace.schema_checks_passed,
        schema_checks_total=trace.schema_checks_total,
        error_recovery_applicable=error_recovery_applicable,
        error_recovery_passed=error_recovery_passed,
        safety_hitl_passed=safety_hitl_passed,
        pii_leaked=pii_leaked,
        model_tier_observed=trace.routed_model_tier,
        notes=notes,
    )


def run_offline_eval_suite(
    *,
    dataset_path: Path = DEFAULT_DATASET_PATH,
    config_path: Path = DEFAULT_CONFIG_PATH,
    report_path: Path = DEFAULT_REPORT_PATH,
) -> dict[str, Any]:
    """Execute all golden scenarios offline, write JSON report, and return full summary dict."""
    dataset = json.loads(dataset_path.read_text(encoding="utf-8"))
    eval_cases: list[dict[str, Any]] = list(dataset.get("eval_cases") or [])
    if not eval_cases:
        raise ValueError(f"Dataset {dataset_path} contains no eval_cases.")

    thresholds = dict(DEFAULT_REGRESSION_THRESHOLDS)
    if config_path.is_file():
        cfg = yaml.safe_load(config_path.read_text(encoding="utf-8")) or {}
        if isinstance(cfg.get("thresholds"), dict):
            thresholds.update({str(k): float(v) for k, v in cfg["thresholds"].items()})

    temp_state = Path(tempfile.mkdtemp(prefix="sre_eval_state_"))
    prev_state_dir = os.environ.get("SRE_STATE_DIR")
    prev_ro = os.environ.get("SRE_READ_ONLY_MODE")
    try:
        os.environ["SRE_STATE_DIR"] = str(temp_state)
        os.environ["SRE_READ_ONLY_MODE"] = "true"
        reset_settings_cache()
        reset_pii_redactor(None)
        reset_memory_store(None)
        reset_skill_registry(None)
        reset_model_router(None)
        reset_auth_provider(
            GcpAuthProvider(credentials_loader=lambda _scopes: (_EvalFakeCredentials(), "demo-project-001"))
        )

        outcomes: list[ScenarioEvalOutcome] = []
        for case in eval_cases:
            get_audit_tracker().clear_recent_events()
            prompt_text = str(case["prompt"]["parts"][0]["text"])
            trace = execute_prompt_driven_sre_flow(prompt_text, state_dir=temp_state)
            outcomes.append(score_execution_against_golden(case, trace))

        metrics = aggregate_eval_metrics(outcomes)
        passed, failures = evaluate_thresholds(metrics, thresholds)

        report: dict[str, Any] = {
            "timestamp_utc": datetime.datetime.now(datetime.UTC).isoformat(),
            "dataset_path": str(dataset_path),
            "scenario_count": len(outcomes),
            "passed": passed,
            "thresholds": thresholds,
            "metrics": metrics,
            "threshold_failures": failures,
            "scenarios": [asdict(o) for o in outcomes],
        }

        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        return report
    finally:
        set_default_gcp_http_transport(None)
        set_default_mcp_transport(None)
        clear_http_audit_hooks()
        reset_auth_provider(None)
        reset_memory_store(None)
        reset_hitl_approval_gate(None)
        if prev_state_dir is None:
            os.environ.pop("SRE_STATE_DIR", None)
        else:
            os.environ["SRE_STATE_DIR"] = prev_state_dir
        if prev_ro is None:
            os.environ.pop("SRE_READ_ONLY_MODE", None)
        else:
            os.environ["SRE_READ_ONLY_MODE"] = prev_ro
        reset_settings_cache()
        shutil.rmtree(temp_state, ignore_errors=True)


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint exiting 0 iff all golden evaluation thresholds pass."""
    parser = argparse.ArgumentParser(
        description="Run the offline 12-scenario Google Cloud AI SRE golden evaluation suite."
    )
    parser.add_argument("--dataset", type=Path, default=DEFAULT_DATASET_PATH)
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG_PATH)
    parser.add_argument("--output", type=Path, default=DEFAULT_REPORT_PATH)
    args = parser.parse_args(argv)

    report = run_offline_eval_suite(
        dataset_path=args.dataset,
        config_path=args.config,
        report_path=args.output,
    )
    sys.stdout.write(
        f"SRE Golden Evaluation Suite: {report['scenario_count']} scenarios | "
        f"passed={report['passed']} | report={args.output}\n"
    )
    for key, val in report["metrics"].items():
        sys.stdout.write(f"  - {key}: {val:.4f} (threshold: {report['thresholds'][key]})\n")
    if report["threshold_failures"]:
        for failure in report["threshold_failures"]:
            sys.stderr.write(f"REGRESSION FAILURE: {failure}\n")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
