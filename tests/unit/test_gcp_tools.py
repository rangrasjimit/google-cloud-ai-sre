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

"""Unit tests covering all 11 M-A GCP REST, MCP, Cloud Logging, and Support tools."""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

import httpx
import pytest

from app.schemas.common import GuidedErrorCode, ToolErrorResponse
from app.schemas.tools import (
    AlertsMcpOutput,
    CloudLoggingQueryOutput,
    DevKnowledgeAnswerOutput,
    DevKnowledgeGetDocsOutput,
    DevKnowledgeSearchOutput,
    InspectCloudRunOutput,
    InspectGceOutput,
    InspectGkeOutput,
    PromqlMcpQueryOutput,
    SupportCasesOutput,
)
from app.tools import (
    answer_gcp_developer_knowledge_query_mcp,
    get_gcp_developer_knowledge_documents_mcp,
    inspect_cloud_run_architecture,
    inspect_gce_instances_and_migs,
    inspect_gke_cluster_and_workloads,
    list_cloud_monitoring_alerts_mcp,
    list_open_gcp_support_cases,
    query_cloud_logging_entries,
    query_cloud_monitoring_promql_mcp,
    search_gcp_developer_knowledge_mcp,
)
from tests.unit.conftest import mcp_json_response, mcp_tool_content_result

TransportInstaller = Callable[[Callable[[httpx.Request], httpx.Response]], httpx.MockTransport]


def test_inspect_cloud_run_architecture_full_stack_and_subcheck_degradation(
    install_mock_transports: TransportInstaller,
) -> None:
    """Cloud Run tool inspects Services, Revisions, Jobs, Executions, NEGs, LBs, Pub/Sub, and DBs."""

    def _handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url.endswith("/locations/us-central1/services"):
            return httpx.Response(
                200,
                json={
                    "services": [
                        {
                            "name": "projects/demo-project-001/locations/us-central1/services/checkout-api",
                            "uri": "https://checkout-api-abc.a.run.app",
                            "ingress": "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER",
                            "latestReadyRevision": "projects/demo-project-001/locations/us-central1/services/checkout-api/revisions/checkout-api-00012",
                            "template": {
                                "annotations": {
                                    "run.googleapis.com/cloudsql-instances": "demo-project-001:us-central1:orders-db"
                                }
                            },
                        }
                    ]
                },
            )
        if "/services/checkout-api/revisions" in url:
            return httpx.Response(
                200,
                json={
                    "revisions": [
                        {
                            "name": "projects/demo-project-001/locations/us-central1/services/checkout-api/revisions/checkout-api-00012",
                            "service": "checkout-api",
                            "maxInstanceRequestConcurrency": 80,
                            "containers": [{"name": "app", "image": "gcr.io/demo/checkout:v12"}],
                        }
                    ]
                },
            )
        if url.endswith("/locations/us-central1/jobs"):
            return httpx.Response(
                200,
                json={
                    "jobs": [
                        {
                            "name": "projects/demo-project-001/locations/us-central1/jobs/nightly-reconcile",
                            "executionCount": 5,
                            "template": {"taskCount": 10, "parallelism": 2},
                        }
                    ]
                },
            )
        if "/jobs/nightly-reconcile/executions" in url:
            return httpx.Response(
                200,
                json={
                    "executions": [
                        {
                            "name": "projects/demo-project-001/locations/us-central1/jobs/nightly-reconcile/executions/exec-5",
                            "taskCount": 10,
                            "failedCount": 2,
                            "succeededCount": 8,
                        }
                    ]
                },
            )
        if "/networkEndpointGroups" in url:
            return httpx.Response(
                200,
                json={
                    "items": [
                        {
                            "name": "checkout-serverless-neg",
                            "networkEndpointType": "SERVERLESS",
                            "cloudRun": {"service": "checkout-api"},
                            "selfLink": "https://compute.googleapis.com/compute/v1/projects/demo-project-001/regions/us-central1/networkEndpointGroups/checkout-serverless-neg",
                        }
                    ]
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
                                    "name": "checkout-ext-lb-backend",
                                    "protocol": "HTTPS",
                                    "loadBalancingScheme": "EXTERNAL_MANAGED",
                                    "backends": [
                                        {
                                            "group": "https://compute.googleapis.com/compute/v1/projects/demo-project-001/regions/us-central1/networkEndpointGroups/checkout-serverless-neg"
                                        }
                                    ],
                                }
                            ]
                        }
                    }
                },
            )
        if "pubsub.googleapis.com" in url:
            return httpx.Response(
                200,
                json={
                    "subscriptions": [
                        {
                            "name": "projects/demo-project-001/subscriptions/orders-push-sub",
                            "topic": "projects/demo-project-001/topics/orders-events",
                            "pushConfig": {"pushEndpoint": "https://checkout-api-abc.a.run.app/pubsub"},
                            "deadLetterPolicy": {
                                "deadLetterTopic": "projects/demo-project-001/topics/orders-dlq",
                                "maxDeliveryAttempts": 5,
                            },
                        }
                    ]
                },
            )
        if "sqladmin.googleapis.com" in url:
            # Simulate optional sqladmin API disabled -> graceful subcheck warning + annotation fallback
            return httpx.Response(
                403,
                text='{"error":{"message":"Cloud SQL Admin API has not been used in project demo-project-001 before or it is disabled."}}',
            )
        return httpx.Response(404, json={"error": {"message": f"unexpected url {url}"}})

    install_mock_transports(_handler)
    raw = inspect_cloud_run_architecture(project_id="demo-project-001", region="us-central1")
    out = InspectCloudRunOutput.model_validate(raw)

    assert len(out.services) == 1 and out.services[0]["name"] == "checkout-api"
    assert len(out.revisions) == 1 and out.revisions[0]["name"] == "checkout-api-00012"
    assert len(out.jobs) == 1 and out.jobs[0]["name"] == "nightly-reconcile"
    assert len(out.executions) == 1 and out.executions[0]["failed_count"] == 2
    assert len(out.serverless_negs) == 1 and out.serverless_negs[0]["name"] == "checkout-serverless-neg"
    assert len(out.load_balancer_backends) == 1 and out.load_balancer_backends[0]["lb_exposure"] == "external"
    assert len(out.pubsub_subscriptions) == 1 and out.pubsub_subscriptions[0]["delivery_mode"] == "push"
    assert any(db["connection_name"] == "demo-project-001:us-central1:orders-db" for db in out.backing_databases)
    assert any(
        w.subcheck == "cloud_sql_databases" and w.error_code == GuidedErrorCode.API_DISABLED
        for w in out.subcheck_warnings
    )


def test_inspect_cloud_run_api_disabled_returns_guided_recovery(
    install_mock_transports: TransportInstaller,
) -> None:
    """When run.googleapis.com is disabled, tool must return API_DISABLED guided recovery."""

    def _handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            403,
            text='{"error":{"message":"Cloud Run Admin API has not been used in project demo-project-001 before or it is disabled."}}',
        )

    install_mock_transports(_handler)
    raw = inspect_cloud_run_architecture(project_id="demo-project-001", region="us-central1")
    err = ToolErrorResponse.model_validate(raw)
    assert err.error_code == GuidedErrorCode.API_DISABLED
    assert err.http_status == 403
    assert err.recovery_steps
    assert "query_cloud_logging_entries" in err.next_suggested_tools


def test_inspect_cloud_run_excludes_non_serverless_gce_mig_backends_when_negs_empty(
    install_mock_transports: TransportInstaller,
) -> None:
    """When Serverless NEGs are empty, unrelated GCE MIG backend services must NOT leak into Cloud Run output."""

    def _handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url.endswith("/locations/us-central1/services"):
            return httpx.Response(200, json={"services": []})
        if url.endswith("/locations/us-central1/jobs"):
            return httpx.Response(200, json={"jobs": []})
        if "/networkEndpointGroups" in url:
            return httpx.Response(200, json={"items": []})
        if "/aggregated/backendServices" in url:
            return httpx.Response(
                200,
                json={
                    "items": {
                        "global": {
                            "backendServices": [
                                {
                                    "name": "gce-mig-web-backend",
                                    "protocol": "HTTP",
                                    "loadBalancingScheme": "EXTERNAL_MANAGED",
                                    "backends": [
                                        {
                                            "group": "https://compute.googleapis.com/compute/v1/projects/demo-project-001/zones/us-central1-a/instanceGroups/web-mig"
                                        }
                                    ],
                                }
                            ]
                        }
                    }
                },
            )
        return httpx.Response(200, json={})

    install_mock_transports(_handler)
    out = InspectCloudRunOutput.model_validate(
        inspect_cloud_run_architecture(
            project_id="demo-project-001",
            region="us-central1",
            include_networking=True,
            include_pubsub=False,
            include_databases=False,
        )
    )
    assert out.serverless_negs == []
    assert out.load_balancer_backends == []


@pytest.mark.parametrize(
    "clusters_payload,fleet_payload,location_filter,expected_topology,expected_cluster_names",
    [
        (
            [
                {"name": "zonal-vllm", "location": "us-central1-a", "status": "RUNNING"},
                {"name": "other-region-cluster", "location": "europe-west1-b", "status": "RUNNING"},
            ],
            [],
            "us-central1",
            "zonal",
            ["zonal-vllm"],
        ),
        (
            [{"name": "prod-regional", "location": "us-central1", "status": "RUNNING"}],
            [],
            "us-central1",
            "regional",
            ["prod-regional"],
        ),
        (
            [
                {"name": "prod-us", "location": "us-central1", "status": "RUNNING"},
                {"name": "prod-eu", "location": "europe-west1", "status": "RUNNING"},
            ],
            [],
            "-",
            "multi_regional",
            ["prod-us", "prod-eu"],
        ),
        (
            [{"name": "gke-cloud", "location": "us-central1", "status": "RUNNING"}],
            [
                {
                    "name": "projects/demo-project-001/locations/global/memberships/onprem-dc1",
                    "endpoint": {"onPremCluster": {"resourceLink": "//gkeonprem/dc1"}},
                    "state": {"code": "READY"},
                }
            ],
            "-",
            "hybrid_multicloud",
            ["gke-cloud"],
        ),
    ],
)
def test_inspect_gke_wildcard_region_to_zone_and_topology_classifications(
    install_mock_transports: TransportInstaller,
    clusters_payload: list[dict[str, Any]],
    fleet_payload: list[dict[str, Any]],
    location_filter: str,
    expected_topology: str,
    expected_cluster_names: list[str],
) -> None:
    """GKE inspection queries wildcard locations/-, filters region->zones, and classifies topologies."""
    requested_urls: list[str] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        requested_urls.append(url)
        if "container.googleapis.com" in url:
            assert "/locations/-/clusters" in url
            return httpx.Response(200, json={"clusters": clusters_payload})
        if "gkehub.googleapis.com" in url:
            return httpx.Response(200, json={"resources": fleet_payload})
        if "logging.googleapis.com" in url:
            return httpx.Response(
                200,
                json={
                    "entries": [
                        {
                            "timestamp": "2026-12-27T19:10:00Z",
                            "severity": "ERROR",
                            "resource": {
                                "type": "k8s_container",
                                "labels": {"namespace_name": "payments"},
                            },
                            "textPayload": "OOMKilled container payment-worker",
                        }
                    ]
                },
            )
        if "pubsub.googleapis.com" in url:
            return httpx.Response(
                200,
                json={"subscriptions": [{"name": "projects/demo-project-001/subscriptions/k8s-sub", "topic": "projects/demo-project-001/topics/events"}]},
            )
        if "sqladmin.googleapis.com" in url:
            return httpx.Response(
                200,
                json={"items": [{"name": "gke-sql", "connectionName": "demo-project-001:us-central1:gke-sql", "state": "RUNNABLE"}]},
            )
        return httpx.Response(404, json={})

    install_mock_transports(_handler)
    raw = inspect_gke_cluster_and_workloads(
        project_id="demo-project-001",
        location=location_filter,
        namespaces=["payments", "checkout"],
    )
    out = InspectGkeOutput.model_validate(raw)
    assert out.topology_classification == expected_topology
    assert [c["name"] for c in out.clusters] == expected_cluster_names
    assert len(out.namespace_error_logs) == 1
    assert len(out.pubsub_subscriptions) == 1
    assert len(out.backing_databases) == 1


def test_inspect_gce_region_aggregated_and_specific_zone_queries(
    install_mock_transports: TransportInstaller,
) -> None:
    """GCE inspection supports region aggregated filtering AND specific-zone queries."""

    def _agg_handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "/aggregated/instances" in url:
            return httpx.Response(
                200,
                json={
                    "items": {
                        "zones/us-central1-a": {
                            "instances": [
                                {"name": "legacy-billing-vm", "zone": ".../zones/us-central1-a", "status": "RUNNING"},
                                {
                                    "name": "web-mig-abcd",
                                    "zone": ".../zones/us-central1-a",
                                    "status": "RUNNING",
                                    "metadata": {
                                        "items": [{"key": "created-by", "value": "projects/demo-project-001/zones/us-central1-a/instanceGroupManagers/web-mig"}]
                                    },
                                },
                            ]
                        },
                        "zones/europe-west1-b": {
                            "instances": [{"name": "eu-vm-ignored", "zone": ".../zones/europe-west1-b", "status": "RUNNING"}]
                        },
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
                                {"name": "web-mig", "baseInstanceName": "web-mig", "targetSize": 3, "status": {"isStable": True}}
                            ]
                        },
                        "regions/us-central1": {
                            "instanceGroupManagers": [
                                {"name": "regional-api-mig", "baseInstanceName": "regional-api", "targetSize": 6, "status": {"isStable": False}}
                            ]
                        },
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
                                    "status": "ACTIVE",
                                    "autoscalingPolicy": {"minNumReplicas": 2, "maxNumReplicas": 10},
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
                                {"name": "web-ext-backend", "protocol": "HTTP", "healthChecks": [".../global/healthChecks/web-hc"]}
                            ]
                        }
                    }
                },
            )
        if "/aggregated/healthChecks" in url:
            return httpx.Response(
                200,
                json={
                    "items": {
                        "global": {"healthChecks": [{"name": "web-hc", "type": "HTTP"}]},
                        "regions/us-central1": {
                            "healthChecks": [{"name": "ilb-hc", "type": "TCP"}]
                        },
                        "regions/europe-west1": {
                            "healthChecks": [{"name": "eu-hc-ignored", "type": "HTTP"}]
                        },
                    }
                },
            )
        if "sqladmin.googleapis.com" in url:
            return httpx.Response(
                200,
                json={"items": [{"name": "legacy-sql", "connectionName": "demo-project-001:us-central1:legacy-sql", "state": "RUNNABLE"}]},
            )
        return httpx.Response(404, json={})

    install_mock_transports(_agg_handler)
    reg_out = InspectGceOutput.model_validate(
        inspect_gce_instances_and_migs(project_id="demo-project-001", zone_or_region="us-central1")
    )
    assert reg_out.architecture_pattern == "mixed"
    assert [i["name"] for i in reg_out.instances] == ["legacy-billing-vm", "web-mig-abcd"]
    assert {m["name"] for m in reg_out.managed_instance_groups} == {"web-mig", "regional-api-mig"}
    assert len(reg_out.autoscalers) == 1
    assert len(reg_out.load_balancer_backends) == 1
    assert {hc["name"] for hc in reg_out.health_checks} == {"web-hc", "ilb-hc"}
    assert len(reg_out.backing_databases) == 1

    # Now test specific zone query (standalone VM only -> standalone_vm classification)
    def _zone_handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "/zones/us-central1-a/instances" in url:
            return httpx.Response(
                200,
                json={"items": [{"name": "standalone-erp-vm", "zone": ".../zones/us-central1-a", "status": "RUNNING"}]},
            )
        return httpx.Response(200, json={"items": []})

    install_mock_transports(_zone_handler)
    zone_out = InspectGceOutput.model_validate(
        inspect_gce_instances_and_migs(
            project_id="demo-project-001",
            zone_or_region="us-central1-a",
            include_load_balancers=False,
            include_databases=False,
        )
    )
    assert zone_out.architecture_pattern == "standalone_vm"
    assert [i["name"] for i in zone_out.instances] == ["standalone-erp-vm"]


def test_observability_tools_promql_alerts_partial_degradation_and_pii_scrubbed_logging(
    install_mock_transports: TransportInstaller,
) -> None:
    """PromQL MCP, Alerts MCP (including partial degradation), and PII-scrubbed Cloud Logging."""

    def _handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "monitoring.googleapis.com/mcp" in url:
            body = json.loads(request.content.decode("utf-8"))
            rid = int(body["id"])
            tool_name = body["params"]["name"]
            if tool_name == "query_range":
                return mcp_json_response(
                    request_id=rid,
                    result=mcp_tool_content_result(
                        {"data": {"result": [{"metric": {"__name__": "up"}, "values": [[1700000000, "1"]]}]}}
                    ),
                )
            if tool_name == "list_alert_policies":
                return mcp_json_response(
                    request_id=rid,
                    result=mcp_tool_content_result(
                        {"alertPolicies": [{"displayName": "Container Uptime", "enabled": True}]}
                    ),
                )
            if tool_name == "list_alerts":
                return mcp_json_response(
                    request_id=rid,
                    result=mcp_tool_content_result(
                        "PERMISSION_DENIED: missing monitoring.alerts.list",
                        is_error=True,
                    ),
                )
        if "logging.googleapis.com/v2/entries:list" in url:
            synthetic_oauth = "ya29." + "a0AfH6SMBxSecretToken12345"
            return httpx.Response(
                200,
                json={
                    "entries": [
                        {
                            "timestamp": "2026-12-27T19:15:00Z",
                            "severity": "ERROR",
                            "logName": "projects/demo-project-001/logs/run.googleapis.com%2Fstderr",
                            "resource": {"type": "cloud_run_revision"},
                            "textPayload": (
                                f"Auth failure for alice@example.com with token "
                                f"{synthetic_oauth} on projects/demo-project-001/locations/us-central1"
                            ),
                        }
                    ]
                },
            )
        return httpx.Response(404, json={})

    install_mock_transports(_handler)

    prom = PromqlMcpQueryOutput.model_validate(
        query_cloud_monitoring_promql_mcp(project_id="demo-project-001", promql_query="up")
    )
    assert prom.series_count == 1
    assert prom.auth_mode == "service_account_adc"

    alerts = AlertsMcpOutput.model_validate(
        list_cloud_monitoring_alerts_mcp(project_id="demo-project-001")
    )
    assert len(alerts.alert_policies) == 1
    assert alerts.alert_policies[0]["displayName"] == "Container Uptime"
    assert alerts.active_alerts == []
    assert len(alerts.subcheck_warnings) == 1
    assert alerts.subcheck_warnings[0].subcheck == "list_alerts"
    assert alerts.subcheck_warnings[0].error_code == GuidedErrorCode.PERMISSION_DENIED

    logs = CloudLoggingQueryOutput.model_validate(
        query_cloud_logging_entries(project_id="demo-project-001", min_severity="ERROR")
    )
    assert logs.entry_count == 1
    payload_str = str(logs.entries[0]["payload"])
    synthetic_oauth = "ya29." + "a0AfH6SMBxSecretToken12345"
    assert "alice@example.com" not in payload_str
    assert synthetic_oauth not in payload_str
    assert "[REDACTED_EMAIL]" in payload_str
    assert "[REDACTED_OAUTH_TOKEN]" in payload_str
    assert "projects/demo-project-001/locations/us-central1" in payload_str


def test_list_open_gcp_support_cases_multi_project_user_proactive_and_error_isolation(
    install_mock_transports: TransportInstaller,
) -> None:
    """Support tool classifies user_filed vs proactive cases and isolates per-project 403/API_DISABLED."""

    def _handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "/projects/prod-app-001/cases" in url:
            return httpx.Response(
                200,
                json={
                    "cases": [
                        {
                            "name": "projects/prod-app-001/cases/1001",
                            "displayName": "Cloud Run 503 surge behind External LB",
                            "state": "OPEN",
                            "priority": "P1",
                            "creator": {"googleSupport": False},
                            "description": "Customer reported 503 spikes.",
                        },
                        {
                            "name": "projects/prod-app-001/cases/1002",
                            "displayName": "Proactive GKE node kernel maintenance notice",
                            "state": "OPEN",
                            "priority": "P2",
                            "creator": {"googleSupport": True},
                            "description": "Google Support proactive notification.",
                        },
                    ]
                },
            )
        if "/projects/sandbox-no-support/cases" in url:
            return httpx.Response(
                403,
                text='{"error":{"message":"Google Cloud Support API has not been used in project sandbox-no-support before or it is disabled."}}',
            )
        return httpx.Response(404, json={})

    install_mock_transports(_handler)
    out = SupportCasesOutput.model_validate(
        list_open_gcp_support_cases(project_ids=["prod-app-001", "sandbox-no-support"])
    )
    assert out.user_filed_count == 1
    assert out.proactive_count == 1
    assert len(out.cases) == 2
    origins = {c.name: (c.classification_origin, c.google_support_created) for c in out.cases}
    assert origins["projects/prod-app-001/cases/1001"] == ("user_filed", False)
    assert origins["projects/prod-app-001/cases/1002"] == ("proactive", True)

    assert len(out.per_project_errors) == 1
    assert out.per_project_errors[0].project_id == "sandbox-no-support"
    assert out.per_project_errors[0].error_code == GuidedErrorCode.API_DISABLED
    assert out.per_project_errors[0].recovery_steps


def test_developer_knowledge_mcp_tools_search_get_and_answer(
    install_mock_transports: TransportInstaller,
) -> None:
    """All 3 Developer Knowledge MCP governed tools validate outputs and preserve doc citations."""

    def _handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        rid = int(body["id"])
        tool_name = body["params"]["name"]
        if tool_name == "search_documents":
            return mcp_json_response(
                request_id=rid,
                result=mcp_tool_content_result(
                    {
                        "results": [
                            {
                                "parent": "documents/docs.cloud.google.com/load-balancing/docs/health-check-concepts",
                                "id": "hc-1",
                                "content": "Allow 130.211.0.0/22 and 35.191.0.0/16 for Google health check probers.",
                            }
                        ]
                    }
                ),
            )
        if tool_name == "get_documents":
            return mcp_json_response(
                request_id=rid,
                result=mcp_tool_content_result(
                    {
                        "documents": [
                            {
                                "name": "documents/docs.cloud.google.com/load-balancing/docs/health-check-concepts",
                                "content": "# Health Checks\nProbers originate from 130.211.0.0/22 and 35.191.0.0/16.",
                            }
                        ]
                    }
                ),
            )
        return mcp_json_response(
            request_id=rid,
            result=mcp_tool_content_result(
                {
                    "answerText": "Allow ingress from 130.211.0.0/22 and 35.191.0.0/16.",
                    "citedDocuments": [
                        {
                            "document": "documents/docs.cloud.google.com/load-balancing/docs/health-check-concepts"
                        }
                    ],
                }
            ),
        )

    install_mock_transports(_handler)

    search_out = DevKnowledgeSearchOutput.model_validate(
        search_gcp_developer_knowledge_mcp(
            query="GCE Load Balancer health check firewall ranges",
            project_id="demo-project-001",
        )
    )
    assert len(search_out.chunks) == 1

    docs_out = DevKnowledgeGetDocsOutput.model_validate(
        get_gcp_developer_knowledge_documents_mcp(
            document_names=["documents/docs.cloud.google.com/load-balancing/docs/health-check-concepts"],
            project_id="demo-project-001",
        )
    )
    assert len(docs_out.documents) == 1
    assert "130.211.0.0/22" in docs_out.documents[0]["content"]

    ans_out = DevKnowledgeAnswerOutput.model_validate(
        answer_gcp_developer_knowledge_query_mcp(
            query="Which IP ranges do GCP Load Balancer health checks use?",
            project_id="demo-project-001",
        )
    )
    assert ans_out.answer == "Allow ingress from 130.211.0.0/22 and 35.191.0.0/16."
    assert "answerText" not in ans_out.answer
    assert "documents/docs.cloud.google.com/load-balancing/docs/health-check-concepts" in ans_out.citations
