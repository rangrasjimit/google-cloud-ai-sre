"""Generate publication-grade Google Cloud AI SRE architecture diagrams.

Uses the Python ``diagrams`` library (Official Google Cloud Architecture Icons)
and Graphviz ``dot`` to render four high-resolution PNG diagrams:
  1. ``docs/diagrams/system_architecture.png``
  2. ``docs/diagrams/multi_agent_orchestration.png``
  3. ``docs/diagrams/deployment_single_project.png``
  4. ``docs/diagrams/deployment_enterprise_cicd.png``

Run from repository root:
    uv run --frozen --no-sync python scripts/generate_diagrams.py
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from diagrams import Cluster, Diagram, Edge
from diagrams.gcp.analytics import BigQuery, PubSub
from diagrams.gcp.api import APIGateway, Endpoints
from diagrams.gcp.compute import GCE, GKE, GKEOnPrem, KubernetesEngine, Run
from diagrams.gcp.database import SQL
from diagrams.gcp.devtools import SDK, Build, Code, ServiceCatalog
from diagrams.gcp.management import Support
from diagrams.gcp.ml import AIHub, VertexAI
from diagrams.gcp.network import LoadBalancing
from diagrams.gcp.operations import Logging, Monitoring
from diagrams.gcp.security import Iam, SecretManager, SecurityCommandCenter
from diagrams.gcp.storage import GCS, Storage
from diagrams.onprem.ci import GithubActions
from diagrams.onprem.client import Users
from diagrams.onprem.iac import Terraform
from diagrams.onprem.vcs import Github

COMMON_GRAPH_ATTR: dict[str, str] = {
    "splines": "polyline",
    "dpi": "200",
    "pad": "0.45",
    "nodesep": "0.7",
    "ranksep": "0.95",
    "fontname": "Helvetica Bold",
    "fontsize": "18",
    "fontcolor": "#202124",
    "bgcolor": "#FFFFFF",
    "labelloc": "t",
    "compound": "true",
}

COMMON_NODE_ATTR: dict[str, str] = {
    "fontname": "Helvetica",
    "fontsize": "10.5",
    "fontcolor": "#202124",
    "imagescale": "true",
}

COMMON_EDGE_ATTR: dict[str, str] = {
    "fontname": "Helvetica",
    "fontsize": "9.5",
    "fontcolor": "#3C4043",
    "color": "#5F6368",
    "penwidth": "1.6",
    "arrowsize": "0.8",
}


def _cluster_attr(bgcolor: str, pencolor: str, fontsize: str = "12") -> dict[str, str]:
    """Return consistent Google Cloud Architecture Center cluster styling."""
    return {
        "style": "rounded,filled",
        "bgcolor": bgcolor,
        "pencolor": pencolor,
        "penwidth": "1.5",
        "fontname": "Helvetica Bold",
        "fontsize": fontsize,
        "fontcolor": "#202124",
        "labeljust": "l",
        "margin": "18",
    }


def generate_system_architecture(output_dir: Path) -> Path:
    """Render docs/diagrams/system_architecture.png with Official GCP Icons."""
    output_dir.mkdir(parents=True, exist_ok=True)
    base_path = output_dir / "system_architecture"

    graph_attr = {
        **COMMON_GRAPH_ATTR,
        "splines": "polyline",
        "nodesep": "0.55",
        "ranksep": "1.05",
    }

    with Diagram(
        "Google Cloud AI SRE Agent — End-to-End System Architecture",
        filename=str(base_path),
        outformat="png",
        show=False,
        direction="LR",
        graph_attr=graph_attr,
        node_attr=COMMON_NODE_ATTR,
        edge_attr=COMMON_EDGE_ATTR,
    ):
        # Column 1: Consumers
        with Cluster("1. Consumers", graph_attr=_cluster_attr("#F1F3F4", "#5F6368")):
            sre_users = Users("SRE Engineers\nCLI / Web / A2A")
            gemini_ent = AIHub("Gemini Enterprise\nManual Reg.")

        # Column 2a (below guardrails): Identity, Secrets & Skills
        with Cluster("Identity & Secrets", graph_attr=_cluster_attr("#FCE8E6", "#EA4335")):
            iam_auth = Iam("IAM & WIF\nADC Service Acct")
            secrets = SecretManager("Secret Manager\nRuntime Config")

        with Cluster("Agent Skills Registry", graph_attr=_cluster_attr("#F1F3F4", "#4285F4")):
            runtime_skills = ServiceCatalog("Runtime Skills\nRun / GKE / GCE")

        # Column 2: Vertex AI Agent Engine Runtime
        with Cluster(
            "2. Vertex AI Agent Engine (us-central1)",
            graph_attr=_cluster_attr("#E8F0FE", "#1A73E8"),
        ):
            guardrails = SecurityCommandCenter("Guardrails, PII\n& HITL Gate")
            agent_core = VertexAI("ADK Multi-Agent\nPro + Flash")

            with Cluster(
                "Governed Tool Adapters",
                graph_attr={**_cluster_attr("#FFFFFF", "#4285F4", "11"), "labelloc": "b", "labeljust": "c"},
            ):
                mcp_adapter = APIGateway("MCP Client Layer\nStreamable HTTP")
                sre_tools = Code("Read-Only SRE Tools\nStrict Schemas")
                obs_hooks = SDK("Audit, Support\n& Memory Hooks")

        # Column 3 & 4: Three horizontally layered, planar integration domains
        with Cluster(
            "3A. MCP Servers (ADC Service Account)",
            graph_attr=_cluster_attr("#E4F7FB", "#12B5CB"),
        ):
            dev_docs_mcp = Endpoints("Developer Knowledge\nMCP Server")
            mon_mcp = Monitoring("Cloud Monitoring\nMCP (PromQL)")

        with Cluster(
            "3B. Target GCP Architectures (Strictly Read-Only)",
            graph_attr=_cluster_attr("#E6F4EA", "#34A853"),
        ):
            with Cluster(
                "Compute & Backing Databases",
                graph_attr=_cluster_attr("#FFFFFF", "#34A853", "11"),
            ):
                gke = GKE("GKE Zonal / Reg\n& Multi-Regional")
                cloud_run = Run("Cloud Run\nServices & Jobs")
                gce = GCE("GCE Standalone\n& Autoscaling MIG")
                backing_db = SQL("Backing Databases\nCloud SQL (All 3)")

            with Cluster(
                "Shared Networking, Eventing & Hybrid",
                graph_attr=_cluster_attr("#FFFFFF", "#34A853", "11"),
            ):
                gke_hybrid = GKEOnPrem("Hybrid Fleet\n& Config Sync")
                pubsub = PubSub("Pub/Sub Eventing\nRun & GKE")
                cloud_lb = LoadBalancing("Cloud LB & NEGs\nGCE MIG & Run")

        with Cluster(
            "3C. Observability, Support, State & Telemetry",
            graph_attr=_cluster_attr("#FEF7E0", "#FBBC04"),
        ):
            support = Support("Cloud Support\nUser & Proactive")
            memory_store = Storage("Persistent State\nSQLite / Memory Bank")
            logging = Logging("Cloud Logging\n& JSON Audit")
            gcs_logs = GCS("GCS Telemetry\nBucket")
            bq_analytics = BigQuery("BigQuery OTel\nAnalytics")

        # Col 1 -> Col 2a -> Col 2b (strict e->w ports so arrows never touch node labels)
        sre_users >> Edge(label="Query", color="#1A73E8", tailport="e", headport="w") >> guardrails
        gemini_ent >> Edge(label="ADK / A2A", color="#1A73E8", tailport="e", headport="w") >> guardrails
        guardrails >> Edge(label="Safe Prompt", color="#1A73E8", tailport="e", headport="w") >> agent_core
        runtime_skills >> Edge(label="SKILL.md", style="dashed", color="#4285F4", tailport="e", headport="w") >> agent_core
        iam_auth >> Edge(label="ADC Token", style="dashed", color="#5F6368", tailport="e", headport="w") >> agent_core
        secrets >> Edge(label="Config", style="dashed", color="#EA4335", tailport="e", headport="w") >> agent_core

        # Col 2b -> Col 2c (3 clean symmetric adapter edges)
        agent_core >> Edge(label="MCP", color="#12B5CB", tailport="e", headport="w") >> mcp_adapter
        agent_core >> Edge(label="Inspect", color="#188038", tailport="e", headport="w") >> sre_tools
        agent_core >> Edge(label="Telemetry", color="#E37400", tailport="e", headport="w") >> obs_hooks

        # Col 2c -> Col 3A (MCP Servers)
        mcp_adapter >> Edge(label="Docs MCP", color="#12B5CB", tailport="e", headport="w") >> dev_docs_mcp
        mcp_adapter >> Edge(label="PromQL / Alerts", color="#12B5CB", tailport="e", headport="w") >> mon_mcp

        # Col 2c -> Col 3B (Target GCP Architectures — planar, zero crossings)
        sre_tools >> Edge(label="GKE / Fleet", color="#188038", tailport="e", headport="w") >> gke
        sre_tools >> Edge(label="Run API", color="#188038", tailport="e", headport="w") >> cloud_run
        sre_tools >> Edge(label="GCE / MIG", color="#188038", tailport="e", headport="w") >> gce
        sre_tools >> Edge(label="Cloud SQL", color="#188038", tailport="e", headport="w") >> backing_db

        gke >> Edge(color="#34A853", tailport="e", headport="w") >> gke_hybrid
        gke >> Edge(color="#34A853", tailport="e", headport="w") >> pubsub
        cloud_run >> Edge(color="#34A853", tailport="e", headport="w") >> pubsub
        cloud_run >> Edge(color="#34A853", tailport="e", headport="w") >> cloud_lb
        gce >> Edge(color="#34A853", tailport="e", headport="w") >> cloud_lb

        # Col 2c -> Col 3C (Observability, Support & State)
        obs_hooks >> Edge(label="Open Cases", color="#E37400", tailport="e", headport="w") >> support
        obs_hooks >> Edge(label="Async Memory", style="dashed", color="#4285F4", tailport="e", headport="w") >> memory_store
        obs_hooks >> Edge(label="Logs & Audit", color="#E37400", tailport="e", headport="w") >> logging
        logging >> Edge(label="OTel Sink", color="#E37400", tailport="e", headport="w") >> gcs_logs
        logging >> Edge(label="BQ Views", color="#E37400", tailport="e", headport="w") >> bq_analytics

    return output_dir / "system_architecture.png"


def generate_multi_agent_orchestration(output_dir: Path) -> Path:
    """Render docs/diagrams/multi_agent_orchestration.png with Official GCP Icons."""
    output_dir.mkdir(parents=True, exist_ok=True)
    base_path = output_dir / "multi_agent_orchestration"

    graph_attr = {
        **COMMON_GRAPH_ATTR,
        "splines": "polyline",
        "nodesep": "0.65",
        "ranksep": "0.95",
    }

    with Diagram(
        "Google Cloud AI SRE Agent — Multi-Agent Orchestration & AgentOps Flow",
        filename=str(base_path),
        outformat="png",
        show=False,
        direction="LR",
        graph_attr=graph_attr,
        node_attr=COMMON_NODE_ATTR,
        edge_attr=COMMON_EDGE_ATTR,
    ):
        with Cluster("1. Ingress & Policy", graph_attr=_cluster_attr("#FCE8E6", "#EA4335")):
            query_in = Users("SRE Query\n(Multi-Project)")
            sec_plugin = SecurityCommandCenter("Security Guardrail\n& Compaction")

        with Cluster("2. Coordinator (Pro)", graph_attr=_cluster_attr("#E8F0FE", "#4285F4")):
            coordinator = VertexAI("Root Coordinator\nGemini 2.5 Pro")
            skill_loader = SDK("Runtime Skill Loader\nRun / GKE / GCE")

        with Cluster(
            "3. Sequential Investigation Pipeline (ADK SequentialAgent)",
            graph_attr=_cluster_attr("#E8F0FE", "#1A73E8"),
        ):
            planner = VertexAI("Stage 1: Planner\nGemini 2.5 Pro")

            with Cluster(
                "Stage 2: Parallel Gatherers (Gemini 2.5 Flash)",
                graph_attr=_cluster_attr("#E4F7FB", "#12B5CB", "11"),
            ):
                runtime_diag = KubernetesEngine("Runtime Diagnostics\nRun / GKE / GCE")
                obs_support = Monitoring("Observability & Support\nPromQL / Logs / Cases")
                docs_ground = Endpoints("Docs Grounding\nDev Knowledge MCP")

            synthesizer = VertexAI("Stage 3: Synthesizer\nGemini 2.5 Pro")

        with Cluster(
            "4. Verification & Out-of-Band HITL",
            graph_attr=_cluster_attr("#FCE8E6", "#EA4335"),
        ):
            self_eval = SecurityCommandCenter("Self-Eval Guardrail\nGrounding & PII")
            hitl_gate = Iam("Out-of-Band HITL\nHard Stop Gate")

        with Cluster(
            "5. Async Memory & Audit Telemetry",
            graph_attr=_cluster_attr("#FEF7E0", "#FBBC04"),
        ):
            async_memory = Storage("Async Consolidator\nSQLite / Memory Bank")
            audit_trace = Logging("JSON Intent/Outcome\n& Cloud Trace OTel")

        with Cluster(
            "6. CI/CD & Registry Governance",
            graph_attr=_cluster_attr("#F1F3F4", "#5F6368"),
        ):
            gh_actions = GithubActions("GitHub Actions\n3 CI/CD Pipelines")
            registry_deploy = Build("Agent Registry &\nAgent Engine")

        # Main Orchestration Spine
        query_in >> Edge(label="Input", color="#EA4335") >> sec_plugin
        sec_plugin >> Edge(label="Safe Context", color="#1A73E8") >> coordinator
        coordinator >> Edge(label="Delegate", color="#1A73E8") >> planner
        skill_loader >> Edge(label="SKILL.md", style="dashed", color="#1A73E8") >> planner

        # Parallel Fan-Out & Fan-In (Flash)
        planner >> Edge(label="Flash Route", color="#12B5CB") >> runtime_diag
        planner >> Edge(label="Flash Route", color="#12B5CB") >> obs_support
        planner >> Edge(label="Flash Route", color="#12B5CB") >> docs_ground

        runtime_diag >> Edge(label="Findings", color="#12B5CB") >> synthesizer
        obs_support >> Edge(label="Signals", color="#12B5CB") >> synthesizer
        docs_ground >> Edge(label="Citations", color="#12B5CB") >> synthesizer

        # Post-Synthesis Guardrails & Out-of-Band HITL
        synthesizer >> Edge(label="RCA Draft", color="#EA4335") >> self_eval
        self_eval >> Edge(label="Remediation Stop", color="#D93025", style="bold") >> hitl_gate

        # Async Memory & OTel Audit Hooks
        self_eval >> Edge(label="Async Persist", style="dashed", color="#E37400") >> async_memory
        self_eval >> Edge(label="PII-Scrubbed", style="dashed", color="#E37400") >> audit_trace

        # Independent CI/CD Governance Flow (clean left-aligned lane)
        gh_actions >> Edge(label="WIF + Evals", color="#5F6368") >> registry_deploy

    return output_dir / "multi_agent_orchestration.png"


def generate_deployment_single_project(output_dir: Path) -> Path:
    """Render docs/diagrams/deployment_single_project.png with Official GCP Icons."""
    output_dir.mkdir(parents=True, exist_ok=True)
    base_path = output_dir / "deployment_single_project"

    graph_attr = {
        **COMMON_GRAPH_ATTR,
        "splines": "polyline",
        "nodesep": "0.65",
        "ranksep": "0.98",
        "pad": "0.45",
    }

    with Diagram(
        "Google Cloud AI SRE Agent — Single-Project Deployment Architecture (single-project/)",
        filename=str(base_path),
        outformat="png",
        show=False,
        direction="LR",
        graph_attr=graph_attr,
        node_attr=COMMON_NODE_ATTR,
        edge_attr=COMMON_EDGE_ATTR,
    ):
        with Cluster(
            "1. GitHub Repository & Mode-Aware CI/CD",
            graph_attr=_cluster_attr("#F1F3F4", "#5F6368"),
        ):
            tf_iac = Terraform("Terraform IaC\nsingle-project/\n(Opt-In CI/CD)")
            gh_config = Github(
                "GitHub Repo Config\nmanage_github_actions_config\n(github.tf or Manual Output)"
            )
            gh_actions = GithubActions(
                "GitHub Actions\n3 Shared Workflows\n(Skips Staging)"
            )

        with Cluster(
            "2. Single GCP Project (var.project_id • us-central1)",
            graph_attr={
                **_cluster_attr("#F8F9FA", "#4285F4", "13"),
                "penwidth": "2.0",
                "margin": "22",
            },
        ):
            with Cluster(
                "2A. Opt-In CI/CD Identity (enable_github_cicd = true)",
                graph_attr=_cluster_attr("#FCE8E6", "#EA4335", "11.5"),
            ):
                wif = Iam("GitHub OIDC WIF\nattribute.repository ==\nowner/repo")
                cicd_sa = Iam("cicd_runner_sa\n<name>-cb\n(7 Least-Privilege Roles)")

            with Cluster(
                "2B. Build, Skills & Registration",
                graph_attr=_cluster_attr("#E4F7FB", "#12B5CB", "11.5"),
            ):
                agent_registry = ServiceCatalog("Agent Registry\n(Skill ZIPs)")
                cloud_build = Build("Cloud Build &\nArtifact Registry")
                gemini_ent = AIHub("Gemini Enterprise\n(Manual ADK / A2A)")

            with Cluster(
                "2C. Production Runtime & Telemetry",
                graph_attr=_cluster_attr("#E8F0FE", "#1A73E8", "11.5"),
            ):
                agent_engine = VertexAI("Vertex AI Agent Engine\n(Production)")
                app_sa = Iam("app_sa (<name>-app)\nRead-Only SRE")
                secret_mgr = SecretManager("Secret Manager\nRuntime Config")
                gcs_otel = GCS("GCS Bucket\nOTel Telemetry")
                bq_otel = BigQuery("BigQuery\nOTel Views")

        # Col 1 -> Col 2 -> Col 3 (GitHub Repo & Mode-Aware CI/CD)
        tf_iac >> Edge(
            label="Opt-in github.tf\nor tf output",
            style="dashed",
            color="#5F6368",
            tailport="e",
            headport="w",
        ) >> gh_config
        gh_config >> Edge(
            label="3 Secrets + 5 Vars\nproduction Env",
            color="#5F6368",
            tailport="e",
            headport="w",
        ) >> gh_actions

        # Col 3 -> Col 4 -> Col 5 (Keyless OIDC WIF Trust Boundary)
        gh_actions >> Edge(
            label="OIDC JWT",
            color="#EA4335",
            penwidth="1.8",
            tailport="e",
            headport="w",
        ) >> wif
        wif >> Edge(
            label="Impersonate\n(Keyless)",
            color="#EA4335",
            penwidth="1.8",
            tailport="e",
            headport="w",
        ) >> cicd_sa

        # Col 5 -> Col 6 (Build, Skills & Manual Registration)
        cicd_sa >> Edge(
            label="Skill ZIPs\n ",
            color="#12B5CB",
            tailport="e",
            headport="w",
        ) >> agent_registry
        cicd_sa >> Edge(
            label="Build & Push",
            color="#12B5CB",
            weight="3",
            tailport="e",
            headport="w",
        ) >> cloud_build
        cicd_sa >> Edge(
            label="Manual Reg.\n ",
            style="dashed",
            color="#12B5CB",
            tailport="e",
            headport="w",
        ) >> gemini_ent

        # Col 6 -> Col 7 (Direct Production Deployment & Registration — Skips Staging)
        cloud_build >> Edge(
            label="Deploy Prod\n(Skips Staging)",
            color="#1A73E8",
            penwidth="2.0",
            weight="3",
            tailport="e",
            headport="w",
        ) >> agent_engine
        gemini_ent >> Edge(
            label="ADK / A2A\n ",
            style="dashed",
            color="#1A73E8",
            tailport="e",
            headport="w",
        ) >> agent_engine

        # Col 7 -> Col 8 -> Col 9 (Production Runtime Identity, Config & Telemetry)
        agent_engine >> Edge(
            label="  Runs As",
            style="dashed",
            color="#EA4335",
            tailport="e",
            headport="w",
        ) >> app_sa
        agent_engine >> Edge(
            label="Reads Config",
            style="dashed",
            color="#EA4335",
            weight="3",
            tailport="e",
            headport="w",
        ) >> secret_mgr
        agent_engine >> Edge(
            label="OTel Logs  ",
            color="#E37400",
            tailport="e",
            headport="w",
        ) >> gcs_otel
        gcs_otel >> Edge(
            label="External Table",
            color="#E37400",
            tailport="e",
            headport="w",
        ) >> bq_otel

    return output_dir / "deployment_single_project.png"


def generate_deployment_enterprise_cicd(output_dir: Path) -> Path:
    """Render docs/diagrams/deployment_enterprise_cicd.png with Official GCP Icons."""
    output_dir.mkdir(parents=True, exist_ok=True)
    base_path = output_dir / "deployment_enterprise_cicd"

    graph_attr = {
        **COMMON_GRAPH_ATTR,
        "splines": "polyline",
        "nodesep": "0.58",
        "ranksep": "1.02",
        "pad": "0.45",
    }

    with Diagram(
        "Google Cloud AI SRE Agent — 3-Project Enterprise Deployment Architecture (cicd/)",
        filename=str(base_path),
        outformat="png",
        show=False,
        direction="LR",
        graph_attr=graph_attr,
        node_attr=COMMON_NODE_ATTR,
        edge_attr=COMMON_EDGE_ATTR,
    ):
        with Cluster(
            "1. GitHub Repository & Mode-Aware CI/CD",
            graph_attr=_cluster_attr("#F1F3F4", "#5F6368"),
        ):
            tf_iac = Terraform("Terraform IaC\ncicd/")
            gh_config = Github(
                "GitHub Repo Config\nVars, Secrets, staging +\nproduction Envs"
            )
            gh_actions = GithubActions(
                "GitHub Actions\nTest → Staging →\nProduction"
            )

        with Cluster(
            "2. Project 1: CI/CD Runner (cicd_runner_project_id)",
            graph_attr={**_cluster_attr("#FCE8E6", "#EA4335"), "margin": "22"},
        ):
            wif = Iam("GitHub OIDC WIF\nattribute.repository ==\nowner/repo")
            cicd_sa = Iam("cicd_runner_sa\n<name>-cb\n(Cross-Project Deploy)")
            cloud_build = Build("Cloud Build &\nArtifact Registry")

        with Cluster(
            "3A. Project 2: Staging (staging_project_id) — Isolated Blast Radius",
            graph_attr=_cluster_attr("#FEF7E0", "#FBBC04"),
        ):
            staging_engine = VertexAI("Vertex AI Agent Engine\n(Staging)")
            staging_gcs = GCS("GCS Bucket\n(Staging OTel)")
            staging_secrets = SecretManager("Secret Manager\n(Staging Config)")
            staging_sa = Iam("app_sa (staging)\nRead-Only SRE")
            staging_bq = BigQuery("BigQuery\n(Staging Views)")

        with Cluster(
            "3B. Project 3: Production (prod_project_id) — Isolated Blast Radius",
            graph_attr=_cluster_attr("#E6F4EA", "#34A853"),
        ):
            with Cluster(
                "Production Runtime & Telemetry",
                graph_attr=_cluster_attr("#FFFFFF", "#34A853", "11"),
            ):
                prod_engine = VertexAI("Vertex AI Agent Engine\n(Production)")
                prod_gcs = GCS("GCS Bucket\n(Prod OTel)")
                prod_secrets = SecretManager("Secret Manager\n(Prod Config)")
                prod_sa = Iam("app_sa (prod)\nRead-Only SRE")
                prod_bq = BigQuery("BigQuery\n(Prod Views)")

            with Cluster(
                "Skills & Enterprise Registration",
                graph_attr=_cluster_attr("#E4F7FB", "#12B5CB", "11"),
            ):
                agent_registry = ServiceCatalog("Agent Registry\n(Skill ZIPs)")
                gemini_ent = AIHub("Gemini Enterprise\n(Manual ADK / A2A)")

        # Col 1 -> Col 2 -> Col 3 (GitHub Repo & Mode-Aware CI/CD)
        tf_iac >> Edge(
            label="github.tf\nBootstrap",
            color="#5F6368",
            weight="5",
            tailport="e",
            headport="w",
        ) >> gh_config
        gh_config >> Edge(
            label="STAGING + PROD\nVars & Secrets",
            color="#5F6368",
            weight="5",
            tailport="e",
            headport="w",
        ) >> gh_actions

        # Col 3 -> Col 4 -> Col 5 -> Col 6 (Project 1: CI/CD Runner)
        gh_actions >> Edge(
            label="OIDC JWT",
            color="#EA4335",
            penwidth="1.8",
            weight="5",
            tailport="e",
            headport="w",
        ) >> wif
        wif >> Edge(
            label="Impersonate\n(Keyless)",
            color="#EA4335",
            penwidth="1.8",
            weight="5",
            tailport="e",
            headport="w",
        ) >> cicd_sa
        cicd_sa >> Edge(
            label="Build & Push",
            color="#12B5CB",
            weight="6",
            tailport="e",
            headport="w",
        ) >> cloud_build

        # Cross-project Deployments (Staging -> Production Promotion, Zero Runtime Coupling)
        cloud_build >> Edge(
            label="1. Deploy Staging\n(staging Env)",
            color="#E37400",
            penwidth="2.0",
            weight="4",
            tailport="e",
            headport="w",
        ) >> staging_engine
        cloud_build >> Edge(
            label="2. Deploy Prod\n(After Staging Pass)",
            color="#188038",
            penwidth="2.0",
            weight="4",
            tailport="e",
            headport="w",
        ) >> prod_engine

        # Skills & Manual Gemini Enterprise Registration into Production
        cicd_sa >> Edge(
            label="  Skill ZIPs",
            color="#12B5CB",
            weight="1",
            tailport="e",
            headport="w",
        ) >> agent_registry
        cicd_sa >> Edge(
            label="  Manual Reg.",
            style="dashed",
            color="#12B5CB",
            weight="1",
            tailport="e",
            headport="w",
        ) >> gemini_ent

        # Project 2: Staging Runtime Identity, Config & Telemetry
        staging_engine >> Edge(
            label="OTel Logs  ",
            color="#E37400",
            tailport="e",
            headport="w",
        ) >> staging_gcs
        staging_engine >> Edge(
            label="Reads Config",
            style="dashed",
            color="#EA4335",
            weight="5",
            tailport="e",
            headport="w",
        ) >> staging_secrets
        staging_engine >> Edge(
            label="  Runs As",
            style="dashed",
            color="#EA4335",
            tailport="e",
            headport="w",
        ) >> staging_sa
        staging_gcs >> Edge(
            label="External Table",
            color="#E37400",
            tailport="e",
            headport="w",
        ) >> staging_bq

        # Project 3: Production Runtime Identity, Config & Telemetry
        prod_engine >> Edge(
            label="OTel Logs  ",
            color="#188038",
            tailport="e",
            headport="w",
        ) >> prod_gcs
        prod_engine >> Edge(
            label="Reads Config",
            style="dashed",
            color="#EA4335",
            weight="5",
            tailport="e",
            headport="w",
        ) >> prod_secrets
        prod_engine >> Edge(
            label="  Runs As",
            style="dashed",
            color="#EA4335",
            tailport="e",
            headport="w",
        ) >> prod_sa
        prod_gcs >> Edge(
            label="External Table",
            color="#188038",
            tailport="e",
            headport="w",
        ) >> prod_bq

    return output_dir / "deployment_enterprise_cicd.png"


def build_argument_parser() -> argparse.ArgumentParser:
    """Create CLI argument parser for diagram generation."""
    parser = argparse.ArgumentParser(
        description="Generate Official GCP Icon PNG architecture diagrams."
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("docs/diagrams"),
        help="Destination directory for rendered PNG diagrams.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint."""
    parser = build_argument_parser()
    args = parser.parse_args(argv)

    sys_png = generate_system_architecture(args.output_dir)
    orch_png = generate_multi_agent_orchestration(args.output_dir)
    single_png = generate_deployment_single_project(args.output_dir)
    enterprise_png = generate_deployment_enterprise_cicd(args.output_dir)

    for path in (sys_png, orch_png, single_png, enterprise_png):
        if not path.is_file() or path.stat().st_size == 0:
            sys.stderr.write(f"ERROR: Failed to generate diagram: {path}\n")
            return 1
        sys.stdout.write(f"Generated diagram: {path.as_posix()} ({path.stat().st_size} bytes)\n")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
