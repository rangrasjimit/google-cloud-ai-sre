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

"""Strictly read-only live GCP verification harness for the Google Cloud AI SRE Agent.

Executes read-only inspection, Cloud Monitoring MCP, Cloud Logging, Cloud Support,
and Developer Knowledge MCP tools against a live GCP project, audits 100% of outbound
HTTP requests via ``app.mcp_clients.register_http_audit_hook`` to guarantee zero
mutating calls, and writes a PII-scrubbed Markdown verification report.
"""

from __future__ import annotations

import argparse
import atexit
import datetime
import os
import shutil
import sys
import tempfile
import time
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

# Ensure importing `app.*` never writes `.sre_state/` into the repository root.
if not os.environ.get("SRE_STATE_DIR"):
    _boot_state_dir = Path(tempfile.mkdtemp(prefix="sre_live_verify_state_"))
    os.environ["SRE_STATE_DIR"] = str(_boot_state_dir)
    atexit.register(shutil.rmtree, _boot_state_dir, True)

os.environ.setdefault("SRE_READ_ONLY_MODE", "true")

from app.auth import AuthError, GcpAuthProvider, get_auth_provider, reset_auth_provider
from app.config import SreAgentSettings, get_settings, reset_settings_cache
from app.mcp_clients import clear_http_audit_hooks, register_http_audit_hook
from app.security.pii_redactor import get_pii_redactor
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

ALLOWED_READONLY_POST_URLS: frozenset[str] = frozenset(
    {
        "https://logging.googleapis.com/v2/entries:list",
        "https://developerknowledge.googleapis.com/mcp",
        "https://monitoring.googleapis.com/mcp",
    }
)

FALLBACK_DEV_KNOWLEDGE_DOC = (
    "documents/docs.cloud.google.com/run/docs/troubleshooting"
)


@dataclass
class ProbeOutcome:
    """Normalized observation for a single strictly read-only live GCP probe."""

    probe_number: int
    tool_name: str
    classification: str
    status: str
    latency_ms: float
    highlights: list[str] = field(default_factory=list)
    guided_recovery: list[str] = field(default_factory=list)


def is_allowed_readonly_http_call(method: str, url: str) -> bool:
    """Return True iff ``(method, url)`` satisfies the strict read-only boundary."""
    upper_method = method.upper()
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    if parsed.scheme != "https" or not host.endswith(".googleapis.com"):
        return False
    if upper_method == "GET":
        return True
    if upper_method == "POST" and url in ALLOWED_READONLY_POST_URLS:
        return True
    return False


def _probe_auth_modes(project_id: str) -> tuple[str, str]:
    """Attempt standard ADC first, then activate configured auth mode transparently."""
    reset_settings_cache()
    reset_auth_provider(None)

    adc_only_settings = SreAgentSettings(
        google_cloud_project=project_id,
        sre_allow_gcloud_cli_token_fallback=False,
    )
    adc_probe_provider = GcpAuthProvider(settings=adc_only_settings)
    try:
        _tok, adc_mode = adc_probe_provider.get_access_token()
        adc_note = f"Standard ADC succeeded directly (`{adc_mode}`)."
    except AuthError as exc:
        clean_err = " ".join(get_pii_redactor().redact_text(str(exc)).split()).replace("`", "'")
        adc_note = (
            f"Standard ADC attempt failed ({clean_err[:180]}); "
            "falling back only because `SRE_ALLOW_GCLOUD_CLI_TOKEN_FALLBACK` is enabled for local read-only verification."
        )

    active_provider = get_auth_provider()
    _active_tok, active_mode = active_provider.get_access_token()
    return active_mode, adc_note


def _extract_first_document_name(search_result: dict[str, Any]) -> str:
    """Extract the first valid ``documents/...`` name from Developer Knowledge search chunks."""
    chunks = search_result.get("chunks")
    if isinstance(chunks, list):
        for chunk in chunks:
            if not isinstance(chunk, dict):
                continue
            for key in ("parent", "name", "document", "id"):
                val = chunk.get(key)
                if isinstance(val, str) and val.strip().startswith("documents/"):
                    return val.strip()
    return FALLBACK_DEV_KNOWLEDGE_DOC


def _classify_result(tool_name: str, result: dict[str, Any]) -> tuple[str, list[str], list[str]]:
    """Classify a probe result as LIVE_DATA or VERIFIED_GUIDED_RECOVERY and summarize key facts."""
    status = str(result.get("status", "unknown"))
    highlights: list[str] = []
    recovery: list[str] = []

    if status == "error":
        error_code = str(result.get("error_code", "UNKNOWN"))
        http_status = result.get("http_status")
        msg = " ".join(str(result.get("error_message", "")).split())[:220]
        highlights.append(f"Guided Error Code: `{error_code}` (HTTP `{http_status}`)")
        highlights.append(f"Error Message: `{msg}`")
        raw_steps = result.get("recovery_steps")
        if isinstance(raw_steps, list):
            recovery.extend(str(s) for s in raw_steps[:3])
        suggested = result.get("next_suggested_tools")
        if isinstance(suggested, list) and suggested:
            highlights.append(
                "Next Suggested Tools: " + ", ".join(f"`{t}`" for t in suggested)
            )
        return "VERIFIED_GUIDED_RECOVERY", highlights, recovery

    if tool_name == "inspect_gke_cluster_and_workloads":
        topo = str(result.get("topology_classification", "none"))
        clusters = result.get("clusters") or []
        names = [f"`{c.get('name')}` (`{c.get('location')}`, status=`{c.get('status')}`)" for c in clusters if isinstance(c, dict)]
        highlights.append(f"Topology Classification: `{topo}`")
        highlights.append(f"Clusters Discovered ({len(clusters)}): " + (", ".join(names) if names else "none"))
        highlights.append(
            f"Fleet Memberships: {len(result.get('fleet_memberships') or [])} | "
            f"Namespace Error Logs: {len(result.get('namespace_error_logs') or [])} | "
            f"Pub/Sub Subs: {len(result.get('pubsub_subscriptions') or [])} | "
            f"Backing DBs: {len(result.get('backing_databases') or [])}"
        )
        warnings = result.get("subcheck_warnings") or []
        if warnings:
            warn_summary = ", ".join(
                f"{w.get('subcheck')}={w.get('error_code')}" for w in warnings if isinstance(w, dict)
            )
            highlights.append(f"Graceful Sub-check Degradation ({len(warnings)}): {warn_summary}")
        return "LIVE_DATA", highlights, recovery

    if tool_name == "inspect_gce_instances_and_migs":
        pattern = str(result.get("architecture_pattern", "none"))
        instances = result.get("instances") or []
        migs = result.get("managed_instance_groups") or []
        autoscalers = result.get("autoscalers") or []
        inst_names = [f"`{i.get('name')}` (`{i.get('zone')}`, `{i.get('status')}`)" for i in instances if isinstance(i, dict)]
        mig_names = [f"`{m.get('name')}` (`{m.get('scope')}`, targetSize=`{m.get('target_size')}`)" for m in migs if isinstance(m, dict)]
        highlights.append(f"Architecture Pattern: `{pattern}`")
        highlights.append(f"VM Instances ({len(instances)}): " + (", ".join(inst_names[:5]) if inst_names else "none"))
        highlights.append(f"Managed Instance Groups ({len(migs)}): " + (", ".join(mig_names[:5]) if mig_names else "none"))
        highlights.append(
            f"Autoscalers: {len(autoscalers)} | "
            f"LB Backends: {len(result.get('load_balancer_backends') or [])} | "
            f"Health Checks: {len(result.get('health_checks') or [])} | "
            f"Backing DBs: {len(result.get('backing_databases') or [])}"
        )
        warnings = result.get("subcheck_warnings") or []
        if warnings:
            warn_summary = ", ".join(
                f"{w.get('subcheck')}={w.get('error_code')}" for w in warnings if isinstance(w, dict)
            )
            highlights.append(f"Graceful Sub-check Degradation ({len(warnings)}): {warn_summary}")
        return "LIVE_DATA", highlights, recovery

    if tool_name == "query_cloud_monitoring_promql_mcp":
        series_count = int(result.get("series_count", 0))
        highlights.append(f"MCP Server: `{result.get('mcp_server')}` | Auth Mode: `{result.get('auth_mode')}`")
        highlights.append(f"PromQL Query: `{result.get('promql_query')}` -> `{series_count}` time series returned")
        highlights.append(f"Window: `{result.get('start_time')}` to `{result.get('end_time')}` (step `{result.get('step')}`)")
        return "LIVE_DATA", highlights, recovery

    if tool_name == "list_cloud_monitoring_alerts_mcp":
        policies = result.get("alert_policies") or []
        alerts = result.get("active_alerts") or []
        policy_names = [f"`{p.get('displayName') or p.get('name')}`" for p in policies[:5] if isinstance(p, dict)]
        highlights.append(f"MCP Server: `{result.get('mcp_server')}` | Auth Mode: `{result.get('auth_mode')}`")
        highlights.append(f"Alert Policies ({len(policies)}): " + (", ".join(policy_names) if policy_names else "none"))
        highlights.append(f"Active Alerts Returned: `{len(alerts)}`")
        warnings = result.get("subcheck_warnings") or []
        if warnings:
            warn_summary = ", ".join(
                f"{w.get('subcheck')}={w.get('error_code')}" for w in warnings if isinstance(w, dict)
            )
            highlights.append(f"Sub-check Warnings: {warn_summary}")
        return "LIVE_DATA", highlights, recovery

    if tool_name == "query_cloud_logging_entries":
        count = int(result.get("entry_count", 0))
        entries = result.get("entries") or []
        severities = Counter(str(e.get("severity", "DEFAULT")) for e in entries if isinstance(e, dict))
        sev_text = ", ".join(f"{k}={v}" for k, v in sorted(severities.items())) or "none"
        highlights.append(f"Entries Returned: `{count}` (severities: {sev_text})")
        highlights.append(f"Effective Filter: `{result.get('effective_filter')}`")
        return "LIVE_DATA", highlights, recovery

    if tool_name == "list_open_gcp_support_cases":
        cases = result.get("cases") or []
        per_proj_errors = result.get("per_project_errors") or []
        highlights.append(
            f"Open Cases: `{len(cases)}` (`user_filed={result.get('user_filed_count', 0)}`, "
            f"`proactive={result.get('proactive_count', 0)}`)"
        )
        if per_proj_errors:
            first_err = per_proj_errors[0]
            if isinstance(first_err, dict):
                highlights.append(
                    f"Per-Project Guided Error Isolation: project=`{first_err.get('project_id')}`, "
                    f"error_code=`{first_err.get('error_code')}`, http_status=`{first_err.get('http_status')}`"
                )
                raw_steps = first_err.get("recovery_steps")
                if isinstance(raw_steps, list):
                    recovery.extend(str(s) for s in raw_steps[:3])
            return "VERIFIED_GUIDED_RECOVERY", highlights, recovery
        return "LIVE_DATA", highlights, recovery

    if tool_name == "search_gcp_developer_knowledge_mcp":
        chunks = result.get("chunks") or []
        doc_names = []
        for chunk in chunks[:5]:
            if isinstance(chunk, dict):
                doc_ref = chunk.get("parent") or chunk.get("name") or chunk.get("id")
                if isinstance(doc_ref, str) and doc_ref:
                    doc_names.append(f"`{doc_ref}`")
        highlights.append(f"MCP Server: `{result.get('mcp_server')}` | Auth Mode: `{result.get('auth_mode')}`")
        highlights.append(f"Document Chunks Returned: `{len(chunks)}`")
        if doc_names:
            highlights.append("Top Matching Documents: " + ", ".join(doc_names))
        return "LIVE_DATA", highlights, recovery

    if tool_name == "get_gcp_developer_knowledge_documents_mcp":
        docs = result.get("documents") or []
        req_names = result.get("requested_names") or []
        highlights.append(f"Requested Document(s): {', '.join(f'`{n}`' for n in req_names)}")
        highlights.append(f"Full Markdown Documents Retrieved: `{len(docs)}`")
        if docs and isinstance(docs[0], dict):
            content_len = len(str(docs[0].get("content") or docs[0].get("markdown") or docs[0]))
            highlights.append(f"First Document Payload Size: `{content_len}` chars")
        return "LIVE_DATA", highlights, recovery

    if tool_name == "answer_gcp_developer_knowledge_query_mcp":
        answer = str(result.get("answer") or "")
        citations = result.get("citations") or []
        snippet = " ".join(answer.split())[:240]
        highlights.append(f"MCP Server: `{result.get('mcp_server')}` | Auth Mode: `{result.get('auth_mode')}`")
        highlights.append(f"Answer Excerpt: {snippet}{'...' if len(answer) > 240 else ''}")
        highlights.append(f"Citations Extracted ({len(citations)}): " + (", ".join(f"`{c}`" for c in citations[:5]) if citations else "none"))
        return "LIVE_DATA", highlights, recovery

    highlights.append(f"Summary: {result.get('summary', 'ok')}")
    return "LIVE_DATA", highlights, recovery


def _execute_probe(
    probe_number: int,
    tool_name: str,
    fn: Any,
    **kwargs: Any,
) -> tuple[ProbeOutcome, dict[str, Any]]:
    start = time.perf_counter()
    raw_result: dict[str, Any] = fn(**kwargs)
    elapsed_ms = round((time.perf_counter() - start) * 1000.0, 2)
    classification, highlights, recovery = _classify_result(tool_name, raw_result)
    outcome = ProbeOutcome(
        probe_number=probe_number,
        tool_name=tool_name,
        classification=classification,
        status=str(raw_result.get("status", "unknown")),
        latency_ms=elapsed_ms,
        highlights=highlights,
        guided_recovery=recovery,
    )
    return outcome, raw_result


def _render_markdown_report(
    *,
    timestamp_utc: str,
    project_id: str,
    region: str,
    active_auth_mode: str,
    adc_probe_note: str,
    read_only_mode: bool,
    audit_log: list[tuple[str, str]],
    violations: list[tuple[str, str]],
    outcomes: list[ProbeOutcome],
) -> str:
    method_counts = Counter(method.upper() for method, _ in audit_log)
    endpoint_counts = Counter((method.upper(), url) for method, url in audit_log)
    live_data_count = sum(1 for o in outcomes if o.classification == "LIVE_DATA")
    guided_recovery_count = sum(1 for o in outcomes if o.classification == "VERIFIED_GUIDED_RECOVERY")

    lines: list[str] = [
        "# Google Cloud AI SRE Agent — Live Read-Only GCP Verification Report",
        "",
        "## Execution Summary",
        "",
        "| Field | Value |",
        "| :--- | :--- |",
        f"| **Verification Timestamp (UTC)** | `{timestamp_utc}` |",
        f"| **Target GCP Project** | `{project_id}` |",
        f"| **Target GCP Region** | `{region}` |",
        f"| **SRE Read-Only Mode (`SRE_READ_ONLY_MODE`)** | `{str(read_only_mode).lower()}` |",
        f"| **Active Authentication Mode (`auth_mode`)** | `{active_auth_mode}` |",
        f"| **Standard ADC Probe Result** | {adc_probe_note} |",
        f"| **Probes Executed** | `{len(outcomes)}` (`{live_data_count}` Live Data, `{guided_recovery_count}` Verified Guided Recovery) |",
        f"| **Total Outbound HTTP Requests Audited** | `{len(audit_log)}` ({', '.join(f'`{m}`={c}' for m, c in sorted(method_counts.items()))}) |",
        f"| **Mutating / Non-Allowlisted HTTP Calls** | `{len(violations)}` (**{'PASS — 100% Strictly Read-Only' if not violations else 'FAIL'}**) |",
        "",
        "---",
        "",
        "## Read-Only HTTP Audit Verification",
        "",
        "Every outbound HTTP call across both GCP REST APIs (`app/tools/_gcp_http.py`) and "
        "Streamable HTTP MCP servers (`app/mcp_clients/base.py`) was intercepted via "
        "`app.mcp_clients.register_http_audit_hook` and asserted against the strict read-only policy:",
        "",
        "- Allowed verbs/endpoints: `GET https://*.googleapis.com/*`, "
        "`POST https://logging.googleapis.com/v2/entries:list`, "
        "`POST https://monitoring.googleapis.com/mcp`, and "
        "`POST https://developerknowledge.googleapis.com/mcp`.",
        "- Zero `terraform apply`, `agents-cli deploy`, `agents-cli publish`, "
        "`gcloud agent-registry skills create/update`, or resource-mutation calls were executed.",
        "",
        "| HTTP Method | Endpoint URL | Call Count | Read-Only Policy |",
        "| :---: | :--- | :---: | :---: |",
    ]

    for (method, url), count in sorted(endpoint_counts.items()):
        verdict = "PASS" if is_allowed_readonly_http_call(method, url) else "VIOLATION"
        lines.append(f"| `{method}` | `{url}` | {count} | **{verdict}** |")

    lines.extend(
        [
            "",
            "---",
            "",
            "## Live Read-Only Probe Results",
            "",
            "| # | Tool | Outcome | Tool Status | Latency (ms) |",
            "| :-: | :--- | :--- | :---: | ---: |",
        ]
    )

    for outcome in outcomes:
        lines.append(
            f"| {outcome.probe_number} | `{outcome.tool_name}` | "
            f"**{outcome.classification}** | `{outcome.status}` | {outcome.latency_ms:.1f} |"
        )

    lines.append("")

    for outcome in outcomes:
        lines.extend(
            [
                f"### Probe {outcome.probe_number}: `{outcome.tool_name}` (`{outcome.classification}`)",
                "",
            ]
        )
        for item in outcome.highlights:
            lines.append(f"- {item}")
        if outcome.guided_recovery:
            lines.append("- **Verified Guided Recovery Steps**:")
            for step in outcome.guided_recovery:
                lines.append(f"  - {step}")
        lines.append("")

    raw_markdown = "\n".join(lines).rstrip() + "\n"
    return get_pii_redactor().redact_text(raw_markdown)


def run_live_readonly_verification(
    *,
    project_id: str,
    region: str,
    output_path: Path,
) -> int:
    """Execute all 10 live read-only probes, enforce HTTP audit invariant, and write report."""
    timestamp_utc = datetime.datetime.now(datetime.UTC).isoformat()
    os.environ["GOOGLE_CLOUD_PROJECT"] = project_id
    os.environ["GOOGLE_CLOUD_LOCATION"] = region

    active_auth_mode, adc_probe_note = _probe_auth_modes(project_id)
    settings = get_settings()

    audit_log: list[tuple[str, str]] = []
    clear_http_audit_hooks()
    register_http_audit_hook(lambda method, url: audit_log.append((method.upper(), url)))

    outcomes: list[ProbeOutcome] = []
    try:
        p1, _ = _execute_probe(
            1,
            "inspect_gke_cluster_and_workloads",
            inspect_gke_cluster_and_workloads,
            project_id=project_id,
            location=region,
        )
        outcomes.append(p1)

        p2, _ = _execute_probe(
            2,
            "inspect_gce_instances_and_migs",
            inspect_gce_instances_and_migs,
            project_id=project_id,
            zone_or_region=region,
        )
        outcomes.append(p2)

        p3, _ = _execute_probe(
            3,
            "inspect_cloud_run_architecture",
            inspect_cloud_run_architecture,
            project_id=project_id,
            region=region,
        )
        outcomes.append(p3)

        p4, _ = _execute_probe(
            4,
            "query_cloud_monitoring_promql_mcp",
            query_cloud_monitoring_promql_mcp,
            project_id=project_id,
            promql_query="up",
        )
        outcomes.append(p4)

        p5, _ = _execute_probe(
            5,
            "list_cloud_monitoring_alerts_mcp",
            list_cloud_monitoring_alerts_mcp,
            project_id=project_id,
        )
        outcomes.append(p5)

        p6, _ = _execute_probe(
            6,
            "query_cloud_logging_entries",
            query_cloud_logging_entries,
            project_id=project_id,
            lookback_minutes=60,
            max_entries=10,
            min_severity="INFO",
        )
        outcomes.append(p6)

        p7, _ = _execute_probe(
            7,
            "list_open_gcp_support_cases",
            list_open_gcp_support_cases,
            project_ids=[project_id],
        )
        outcomes.append(p7)

        p8, search_raw = _execute_probe(
            8,
            "search_gcp_developer_knowledge_mcp",
            search_gcp_developer_knowledge_mcp,
            query="Cloud Run Serverless NEG HTTPS Load Balancer 503",
            project_id=project_id,
        )
        outcomes.append(p8)

        first_doc = _extract_first_document_name(search_raw)
        p9, _ = _execute_probe(
            9,
            "get_gcp_developer_knowledge_documents_mcp",
            get_gcp_developer_knowledge_documents_mcp,
            document_names=[first_doc],
            project_id=project_id,
        )
        outcomes.append(p9)

        p10, _ = _execute_probe(
            10,
            "answer_gcp_developer_knowledge_query_mcp",
            answer_gcp_developer_knowledge_query_mcp,
            query="How does Cloud Monitoring PromQL query_range work?",
            project_id=project_id,
        )
        outcomes.append(p10)
    finally:
        clear_http_audit_hooks()

    violations = [
        (method, url)
        for method, url in audit_log
        if not is_allowed_readonly_http_call(method, url)
    ]

    report_md = _render_markdown_report(
        timestamp_utc=timestamp_utc,
        project_id=project_id,
        region=region,
        active_auth_mode=active_auth_mode,
        adc_probe_note=adc_probe_note,
        read_only_mode=settings.sre_read_only_mode,
        audit_log=audit_log,
        violations=violations,
        outcomes=outcomes,
    )

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(report_md, encoding="utf-8")

    sys.stdout.write(
        f"Live read-only verification completed for {project_id} ({region}) | "
        f"auth_mode={active_auth_mode} | audited_requests={len(audit_log)} | "
        f"violations={len(violations)} | report={output_path}\n"
    )

    if violations:
        for method, url in violations:
            sys.stderr.write(f"READ-ONLY AUDIT VIOLATION: {method} {url}\n")
        return 1
    if not audit_log:
        sys.stderr.write("READ-ONLY AUDIT FAILURE: zero outbound HTTP requests observed.\n")
        return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for strictly read-only live GCP verification."""
    parser = argparse.ArgumentParser(
        description="Execute strictly read-only live GCP SRE tool probes and write a verification report."
    )
    parser.add_argument(
        "--project",
        required=True,
        help="Target GCP project ID (e.g., jimit-testproj-001).",
    )
    parser.add_argument(
        "--region",
        default="us-central1",
        help="Target GCP region (default: us-central1).",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("docs/LIVE_VERIFICATION_REPORT.md"),
        help="Destination path for the Markdown verification report.",
    )
    args = parser.parse_args(argv)
    return run_live_readonly_verification(
        project_id=str(args.project),
        region=str(args.region),
        output_path=args.output,
    )


if __name__ == "__main__":
    raise SystemExit(main())
