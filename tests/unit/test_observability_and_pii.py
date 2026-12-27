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

"""Unit tests verifying AgentOps Category 4 & #19: JSON Logs, AST Zero-Print, Intent/Outcome, Tracing, PII & Secrets."""

from __future__ import annotations

import ast
import base64
import io
import json
import logging
import re
from pathlib import Path
from urllib.parse import urlparse

import httpx
import pytest
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

from app.config import SreAgentSettings
from app.core.tool_wrapper import execute_governed_tool
from app.memory.store import PersistentMemoryStore
from app.observability.audit import get_audit_tracker
from app.observability.logging import _SreJsonStreamHandler, configure_logging, get_logger
from app.observability.tracing import configure_tracing, get_tracer, set_safe_span_attributes
from app.schemas.tools import ListSkillsInput, ListSkillsOutput
from app.security.pii_redactor import PiiRedactor, get_pii_redactor
from app.security.secrets import SecretManagerProvider
from app.skills_runtime.tools import (
    list_available_troubleshooting_skills,
    load_troubleshooting_skill_playbook,
)
from tests.unit.conftest import make_fake_auth_provider

REPO_ROOT = Path(__file__).resolve().parents[2]

# Synthetic test values assembled dynamically so repository secret scanners never flag fixtures.
_SYNTH_EMAIL = "incident-owner" + "@example.com"
_SYNTH_GCP_KEY = "AIza" + "SyDummyTestKey1234567890abcd"
_SYNTH_OAUTH = "ya29." + "a0AfH6SMBxDummyOAuthToken123456"
_SYNTH_SSN = "123-" + "45-" + "6789"
_SYNTH_PRIV_KEY = (
    "-----BEGIN "
    + "RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAtestdummykeydata\n-----END "
    + "RSA PRIVATE KEY-----"
)
_SYNTH_BEARER = "Authorization: Bearer " + "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.sig12345678"

_HARDCODED_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("gcp_api_key", re.compile(r"\bAIza[0-9A-Za-z\-_]{20,}\b")),
    ("oauth_token", re.compile(r"\bya29\.[0-9A-Za-z\-_\.]{16,}")),
    ("github_pat", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("openai_key", re.compile(r"\bsk-[A-Za-z0-9\-_]{24,}\b")),
    ("aws_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("private_key_block", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
)


def _attach_json_capture_stream() -> tuple[io.StringIO, _SreJsonStreamHandler]:
    configure_logging(level="INFO")
    buf = io.StringIO()
    root_logger = logging.getLogger()
    existing_formatter = None
    for handler in root_logger.handlers:
        if isinstance(handler, _SreJsonStreamHandler):
            existing_formatter = handler.formatter
            break
    capture_handler = _SreJsonStreamHandler(buf)
    capture_handler.setLevel(logging.INFO)
    if existing_formatter is not None:
        capture_handler.setFormatter(existing_formatter)
    root_logger.addHandler(capture_handler)
    return buf, capture_handler


def test_structured_json_logging_emits_parseable_json_with_trace_fields() -> None:
    """Every emitted log line must be valid JSON with timestamp, level, event, trace_id, span_id."""
    exporter = InMemorySpanExporter()
    configure_tracing(exporter=exporter)
    buf, capture_handler = _attach_json_capture_stream()
    try:
        tracer = get_tracer("tests.logging")
        logger = get_logger("tests.logging")
        with tracer.start_as_current_span("sre.test.parent_query"):
            logger.info(
                "sre_diagnostic_checkpoint",
                project_id="jimit-testproj-001",
                operator_note=f"Ping {_SYNTH_EMAIL} using {_SYNTH_GCP_KEY}",
            )
    finally:
        logging.getLogger().removeHandler(capture_handler)

    lines = [line for line in buf.getvalue().splitlines() if line.strip()]
    assert lines, "Expected at least one structured JSON log line."
    parsed_records = [json.loads(line) for line in lines]
    checkpoint = next(r for r in parsed_records if r.get("event") == "sre_diagnostic_checkpoint")
    assert checkpoint["level"] == "info"
    assert checkpoint.get("timestamp")
    assert re.fullmatch(r"[0-9a-f]{32}", checkpoint["trace_id"])
    assert checkpoint["trace_id"] != "0" * 32
    assert re.fullmatch(r"[0-9a-f]{16}", checkpoint["span_id"])
    assert checkpoint["span_id"] != "0" * 16
    assert _SYNTH_EMAIL not in checkpoint["operator_note"]
    assert _SYNTH_GCP_KEY not in checkpoint["operator_note"]


def test_ast_zero_bare_print_calls_across_entire_app_package() -> None:
    """AgentOps #13: Zero bare print(...) calls are allowed anywhere under app/**/*.py."""
    app_dir = REPO_ROOT / "app"
    py_files = sorted(app_dir.rglob("*.py"))
    assert py_files, "Expected Python modules under app/."

    violations: list[str] = []
    for py_file in py_files:
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "print":
                rel = py_file.relative_to(REPO_ROOT)
                violations.append(f"{rel}:{node.lineno}")
    assert violations == [], f"Found forbidden print() calls in app/: {violations}"


def test_intent_vs_outcome_capture_ordering_correlation_and_failure_status() -> None:
    """Governed tools must log paired agent_intent BEFORE agent_outcome for success & error."""
    exporter = InMemorySpanExporter()
    configure_tracing(exporter=exporter)
    audit = get_audit_tracker()
    audit.clear_recent_events()

    tracer = get_tracer("tests.audit")
    with tracer.start_as_current_span("sre.query.audit_test"):
        ok_res = list_available_troubleshooting_skills()
        assert ok_res["status"] == "ok"
        err_res = load_troubleshooting_skill_playbook("nonexistent-skill-xyz")
        assert err_res["status"] == "error"

    events = audit.get_recent_events()
    assert len(events) == 4

    # Success pair
    intent_ok, outcome_ok = events[0], events[1]
    assert intent_ok["event_type"] == "agent_intent"
    assert outcome_ok["event_type"] == "agent_outcome"
    assert intent_ok["correlation_id"] == outcome_ok["correlation_id"]
    assert intent_ok["trace_id"] == outcome_ok["trace_id"] != "0" * 32
    assert outcome_ok["outcome_status"] == "success"
    assert outcome_ok["intent_matched"] is True
    assert outcome_ok["latency_ms"] >= 0.0

    # Failure pair
    intent_err, outcome_err = events[2], events[3]
    assert intent_err["event_type"] == "agent_intent"
    assert outcome_err["event_type"] == "agent_outcome"
    assert intent_err["correlation_id"] == outcome_err["correlation_id"]
    assert intent_err["trace_id"] == outcome_err["trace_id"] == intent_ok["trace_id"]
    assert outcome_err["outcome_status"] == "error"
    assert outcome_err["error_code"] == "NOT_FOUND"
    assert outcome_err["intent_matched"] is False
    assert outcome_err["latency_ms"] >= 0.0


def test_distributed_tracing_links_parent_and_child_spans_without_pii() -> None:
    """OpenTelemetry spans must form a linked parent->child tree sharing one trace_id with zero PII."""
    exporter = InMemorySpanExporter()
    configure_tracing(exporter=exporter)
    tracer = get_tracer("tests.tracing")

    with tracer.start_as_current_span("sre.root_query") as root_span:
        set_safe_span_attributes(
            root_span,
            {
                "sre.user_prompt": f"Inspect projects/jimit-testproj-001 for {_SYNTH_EMAIL}",
                "gcp.project_id": "jimit-testproj-001",
            },
        )
        list_available_troubleshooting_skills(architecture_filter="gke")
        load_troubleshooting_skill_playbook("gke-troubleshooting", include_references=False)

    spans = exporter.get_finished_spans()
    names = [s.name for s in spans]
    assert "sre.root_query" in names
    assert "sre.tool.list_available_troubleshooting_skills" in names
    assert "sre.tool.load_troubleshooting_skill_playbook" in names

    root = next(s for s in spans if s.name == "sre.root_query")
    children = [s for s in spans if s.name.startswith("sre.tool.")]
    assert len(children) == 2

    for child in children:
        assert child.context.trace_id == root.context.trace_id
        assert child.parent is not None
        assert child.parent.span_id == root.context.span_id

    for span in spans:
        serialized_attrs = json.dumps(dict(span.attributes or {}), default=str)
        assert _SYNTH_EMAIL not in serialized_attrs
        assert _SYNTH_GCP_KEY not in serialized_attrs
        assert _SYNTH_OAUTH not in serialized_attrs


def test_pii_redaction_across_all_four_pipelines_preserves_legitimate_gcp_identifiers(
    tmp_path: Path,
) -> None:
    """PII/secrets must be scrubbed across logs, memory, spans, and tool payloads while preserving GCP paths."""
    gcp_resource = "projects/jimit-testproj-001/locations/us-central1/clusters/agent-sandbox-vllm-cluster"
    doc_path = "documents/docs.cloud.google.com/monitoring/docs/use-monitoring-mcp"
    promql = 'rate(run_googleapis_com:request_count{response_code_class="5xx"}[5m])'
    trace_hex = "4bf92f3577b34da6a3ce929d0e0e4736"

    dirty_blob = (
        f"Resource {gcp_resource} doc {doc_path} query {promql} | "
        f"email={_SYNTH_EMAIL} key={_SYNTH_GCP_KEY} oauth={_SYNTH_OAUTH} "
        f"ssn={_SYNTH_SSN} {_SYNTH_BEARER} {_SYNTH_PRIV_KEY}"
    )

    # Pipeline 1: Direct / Structured JSON Logging
    exporter = InMemorySpanExporter()
    configure_tracing(exporter=exporter)
    buf, capture_handler = _attach_json_capture_stream()
    try:
        get_logger("tests.pii").info("pii_pipeline_check", msg=dirty_blob, trace_id=trace_hex)
    finally:
        logging.getLogger().removeHandler(capture_handler)
    log_text = buf.getvalue()
    for secret in (_SYNTH_EMAIL, _SYNTH_GCP_KEY, _SYNTH_OAUTH, _SYNTH_SSN, "RSA PRIVATE KEY"):
        assert secret not in log_text
    assert gcp_resource in log_text
    assert doc_path in log_text
    assert trace_hex in log_text

    # Pipeline 2: Persistent Memory Store
    store = PersistentMemoryStore(db_path=tmp_path / "pii_mem.db")
    try:
        store.upsert_memory("s1", "u1", dirty_blob, metadata={"trace_id": trace_hex})
        recalled = store.search("u1", "agent-sandbox-vllm-cluster", limit=1)
        assert len(recalled) == 1
        for secret in (_SYNTH_EMAIL, _SYNTH_GCP_KEY, _SYNTH_OAUTH, _SYNTH_SSN, "RSA PRIVATE KEY"):
            assert secret not in recalled[0].text
        assert gcp_resource in recalled[0].text
        assert doc_path in recalled[0].text
        assert recalled[0].metadata["trace_id"] == trace_hex
    finally:
        store.close()

    # Pipeline 3: OpenTelemetry Span Attributes
    with get_tracer("tests.pii").start_as_current_span("sre.pii_span_check") as span:
        set_safe_span_attributes(
            span,
            {
                "sre.payload": dirty_blob,
                "sre.resource": gcp_resource,
                "sre.doc": doc_path,
                "sre.promql": promql,
            },
        )
    span_attrs = dict(exporter.get_finished_spans()[-1].attributes or {})
    span_dump = json.dumps(span_attrs, default=str)
    for secret in (_SYNTH_EMAIL, _SYNTH_GCP_KEY, _SYNTH_OAUTH, _SYNTH_SSN, "RSA PRIVATE KEY"):
        assert secret not in span_dump
    assert span_attrs["sre.resource"] == gcp_resource
    assert span_attrs["sre.doc"] == doc_path
    assert span_attrs["sre.promql"] == promql

    # Pipeline 4: Tool Return Payloads via execute_governed_tool
    tool_out = execute_governed_tool(
        tool_name="list_available_troubleshooting_skills",
        input_model=ListSkillsInput,
        output_model=ListSkillsOutput,
        raw_args={},
        handler=lambda _inp: {
            "status": "ok",
            "skills": [
                {
                    "name": "pii-check-skill",
                    "description": f"{gcp_resource} {doc_path} {_SYNTH_EMAIL} {_SYNTH_OAUTH}",
                    "architecture": "gke",
                    "triggers": ["gke"],
                }
            ],
            "total_count": 1,
        },
    )
    desc = tool_out["skills"][0]["description"]
    assert _SYNTH_EMAIL not in desc
    assert _SYNTH_OAUTH not in desc
    assert gcp_resource in desc
    assert doc_path in desc

    # Cloud DLP adapter hook seam
    dlp_redactor = PiiRedactor(
        use_cloud_dlp=True,
        dlp_deidentify_fn=lambda text: text.replace("CUSTOM_PII_TOKEN", "[DLP_REDACTED]"),
    )
    assert "[DLP_REDACTED]" in dlp_redactor.redact_text("Contains CUSTOM_PII_TOKEN safely")


def test_pii_redactor_preserves_gcp_service_accounts_while_redacting_humans_and_spoofed_domains() -> None:
    """Non-human *.gserviceaccount.com identities must remain visible while humans & spoofed domains are redacted."""
    redactor = get_pii_redactor()
    iam_sa = "checkout-runner@jimit-testproj-001.iam.gserviceaccount.com"
    default_sa = "123456789012-compute@developer.gserviceaccount.com"
    human_email = "sre-engineer" + "@company-corp.example.com"
    spoofed_domain = "attacker@demo.iam.gserviceaccount.com.attacker.io"

    sample = (
        f"Cloud Run SA={iam_sa} Compute SA={default_sa} "
        f"human={human_email} spoof={spoofed_domain}"
    )
    scrubbed = redactor.redact_text(sample)

    assert iam_sa in scrubbed
    assert default_sa in scrubbed
    assert human_email not in scrubbed
    assert spoofed_domain not in scrubbed
    assert scrubbed.count("[REDACTED_EMAIL]") == 2


def test_secret_manager_provider_resolution_fallback_and_dynamic_redaction(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SecretManagerProvider fetches via ADC REST, falls back to env, and auto-registers redaction."""
    secret_val = "super-sensitive-sre-runtime-token-987654"
    encoded = base64.b64encode(secret_val.encode("utf-8")).decode("ascii")

    def _sm_handler(request: httpx.Request) -> httpx.Response:
        assert "secretmanager.googleapis.com/v1/projects/demo-project-001/secrets/sre-webhook/versions/latest:access" in str(
            request.url
        )
        assert request.headers["authorization"].startswith("Bearer ")
        return httpx.Response(200, json={"payload": {"data": encoded}})

    redactor = get_pii_redactor()
    with httpx.Client(transport=httpx.MockTransport(_sm_handler)) as mock_client:
        provider = SecretManagerProvider(
            settings=SreAgentSettings(
                google_cloud_project="demo-project-001",
                sre_secret_manager_enabled=True,
            ),
            auth_provider=make_fake_auth_provider(),
            pii_redactor=redactor,
            http_client=mock_client,
        )
        resolved = provider.get_secret("sre-webhook")
        assert resolved == secret_val
        # Dynamic secret value must immediately be scrubbed by PiiRedactor
        assert secret_val not in redactor.redact_text(f"leaked={secret_val}")
        assert "[REDACTED_SECRET]" in redactor.redact_text(f"leaked={secret_val}")

    # Environment variable fallback when Secret Manager disabled
    env_secret = "env-fallback-secret-value-54321"
    monkeypatch.setenv("SRE_ALERT_WEBHOOK_SECRET", env_secret)
    env_provider = SecretManagerProvider(
        settings=SreAgentSettings(sre_secret_manager_enabled=False),
        pii_redactor=redactor,
    )
    assert env_provider.get_secret("alert-webhook", env_var="SRE_ALERT_WEBHOOK_SECRET") == env_secret
    assert env_secret not in redactor.redact_text(f"payload={env_secret}")


def test_static_secret_scan_across_committed_repository_files() -> None:
    """AgentOps #19: Zero hardcoded API keys, OAuth tokens, or private keys in repo deliverables."""
    scan_roots = [
        REPO_ROOT / "app",
        REPO_ROOT / "skills",
        REPO_ROOT / "deployment",
        REPO_ROOT / ".github",
        REPO_ROOT / "scripts",
        REPO_ROOT / "docs",
    ]
    single_files = [
        REPO_ROOT / "README.md",
        REPO_ROOT / ".env.example",
    ]
    binary_suffixes = {".png", ".jpg", ".jpeg", ".gif", ".pdf", ".zip", ".db", ".pyc", ".svg"}

    files_to_scan: list[Path] = [f for f in single_files if f.is_file()]
    for root in scan_roots:
        if not root.is_dir():
            continue
        for path in sorted(root.rglob("*")):
            if not path.is_file():
                continue
            if path.suffix.lower() in binary_suffixes:
                continue
            if "__pycache__" in path.parts or ".terraform" in path.parts:
                continue
            files_to_scan.append(path)

    assert files_to_scan, "Expected repository source/config files to scan."
    findings: list[str] = []
    for path in files_to_scan:
        content = path.read_text(encoding="utf-8", errors="ignore")
        for label, pattern in _HARDCODED_SECRET_PATTERNS:
            for match in pattern.finditer(content):
                rel = path.relative_to(REPO_ROOT)
                findings.append(f"{rel}: matched {label} ({match.group(0)[:12]}...)")

    assert findings == [], f"Detected potential hardcoded secrets in repo files: {findings}"


def test_no_internal_corporate_or_proxy_urls_in_repository_or_uv_lock() -> None:
    """Repository deliverables and uv.lock must contain zero internal corporate/proxy URLs."""
    forbidden_patterns: tuple[tuple[str, re.Pattern[str]], ...] = (
        ("airlock_proxy", re.compile(r"airlock" + r"-proxy", re.IGNORECASE)),
        ("uplink_goog", re.compile(r"uplink" + r"\.goog", re.IGNORECASE)),
        ("artifact_foundry", re.compile(r"artifact" + r"-foundry", re.IGNORECASE)),
        ("corp_google_com", re.compile(r"\.corp\.google" + r"\.com", re.IGNORECASE)),
        ("corp_goog", re.compile(r"corp" + r"\.goog", re.IGNORECASE)),
    )

    scan_roots = [
        REPO_ROOT / "app",
        REPO_ROOT / "skills",
        REPO_ROOT / "deployment",
        REPO_ROOT / ".github",
        REPO_ROOT / "scripts",
        REPO_ROOT / "docs",
    ]
    single_files = [
        REPO_ROOT / "uv.lock",
        REPO_ROOT / "pyproject.toml",
        REPO_ROOT / "Dockerfile",
        REPO_ROOT / "README.md",
        REPO_ROOT / ".env.example",
    ]
    binary_suffixes = {".png", ".jpg", ".jpeg", ".gif", ".pdf", ".zip", ".db", ".pyc", ".svg"}

    files_to_scan: list[Path] = [f for f in single_files if f.is_file()]
    for root in scan_roots:
        if not root.is_dir():
            continue
        for path in sorted(root.rglob("*")):
            if not path.is_file():
                continue
            if path.suffix.lower() in binary_suffixes:
                continue
            if "__pycache__" in path.parts or ".terraform" in path.parts:
                continue
            files_to_scan.append(path)

    violations: list[str] = []
    for path in files_to_scan:
        content = path.read_text(encoding="utf-8", errors="ignore")
        for label, pattern in forbidden_patterns:
            if pattern.search(content):
                violations.append(f"{path.relative_to(REPO_ROOT)}: matched {label}")

    assert violations == [], f"Detected internal corporate/proxy URLs in repository: {violations}"

    uv_lock_path = REPO_ROOT / "uv.lock"
    assert uv_lock_path.is_file(), "Expected uv.lock at repository root."
    uv_lock_text = uv_lock_path.read_text(encoding="utf-8")
    uv_lock_hosts = {
        (urlparse(url).hostname or "").lower()
        for url in re.findall(r'https?://[^\s"\'\)\]>]+', uv_lock_text)
    }
    allowed_pypi_hosts = {"pypi.org", "files.pythonhosted.org"}
    assert uv_lock_hosts, "Expected public PyPI URLs in uv.lock."
    assert uv_lock_hosts <= allowed_pypi_hosts, (
        f"uv.lock references non-PyPI host(s): {sorted(uv_lock_hosts - allowed_pypi_hosts)}"
    )
