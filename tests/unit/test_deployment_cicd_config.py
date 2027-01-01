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

"""Black-box acceptance & contract tests for Single-Project CI/CD Terraform,
mode-aware GitHub Actions workflows, README deployment docs/diagrams, and
repository hygiene.
"""

from __future__ import annotations

import json
import math
import re
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
SINGLE_PROJECT_TF_DIR = REPO_ROOT / "deployment" / "terraform" / "single-project"
CICD_TF_DIR = REPO_ROOT / "deployment" / "terraform" / "cicd"
WORKFLOWS_DIR = REPO_ROOT / ".github" / "workflows"
DIAGRAMS_DIR = REPO_ROOT / "docs" / "diagrams"
README_PATH = REPO_ROOT / "README.md"

EXPECTED_BASE_APIS: frozenset[str] = frozenset(
    {
        "aiplatform.googleapis.com",
        "cloudbuild.googleapis.com",
        "monitoring.googleapis.com",
        "logging.googleapis.com",
        "run.googleapis.com",
        "container.googleapis.com",
        "compute.googleapis.com",
        "gkehub.googleapis.com",
        "pubsub.googleapis.com",
        "sqladmin.googleapis.com",
        "cloudsupport.googleapis.com",
        "developerknowledge.googleapis.com",
        "agentregistry.googleapis.com",
        "discoveryengine.googleapis.com",
        "secretmanager.googleapis.com",
        "cloudtrace.googleapis.com",
        "telemetry.googleapis.com",
        "bigquery.googleapis.com",
        "cloudresourcemanager.googleapis.com",
        "iam.googleapis.com",
        "serviceusage.googleapis.com",
        "modelarmor.googleapis.com",
    }
)

EXPECTED_CICD_APIS: frozenset[str] = frozenset(
    {
        "iamcredentials.googleapis.com",
        "sts.googleapis.com",
        "artifactregistry.googleapis.com",
    }
)

EXPECTED_CICD_RUNNER_ROLES: frozenset[str] = frozenset(
    {
        "roles/aiplatform.user",
        "roles/iam.serviceAccountUser",
        "roles/storage.objectAdmin",
        "roles/artifactregistry.writer",
        "roles/cloudbuild.builds.builder",
        "roles/agentregistry.editor",
        "roles/discoveryengine.editor",
    }
)

EXPECTED_GITHUB_ACTIONS_SECRETS: frozenset[str] = frozenset(
    {
        "WIF_POOL_ID",
        "WIF_PROVIDER_ID",
        "GCP_SERVICE_ACCOUNT",
    }
)

EXPECTED_GITHUB_ACTIONS_VARIABLES: frozenset[str] = frozenset(
    {
        "GCP_PROJECT_NUMBER",
        "PROD_PROJECT_ID",
        "APP_SERVICE_ACCOUNT_PROD",
        "LOGS_BUCKET_NAME_PROD",
        "REGION",
    }
)

EXPECTED_GITHUB_ACTIONS_OUTPUTS: frozenset[str] = (
    EXPECTED_GITHUB_ACTIONS_SECRETS | EXPECTED_GITHUB_ACTIONS_VARIABLES
)

EXPECTED_WORKFLOW_FILES: tuple[str, ...] = (
    "deploy-agent-engine.yml",
    "register-gemini-enterprise.yml",
    "skills-agent-registry.yml",
)

PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"

# Dynamically concatenated patterns so this test module never embeds literal forbidden strings.
_FORBIDDEN_REVIEW_MATRIX_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "review_matrix_heading",
        re.compile("agent" + "ops" + r"\s+code\s+review\s+matrix", re.IGNORECASE),
    ),
    ("criterion_ratio_19", re.compile("19" + r"\s*/\s*" + "19", re.IGNORECASE)),
    ("criterion_count_label", re.compile("19" + r"-criterion", re.IGNORECASE)),
    ("point_ratio_95", re.compile("95" + r"\s*/\s*" + "95", re.IGNORECASE)),
    ("point_ratio_20", re.compile("20" + r"\s*/\s*" + "20", re.IGNORECASE)),
    ("point_ratio_15", re.compile("15" + r"\s*/\s*" + "15", re.IGNORECASE)),
    ("criteria_verified_phrase", re.compile("criteria" + r"\s+" + "verified", re.IGNORECASE)),
    ("category_numbered_ref", re.compile("agent" + "ops" + r"\s+category\s+[1-5]", re.IGNORECASE)),
    ("criterion_hash_ref", re.compile("agent" + "ops" + r"\s+#[0-9]+", re.IGNORECASE)),
)


# ---------------------------------------------------------------------------
# HCL Parsing Helpers (Pure-Python, String-Aware, Comment-Safe)
# ---------------------------------------------------------------------------


def _strip_hcl_comments(text: str) -> str:
    """Remove HCL `#`, `//`, and `/* ... */` comments without corrupting quoted strings."""
    out: list[str] = []
    i = 0
    n = len(text)
    in_string = False

    while i < n:
        ch = text[i]
        if in_string:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_string = False
            i += 1
            continue

        if ch == '"':
            in_string = True
            out.append(ch)
            i += 1
        elif ch == "#":
            while i < n and text[i] != "\n":
                i += 1
        elif ch == "/" and i + 1 < n and text[i + 1] == "/":
            while i < n and text[i] != "\n":
                i += 1
        elif ch == "/" and i + 1 < n and text[i + 1] == "*":
            i += 2
            while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                if text[i] == "\n":
                    out.append("\n")
                i += 1
            i += 2
        else:
            out.append(ch)
            i += 1

    return "".join(out)


def _find_matching_brace(text: str, open_idx: int) -> int:
    """Return index of the matching `}` for `{` at `open_idx`, ignoring strings."""
    depth = 0
    i = open_idx
    n = len(text)
    in_string = False

    while i < n:
        ch = text[i]
        if in_string:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_string = False
            i += 1
            continue

        if ch == '"':
            in_string = True
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return i
        i += 1

    raise ValueError(f"Unbalanced '{{' in HCL block starting at offset {open_idx}")


def _extract_hcl_blocks(
    text: str,
    block_type: str,
    label_count: int = 0,
) -> list[tuple[tuple[str, ...], str]]:
    """Extract all HCL blocks of `block_type` with `label_count` quoted labels."""
    cleaned = _strip_hcl_comments(text)
    label_pattern = "".join(r'\s+"([^"]+)"' for _ in range(label_count))
    pattern = re.compile(rf"(?m)^\s*{re.escape(block_type)}{label_pattern}\s*\{{")

    blocks: list[tuple[tuple[str, ...], str]] = []
    pos = 0
    while True:
        match = pattern.search(cleaned, pos)
        if match is None:
            break
        open_idx = match.end() - 1
        close_idx = _find_matching_brace(cleaned, open_idx)
        labels = tuple(match.groups())
        body = cleaned[open_idx + 1 : close_idx]
        blocks.append((labels, body))
        pos = close_idx + 1
    return blocks


def _extract_hcl_named_blocks(text: str, block_type: str) -> dict[str, str]:
    """Return `{name: body}` for single-label HCL blocks like `variable` or `output`."""
    return {labels[0]: body for labels, body in _extract_hcl_blocks(text, block_type, 1)}


def _extract_hcl_resources(text: str, resource_type: str) -> dict[str, str]:
    """Return `{logical_name: body}` for `resource "<resource_type>" "<name>"` blocks."""
    return {
        labels[1]: body
        for labels, body in _extract_hcl_blocks(text, "resource", 2)
        if labels[0] == resource_type
    }


def _extract_hcl_string_list(body: str, attr_name: str) -> list[str]:
    """Extract a list of double-quoted strings assigned to `attr_name = [ ... ]`."""
    match = re.search(rf"\b{re.escape(attr_name)}\s*=\s*\[(.*?)\]", body, re.DOTALL)
    assert match is not None, f"Could not find list attribute `{attr_name}` in HCL block."
    return [json.loads(m.group(0)) for m in re.finditer(r'"(?:\\.|[^"\\])*"', match.group(1))]


def _extract_hcl_quoted_attr(body: str, attr_name: str) -> str:
    """Extract a double-quoted string value assigned to `attr_name = "..."`."""
    match = re.search(rf'\b{re.escape(attr_name)}\s*=\s*("(?:\\.|[^"\\])*")', body)
    assert match is not None, f"Could not find string attribute `{attr_name}` in HCL block."
    return str(json.loads(match.group(1)))


def _extract_hcl_validation_regex(var_body: str) -> str:
    """Extract the regex pattern passed to `regex("...")` inside a variable validation block."""
    match = re.search(r'regex\(\s*("(?:\\.|[^"\\])*")\s*,', var_body)
    assert match is not None, f"Expected `regex(\"...\", ...)` validation in variable:\n{var_body}"
    return str(json.loads(match.group(1)))


# ---------------------------------------------------------------------------
# Faithful GitHub Actions Expression Evaluator
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _GhaToken:
    kind: str
    value: str


_GHA_TOKEN_SPEC: tuple[tuple[str, str], ...] = (
    ("WS", r"\s+"),
    ("AND", r"&&"),
    ("OR", r"\|\|"),
    ("EQ", r"=="),
    ("NE", r"!="),
    ("NOT", r"!"),
    ("LPAREN", r"\("),
    ("RPAREN", r"\)"),
    ("COMMA", r","),
    ("STR", r"'(?:''|[^'])*'"),
    ("IDENT", r"[A-Za-z_][A-Za-z0-9_-]*(?:\.[A-Za-z_][A-Za-z0-9_-]*)*"),
)
_GHA_TOKEN_RE = re.compile("|".join(f"(?P<{name}>{pat})" for name, pat in _GHA_TOKEN_SPEC))


def _tokenize_gha_expr(expr: str) -> list[_GhaToken]:
    stripped = expr.strip()
    if stripped.startswith("${{") and stripped.endswith("}}"):
        stripped = stripped[3:-2].strip()

    tokens: list[_GhaToken] = []
    pos = 0
    while pos < len(stripped):
        match = _GHA_TOKEN_RE.match(stripped, pos)
        if match is None:
            raise ValueError(
                f"Unexpected syntax in GitHub Actions expression at offset {pos}: {stripped[pos:]!r}"
            )
        kind = match.lastgroup
        assert kind is not None
        if kind != "WS":
            tokens.append(_GhaToken(kind=kind, value=match.group(0)))
        pos = match.end()
    return tokens


def _gha_to_bool(val: Any) -> bool:
    if val is None or val is False:
        return False
    if isinstance(val, str):
        return val != ""
    if isinstance(val, (int, float)):
        return val != 0 and not math.isnan(val)
    return True


def _gha_to_number(val: Any) -> float:
    if val is None or val is False:
        return 0.0
    if val is True:
        return 1.0
    if isinstance(val, (int, float)):
        return float(val)
    if isinstance(val, str):
        s = val.strip()
        if s == "":
            return 0.0
        try:
            return float(s)
        except ValueError:
            return math.nan
    return math.nan


def _gha_equals(left: Any, right: Any) -> bool:
    """GitHub Actions `==` operator (case-insensitive strings, numeric cross-type coercion)."""
    if type(left) is type(right):
        if isinstance(left, str) and isinstance(right, str):
            return left.lower() == right.lower()
        return bool(left == right)
    left_num = _gha_to_number(left)
    right_num = _gha_to_number(right)
    if math.isnan(left_num) or math.isnan(right_num):
        return False
    return left_num == right_num


class _GhaExprParser:
    """Recursive-descent parser for GitHub Actions `if:` expressions."""

    def __init__(self, tokens: list[_GhaToken], context: dict[str, Any]) -> None:
        self._tokens = tokens
        self._pos = 0
        self._context = context
        self.called_status_functions: set[str] = set()

    def _peek(self) -> _GhaToken | None:
        if self._pos < len(self._tokens):
            return self._tokens[self._pos]
        return None

    def _consume(self, expected_kind: str | None = None) -> _GhaToken:
        tok = self._peek()
        if tok is None:
            raise ValueError(f"Unexpected end of expression (expected {expected_kind}).")
        if expected_kind is not None and tok.kind != expected_kind:
            raise ValueError(f"Expected {expected_kind}, got {tok.kind} ({tok.value!r}).")
        self._pos += 1
        return tok

    def parse(self) -> Any:
        result = self._parse_or()
        if self._peek() is not None:
            raise ValueError(f"Trailing unparsed token: {self._peek()}")
        return result

    def _parse_or(self) -> Any:
        left = self._parse_and()
        while (tok := self._peek()) is not None and tok.kind == "OR":
            self._consume("OR")
            right = self._parse_and()
            left = left if _gha_to_bool(left) else right
        return left

    def _parse_and(self) -> Any:
        left = self._parse_equality()
        while (tok := self._peek()) is not None and tok.kind == "AND":
            self._consume("AND")
            right = self._parse_equality()
            left = right if _gha_to_bool(left) else left
        return left

    def _parse_equality(self) -> Any:
        left = self._parse_unary()
        while (tok := self._peek()) is not None and tok.kind in {"EQ", "NE"}:
            op = self._consume().kind
            right = self._parse_unary()
            eq = _gha_equals(left, right)
            left = eq if op == "EQ" else not eq
        return left

    def _parse_unary(self) -> Any:
        if (tok := self._peek()) is not None and tok.kind == "NOT":
            self._consume("NOT")
            return not _gha_to_bool(self._parse_unary())
        return self._parse_primary()

    def _parse_primary(self) -> Any:
        tok = self._peek()
        if tok is None:
            raise ValueError("Unexpected end of expression in primary position.")

        if tok.kind == "LPAREN":
            self._consume("LPAREN")
            val = self._parse_or()
            self._consume("RPAREN")
            return val

        if tok.kind == "STR":
            self._consume("STR")
            return tok.value[1:-1].replace("''", "'")

        if tok.kind == "IDENT":
            ident = self._consume("IDENT").value
            if (nxt := self._peek()) is not None and nxt.kind == "LPAREN":
                return self._parse_function_call(ident)
            lower = ident.lower()
            if lower == "true":
                return True
            if lower == "false":
                return False
            if lower == "null":
                return None
            return self._resolve_path(ident)

        raise ValueError(f"Unexpected token in primary position: {tok}")

    def _parse_function_call(self, func_name: str) -> Any:
        self._consume("LPAREN")
        args: list[Any] = []
        if (tok := self._peek()) is not None and tok.kind != "RPAREN":
            args.append(self._parse_or())
            while (nxt := self._peek()) is not None and nxt.kind == "COMMA":
                self._consume("COMMA")
                args.append(self._parse_or())
        self._consume("RPAREN")

        fn = func_name.lower()
        if fn == "always":
            self.called_status_functions.add("always")
            return True
        if fn == "success":
            self.called_status_functions.add("success")
            return self._all_needs_succeeded()
        if fn == "failure":
            self.called_status_functions.add("failure")
            return any(
                entry.get("result") == "failure"
                for entry in self._context.get("needs", {}).values()
            )
        if fn == "cancelled":
            self.called_status_functions.add("cancelled")
            return False
        raise ValueError(f"Unsupported GitHub Actions function: {func_name}()")

    def _all_needs_succeeded(self) -> bool:
        needs_map: dict[str, dict[str, str]] = self._context.get("needs", {})
        return all(entry.get("result") == "success" for entry in needs_map.values())

    def _resolve_path(self, dotted_path: str) -> Any:
        current: Any = self._context
        for part in dotted_path.split("."):
            if isinstance(current, dict) and part in current:
                current = current[part]
            else:
                return ""
        return current


def _evaluate_gha_expression(expr: str, context: dict[str, Any]) -> tuple[bool, set[str]]:
    """Evaluate a GitHub Actions `if:` expression and return `(truthy, status_functions_used)`."""
    tokens = _tokenize_gha_expr(expr)
    parser = _GhaExprParser(tokens, context)
    value = parser.parse()
    return _gha_to_bool(value), parser.called_status_functions


def _should_gha_job_run(
    job_def: dict[str, Any],
    context: dict[str, Any],
    upstream_results: dict[str, str],
) -> bool:
    """Simulate real GitHub Actions job scheduling including implicit `success()` semantics."""
    raw_needs = job_def.get("needs", [])
    needs_list = [raw_needs] if isinstance(raw_needs, str) else list(raw_needs)
    job_needs = {job_id: {"result": upstream_results[job_id]} for job_id in needs_list}
    eval_ctx = {**context, "needs": job_needs}

    expr = job_def.get("if")
    if expr is None:
        return all(entry["result"] == "success" for entry in job_needs.values())

    result, status_funcs = _evaluate_gha_expression(str(expr), eval_ctx)
    # In GitHub Actions, unless a job's `if:` calls always()/failure()/cancelled(),
    # GHA implicitly wraps it with `success() && (...)` — meaning any failed OR skipped
    # upstream `needs` job causes this job to be skipped.
    if not (status_funcs & {"always", "failure", "cancelled"}):
        if any(entry["result"] != "success" for entry in job_needs.values()):
            return False
    return result


def _should_gha_step_run(step_def: dict[str, Any], context: dict[str, Any]) -> bool:
    """Evaluate whether a GitHub Actions step runs given `context`."""
    expr = step_def.get("if")
    if expr is None:
        return True
    result, _ = _evaluate_gha_expression(str(expr), context)
    return result


# ---------------------------------------------------------------------------
# Evaluator Self-Checks (Guards Against Silent False Positives in Test Logic)
# ---------------------------------------------------------------------------


def test_gha_expression_evaluator_semantics() -> None:
    """Verify operator precedence, coercion, and implicit success() job scheduling rules."""
    # `&&` binds tighter than `||`: `true || false && false` must be True.
    res, _ = _evaluate_gha_expression("true || false && false", {})
    assert res is True
    res, _ = _evaluate_gha_expression("(true || false) && false", {})
    assert res is False

    # Missing vars resolve to empty string (matching GitHub Actions `vars.*` behavior).
    res, _ = _evaluate_gha_expression("vars.GCP_PROJECT_NUMBER == ''", {"vars": {}})
    assert res is True
    res, _ = _evaluate_gha_expression("vars.GCP_PROJECT_NUMBER != ''", {"vars": {}})
    assert res is False

    # Boolean vs empty-string comparisons on `push` (when `inputs.dry_run` is unset).
    res, _ = _evaluate_gha_expression("inputs.dry_run != true", {"inputs": {}})
    assert res is True
    res, _ = _evaluate_gha_expression("inputs.dry_run == true", {"inputs": {}})
    assert res is False

    # Without `always()`, a skipped `needs` job causes GHA to auto-skip the downstream job.
    assert (
        _should_gha_job_run(
            {"needs": ["a", "b"], "if": "needs.b.result == 'skipped'"},
            {},
            {"a": "success", "b": "skipped"},
        )
        is False
    )
    assert (
        _should_gha_job_run(
            {"needs": ["a", "b"], "if": "always() && needs.b.result == 'skipped'"},
            {},
            {"a": "success", "b": "skipped"},
        )
        is True
    )


# ---------------------------------------------------------------------------
# R1 — Single-Project Terraform & 3-Project Enterprise Parity
# ---------------------------------------------------------------------------


def test_terraform_required_files_exist_for_both_topologies() -> None:
    """Both single-project and 3-project enterprise Terraform modules must retain all expected files."""
    expected_single_project = (
        "providers.tf",
        "variables.tf",
        "apis.tf",
        "wif.tf",
        "github.tf",
        "outputs.tf",
        "iam.tf",
        "vars/env.tfvars",
    )
    for rel in expected_single_project:
        assert (SINGLE_PROJECT_TF_DIR / rel).is_file(), (
            f"Missing single-project Terraform file: deployment/terraform/single-project/{rel}"
        )

    expected_cicd = (
        "providers.tf",
        "variables.tf",
        "apis.tf",
        "wif.tf",
        "github.tf",
        "iam.tf",
        "locals.tf",
        "outputs.tf",
        "secrets.tf",
        "service_accounts.tf",
        "service.tf",
        "storage.tf",
        "telemetry.tf",
    )
    for rel in expected_cicd:
        assert (CICD_TF_DIR / rel).is_file(), (
            f"Missing 3-project enterprise Terraform file: deployment/terraform/cicd/{rel}"
        )


def test_single_project_providers_declares_github_provider_and_preserves_google() -> None:
    """`providers.tf` must declare `integrations/github` (~> 6.5.0) alongside existing providers."""
    content = _strip_hcl_comments((SINGLE_PROJECT_TF_DIR / "providers.tf").read_text(encoding="utf-8"))
    gh_match = re.search(r"\bgithub\s*=\s*\{([^}]*)\}", content, re.DOTALL)
    assert gh_match is not None, "Missing `github = { ... }` in required_providers."
    gh_block = gh_match.group(1)
    assert re.search(r'\bsource\s*=\s*"integrations/github"', gh_block), (
        "Expected `source = \"integrations/github\"` in single-project/providers.tf."
    )
    assert re.search(r'\bversion\s*=\s*"~>\s*6\.5\.0"', gh_block), (
        "Expected `integrations/github` version pinned to `~> 6.5.0`."
    )
    for required_src in (
        "hashicorp/google",
        "hashicorp/google-beta",
        "hashicorp/random",
        "hashicorp/time",
    ):
        assert f'"{required_src}"' in content, f"Existing provider {required_src} was removed."


def test_single_project_variables_opt_in_defaults_validation_and_least_privilege_roles() -> None:
    """Opt-in CI/CD variables must default to false/empty, block CEL injection, and grant exact 7 roles."""
    variables = _extract_hcl_named_blocks(
        (SINGLE_PROJECT_TF_DIR / "variables.tf").read_text(encoding="utf-8"),
        "variable",
    )

    # Preserve all 8 existing single-project variables.
    for existing in (
        "project_name",
        "project_id",
        "region",
        "model_location",
        "enable_unredacted_completion_upload",
        "runtime_config_secret_id",
        "telemetry_logs_filter",
        "app_sa_roles",
    ):
        assert existing in variables, f"Existing variable `{existing}` must remain defined."

    # Opt-in booleans defaulting to false.
    for flag in ("enable_github_cicd", "manage_github_actions_config"):
        assert flag in variables, f"Missing required variable `{flag}`."
        body = variables[flag]
        assert re.search(r"\btype\s*=\s*bool\b", body), f"`{flag}` must have `type = bool`."
        assert re.search(r"\bdefault\s*=\s*false\b", body), f"`{flag}` must default to `false`."

    # repository_owner: string, default "", validation allows empty + blocks CEL injection (EMU-safe).
    assert "repository_owner" in variables
    owner_body = variables["repository_owner"]
    assert re.search(r"\btype\s*=\s*string\b", owner_body)
    assert re.search(r'\bdefault\s*=\s*""', owner_body)
    assert re.search(r"\bvalidation\s*\{", owner_body)
    assert re.search(r'var\.repository_owner\s*==\s*""', owner_body), (
        "repository_owner validation must allow empty string when enable_github_cicd = false."
    )
    owner_regex = re.compile(_extract_hcl_validation_regex(owner_body))

    for valid_owner in ("rangrasjimit", "google-cloud", "jimit-rangras_mcdcorp", "a", "Org123"):
        assert owner_regex.search(valid_owner) is not None, (
            f"repository_owner regex rejected valid owner {valid_owner!r}"
        )
    for bad_owner in (
        "owner' || true || '",
        "owner/repo",
        "owner with space",
        'owner"quote',
        "owner\\slash",
        "-leading-dash",
        "trailing-dash-",
    ):
        assert owner_regex.search(bad_owner) is None, (
            f"repository_owner regex failed to reject unsafe value {bad_owner!r}"
        )

    # repository_name: string, default "", validation allows empty + blocks CEL injection.
    assert "repository_name" in variables
    repo_body = variables["repository_name"]
    assert re.search(r"\btype\s*=\s*string\b", repo_body)
    assert re.search(r'\bdefault\s*=\s*""', repo_body)
    assert re.search(r"\bvalidation\s*\{", repo_body)
    assert re.search(r'var\.repository_name\s*==\s*""', repo_body), (
        "repository_name validation must allow empty string when enable_github_cicd = false."
    )
    repo_regex = re.compile(_extract_hcl_validation_regex(repo_body))

    for valid_repo in ("google-cloud-ai-sre", "repo.name_1", "a", "SRE_Agent-2.0"):
        assert repo_regex.search(valid_repo) is not None, (
            f"repository_name regex rejected valid repo {valid_repo!r}"
        )
    for bad_repo in (
        "repo' || true || '",
        "owner/repo",
        "repo with space",
        'repo"quote',
        "repo\\slash",
    ):
        assert repo_regex.search(bad_repo) is None, (
            f"repository_name regex failed to reject unsafe value {bad_repo!r}"
        )

    # cicd_runner_sa_roles: exact 7 least-privilege roles.
    assert "cicd_runner_sa_roles" in variables
    roles_body = variables["cicd_runner_sa_roles"]
    assert re.search(r"\btype\s*=\s*list\(string\)", roles_body)
    declared_roles = _extract_hcl_string_list(roles_body, "default")
    assert len(declared_roles) == len(EXPECTED_CICD_RUNNER_ROLES), (
        f"Expected exactly {len(EXPECTED_CICD_RUNNER_ROLES)} CI/CD runner roles, got {declared_roles}"
    )
    assert set(declared_roles) == EXPECTED_CICD_RUNNER_ROLES


def test_single_project_apis_gates_exact_three_cicd_apis_only() -> None:
    """`apis.tf` must keep all 22 base APIs unconditional and gate the exact 3 CI/CD APIs."""
    raw = (SINGLE_PROJECT_TF_DIR / "apis.tf").read_text(encoding="utf-8")
    locals_blocks = _extract_hcl_blocks(raw, "locals", 0)
    assert locals_blocks, "Expected a `locals` block in single-project/apis.tf."
    locals_body = "\n".join(body for _, body in locals_blocks)

    base_services = _extract_hcl_string_list(locals_body, "services")
    assert len(base_services) == 22, f"Expected 22 base APIs, found {len(base_services)}."
    assert set(base_services) == EXPECTED_BASE_APIS
    assert not (set(base_services) & EXPECTED_CICD_APIS), (
        "CI/CD APIs must not be enabled unconditionally in local.services."
    )

    api_resources = _extract_hcl_resources(raw, "google_project_service")
    assert "services" in api_resources, "Base `google_project_service.services` resource missing."
    assert "enable_github_cicd" not in api_resources["services"], (
        "Base 22 APIs must remain unconditional (not gated by var.enable_github_cicd)."
    )
    assert "toset(local.services)" in api_resources["services"]

    cicd_res_candidates = {
        name: body
        for name, body in api_resources.items()
        if name != "services" and "var.enable_github_cicd" in body
    }
    assert len(cicd_res_candidates) == 1, (
        "Expected one conditional `google_project_service` resource gated by `var.enable_github_cicd`."
    )
    cicd_res_body = next(iter(cicd_res_candidates.values()))
    assert "toset([])" in cicd_res_body, "Conditional CI/CD API resource must default to empty set."

    if "local.cicd_services" in cicd_res_body:
        cicd_services = _extract_hcl_string_list(locals_body, "cicd_services")
    else:
        cicd_services = [
            json.loads(m.group(0))
            for m in re.finditer(r'"[a-z0-9-]+\.googleapis\.com"', cicd_res_body)
        ]
    assert set(cicd_services) == EXPECTED_CICD_APIS
    assert len(cicd_services) == 3


def test_single_project_wif_tf_resources_security_and_outputs() -> None:
    """`wif.tf` must define gated CI/CD SA, strict OIDC WIF pool/provider, bindings, and all 8 outputs."""
    raw = (SINGLE_PROJECT_TF_DIR / "wif.tf").read_text(encoding="utf-8")

    # Must NOT re-declare data.google_project.project (reuses iam.tf).
    project_data_blocks = [
        labels
        for labels, _ in _extract_hcl_blocks(raw, "data", 2)
        if labels == ("google_project", "project")
    ]
    assert project_data_blocks == [], (
        "wif.tf must reuse `data.google_project.project` from iam.tf instead of re-declaring it."
    )

    # 1. CI/CD Runner Service Account
    sa_resources = _extract_hcl_resources(raw, "google_service_account")
    assert "cicd_runner_sa" in sa_resources
    sa_body = sa_resources["cicd_runner_sa"]
    assert re.search(r"count\s*=\s*var\.enable_github_cicd\s*\?\s*1\s*:\s*0", sa_body)
    assert _extract_hcl_quoted_attr(sa_body, "account_id") == "${var.project_name}-cb"
    assert re.search(r"\bproject\s*=\s*var\.project_id\b", sa_body)
    assert "precondition" in sa_body

    # 2. Project IAM bindings for cicd_runner_sa_roles
    iam_resources = _extract_hcl_resources(raw, "google_project_iam_member")
    assert "cicd_runner_sa_roles" in iam_resources
    iam_body = iam_resources["cicd_runner_sa_roles"]
    assert "var.enable_github_cicd" in iam_body
    assert "var.cicd_runner_sa_roles" in iam_body
    assert "cicd_runner_sa" in iam_body
    assert re.search(r"\bproject\s*=\s*var\.project_id\b", iam_body)

    # 3. Workload Identity Pool
    pools = _extract_hcl_resources(raw, "google_iam_workload_identity_pool")
    assert len(pools) == 1
    pool_body = next(iter(pools.values()))
    assert re.search(r"count\s*=\s*var\.enable_github_cicd\s*\?\s*1\s*:\s*0", pool_body)
    assert re.search(r"\bproject\s*=\s*var\.project_id\b", pool_body)

    # 4. Workload Identity Provider with strict OIDC issuer & repository attribute condition
    providers = _extract_hcl_resources(raw, "google_iam_workload_identity_pool_provider")
    assert len(providers) == 1
    provider_body = next(iter(providers.values()))
    assert re.search(r"count\s*=\s*var\.enable_github_cicd\s*\?\s*1\s*:\s*0", provider_body)
    assert (
        _extract_hcl_quoted_attr(provider_body, "issuer_uri")
        == "https://token.actions.githubusercontent.com"
    )
    assert (
        _extract_hcl_quoted_attr(provider_body, "attribute_condition")
        == "attribute.repository == '${var.repository_owner}/${var.repository_name}'"
    )
    assert "precondition" in provider_body, (
        "github_provider must enforce a precondition preventing empty repository_owner/repository_name."
    )
    for required_claim in ('"google.subject"', '"attribute.repository"', '"attribute.repository_owner"'):
        assert required_claim in provider_body, f"Missing OIDC attribute_mapping key {required_claim}."

    # 5. Service account IAM bindings for workloadIdentityUser + serviceAccountTokenCreator
    sa_iam_members = _extract_hcl_resources(raw, "google_service_account_iam_member")
    roles_granted: set[str] = set()
    for binding_name, binding_body in sa_iam_members.items():
        assert re.search(r"count\s*=\s*var\.enable_github_cicd\s*\?\s*1\s*:\s*0", binding_body), (
            f"WIF SA binding `{binding_name}` must be gated on `var.enable_github_cicd`."
        )
        role = _extract_hcl_quoted_attr(binding_body, "role")
        roles_granted.add(role)
        member = _extract_hcl_quoted_attr(binding_body, "member")
        assert member.startswith("principalSet://iam.googleapis.com/projects/"), (
            f"WIF SA binding `{binding_name}` must use principalSet:// WIF principal."
        )
        assert "/attribute.repository/${var.repository_owner}/${var.repository_name}" in member, (
            f"WIF SA binding `{binding_name}` must restrict principalSet to repository_owner/repository_name."
        )
    assert {
        "roles/iam.workloadIdentityUser",
        "roles/iam.serviceAccountTokenCreator",
    } <= roles_granted

    # 6. All 8 exact GitHub Actions outputs in wif.tf (non-sensitive for manual copy-paste).
    wif_outputs = _extract_hcl_named_blocks(raw, "output")
    missing_outputs = EXPECTED_GITHUB_ACTIONS_OUTPUTS - set(wif_outputs)
    assert not missing_outputs, f"Missing required outputs in wif.tf: {sorted(missing_outputs)}"
    for output_name in EXPECTED_GITHUB_ACTIONS_OUTPUTS:
        output_body = wif_outputs[output_name]
        assert not re.search(r"\bsensitive\s*=\s*true\b", output_body), (
            f"Output `{output_name}` should remain non-sensitive for manual GitHub Actions setup."
        )
    for conditional_out in ("WIF_POOL_ID", "WIF_PROVIDER_ID", "GCP_SERVICE_ACCOUNT"):
        out_body = wif_outputs[conditional_out]
        assert (
            "var.enable_github_cicd" in out_body
            or "one(" in out_body
            or "try(" in out_body
        ), f"Output `{conditional_out}` must guard against enable_github_cicd = false."

    # Preserve original outputs in outputs.tf.
    base_outputs = _extract_hcl_named_blocks(
        (SINGLE_PROJECT_TF_DIR / "outputs.tf").read_text(encoding="utf-8"),
        "output",
    )
    for orig in ("app_service_account_email", "logs_bucket_name", "runtime_config_secret_name"):
        assert orig in base_outputs, f"Original output `{orig}` was removed from outputs.tf."


def test_single_project_github_tf_opt_in_preconditions_and_no_staging() -> None:
    """`github.tf` must conditionally configure GitHub Secrets/Vars/prod env with zero staging items."""
    raw = (SINGLE_PROJECT_TF_DIR / "github.tf").read_text(encoding="utf-8")

    # Conditional `provider "github"` (owner = null when disabled so GITHUB_TOKEN is not required).
    github_providers = [
        body
        for labels, body in _extract_hcl_blocks(raw, "provider", 1)
        if labels == ("github",)
    ]
    assert len(github_providers) == 1, "Expected exactly one `provider \"github\"` block in github.tf."
    assert re.search(
        r"owner\s*=\s*var\.manage_github_actions_config\s*\?\s*var\.repository_owner\s*:\s*null",
        github_providers[0],
    ), "provider \"github\" must set `owner = var.manage_github_actions_config ? var.repository_owner : null`."

    # Exact 3 GitHub Actions Secrets, all gated + precondition requiring enable_github_cicd.
    secrets = _extract_hcl_resources(raw, "github_actions_secret")
    secret_names: set[str] = set()
    for name, body in secrets.items():
        assert re.search(r"count\s*=\s*var\.manage_github_actions_config\s*\?\s*1\s*:\s*0", body), (
            f"Secret `{name}` must be gated on `var.manage_github_actions_config`."
        )
        assert "precondition" in body and "var.enable_github_cicd" in body, (
            f"Secret `{name}` must enforce a precondition requiring `var.enable_github_cicd`."
        )
        secret_names.add(_extract_hcl_quoted_attr(body, "secret_name"))
    assert secret_names == EXPECTED_GITHUB_ACTIONS_SECRETS

    # Exact 5 GitHub Actions Variables, all gated + precondition requiring enable_github_cicd, ZERO staging vars.
    gh_vars = _extract_hcl_resources(raw, "github_actions_variable")
    var_names: set[str] = set()
    for name, body in gh_vars.items():
        assert re.search(r"count\s*=\s*var\.manage_github_actions_config\s*\?\s*1\s*:\s*0", body), (
            f"Variable `{name}` must be gated on `var.manage_github_actions_config`."
        )
        assert "precondition" in body and "var.enable_github_cicd" in body, (
            f"Variable `{name}` must enforce a precondition requiring `var.enable_github_cicd`."
        )
        var_names.add(_extract_hcl_quoted_attr(body, "variable_name"))
    assert var_names == EXPECTED_GITHUB_ACTIONS_VARIABLES
    assert "STAGING_PROJECT_ID" not in var_names
    assert not any("STAGING" in v.upper() for v in var_names), (
        f"Single-project github.tf must never define staging variables: {sorted(var_names)}"
    )

    # Exactly one `production` environment (NO `staging` environment).
    envs = _extract_hcl_resources(raw, "github_repository_environment")
    env_names: set[str] = set()
    for name, body in envs.items():
        assert re.search(r"count\s*=\s*var\.manage_github_actions_config\s*\?\s*1\s*:\s*0", body), (
            f"Environment `{name}` must be gated on `var.manage_github_actions_config`."
        )
        assert "precondition" in body and "var.enable_github_cicd" in body, (
            f"Environment `{name}` must enforce a precondition requiring `var.enable_github_cicd`."
        )
        env_names.add(_extract_hcl_quoted_attr(body, "environment"))
    assert env_names == {"production"}, (
        f"Single-project github.tf must define ONLY the `production` environment, got {sorted(env_names)}."
    )

    # Verify any deployment branch policy is also gated on manage_github_actions_config.
    policies = _extract_hcl_resources(raw, "github_repository_environment_deployment_policy")
    for name, body in policies.items():
        assert re.search(r"count\s*=\s*var\.manage_github_actions_config\s*\?\s*1\s*:\s*0", body), (
            f"Deployment policy `{name}` must be gated on `var.manage_github_actions_config`."
        )
        assert "precondition" in body and "var.enable_github_cicd" in body

    # Ensure Terraform v1.3.3 compatibility across single-project/*.tf (no 1.4+/1.5+ blocks).
    for tf_file in sorted(SINGLE_PROJECT_TF_DIR.glob("*.tf")):
        cleaned = _strip_hcl_comments(tf_file.read_text(encoding="utf-8"))
        assert not re.search(r"(?m)^\s*check\s+\"", cleaned), f"Unsupported Terraform 1.5+ `check` block in {tf_file.name}"
        assert not re.search(r"(?m)^\s*import\s*\{", cleaned), f"Unsupported Terraform 1.5+ `import` block in {tf_file.name}"
        assert "terraform_data" not in cleaned, f"Unsupported Terraform 1.4+ `terraform_data` in {tf_file.name}"

    # Verify vars/env.tfvars documents the opt-in CI/CD flags without enabling them by default.
    tfvars_raw = (SINGLE_PROJECT_TF_DIR / "vars" / "env.tfvars").read_text(encoding="utf-8")
    for var_name in (
        "enable_github_cicd",
        "repository_owner",
        "repository_name",
        "manage_github_actions_config",
    ):
        assert var_name in tfvars_raw, f"vars/env.tfvars should document `{var_name}`."
    tfvars_active = _strip_hcl_comments(tfvars_raw)
    assert not re.search(r"\benable_github_cicd\s*=\s*true\b", tfvars_active)
    assert not re.search(r"\bmanage_github_actions_config\s*=\s*true\b", tfvars_active)


# ---------------------------------------------------------------------------
# R2 — Mode-Aware GitHub Actions Workflows (Real Expression Evaluation)
# ---------------------------------------------------------------------------


def _load_workflow(filename: str) -> dict[Any, Any]:
    parsed = yaml.safe_load((WORKFLOWS_DIR / filename).read_text(encoding="utf-8"))
    assert isinstance(parsed, dict), f"Workflow {filename} did not parse to a YAML mapping."
    return parsed


def test_workflows_directory_has_strictly_three_valid_yaml_files() -> None:
    """Exactly 3 workflow YAML files must exist (zero duplicates) and all must parse cleanly."""
    actual = tuple(sorted(p.name for p in WORKFLOWS_DIR.iterdir() if p.is_file()))
    assert actual == EXPECTED_WORKFLOW_FILES, (
        f"Expected strictly {EXPECTED_WORKFLOW_FILES} in .github/workflows/, found {actual}."
    )
    for name in EXPECTED_WORKFLOW_FILES:
        wf = _load_workflow(name)
        assert isinstance(wf.get("jobs"), dict) and wf["jobs"], (
            f"Workflow {name} must define a non-empty `jobs` mapping."
        )


def test_deploy_agent_engine_validates_both_terraform_topologies_and_job_dependencies() -> None:
    """`deploy-agent-engine.yml` must validate both Terraform topologies and wire production needs."""
    wf = _load_workflow("deploy-agent-engine.yml")
    jobs = wf["jobs"]

    # Check test-and-eval Terraform steps.
    test_steps = jobs["test-and-eval"]["steps"]
    assert any(
        "terraform fmt -check -recursive deployment/terraform" in str(step.get("run", ""))
        for step in test_steps
    ), "test-and-eval must run `terraform fmt -check -recursive deployment/terraform`."

    for topology_dir in ("deployment/terraform/single-project", "deployment/terraform/cicd"):
        matching_steps = [
            step
            for step in test_steps
            if step.get("working-directory") == topology_dir
            or topology_dir in str(step.get("run", ""))
        ]
        assert matching_steps, f"test-and-eval missing Terraform validation step for {topology_dir}."
        combined_run = "\n".join(str(s.get("run", "")) for s in matching_steps)
        assert "terraform init -backend=false" in combined_run, (
            f"Expected offline `terraform init -backend=false` for {topology_dir}."
        )
        assert "terraform validate" in combined_run, (
            f"Expected `terraform validate` for {topology_dir}."
        )

    # Check deploy-staging and deploy-production job dependencies.
    staging_needs = jobs["deploy-staging"]["needs"]
    assert staging_needs == "test-and-eval" or staging_needs == ["test-and-eval"]

    prod_needs = jobs["deploy-production"]["needs"]
    assert isinstance(prod_needs, list)
    assert set(prod_needs) == {"test-and-eval", "deploy-staging"}, (
        f"deploy-production.needs must include both test-and-eval and deploy-staging, got {prod_needs}"
    )


@pytest.mark.parametrize(
    (
        "case_id",
        "event_name",
        "target_env",
        "gcp_project_number",
        "staging_project_id",
        "prod_project_id",
        "test_result",
        "staging_exec_result",
        "expected_staging_runs",
        "expected_prod_runs",
    ),
    [
        # Pull requests: never deploy regardless of configured topology variables.
        ("pr_single_project", "pull_request", "", "111222333", "", "my-prod-proj", "success", "success", False, False),
        ("pr_three_project", "pull_request", "", "111222333", "my-stg-proj", "my-prod-proj", "success", "success", False, False),
        ("pr_unbootstrapped", "pull_request", "", "", "", "", "success", "success", False, False),
        # Single-project mode (STAGING_PROJECT_ID unset): skips staging, deploys production once.
        ("single_project_push", "push", "", "111222333", "", "my-prod-proj", "success", "success", False, True),
        ("single_project_dispatch_prod", "workflow_dispatch", "production", "111222333", "", "my-prod-proj", "success", "success", False, True),
        ("single_project_dispatch_staging", "workflow_dispatch", "staging", "111222333", "", "my-prod-proj", "success", "success", False, False),
        # 3-project enterprise mode (STAGING_PROJECT_ID & PROD_PROJECT_ID set).
        ("three_project_push", "push", "", "111222333", "my-stg-proj", "my-prod-proj", "success", "success", True, True),
        ("three_project_dispatch_staging", "workflow_dispatch", "staging", "111222333", "my-stg-proj", "my-prod-proj", "success", "success", True, False),
        ("three_project_dispatch_prod", "workflow_dispatch", "production", "111222333", "my-stg-proj", "my-prod-proj", "success", "success", True, True),
        # Unbootstrapped / fork repository: skips both deploy jobs cleanly.
        ("unbootstrapped_push", "push", "", "", "", "", "success", "success", False, False),
        ("unbootstrapped_dispatch_staging", "workflow_dispatch", "staging", "", "", "", "success", "success", False, False),
        ("unbootstrapped_dispatch_prod", "workflow_dispatch", "production", "", "", "", "success", "success", False, False),
        # Missing PROD_PROJECT_ID with WIF number set: production stays skipped.
        ("missing_prod_project_id_push", "push", "", "111222333", "", "", "success", "success", False, False),
        # Upstream failure safety gates.
        ("test_eval_failure_single_project", "push", "", "111222333", "", "my-prod-proj", "failure", "success", False, False),
        ("test_eval_failure_three_project", "push", "", "111222333", "my-stg-proj", "my-prod-proj", "failure", "success", False, False),
        ("three_project_staging_failure_push", "push", "", "111222333", "my-stg-proj", "my-prod-proj", "success", "failure", True, False),
        ("three_project_staging_failure_dispatch_prod", "workflow_dispatch", "production", "111222333", "my-stg-proj", "my-prod-proj", "success", "failure", True, False),
    ],
)
def test_deploy_agent_engine_mode_aware_truth_table(
    case_id: str,
    event_name: str,
    target_env: str,
    gcp_project_number: str,
    staging_project_id: str,
    prod_project_id: str,
    test_result: str,
    staging_exec_result: str,
    expected_staging_runs: bool,
    expected_prod_runs: bool,
) -> None:
    """Evaluate actual `deploy-staging` and `deploy-production` `if:` expressions across all modes."""
    wf = _load_workflow("deploy-agent-engine.yml")
    staging_job = wf["jobs"]["deploy-staging"]
    prod_job = wf["jobs"]["deploy-production"]

    context: dict[str, Any] = {
        "github": {"event_name": event_name},
        "vars": {
            "GCP_PROJECT_NUMBER": gcp_project_number,
            "STAGING_PROJECT_ID": staging_project_id,
            "PROD_PROJECT_ID": prod_project_id,
        },
        "inputs": {"target_env": target_env} if target_env else {},
    }

    upstream: dict[str, str] = {"test-and-eval": test_result}
    staging_runs = _should_gha_job_run(staging_job, context, upstream)
    assert staging_runs is expected_staging_runs, (
        f"[{case_id}] deploy-staging expected run={expected_staging_runs}, got {staging_runs} "
        f"(if={staging_job.get('if')!r})"
    )

    upstream["deploy-staging"] = staging_exec_result if staging_runs else "skipped"
    prod_runs = _should_gha_job_run(prod_job, context, upstream)
    assert prod_runs is expected_prod_runs, (
        f"[{case_id}] deploy-production expected run={expected_prod_runs}, got {prod_runs} "
        f"(if={prod_job.get('if')!r}, upstream={upstream})"
    )


@pytest.mark.parametrize(
    (
        "case_id",
        "event_name",
        "dry_run",
        "gcp_project_number",
        "expected_notice_runs",
        "expected_auth_runs",
        "expected_gcloud_runs",
        "expected_register_runs",
    ),
    [
        # Unbootstrapped push: packages/verifies/uploads + skips live WIF auth/gcloud/register.
        ("push_unbootstrapped", "push", None, "", True, False, False, False),
        # Bootstrapped push (single-project or 3-project): authenticates and registers live.
        ("push_bootstrapped", "push", None, "111222333", False, True, True, True),
        # Manual dry_run=true (either WIF state): skips auth/gcloud, runs dry-run register step.
        ("dispatch_dry_run_unbootstrapped", "workflow_dispatch", True, "", False, False, False, True),
        ("dispatch_dry_run_bootstrapped", "workflow_dispatch", True, "111222333", False, False, False, True),
        # Manual dry_run=false unbootstrapped: MUST attempt WIF auth so misconfiguration fails fast.
        ("dispatch_live_unbootstrapped_fails_fast", "workflow_dispatch", False, "", False, True, True, True),
        # Manual dry_run=false bootstrapped: runs live WIF auth, gcloud setup, and registration.
        ("dispatch_live_bootstrapped", "workflow_dispatch", False, "111222333", False, True, True, True),
    ],
)
def test_skills_agent_registry_mode_aware_truth_table(
    case_id: str,
    event_name: str,
    dry_run: bool | None,
    gcp_project_number: str,
    expected_notice_runs: bool,
    expected_auth_runs: bool,
    expected_gcloud_runs: bool,
    expected_register_runs: bool,
) -> None:
    """Evaluate actual step `if:` expressions in `skills-agent-registry.yml` across all scenarios."""
    wf = _load_workflow("skills-agent-registry.yml")
    job = next(iter(wf["jobs"].values()))
    steps: list[dict[str, Any]] = job["steps"]

    package_step = next(
        s for s in steps if "scripts/package_skills.py" in str(s.get("run", ""))
    )
    upload_step = next(
        s for s in steps if str(s.get("uses", "")).startswith("actions/upload-artifact@")
    )
    auth_step = next(
        s for s in steps if str(s.get("uses", "")).startswith("google-github-actions/auth@")
    )
    gcloud_step = next(
        s for s in steps if str(s.get("uses", "")).startswith("google-github-actions/setup-gcloud@")
    )
    register_step = next(
        s for s in steps if "gcloud agent-registry skills" in str(s.get("run", ""))
    )
    notice_steps = [
        s
        for s in steps
        if "::notice::" in str(s.get("run", "")) and "GCP_PROJECT_NUMBER" in str(s.get("if", ""))
    ]

    context: dict[str, Any] = {
        "github": {"event_name": event_name},
        "vars": {"GCP_PROJECT_NUMBER": gcp_project_number},
        "inputs": {} if dry_run is None else {"dry_run": dry_run},
    }

    # Packaging, verification, and ZIP artifact upload must ALWAYS run.
    assert _should_gha_step_run(package_step, context) is True, (
        f"[{case_id}] Skill packaging/verification step must always run."
    )
    assert _should_gha_step_run(upload_step, context) is True, (
        f"[{case_id}] Skill ZIP upload-artifact step must always run."
    )

    if notice_steps:
        assert _should_gha_step_run(notice_steps[0], context) is expected_notice_runs, (
            f"[{case_id}] Notice step mismatch (if={notice_steps[0].get('if')!r})."
        )

    assert _should_gha_step_run(auth_step, context) is expected_auth_runs, (
        f"[{case_id}] WIF auth step expected run={expected_auth_runs} (if={auth_step.get('if')!r})."
    )
    assert _should_gha_step_run(gcloud_step, context) is expected_gcloud_runs, (
        f"[{case_id}] setup-gcloud step expected run={expected_gcloud_runs} (if={gcloud_step.get('if')!r})."
    )
    assert _should_gha_step_run(register_step, context) is expected_register_runs, (
        f"[{case_id}] Agent Registry step expected run={expected_register_runs} (if={register_step.get('if')!r})."
    )


def test_register_gemini_enterprise_remains_manual_workflow_dispatch() -> None:
    """`register-gemini-enterprise.yml` must remain an on-demand `workflow_dispatch` workflow."""
    wf = _load_workflow("register-gemini-enterprise.yml")
    # PyYAML 1.1 loads bare `on:` as boolean `True`.
    triggers = wf.get("on") if "on" in wf else wf.get(True)
    assert isinstance(triggers, dict)
    assert set(triggers.keys()) == {"workflow_dispatch"}

    inputs = triggers["workflow_dispatch"]["inputs"]
    assert set(inputs["registration_type"]["options"]) == {"adk", "a2a"}

    steps = wf["jobs"]["register-gemini-enterprise"]["steps"]
    auth_step = next(
        s for s in steps if str(s.get("uses", "")).startswith("google-github-actions/auth@")
    )
    assert _should_gha_step_run(auth_step, {"inputs": {"dry_run": True}}) is False
    assert _should_gha_step_run(auth_step, {"inputs": {"dry_run": False}}) is True


# ---------------------------------------------------------------------------
# R3 — README Deployment Architecture Section & Rendered Diagrams
# ---------------------------------------------------------------------------


def _extract_markdown_h2_section(markdown: str, heading: str) -> str:
    """Return the content under `## <heading>` up to the next level-2 heading or EOF."""
    pattern = re.compile(rf"(?m)^##\s+{re.escape(heading)}\s*$")
    match = pattern.search(markdown)
    assert match is not None, f"Missing `## {heading}` section in README.md."
    start = match.end()
    next_h2 = re.search(r"(?m)^##\s+", markdown[start:])
    return markdown[start : start + next_h2.start()] if next_h2 else markdown[start:]


def test_readme_deployment_architecture_section_covers_both_topologies_and_diagrams() -> None:
    """`README.md` must include `## Deployment Architecture` documenting both topologies & diagrams."""
    readme = README_PATH.read_text(encoding="utf-8")
    section = _extract_markdown_h2_section(readme, "Deployment Architecture")

    # Both Terraform directories documented.
    assert "deployment/terraform/single-project" in section
    assert "deployment/terraform/cicd" in section

    # Opt-in Single-Project flags documented.
    assert "enable_github_cicd" in section
    assert "manage_github_actions_config" in section

    # All 8 GitHub Actions outputs documented.
    for output_name in sorted(EXPECTED_GITHUB_ACTIONS_OUTPUTS):
        assert output_name in section, (
            f"README.md `## Deployment Architecture` must document output `{output_name}`."
        )

    # Mode-aware workflow behavior across the 3 shared workflows documented.
    for token in (
        "deploy-agent-engine.yml",
        "skills-agent-registry.yml",
        "register-gemini-enterprise.yml",
        "STAGING_PROJECT_ID",
    ):
        assert token in section, (
            f"README.md `## Deployment Architecture` must explain `{token}`."
        )

    # Both rendered deployment diagrams embedded via Markdown image syntax.
    for rel_png in (
        "docs/diagrams/deployment_single_project.png",
        "docs/diagrams/deployment_enterprise_cicd.png",
    ):
        assert re.search(rf"!\[[^\]]+\]\({re.escape(rel_png)}\)", section), (
            f"README.md `## Deployment Architecture` must embed `{rel_png}`."
        )


@pytest.mark.parametrize(
    "diagram_name",
    [
        "deployment_single_project.png",
        "deployment_enterprise_cicd.png",
    ],
)
def test_deployment_architecture_diagrams_exist_and_are_valid_pngs(diagram_name: str) -> None:
    """Both deployment architecture PNGs must exist, be non-empty, and have valid PNG headers."""
    png_path = DIAGRAMS_DIR / diagram_name
    assert png_path.is_file(), f"Missing rendered diagram: docs/diagrams/{diagram_name}"
    raw = png_path.read_bytes()
    assert len(raw) > 10_000, f"Diagram {diagram_name} looks unexpectedly tiny ({len(raw)} bytes)."
    assert raw[:8] == PNG_SIGNATURE, f"{diagram_name} does not start with valid PNG magic bytes."
    assert raw[12:16] == b"IHDR", f"{diagram_name} missing PNG IHDR chunk."
    width, height = struct.unpack(">II", raw[16:24])
    assert width >= 400 and height >= 200, (
        f"Diagram {diagram_name} dimensions ({width}x{height}) are below minimum readable size."
    )


# ---------------------------------------------------------------------------
# R4 — Repository Hygiene: Zero Removed Review Matrix References
# ---------------------------------------------------------------------------


def test_repository_contains_zero_removed_review_matrix_references() -> None:
    """No tracked/source text file in the repo may reference the removed review score matrix."""
    excluded_dirs = {
        ".git",
        ".venv",
        ".terraform",
        "__pycache__",
        "dist",
        "artifacts",
        ".sre_state",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
    }
    excluded_files = {"uv.lock", ".terraform.lock.hcl"}
    binary_suffixes = {
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".pdf",
        ".zip",
        ".db",
        ".db-shm",
        ".db-wal",
        ".pyc",
        ".svg",
        ".ico",
        ".woff",
        ".woff2",
    }

    scanned_files: list[Path] = []
    violations: list[str] = []

    for path in sorted(REPO_ROOT.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(REPO_ROOT)
        if any(part in excluded_dirs for part in rel.parts):
            continue
        if path.name in excluded_files:
            continue
        if path.suffix.lower() in binary_suffixes:
            continue

        scanned_files.append(path)
        content = path.read_text(encoding="utf-8", errors="ignore")
        for label, pattern in _FORBIDDEN_REVIEW_MATRIX_PATTERNS:
            for match in pattern.finditer(content):
                line_no = content.count("\n", 0, match.start()) + 1
                violations.append(f"{rel}:{line_no}: matched {label} ({match.group(0)!r})")

    # Self-check: ensure this test module and README.md were actually included in the scan.
    assert Path(__file__).resolve() in {p.resolve() for p in scanned_files}
    assert README_PATH.resolve() in {p.resolve() for p in scanned_files}
    assert violations == [], (
        "Found forbidden removed review matrix reference(s) in repository:\n"
        + "\n".join(violations)
    )

    # Confirm legitimate diagnostic decision matrices and golden eval rubrics remain intact.
    for preserved in (
        REPO_ROOT / "skills" / "cloud-run-troubleshooting" / "SKILL.md",
        REPO_ROOT / "skills" / "gke-troubleshooting" / "SKILL.md",
        REPO_ROOT / "skills" / "gce-troubleshooting" / "SKILL.md",
        REPO_ROOT / "tests" / "eval" / "datasets" / "sre_golden_dataset.json",
    ):
        assert preserved.is_file(), f"Preserved repository asset missing: {preserved}"
