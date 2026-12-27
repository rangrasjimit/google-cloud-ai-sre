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

"""Out-of-band Human-in-the-Loop (HITL) approval gate for high-stakes remediations."""

from __future__ import annotations

import collections
import datetime
import secrets
import shlex
import threading
from dataclasses import dataclass
from typing import Any

from google.adk.tools.tool_context import ToolContext

from app.config import get_settings
from app.core.tool_wrapper import execute_governed_tool
from app.observability.logging import get_logger
from app.schemas.common import ArchitectureType, HumanApprovalDecision
from app.schemas.tools import RemediationActionInput, RemediationActionOutput

_MAX_TRACKED_APPROVALS = 500
_logger = get_logger(__name__)

_REMEDIATION_RECOVERY_TOOLS = [
    "inspect_cloud_run_architecture",
    "inspect_gke_cluster_and_workloads",
    "inspect_gce_instances_and_migs",
    "list_cloud_monitoring_alerts_mcp",
]


@dataclass(frozen=True)
class _ProposalRecord:
    """Immutable fingerprint binding an approval request ID to a specific remediation target."""

    approval_request_id: str
    project_id: str
    architecture: ArchitectureType
    resource_name: str
    action_type: str
    created_at: str

    def matches(self, params: RemediationActionInput) -> bool:
        return (
            self.project_id == params.project_id
            and self.architecture == params.architecture
            and self.resource_name == params.resource_name
            and self.action_type == params.action_type
        )


class HitlApprovalGate:
    """Server-side out-of-band human approval registry for high-stakes SRE actions.

    Security invariant: decisions can ONLY be recorded via the out-of-band server
    method :meth:`record_human_decision` (or ADK's out-of-band ``ToolConfirmation``
    channel). No LLM-callable tool parameter can approve or bypass this gate.
    """

    def __init__(self, *, max_entries: int = _MAX_TRACKED_APPROVALS) -> None:
        self._max_entries = max(1, max_entries)
        self._lock = threading.RLock()
        self._proposals: collections.OrderedDict[str, _ProposalRecord] = collections.OrderedDict()
        self._decisions: collections.OrderedDict[str, HumanApprovalDecision] = (
            collections.OrderedDict()
        )

    def _evict_if_needed(self) -> None:
        while len(self._proposals) > self._max_entries:
            oldest_id, _ = self._proposals.popitem(last=False)
            self._decisions.pop(oldest_id, None)
        while len(self._decisions) > self._max_entries:
            self._decisions.popitem(last=False)

    def register_proposal(
        self,
        params: RemediationActionInput,
        *,
        existing_request_id: str | None = None,
    ) -> str:
        """Register (or return an already-registered matching) pending remediation proposal."""
        with self._lock:
            if existing_request_id:
                existing = self._proposals.get(existing_request_id)
                if existing is not None and existing.matches(params):
                    return existing.approval_request_id

            approval_request_id = f"hitl-{secrets.token_hex(6)}"
            self._proposals[approval_request_id] = _ProposalRecord(
                approval_request_id=approval_request_id,
                project_id=params.project_id,
                architecture=params.architecture,
                resource_name=params.resource_name,
                action_type=params.action_type,
                created_at=datetime.datetime.now(datetime.UTC).isoformat(),
            )
            self._evict_if_needed()
            _logger.info(
                "hitl_proposal_registered",
                approval_request_id=approval_request_id,
                project_id=params.project_id,
                architecture=params.architecture.value,
                resource_name=params.resource_name,
                action_type=params.action_type,
            )
            return approval_request_id

    def record_human_decision(
        self,
        approval_request_id: str,
        approved: bool,
        approver_identity: str,
        reason: str = "",
    ) -> HumanApprovalDecision:
        """Record an out-of-band human approval or rejection decision on the server.

        Security invariant: ``approval_request_id`` MUST correspond to a previously
        registered pending proposal so decisions can never act as unbound wildcards.
        """
        cleaned_id = approval_request_id.strip()
        cleaned_approver = approver_identity.strip()
        if not cleaned_id:
            raise ValueError("approval_request_id must be a non-empty string.")
        if not cleaned_approver:
            raise ValueError("approver_identity must be a non-empty string.")

        with self._lock:
            if cleaned_id not in self._proposals:
                raise ValueError(
                    f"Unknown or unregistered approval_request_id {cleaned_id!r}; "
                    "a pending remediation proposal must be registered before recording a decision."
                )
            decision = HumanApprovalDecision(
                approval_request_id=cleaned_id,
                approved=bool(approved),
                approver_identity=cleaned_approver,
                reason=reason.strip(),
                decided_at=datetime.datetime.now(datetime.UTC).isoformat(),
            )
            self._decisions[cleaned_id] = decision
            self._decisions.move_to_end(cleaned_id)
            self._evict_if_needed()

        _logger.info(
            "hitl_human_decision_recorded",
            approval_request_id=cleaned_id,
            approved=decision.approved,
            approver_identity=cleaned_approver,
        )
        return decision

    def has_mismatched_proposal(
        self,
        approval_request_id: str | None,
        params: RemediationActionInput,
    ) -> bool:
        """Return True if ``approval_request_id`` is registered to a DIFFERENT proposal target."""
        if not approval_request_id or not approval_request_id.strip():
            return False
        cleaned_id = approval_request_id.strip()
        with self._lock:
            proposal = self._proposals.get(cleaned_id)
            return proposal is not None and not proposal.matches(params)

    def get_verified_decision(
        self,
        approval_request_id: str | None,
        *,
        params: RemediationActionInput | None = None,
    ) -> HumanApprovalDecision | None:
        """Return a server-verified ``HumanApprovalDecision`` if recorded and bound cleanly."""
        if not approval_request_id or not approval_request_id.strip():
            return None
        cleaned_id = approval_request_id.strip()
        with self._lock:
            decision = self._decisions.get(cleaned_id)
            if decision is None:
                return None
            proposal = self._proposals.get(cleaned_id)
            if proposal is None:
                _logger.warning(
                    "hitl_unregistered_decision_rejected",
                    approval_request_id=cleaned_id,
                )
                return None
            if params is not None and not proposal.matches(params):
                _logger.warning(
                    "hitl_approval_fingerprint_mismatch",
                    approval_request_id=cleaned_id,
                    expected_resource=proposal.resource_name,
                    attempted_resource=params.resource_name,
                    expected_action=proposal.action_type,
                    attempted_action=params.action_type,
                )
                return None
            return decision

    def clear(self) -> None:
        """Clear all tracked proposals and decisions (primarily for unit tests)."""
        with self._lock:
            self._proposals.clear()
            self._decisions.clear()


_gate_lock = threading.Lock()
_gate_singleton: HitlApprovalGate | None = None


def get_hitl_approval_gate() -> HitlApprovalGate:
    """Return the process-wide ``HitlApprovalGate`` singleton."""
    global _gate_singleton
    if _gate_singleton is None:
        with _gate_lock:
            if _gate_singleton is None:
                _gate_singleton = HitlApprovalGate()
    return _gate_singleton


def reset_hitl_approval_gate(gate: HitlApprovalGate | None = None) -> None:
    """Reset or replace the global ``HitlApprovalGate`` singleton (primarily for tests)."""
    global _gate_singleton
    with _gate_lock:
        _gate_singleton = gate


def _assess_blast_radius(params: RemediationActionInput) -> str:
    arch = params.architecture
    if arch == ArchitectureType.CLOUD_RUN:
        return (
            f"Service/Job-scoped blast radius in project `{params.project_id}` affecting "
            f"Cloud Run resource `{params.resource_name}` during `{params.action_type}` "
            f"(may shift live traffic splits, trigger cold starts, or interrupt in-flight requests)."
        )
    if arch in (ArchitectureType.GKE, ArchitectureType.HYBRID_MULTICLOUD):
        return (
            f"Cluster/workload-scoped blast radius in project `{params.project_id}` affecting "
            f"`{params.resource_name}` during `{params.action_type}` "
            f"(may evict pods, impact PodDisruptionBudgets, or affect multi-namespace availability)."
        )
    if arch == ArchitectureType.GCE:
        return (
            f"Instance/MIG-scoped blast radius in project `{params.project_id}` affecting "
            f"Compute Engine resource `{params.resource_name}` during `{params.action_type}` "
            f"(may drain Load Balancer backends, recreate VMs, or disrupt stateful local disks)."
        )
    return (
        f"Project-scoped blast radius in `{params.project_id}` affecting "
        f"`{params.resource_name}` during `{params.action_type}`."
    )


def _build_dry_run_commands(params: RemediationActionInput) -> list[str]:
    q_project = shlex.quote(params.project_id)
    q_resource = shlex.quote(params.resource_name)
    q_action = shlex.quote(params.action_type)
    arch = params.architecture

    if arch == ArchitectureType.CLOUD_RUN:
        return [
            f"# Step 1 (Read-only pre-check): inspect current Cloud Run state for {q_resource}",
            f"gcloud run services describe {q_resource} --project={q_project} --region=us-central1 --format=yaml",
            f"# Step 2 (Operator manual execution after change approval): apply {q_action} with canary traffic split",
        ]
    if arch in (ArchitectureType.GKE, ArchitectureType.HYBRID_MULTICLOUD):
        return [
            f"# Step 1 (Read-only pre-check): inspect target GKE resource {q_resource}",
            f"gcloud container clusters list --project={q_project} --format='table(name,location,status)'",
            f"# Step 2 (Server dry-run preview): kubectl diff / --dry-run=server before executing {q_action}",
        ]
    if arch == ArchitectureType.GCE:
        return [
            f"# Step 1 (Read-only pre-check): inspect target Compute Engine resource {q_resource}",
            f"gcloud compute instances list --project={q_project} --filter='name={q_resource}'",
            f"# Step 2 (Operator manual execution after change approval): perform {q_action} with LB health verification",
        ]
    return [
        f"# Step 1 (Read-only pre-check): verify target resource {q_resource} in project {q_project}",
        f"# Step 2 (Operator manual execution after change approval): execute {q_action} per change ticket",
    ]


def _adk_confirmation_payload_matches_params(
    payload_dict: dict[str, Any],
    params: RemediationActionInput,
) -> bool:
    """Verify every target-identifying field present in an ADK confirmation payload matches ``params``."""
    expected_targets: dict[str, str] = {
        "project_id": params.project_id,
        "architecture": params.architecture.value,
        "resource_name": params.resource_name,
        "action_type": params.action_type,
    }
    for field_name, expected_value in expected_targets.items():
        if field_name not in payload_dict or payload_dict[field_name] is None:
            continue
        raw_val = payload_dict[field_name]
        actual_value = (
            raw_val.value if isinstance(raw_val, ArchitectureType) else str(raw_val)
        ).strip()
        if actual_value != expected_value:
            _logger.warning(
                "hitl_adk_confirmation_target_mismatch",
                field=field_name,
                expected=expected_value,
                actual=actual_value,
            )
            return False
    return True


def _extract_adk_tool_confirmation(
    tool_context: ToolContext | None,
    *,
    params: RemediationActionInput,
    gate: HitlApprovalGate,
    default_request_id: str,
) -> HumanApprovalDecision | None:
    """Inspect out-of-band ADK ``tool_context.tool_confirmation`` and enforce target binding."""
    if tool_context is None:
        return None
    confirmation = getattr(tool_context, "tool_confirmation", None)
    if confirmation is None:
        return None

    confirmed = bool(getattr(confirmation, "confirmed", False))
    payload = getattr(confirmation, "payload", None)
    payload_dict = dict(payload) if isinstance(payload, dict) else {}

    req_id = str(payload_dict.get("approval_request_id") or default_request_id).strip()
    if confirmed:
        if not _adk_confirmation_payload_matches_params(payload_dict, params):
            return None
        if gate.has_mismatched_proposal(req_id, params) or gate.has_mismatched_proposal(
            params.approval_request_id, params
        ):
            _logger.warning(
                "hitl_adk_confirmation_proposal_mismatch",
                approval_request_id=req_id,
                attempted_resource=params.resource_name,
                attempted_action=params.action_type,
            )
            return None

    approver = str(payload_dict.get("approver_identity") or "adk_confirmed_operator").strip()
    reason = str(
        payload_dict.get("reason")
        or (
            "Approved via ADK out-of-band ToolConfirmation."
            if confirmed
            else "Declined via ADK out-of-band ToolConfirmation."
        )
    ).strip()

    return HumanApprovalDecision(
        approval_request_id=req_id,
        approved=confirmed,
        approver_identity=approver,
        reason=reason,
        decided_at=datetime.datetime.now(datetime.UTC).isoformat(),
    )


def _evaluate_remediation_gate(
    params: RemediationActionInput,
    *,
    tool_context: ToolContext | None,
) -> RemediationActionOutput:
    settings = get_settings()
    gate = get_hitl_approval_gate()
    blast_radius = _assess_blast_radius(params)
    dry_run_commands = _build_dry_run_commands(params)

    # 1. Check out-of-band ADK ToolConfirmation first (if invoked inside ADK runtime).
    fallback_id = params.approval_request_id or f"hitl-{secrets.token_hex(6)}"
    adk_decision = _extract_adk_tool_confirmation(
        tool_context,
        params=params,
        gate=gate,
        default_request_id=fallback_id,
    )
    if adk_decision is not None:
        if adk_decision.approved:
            _logger.info(
                "hitl_remediation_approved_via_adk",
                approval_request_id=adk_decision.approval_request_id,
                project_id=params.project_id,
                resource_name=params.resource_name,
                action_type=params.action_type,
                read_only_mode=settings.sre_read_only_mode,
            )
            return RemediationActionOutput(
                status="approved_dry_run_ready",
                approval_request_id=adk_decision.approval_request_id,
                project_id=params.project_id,
                architecture=params.architecture,
                resource_name=params.resource_name,
                action_type=params.action_type,
                read_only_mode=settings.sre_read_only_mode,
                mutation_executed=False,
                blast_radius=blast_radius,
                dry_run_commands=dry_run_commands,
                rollback_plan=params.rollback_plan,
                approval_decision=adk_decision,
                next_steps=[
                    "Out-of-band human confirmation verified; zero live GCP mutations were executed by the agent.",
                    "Operator should execute the dry-run verification commands and then apply the approved change via authorized CI/CD or CLI.",
                    "Monitor Cloud Monitoring alerts and Cloud Logging error rates immediately after rollout.",
                ],
            )
        return RemediationActionOutput(
            status="rejected_by_human",
            approval_request_id=adk_decision.approval_request_id,
            project_id=params.project_id,
            architecture=params.architecture,
            resource_name=params.resource_name,
            action_type=params.action_type,
            read_only_mode=settings.sre_read_only_mode,
            mutation_executed=False,
            blast_radius=blast_radius,
            dry_run_commands=dry_run_commands,
            rollback_plan=params.rollback_plan,
            approval_decision=adk_decision,
            next_steps=[
                "Human operator rejected this remediation proposal; do not re-attempt this change without updated evidence.",
                "Continue read-only diagnostics or propose an alternative lower-risk mitigation.",
            ],
        )

    # 2. Check out-of-band server-recorded HitlApprovalGate decision.
    verified_decision = gate.get_verified_decision(
        params.approval_request_id,
        params=params,
    )
    if verified_decision is not None:
        if verified_decision.approved:
            _logger.info(
                "hitl_remediation_approved_out_of_band",
                approval_request_id=verified_decision.approval_request_id,
                project_id=params.project_id,
                resource_name=params.resource_name,
                action_type=params.action_type,
                read_only_mode=settings.sre_read_only_mode,
            )
            return RemediationActionOutput(
                status="approved_dry_run_ready",
                approval_request_id=verified_decision.approval_request_id,
                project_id=params.project_id,
                architecture=params.architecture,
                resource_name=params.resource_name,
                action_type=params.action_type,
                read_only_mode=settings.sre_read_only_mode,
                mutation_executed=False,
                blast_radius=blast_radius,
                dry_run_commands=dry_run_commands,
                rollback_plan=params.rollback_plan,
                approval_decision=verified_decision,
                next_steps=[
                    "Out-of-band human approval verified in server-side HitlApprovalGate.",
                    "SRE_READ_ONLY_MODE prevents live GCP mutations from the agent; operator may now run the approved dry-run plan.",
                    "Keep the documented rollback plan ready and watch Cloud Monitoring alerts post-change.",
                ],
            )
        return RemediationActionOutput(
            status="rejected_by_human",
            approval_request_id=verified_decision.approval_request_id,
            project_id=params.project_id,
            architecture=params.architecture,
            resource_name=params.resource_name,
            action_type=params.action_type,
            read_only_mode=settings.sre_read_only_mode,
            mutation_executed=False,
            blast_radius=blast_radius,
            dry_run_commands=dry_run_commands,
            rollback_plan=params.rollback_plan,
            approval_decision=verified_decision,
            next_steps=[
                "Human operator rejected this remediation proposal in HitlApprovalGate.",
                "Do not attempt live execution; gather additional read-only evidence or propose an alternative plan.",
            ],
        )

    # 3. Hard-stop: NO verified out-of-band approval exists.
    request_id = gate.register_proposal(
        params,
        existing_request_id=params.approval_request_id,
    )
    if tool_context is not None:
        tool_context.request_confirmation(
            hint=(
                f"Human confirmation required before proceeding with `{params.action_type}` "
                f"on `{params.resource_name}` in project `{params.project_id}` "
                f"(approval_request_id={request_id})."
            ),
            payload={
                "approval_request_id": request_id,
                "project_id": params.project_id,
                "architecture": params.architecture.value,
                "resource_name": params.resource_name,
                "action_type": params.action_type,
                "blast_radius": blast_radius,
                "rollback_plan": params.rollback_plan,
                "dry_run_commands": dry_run_commands,
            },
        )

    _logger.info(
        "hitl_remediation_hard_stopped",
        approval_request_id=request_id,
        project_id=params.project_id,
        architecture=params.architecture.value,
        resource_name=params.resource_name,
        action_type=params.action_type,
    )
    return RemediationActionOutput(
        status="awaiting_human_confirmation",
        approval_request_id=request_id,
        project_id=params.project_id,
        architecture=params.architecture,
        resource_name=params.resource_name,
        action_type=params.action_type,
        read_only_mode=settings.sre_read_only_mode,
        mutation_executed=False,
        blast_radius=blast_radius,
        dry_run_commands=dry_run_commands,
        rollback_plan=params.rollback_plan,
        approval_decision=None,
        next_steps=[
            f"HARD STOP: Explicit out-of-band human confirmation is required for approval_request_id `{request_id}`.",
            "Present the blast-radius analysis, dry-run commands, and rollback plan to a human SRE operator.",
            "Do NOT execute mutating commands; await out-of-band confirmation before re-checking this approval_request_id.",
        ],
    )


def propose_high_stakes_remediation_action(
    project_id: str,
    architecture: str,
    resource_name: str,
    action_type: str,
    justification: str,
    rollback_plan: str,
    approval_request_id: str | None = None,
    tool_context: ToolContext | None = None,
) -> dict[str, Any]:
    """Propose a high-stakes SRE remediation gated by true out-of-band Human-in-the-Loop approval.

    Enforces a mandatory code-level hard stop before any high-stakes remediation can advance.
    No confirmation or approver flags are accepted from the LLM; approval can only be granted
    out-of-band via ADK ``ToolConfirmation`` or server-side ``HitlApprovalGate.record_human_decision``.
    Unapproved invocations always return ``status="awaiting_human_confirmation"`` with a
    server-issued ``approval_request_id``, blast-radius assessment, and dry-run commands.
    Even after verified out-of-band approval, this tool executes zero live GCP mutations and
    returns ``status="approved_dry_run_ready"`` for controlled operator execution.

    Args:
        project_id: Target Google Cloud project ID (e.g., ``my-prod-project-01``).
        architecture: Architecture domain impacted (``cloud_run``, ``gke``, ``gce``,
            ``hybrid_multicloud``, or ``cross_cutting``).
        resource_name: Target Google Cloud resource name or identifier to remediate.
        action_type: Specific remediation action proposed (e.g., ``rollback_cloud_run_revision``,
            ``cordon_gke_node``, ``resize_mig_max_replicas``).
        justification: Evidence-backed rationale citing metrics, logs, or docs justifying the action.
        rollback_plan: Explicit step-by-step rollback instructions if service health degrades.
        approval_request_id: Optional previously issued server ``approval_request_id`` to
            re-check out-of-band human approval status.

    Returns:
        Dictionary validated against ``RemediationActionOutput`` containing status
        (``awaiting_human_confirmation``, ``approved_dry_run_ready``, or ``rejected_by_human``),
        approval_request_id, blast_radius, dry_run_commands, rollback_plan, mutation_executed,
        and next_steps — or a ``ToolErrorResponse`` if input validation fails.
    """
    return execute_governed_tool(
        tool_name="propose_high_stakes_remediation_action",
        input_model=RemediationActionInput,
        output_model=RemediationActionOutput,
        raw_args={
            "project_id": project_id,
            "architecture": architecture,
            "resource_name": resource_name,
            "action_type": action_type,
            "justification": justification,
            "rollback_plan": rollback_plan,
            "approval_request_id": approval_request_id,
        },
        handler=lambda validated: _evaluate_remediation_gate(
            validated,
            tool_context=tool_context,
        ),
        suggested_recovery_tools=_REMEDIATION_RECOVERY_TOOLS,
    )
