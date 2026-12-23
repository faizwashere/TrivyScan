"""Persisted, hash-bound plan approvals.

An approval is recorded when the operator reviews a plan and types its
confirmation code. The executor later loads the stored plan and the stored
approval and refuses to run unless both match and the approval is fresh.
"""

from __future__ import annotations

import getpass
import sqlite3
from datetime import datetime, timedelta, timezone

from trivyscan.executor.errors import ExecutionBlockedError
from trivyscan.models import Approval, Plan
from trivyscan.planner.policy import validate_plan_for_approval
from trivyscan.sanitize import sanitize_text
from trivyscan.storage.db import PlanConflictError, Storage

APPROVAL_TTL_MINUTES = 15
CONFIRMATION_LENGTH = 12
_ISO = "%Y-%m-%dT%H:%M:%SZ"


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime(_ISO)


def _parse_iso(value: str) -> datetime:
    return datetime.strptime(value, _ISO).replace(tzinfo=timezone.utc)


def operator_id() -> str:
    try:
        return sanitize_text(getpass.getuser(), max_length=64) or "local-operator"
    except (OSError, KeyError, ImportError):
        return "local-operator"


def confirmation_code(plan: Plan) -> str:
    """The prefix of the plan hash the operator must type to approve this exact plan."""
    return plan.plan_hash[:CONFIRMATION_LENGTH]


def record_plan_approval(
    plan: Plan,
    *,
    storage: Storage,
    typed_confirmation: str,
    now_iso: str | None = None,
    operator: str | None = None,
) -> Approval:
    """Persist the reviewed plan and an APPROVED decision bound to its hash.

    Live inventory and APT drift are checked again by the executor right before it runs.
    """
    now = now_iso or utc_now_iso()
    if typed_confirmation.strip().lower() != confirmation_code(plan).lower():
        raise ExecutionBlockedError("Confirmation code does not match the reviewed plan hash.")
    check = validate_plan_for_approval(plan, inventory=None, now_iso=now)
    if not check.allowed:
        raise ExecutionBlockedError(f"Plan cannot be approved ({check.status.value}): {'; '.join(check.reasons)}")
    try:
        storage.save_plan(plan)
    except (PlanConflictError, sqlite3.Error) as exc:
        raise ExecutionBlockedError(f"Could not store the reviewed plan: {exc}") from exc
    approval = Approval(
        plan_id=plan.id,
        plan_hash=plan.plan_hash,
        approved_at=now,
        operator_local_identifier=operator or operator_id(),
        decision="APPROVED",
    )
    try:
        storage.save_approval(approval)
    except sqlite3.Error as exc:
        raise ExecutionBlockedError(f"Could not record the approval: {exc}") from exc
    return approval


def record_plan_decision(
    plan: Plan,
    *,
    storage: Storage,
    decision: str,
    detail: str = "",
    now_iso: str | None = None,
) -> None:
    """Record a CANCELLED or DENIED decision. Nothing is executed either way."""
    if decision not in {"CANCELLED", "DENIED"}:
        raise ValueError("Expected CANCELLED or DENIED.")
    now = now_iso or utc_now_iso()
    try:
        storage.save_plan(plan)
    except (PlanConflictError, sqlite3.IntegrityError):
        # An unstored demo plan may have no baseline to reference.
        if storage.get_plan(plan.id) is not None:
            raise sqlite3.IntegrityError("Could not persist the decision for the existing plan.")
        storage.record_audit(now, f"PLAN_APPROVAL_{decision}", plan.id, detail or f"hash={plan.plan_hash[:16]}")
        return
    storage.save_approval(
        Approval(
            plan_id=plan.id,
            plan_hash=plan.plan_hash,
            approved_at=now,
            operator_local_identifier=operator_id(),
            decision=decision,
        )
    )


def require_valid_approval(plan: Plan, approval: Approval | None, *, now_iso: str) -> Approval:
    """Fail closed unless the latest stored decision approves this exact plan hash and is fresh."""
    if approval is None:
        raise ExecutionBlockedError("No recorded approval for this plan. Review and approve it first.")
    if approval.decision != "APPROVED":
        raise ExecutionBlockedError(f"Latest decision for this plan is {approval.decision}, not APPROVED.")
    if approval.plan_id != plan.id or approval.plan_hash != plan.plan_hash:
        raise ExecutionBlockedError("Recorded approval is for a different plan hash. Review the plan again.")
    try:
        approved = _parse_iso(approval.approved_at)
        now = _parse_iso(now_iso)
    except ValueError as exc:
        raise ExecutionBlockedError("Approval timestamp is unreadable. Review the plan again.") from exc
    if approved > now:
        raise ExecutionBlockedError("Approval timestamp is in the future. Check the system clock.")
    if now - approved >= timedelta(minutes=APPROVAL_TTL_MINUTES):
        raise ExecutionBlockedError(
            f"Approval is older than {APPROVAL_TTL_MINUTES} minutes. Review and approve the plan again."
        )
    return approval


__all__ = [
    "APPROVAL_TTL_MINUTES",
    "CONFIRMATION_LENGTH",
    "confirmation_code",
    "operator_id",
    "record_plan_approval",
    "record_plan_decision",
    "require_valid_approval",
    "utc_now_iso",
]
