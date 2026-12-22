"""Narrowly scoped, attended local APT upgrade executor (never runs arbitrary shell commands)."""

from __future__ import annotations

import getpass
import hashlib
import os
import shutil
import subprocess
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Callable, Sequence

from trivyscan.inventory.linux import (
    InventoryAdapter,
    compare_debian_versions,
    is_valid_debian_package_name,
    parse_debian_version,
)
from trivyscan.models import Approval, Eligibility, Plan, PlanItem, RemediationAction
from trivyscan.planner.policy import GROUP_UPGRADE_ACTION, is_protected_package, validate_plan_for_approval
from trivyscan.sanitize import sanitize_text
from trivyscan.storage.db import Storage

PrivCmdRunner = Callable[[Sequence[str]], int]


class ExecutionBlockedError(RuntimeError):
    """Raised when pre-flight revalidation or authorization fails before package changes."""


@dataclass(frozen=True)
class ExecutionReport:
    plan_id: str
    completed_count: int
    failed_count: int
    skipped_count: int
    halted_early: bool
    actions: tuple[RemediationAction, ...]
    summary: str


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _operator_id() -> str:
    try:
        return sanitize_text(getpass.getuser(), max_length=64) or "local-operator"
    except Exception:
        return "local-operator"


def build_narrow_apt_install_command(item: PlanItem, *, sudo_path: str = "/usr/bin/sudo") -> list[str]:
    """Construct an exact, argument-array-only privileged APT upgrade command for one verified item.

    Enforces:
    - No shell concatenation or untrusted command text.
    - Protected package blocklist (always excluding `trivy`).
    - Strict Debian package name and Debian Policy version syntax.
    - `--only-upgrade` and `--no-install-recommends` with safe dpkg conffile preservation.
    """
    pkg = item.package_name.split(":", 1)[0].strip()
    ver = item.proposed_version.strip()

    if item.eligibility != Eligibility.ELIGIBLE:
        raise ExecutionBlockedError(f"Item '{pkg}' is not ELIGIBLE ({item.eligibility.value}).")
    if is_protected_package(pkg):
        raise ExecutionBlockedError(f"Protected package '{pkg}' can never be modified by TrivyScan.")
    if not is_valid_debian_package_name(pkg):
        raise ExecutionBlockedError(f"Invalid Debian package name: {sanitize_text(pkg)}")
    try:
        parse_debian_version(ver)
    except ValueError as exc:
        raise ExecutionBlockedError(f"Invalid Debian version '{sanitize_text(ver)}' for '{pkg}'.") from exc

    apt_args = [
        "/usr/bin/apt-get",
        "--only-upgrade",
        "--no-remove",
        "--no-install-recommends",
        "-o",
        "Dpkg::Options::=--force-confdef",
        "-o",
        "Dpkg::Options::=--force-confold",
        "-y",
        "install",
        "--",
        f"{pkg}={ver}",
    ]

    if hasattr(os, "geteuid") and os.geteuid() == 0:
        return apt_args
    return [sudo_path, "--", *apt_args]


def _default_priv_runner(args: Sequence[str]) -> int:
    """Run attended OS-authorized apt-get command connected to the active terminal (`shell=False`)."""
    env = dict(os.environ)
    env["DEBIAN_FRONTEND"] = "noninteractive"
    proc = subprocess.run(
        list(args),
        env=env,
        check=False,
        shell=False,
    )
    return proc.returncode


def execute_approved_plan(
    plan: Plan,
    *,
    approval_hash_confirmed: str,
    inventory: InventoryAdapter,
    storage: Storage,
    priv_runner: PrivCmdRunner = _default_priv_runner,
    which_fn: Callable[[str], str | None] = shutil.which,
    now_iso: str | None = None,
) -> ExecutionReport:
    """Revalidate all safety gates and apply only the approved upgrades.

    Stops immediately on the first failed or unexpected package change and records full SQLite audit.
    """
    if approval_hash_confirmed != plan.plan_hash:
        raise ExecutionBlockedError("Explicit approval hash does not match current plan hash.")

    check = validate_plan_for_approval(plan, inventory=inventory, now_iso=now_iso)
    if not check.allowed:
        raise ExecutionBlockedError(
            f"Plan revalidation failed ({check.status.value}): {'; '.join(check.reasons)}"
        )

    sudo_exe = "/usr/bin/sudo"
    if not (hasattr(os, "geteuid") and os.geteuid() == 0):
        found_sudo = which_fn("sudo")
        if not found_sudo:
            raise ExecutionBlockedError("`sudo` executable not available for OS privilege authorization.")
        sudo_exe = found_sudo

    eligible_items = [i for i in plan.items if i.eligibility == Eligibility.ELIGIBLE]
    if not eligible_items:
        raise ExecutionBlockedError("No ELIGIBLE items in plan.")

    # Pre-validate all commands before running any single mutation
    commands: list[tuple[PlanItem, list[str]]] = [
        (item, build_narrow_apt_install_command(item, sudo_path=sudo_exe)) for item in eligible_items
    ]

    grouped = any(item.action == GROUP_UPGRADE_ACTION for item in eligible_items)
    if grouped and not all(item.action == GROUP_UPGRADE_ACTION for item in eligible_items):
        raise ExecutionBlockedError("Inconsistent transaction grouping. Rebuild the plan.")

    approved_at = now_iso or _now_iso()
    try:
        storage.save_plan(plan)
    except Exception:
        pass
    storage.save_approval(
        Approval(
            plan_id=plan.id,
            plan_hash=plan.plan_hash,
            approved_at=approved_at,
            operator_local_identifier=_operator_id(),
            decision="APPROVED",
        )
    )

    actions: list[RemediationAction] = []
    completed = 0
    failed = 0
    skipped = 0
    halted_early = False

    # Record non-eligible items in plan as SKIPPED in audit
    for item in plan.items:
        if item.eligibility != Eligibility.ELIGIBLE:
            skipped += 1
            act = RemediationAction(
                id=hashlib.sha256(f"{plan.id}:{item.id}:skip".encode("utf-8")).hexdigest()[:16],
                plan_id=plan.id,
                plan_item_id=item.id,
                package_name=item.package_name,
                started_at=approved_at,
                finished_at=approved_at,
                exit_status=0,
                result="SKIPPED",
                before_version=item.installed_version,
                after_version=item.installed_version,
                notes=f"Not eligible ({item.eligibility.value})",
            )
            storage.save_remediation_action(act)
            actions.append(act)

    # Grouped plans were simulated as one set. Every argument is a validated
    # name=version from the exact plan hash the user reviewed.
    batches = [commands] if grouped else [[entry] for entry in commands]
    for batch in batches:
        cmd_args = batch[0][1][:-1] + [cmd[-1] for _, cmd in batch]
        started = _now_iso()
        exit_code = priv_runner(cmd_args)
        finished = _now_iso()
        inventory.clear_cache()
        for item, _ in batch:
            post_pkg = inventory.get_installed_package(item.package_name)
            after_ver = post_pkg.version if post_pkg else "unknown"
            try:
                version_ok = post_pkg is not None and compare_debian_versions(after_ver, item.proposed_version) == 0
            except ValueError:
                version_ok = False

            if exit_code == 0 and version_ok:
                completed += 1
                result = "COMPLETED"
                note = "Verified installed dpkg version matches approved target. Automatic rollback is not guaranteed."
            else:
                failed += 1
                halted_early = True
                result = "FAILED" if exit_code != 0 else "UNKNOWN"
                note = (
                    f"apt-get exited {exit_code}; post-check version={after_ver} (expected {item.proposed_version}). "
                    "Inspect host package state manually before replanning."
                )
            act = RemediationAction(
                id=hashlib.sha256(f"{plan.id}:{item.id}:{finished}".encode("utf-8")).hexdigest()[:16],
                plan_id=plan.id,
                plan_item_id=item.id,
                package_name=item.package_name,
                started_at=started,
                finished_at=finished,
                exit_status=exit_code,
                result=result,
                before_version=item.installed_version,
                after_version=after_ver,
                notes=sanitize_text(note, max_length=280),
            )
            storage.save_remediation_action(act)
            actions.append(act)

        if halted_early:
            # A failed batch may have changed some packages. Audit every member
            # of that batch and mark only commands never attempted as skipped.
            for rem_item, _ in commands[completed + failed:]:
                skipped += 1
                skip_act = RemediationAction(
                    id=hashlib.sha256(f"{plan.id}:{rem_item.id}:halted".encode("utf-8")).hexdigest()[:16],
                    plan_id=plan.id,
                    plan_item_id=rem_item.id,
                    package_name=rem_item.package_name,
                    started_at=finished,
                    finished_at=finished,
                    exit_status=-1,
                    result="SKIPPED",
                    before_version=rem_item.installed_version,
                    after_version=rem_item.installed_version,
                    notes="Halted after previous action failed.",
                )
                storage.save_remediation_action(skip_act)
                actions.append(skip_act)
            break

    summary = (
        f"Applied plan {plan.id}: {completed} completed, {failed} failed, {skipped} skipped."
        + (" Halted early; inspect host state and rescan." if halted_early else " Run a same-scope rescan to verify remediation.")
    )
    return ExecutionReport(
        plan_id=plan.id,
        completed_count=completed,
        failed_count=failed,
        skipped_count=skipped,
        halted_early=halted_early,
        actions=tuple(actions),
        summary=summary,
    )
