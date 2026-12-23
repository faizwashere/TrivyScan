"""Plan workflow responsibilities for the Textual application."""

from __future__ import annotations

import asyncio
import sqlite3
from typing import TYPE_CHECKING

from trivyscan.executor import (
    ExecutionBlockedError,
    execute_approved_plan,
    record_plan_approval,
    record_plan_decision,
)
from trivyscan.models import (
    Eligibility,
    Finding,
    Plan,
    TrivyStatusKind,
)
from trivyscan.planner import (
    PlanApprovalCheck,
    build_plan,
    validate_plan_for_approval,
)
from trivyscan.planner.selection import FixSelection
from trivyscan.scanner import (
    ScanBlockedError,
    prepare_local_scan,
)
from trivyscan.storage.db import PlanConflictError
from trivyscan.tui.modals import ApprovalModal
from trivyscan.tui.progress_modal import (
    TaskLoadingModal,
)

if TYPE_CHECKING:
    from trivyscan.tui.app import TrivyScanApp


def action_run_dry_run(self: TrivyScanApp) -> None:
    if self._is_typing() or self.current_view != "plan":
        return
    if self._windows_report_only():
        return
    b = self._get_run(self.baseline_id)
    if b is None:
        return
    selected = [f for f in self.baseline_findings if f.id in self.selected_finding_ids]
    if not selected:
        selected = self.baseline_findings

    async def _sim_worker() -> tuple[Plan, FixSelection]:
        def _work() -> tuple[Plan, FixSelection]:
            inv = None if b.is_synthetic else self.inventory
            if inv is not None:
                inv.clear_cache()
            plan = build_plan(b, selected, inventory=inv, simulate=True)
            return plan, FixSelection.from_plan(plan, inv)

        return await asyncio.to_thread(_work)

    def _after_sim(result: tuple[Plan, FixSelection] | None) -> None:
        if result is None:
            return
        plan, self.fix_selection = result
        save_warning = ""
        if not plan.is_synthetic and self.storage.get_scan(plan.baseline_scan_id):
            try:
                self.storage.save_plan(plan)
            except (PlanConflictError, sqlite3.Error) as exc:
                save_warning = f" Plan not saved to history: {exc}"
            by_pkg = {i.package_name: i for i in plan.items}
            updated_f: list[Finding] = []
            for f in self.baseline_findings:
                pi = by_pkg.get(f.package_name)
                if pi is not None:
                    updated_f.append(
                        Finding(
                            id=f.id,
                            scan_id=f.scan_id,
                            target=f.target,
                            result_class=f.result_class,
                            package_type=f.package_type,
                            vulnerability_id=f.vulnerability_id,
                            package_name=f.package_name,
                            package_identity=pi.package_identity,
                            installed_version=f.installed_version,
                            fixed_version=f.fixed_version,
                            severity=f.severity,
                            title=f.title,
                            advisory_uri=f.advisory_uri,
                            location=f.location,
                            source=f.source,
                            fingerprint=f.fingerprint,
                            eligibility=pi.eligibility,
                            eligibility_reason=pi.reason,
                            verified_candidate=""
                            if pi.proposed_version == "-"
                            else pi.proposed_version,
                        )
                    )
            if updated_f:
                self.storage.update_findings_assessment(updated_f)

        self.current_plan = plan
        self._plan_simulated = True
        self._reload_findings()
        elig_count = len(self.fix_selection.requires)
        self.status_message = (
            f"Dry-run complete: {elig_count}/{len(plan.items)} eligible. "
            "Space Toggle  Ctrl+A All/none  Enter Details  A Review" + save_warning
        )
        self._refresh_all()

    self.push_screen(
        TaskLoadingModal(
            "Running APT Dry-Run Simulation",
            "Verifying dpkg package ownership, repository origins, and `apt-get -s --only-upgrade`…",
            _sim_worker,
        ),
        _after_sim,
    )


def action_review_approval(self: TrivyScanApp) -> None:
    if self._is_typing() or self.current_view != "plan":
        return
    if self._windows_report_only():
        return
    if self.current_plan is None:
        return

    plan = self.current_plan
    baseline = self._get_run(self.baseline_id)
    if not self.fix_selection.selected or baseline is None:
        if any(i.eligibility == Eligibility.ELIGIBLE for i in plan.items):
            self.status_message = (
                "No fixes selected. Use Space or Ctrl+A to select eligible upgrades."
            )
            self._render_footer()
            return
        self._open_approval(
            plan, validate_plan_for_approval(plan, inventory=self.inventory)
        )
        return

    async def review() -> tuple[Plan, PlanApprovalCheck]:
        return await asyncio.to_thread(
            self.fix_selection.review,
            plan,
            baseline,
            self.baseline_findings,
            self.inventory,
        )

    def reviewed(result: tuple[Plan, PlanApprovalCheck] | None) -> None:
        if result is None:
            return
        self._open_approval(*result)

    self.push_screen(
        TaskLoadingModal(
            "Checking selected upgrades",
            "Rechecking package versions and APT simulation.",
            review,
        ),
        reviewed,
    )


def _open_approval(
    self: TrivyScanApp, plan_ref: Plan, check: PlanApprovalCheck
) -> None:
    def _after_modal(typed: str | None) -> None:
        if not (typed and check.allowed):
            try:
                record_plan_decision(
                    plan_ref,
                    storage=self.storage,
                    decision="CANCELLED",
                    detail=f"status={check.status.value}",
                )
            except sqlite3.Error as exc:
                self.status_message = (
                    f"Approval cancelled. Could not record cancellation: {exc}"
                )
            else:
                self.status_message = (
                    "Approval cancelled/blocked. No changes have been made."
                )
            self._render_footer()
            return

        # Record the hash-bound approval, then run the stored plan after full revalidation.
        try:
            record_plan_approval(
                plan_ref, storage=self.storage, typed_confirmation=typed
            )
            if self._priv_runner is not None:
                rep = execute_approved_plan(
                    plan_ref.id,
                    inventory=self.inventory,
                    storage=self.storage,
                    priv_runner=self._priv_runner,
                )
            else:
                with self.suspend():
                    rep = execute_approved_plan(
                        plan_ref.id,
                        inventory=self.inventory,
                        storage=self.storage,
                    )
        except ExecutionBlockedError as exc:
            self.status_message = f"Execution blocked: {exc}"
            self._refresh_all()
            return

        self.status_message = rep.summary
        self._refresh_all()

        # Automatically run a comparable post-update rescan if upgrades completed and Trivy is ready
        if (
            rep.completed_count > 0
            and self.trivy_status.kind == TrivyStatusKind.INSTALLED
        ):
            req = self._last_scan_request
            if req is None:
                try:
                    req = prepare_local_scan(
                        "/", mode="rootfs", trivy_status=self.trivy_status
                    )
                except ScanBlockedError:
                    req = None
            if req is not None:
                self._launch_scan_with_loading(req, is_post_apply_rescan=True)

    self.push_screen(ApprovalModal(plan_ref, check), _after_modal)
