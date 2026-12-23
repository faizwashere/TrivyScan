"""Scan workflow responsibilities for the Textual application."""

from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING

from trivyscan.models import (
    Finding,
    ScanRun,
    TrivyStatusKind,
)
from trivyscan.planner import (
    enrich_findings_with_inventory,
)
from trivyscan.scanner import (
    ImportErrorDetail,
    LocalScanRequest,
    ScanBlockedError,
    estimate_scan_duration,
    import_trivy_file,
    prepare_local_scan,
)
from trivyscan.setup import UPSTREAM_INSTALL_GUIDE
from trivyscan.tui.modals import DetailModal, ImportModal
from trivyscan.tui.progress_modal import (
    ScanProgressModal,
    ScanProgressOutcome,
    TaskLoadingModal,
)
from trivyscan.tui.scan_modal import ScanModal, ScanModalSelection

if TYPE_CHECKING:
    from trivyscan.tui.app import TrivyScanApp


def action_scan_notice(self: TrivyScanApp) -> None:
    if self._is_typing():
        return
    if self.inventory.distro.system != "Linux":
        self.push_screen(
            DetailModal(
                "Local Scan Status",
                "Local scanning is supported on Linux only. Use [I] Import or demo mode on this host.",
            )
        )
        return
    if self.trivy_status.kind == TrivyStatusKind.MISSING:
        cand_line = (
            f"\nConfigured APT candidate detected: trivy {self.trivy_status.trusted_candidate_version} "
            f"({self.trivy_status.trusted_candidate_origin})\n"
            if self.trivy_status.trusted_candidate_available
            else "\n"
        )
        body = (
            "Trivy executable is MISSING on this system.\n"
            f"{cand_line}"
            "TrivyScan does NOT bundle, fork, or silently install Trivy.\n"
            "Options:\n"
            f"  1. Install upstream Trivy manually: {UPSTREAM_INSTALL_GUIDE}\n"
            "  2. Continue using offline report import ([I] Import) or demo mode."
        )
        self.push_screen(DetailModal("Local Scan Status", body))
        return

    if self.trivy_status.kind == TrivyStatusKind.INCOMPATIBLE:
        body = (
            f"Detected incompatible Trivy version ({self.trivy_status.version}).\n\n"
            f"{self.trivy_status.message}\n\n"
            "TrivyScan never upgrades an existing Trivy installation automatically."
        )
        self.push_screen(DetailModal("Local Scan Status", body))
        return

    if self.trivy_status.kind == TrivyStatusKind.ERROR:
        body = f"Trivy check returned an error:\n\n{self.trivy_status.message}"
        self.push_screen(DetailModal("Local Scan Status", body))
        return

    def _after_scan_modal(selection: ScanModalSelection | None) -> None:
        if selection is None:
            self.status_message = "Local scan cancelled."
            self._render_footer()
            return
        try:
            req = prepare_local_scan(
                selection.target_path,
                mode=selection.mode,
                pkg_types=selection.pkg_types,
                skip_dirs=selection.skip_dirs,
                offline_db=selection.offline_db,
                trivy_status=self.trivy_status,
            )
        except ScanBlockedError as exc:
            self.status_message = f"Scan blocked: {exc}"
            self._refresh_all()
            return

        self._launch_scan_with_loading(req, is_post_apply_rescan=False)

    self.push_screen(
        ScanModal(self.trivy_status, past_runs=self.runs),
        _after_scan_modal,
    )


def _launch_scan_with_loading(
    self: TrivyScanApp,
    req: LocalScanRequest,
    *,
    is_post_apply_rescan: bool = False,
) -> None:
    """Open ScanProgressModal loading screen and ingest results asynchronously."""
    if self.inventory.distro.system != "Linux":
        self.status_message = (
            "Local scanning is supported on Linux only. Use import or demo mode."
        )
        self._render_footer()
        return
    self._last_scan_request = req
    prev_baseline = self._get_run(self.baseline_id)

    def _on_scan_finished(outcome: ScanProgressOutcome | None) -> None:
        if outcome is None or outcome.cancelled:
            self.status_message = "Local scan cancelled by operator. No report stored."
            self._refresh_all()
            return

        if outcome.error is not None:
            if outcome.error.failed_run is not None:
                self.storage.save_scan(outcome.error.failed_run, (), b"{}")
                self.baseline_id = outcome.error.failed_run.id
                self.demo_mode = False
                self._load_state_from_storage()
            self.status_message = f"Scan failed: {outcome.error}"
            self._refresh_all()
            return

        res = outcome.result
        if res is None:
            return

        async def _enrich_worker() -> tuple[ScanRun, tuple[Finding, ...]]:
            def _work() -> tuple[ScanRun, tuple[Finding, ...]]:
                self.inventory.clear_cache()
                enriched = enrich_findings_with_inventory(
                    res.run, res.findings, self.inventory
                )
                return res.run, enriched

            return await asyncio.to_thread(_work)

        def _after_ingest(saved: tuple[ScanRun, tuple[Finding, ...]] | None) -> None:
            if saved is None:
                return
            saved_run, enriched_findings = saved
            self.storage.save_scan(saved_run, enriched_findings, res.raw_content)
            self.demo_mode = False
            self.selected_finding_ids.clear()
            if (
                is_post_apply_rescan
                and prev_baseline is not None
                and not prev_baseline.is_synthetic
            ):
                self.baseline_id = prev_baseline.id
                self.after_id = saved_run.id
                self._load_state_from_storage()
                self._switch_to("compare")
                self.status_message = f"Post-update rescan {saved_run.id} complete: comparing against baseline {prev_baseline.id}."
            else:
                if prev_baseline is not None and not prev_baseline.is_synthetic:
                    self.after_id = saved_run.id
                    self.baseline_id = saved_run.id
                else:
                    self.baseline_id = saved_run.id
                    self.after_id = None
                self._load_state_from_storage()
                self.status_message = (
                    f"Scan {saved_run.id} complete: {saved_run.finding_count} finding(s) "
                    f"({saved_run.unique_vuln_count} unique CVEs) [{saved_run.status.value}]."
                )
            self._refresh_all()

        self.push_screen(
            TaskLoadingModal(
                "Finalizing Scan Report",
                "Checking local dpkg/APT package metadata and saving immutable report…",
                _enrich_worker,
            ),
            _after_ingest,
        )

    est = estimate_scan_duration(
        req.target_path,
        mode=req.mode,
        pkg_types=req.pkg_types,
        skip_dirs=req.skip_dirs,
        offline_db=req.offline_db,
        past_runs=self.runs,
    )
    self.push_screen(
        ScanProgressModal(req, estimate=est, async_runner_fn=self._async_scan_runner),
        _on_scan_finished,
    )


def action_open_import(self: TrivyScanApp) -> None:
    if self._is_typing():
        return

    def _after_import(path_str: str | None) -> None:
        if not path_str:
            return
        try:
            res = import_trivy_file(path_str)
            self.inventory.clear_cache()
            enriched = enrich_findings_with_inventory(
                res.run, res.findings, self.inventory
            )
            self.storage.save_scan(res.run, enriched, res.raw_content)
            if not res.run.is_synthetic:
                self.demo_mode = False
            self.baseline_id = res.run.id
            self.selected_finding_ids.clear()
            self._load_state_from_storage()
            self.status_message = f"Imported {res.run.id}: {res.run.finding_count} finding(s) [{res.run.status.value}]."
        except ImportErrorDetail as exc:
            self.status_message = f"Import failed (fail closed): {exc}"
        self._refresh_all()

    self.push_screen(ImportModal(), _after_import)
