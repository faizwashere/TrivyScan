"""Details responsibilities for the Textual application."""

from __future__ import annotations

from typing import TYPE_CHECKING

from textual.widgets import DataTable

from trivyscan.models import (
    ScanStatus,
)
from trivyscan.sanitize import sanitize_text
from trivyscan.setup import UPSTREAM_INSTALL_GUIDE
from trivyscan.tui.modals import DetailModal

if TYPE_CHECKING:
    from trivyscan.tui.app import TrivyScanApp


def action_show_help(self: TrivyScanApp) -> None:
    if self._is_typing():
        return
    help_text = "\n".join(
        [
            "Global:",
            "  1-5      Jump to Overview / Findings / Plan / Compare / History",
            "  ← / →    Switch to previous / next view (or choose modal option)",
            "  ↑ / ↓    Navigate rows and scroll content panes / modals",
            "  Tab      Switch focus between table and scrollable detail pane",
            "  Esc      Back / close modal        Q  Quit        ?  Help",
            "",
            "Overview:",
            "  S        Review scope and run read-only local Trivy scan",
            "  I        Import local Trivy JSON report",
            "",
            "Findings:",
            "  /        Search package / CVE / target (Esc to exit search)",
            "  F        Cycle severity filter preset",
            "  Space    Toggle finding selection for Plan",
            "  Enter    Open full finding details overlay",
            "  P        Open Plan view with selected findings",
            "",
            "Plan:",
            "  D        Run read-only APT dry-run (`apt-get -s --only-upgrade`)",
            "  Space    Toggle a fix and its required upgrades after dry-run",
            "  Ctrl+A   Select all available fixes or clear all",
            "  [x] Chosen  [+] Required companion  [ ] Available  - Unavailable",
            "  Enter    Show the reason and related packages",
            "  A        Review the selected upgrades (default Cancel)",
            "",
            "Compare / History:",
            "  B        Set selected run as baseline (before)",
            "  N        Set selected run as after",
            "  Enter    Show details",
            "  E        Export sanitized local JSON / CSV",
            "",
            f"Trivy status: {self.trivy_status.label}",
            f"Upstream guide: {UPSTREAM_INSTALL_GUIDE}",
        ]
    )
    self.push_screen(DetailModal("TrivyScan Keyboard Help", help_text))


def action_open_details(self: TrivyScanApp) -> None:
    if self._is_typing():
        return
    if self.current_view == "findings":
        f = self._active_finding()
        if f:
            body = "\n".join(
                [
                    f"Vulnerability ID: {f.vulnerability_id}",
                    f"Severity: {f.severity.value}",
                    f"Package: {f.package_name}",
                    f"Package Identity: {f.package_identity}",
                    f"Installed Version: {f.installed_version or '-'}",
                    f"Scanner FixedVersion: {f.fixed_version or '-'} (not verified candidate)",
                    f"Verified Candidate: {f.verified_candidate or '-'}",
                    f"Eligibility: {f.eligibility.value}",
                    f"Reason: {f.eligibility_reason}",
                    f"Target: {f.target}",
                    f"Class / Type: {f.result_class or '-'} / {f.package_type or '-'}",
                    f"Fingerprint: {f.fingerprint}",
                    f"Title: {f.title or '-'}",
                    f"Advisory: {f.advisory_uri or '-'}",
                ]
            )
            self.push_screen(DetailModal(f"Finding: {f.vulnerability_id}", body))
    elif self.current_view == "plan" and self.current_plan is not None:
        idx = self.query_one("#plan-table", DataTable).cursor_row
        if 0 <= idx < len(self.current_plan.items):
            item = self.current_plan.items[idx]
            body = "\n".join(
                [
                    f"Eligibility: {item.eligibility.value}",
                    f"Reason: {self._fix_reason(item)}",
                    f"Evidence: {item.evidence}",
                    f"Impact: {item.impact}",
                    f"Installed: {item.installed_version}",
                    f"Proposed: {item.proposed_version}",
                    f"Action: {item.action}",
                ]
            )
            self.push_screen(DetailModal(f"Plan item: {item.package_name}", body))
    elif self.current_view == "history":
        r = self._active_history_run()
        if r:
            body = "\n".join(
                [
                    f"Run ID: {r.id}",
                    f"Host: {r.host_local_id}",
                    f"Status: {r.status.value}",
                    f"Source: {r.source}",
                    f"Timestamp: {r.finished_at}",
                    f"Scanner Version: {r.scanner_version}",
                    f"DB Metadata: {r.vulnerability_db_metadata}",
                    f"Scope: {r.normalized_scope}",
                    f"Input SHA-256: {r.input_digest[:24]}…",
                    "Counts unavailable (report failed)"
                    if r.status == ScanStatus.ERROR
                    else f"Occurrences: {r.finding_count}  |  Unique CVEs: {r.unique_vuln_count}",
                    f"Notes: {sanitize_text(r.error_detail) or 'none'}",
                ]
            )
            self.push_screen(DetailModal(f"Report: {r.id}", body))
    elif self.current_view == "compare" and self.current_comparison is not None:
        tr_table = self.query_one("#compare-transitions", DataTable)
        idx = tr_table.cursor_row
        if 0 <= idx < len(self.current_comparison.transitions):
            tr = self.current_comparison.transitions[idx]
            body = "\n".join(
                [
                    f"Outcome: {tr.outcome.value}",
                    f"Vulnerability ID: {tr.vulnerability_id}",
                    f"Package: {tr.package_name}",
                    f"Target: {tr.target}",
                    f"Before: {tr.before_severity or '-'} {tr.before_version or ''}".strip(),
                    f"After: {tr.after_severity or '-'} {tr.after_version or ''}".strip(),
                    f"Fingerprint: {tr.fingerprint}",
                    f"Note: {tr.note}",
                ]
            )
            self.push_screen(DetailModal(f"Transition: {tr.vulnerability_id}", body))
