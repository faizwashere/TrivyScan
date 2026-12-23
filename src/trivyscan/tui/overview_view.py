"""Overview view responsibilities for the Textual application."""

from __future__ import annotations

from typing import TYPE_CHECKING

from rich.text import Text
from textual.widgets import Static

from trivyscan.models import (
    ScanStatus,
    TrivyStatusKind,
)
from trivyscan.sanitize import truncate
from trivyscan.tui.presentation import (
    _fmt_num,
)

if TYPE_CHECKING:
    from trivyscan.tui.app import TrivyScanApp


def _render_overview(self: TrivyScanApp) -> None:
    baseline = self._get_run(self.baseline_id)
    if baseline is None:
        self.query_one("#metric-critical", Static).update("CRITICAL\n        -")
        self.query_one("#metric-high", Static).update("HIGH\n        -")
        self.query_one("#metric-total", Static).update("TOTAL\n        0")
        self.query_one("#metric-fixability", Static).update("FIXABILITY\nNo report")
        self.query_one("#overview-left", Static).update(
            Text(
                "LAST SCAN\nNo report loaded.\nUse [S] Scan (when Trivy is installed) or [I] Import\n"
                "to load a Trivy JSON report."
            )
        )
    else:
        if baseline.status == ScanStatus.ERROR:
            self.query_one("#metric-critical", Static).update(
                Text.assemble(
                    ("CRITICAL\n", "bold #ff6b6b"), ("   ERROR", "bold #ff6b6b")
                )
            )
            self.query_one("#metric-high", Static).update(
                Text.assemble(("HIGH\n", "bold #ffad5c"), ("   ERROR", "bold #ffad5c"))
            )
            self.query_one("#metric-total", Static).update(
                Text.assemble(("TOTAL\n", "#88c0d0"), ("  FAILED", "bold #ff6b6b"))
            )
            self.query_one("#metric-fixability", Static).update(
                Text.assemble(
                    ("FIXABILITY\n", "#9aa7b8"), ("Scan failed", "bold #ff6b6b")
                )
            )
        else:
            crit = baseline.severity_counts.get("CRITICAL", 0)
            high = baseline.severity_counts.get("HIGH", 0)
            total = baseline.finding_count
            self.query_one("#metric-critical", Static).update(
                Text.assemble(
                    ("CRITICAL\n", "bold #ff6b6b"),
                    (f"{_fmt_num(crit):>8}", "bold #ff6b6b"),
                )
            )
            self.query_one("#metric-high", Static).update(
                Text.assemble(
                    ("HIGH\n", "bold #ffad5c"), (f"{_fmt_num(high):>8}", "bold #ffad5c")
                )
            )
            self.query_one("#metric-total", Static).update(
                Text.assemble(
                    ("TOTAL\n", "#88c0d0"), (f"{_fmt_num(total):>8}", "bold #e5e9f0")
                )
            )
            if baseline.is_synthetic:
                fix_label = "Not assessed"
            elif total == 0 and baseline.status == ScanStatus.COMPLETE:
                fix_label = "0 findings"
            elif self.current_plan and self._plan_simulated:
                elig_cnt = len(self.fix_selection.requires)
                fix_label = f"{elig_cnt} eligible"
            elif self.current_plan:
                cand_cnt = sum(
                    1
                    for i in self.current_plan.items
                    if i.proposed_version not in ("", "-")
                )
                fix_label = f"{cand_cnt} candidate(s)" if cand_cnt else "0 candidates"
            else:
                fix_label = "Not assessed"
            self.query_one("#metric-fixability", Static).update(
                Text.assemble(("FIXABILITY\n", "#9aa7b8"), (fix_label, "#d8dee9"))
            )
        unique = (
            "N/A"
            if baseline.status == ScanStatus.ERROR
            else _fmt_num(baseline.unique_vuln_count)
        )
        left_lines = [
            "LAST SCAN",
            f"ID: {baseline.id} ({baseline.status.value})",
            f"Completed: {baseline.finished_at}",
            f"Source: {baseline.source} | Unique CVEs: {unique}",
        ]
        if baseline.status == ScanStatus.COMPLETE and baseline.finding_count == 0:
            left_lines.append("Result: 0 vulnerabilities detected in scanned scope.")
        if baseline.error_detail and baseline.status in (
            ScanStatus.PARTIAL,
            ScanStatus.ERROR,
        ):
            left_lines.append(f"Alert: {truncate(baseline.error_detail, 52)}")
        self.query_one("#overview-left", Static).update(Text("\n".join(left_lines)))

    scope = baseline.normalized_scope if baseline else "none"
    comp_state = (
        f"{self.current_comparison.comparability_status.value}"
        if self.current_comparison
        else ("baseline loaded" if baseline else "none")
    )
    if baseline and baseline.status == ScanStatus.ERROR:
        comp_state = "unavailable"
    sel_count = len(self.selected_finding_ids)
    plan_state = f"{sel_count} selected" if sel_count else "no selection"
    right_lines = [
        "COVERAGE / ACTIONS",
        f"Scope: {truncate(scope, 36)}",
        f"Compare: {comp_state} | Plan: {plan_state}",
        f"Scanner: {self.trivy_status.label} | OS: {truncate(self.inventory.distro.pretty_name, 22)}",
        "[S] Scan    [I] Import",
    ]
    if self.trivy_status.kind in (
        TrivyStatusKind.MISSING,
        TrivyStatusKind.INCOMPATIBLE,
    ):
        right_lines.append("Note: Offline import/demo available.")
    self.query_one("#overview-right", Static).update(Text("\n".join(right_lines)))

    comp_box = self.query_one("#overview-comparison", Static)
    if self.current_comparison is None:
        comp_box.update(
            Text(
                "LAST COMPARISON\nNo comparison selected. Choose a before and after report from History."
            )
        )
    else:
        c = self.current_comparison
        pct = f"{c.reduction_pct:.2f}%" if c.reduction_pct is not None else "N/A"
        sign_diff = f"{c.total_diff:+d}"
        comp_box.update(
            Text(
                "LAST COMPARISON\n"
                f"Before: {c.before_id}  ->  After: {c.after_id}  |  Comparability: {c.comparability_status.value}\n"
                f"Total: {_fmt_num(c.total_before)} -> {_fmt_num(c.total_after)} ({sign_diff}, reduction: {pct})\n"
                f"Verified remediated: {_fmt_num(c.outcome_counts.get('VERIFIED_REMEDIATED', 0))}  |  "
                f"Candidate resolved: {_fmt_num(c.outcome_counts.get('CANDIDATE_RESOLVED', 0))}  |  "
                f"New: {_fmt_num(c.outcome_counts.get('NEW', 0))}"
            )
        )
