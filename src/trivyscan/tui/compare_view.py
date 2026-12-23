"""Compare view responsibilities for the Textual application."""

from __future__ import annotations

from typing import TYPE_CHECKING

from rich.text import Text
from textual.widgets import DataTable, Static

from trivyscan.models import (
    SEVERITY_ORDER,
)
from trivyscan.sanitize import truncate
from trivyscan.tui.presentation import (
    _fmt_num,
    _sev_style,
)

if TYPE_CHECKING:
    from trivyscan.tui.app import TrivyScanApp


def _render_compare(self: TrivyScanApp) -> None:
    if self._table_unchanged("compare", self.current_comparison):
        return
    header = self.query_one("#compare-header", Static)
    sum_table = self.query_one("#compare-table", DataTable)
    tr_table = self.query_one("#compare-transitions", DataTable)
    status_box = self.query_one("#compare-status-text", Static)
    sum_table.clear(columns=True)
    tr_table.clear(columns=True)

    c = self.current_comparison
    if c is None:
        header.update(
            Text("Compare: choose before (B) and after (N) reports from History")
        )
        status_box.update(Text("Need two distinct reports to compare."))
        return

    header.update(
        Text(
            f"Before: {c.before_id}  |  After: {c.after_id}  |  Scope: {c.comparability_status.value}"
        )
    )
    sum_table.add_column("SEVERITY", width=12)
    sum_table.add_column("BEFORE", width=10)
    sum_table.add_column("AFTER", width=10)
    sum_table.add_column("DIFFERENCE", width=18)
    for sev in SEVERITY_ORDER:
        b, a, d = c.counts_by_severity.get(sev.value, (0, 0, 0))
        diff_str = f"{d:+d}"
        sum_table.add_row(
            Text(sev.value, style=_sev_style(sev.value)),
            Text(f"{_fmt_num(b):>10}"),
            Text(f"{_fmt_num(a):>10}"),
            Text(
                f"{diff_str:>10}",
                style="#7bd88f" if d < 0 else ("#ffad5c" if d > 0 else "#9aa7b8"),
            ),
        )
    pct = f"{c.reduction_pct:.2f}%" if c.reduction_pct is not None else "N/A"
    tot_diff_str = f"{c.total_diff:+d} ({pct})"
    sum_table.add_row(
        Text("TOTAL", style="bold"),
        Text(f"{_fmt_num(c.total_before):>10}", style="bold"),
        Text(f"{_fmt_num(c.total_after):>10}", style="bold"),
        Text(f"{tot_diff_str:>18}", style="bold"),
    )

    if self._is_narrow():
        tr_table.add_columns("OUTCOME", "VULN ID", "PACKAGE")
    else:
        tr_table.add_columns("OUTCOME", "VULN ID", "PACKAGE", "BEFORE", "AFTER", "NOTE")

    for tr in c.transitions:
        if self._is_narrow():
            tr_table.add_row(
                "Verified fixed"
                if tr.outcome.value == "VERIFIED_REMEDIATED"
                else truncate(tr.outcome.value, 18),
                truncate(tr.vulnerability_id, 16),
                truncate(tr.package_name, 16),
            )
        else:
            tr_table.add_row(
                "Verified fixed"
                if tr.outcome.value == "VERIFIED_REMEDIATED"
                else tr.outcome.value,
                truncate(tr.vulnerability_id, 18),
                truncate(tr.package_name, 18),
                f"{tr.before_severity or '-'} {tr.before_version or ''}".strip(),
                f"{tr.after_severity or '-'} {tr.after_version or ''}".strip(),
                truncate(tr.note, 36),
            )

    notes = (
        " | ".join(c.uncertainty_notes)
        if c.uncertainty_notes
        else "Scope/DB metadata matched."
    )
    status_box.update(
        Text(
            f"Candidate resolved: {c.outcome_counts.get('CANDIDATE_RESOLVED', 0)}  |  "
            f"Still present: {c.outcome_counts.get('STILL_PRESENT', 0)}  |  "
            f"New: {c.outcome_counts.get('NEW', 0)}  |  "
            f"Verified remediated: {c.outcome_counts.get('VERIFIED_REMEDIATED', 0)}\n"
            f"Uncertainty: {notes}"
        )
    )
