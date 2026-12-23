"""History view responsibilities for the Textual application."""

from __future__ import annotations

from typing import TYPE_CHECKING

from rich.text import Text
from textual.widgets import DataTable, Static

from trivyscan.export import (
    export_comparison_csv,
    export_comparison_json,
    export_findings_json,
)
from trivyscan.models import (
    ScanRun,
    ScanStatus,
)
from trivyscan.sanitize import truncate
from trivyscan.storage import default_data_dir
from trivyscan.tui.presentation import (
    _fmt_num,
)

if TYPE_CHECKING:
    from trivyscan.tui.app import TrivyScanApp


def _render_history(self: TrivyScanApp) -> None:
    if self._table_unchanged("history", self.runs, self.baseline_id, self.after_id):
        return
    header = self.query_one("#history-header", Static)
    table = self.query_one("#history-table", DataTable)
    status_box = self.query_one("#history-status", Static)
    table.clear(columns=True)

    header.update(
        Text(
            f"History: {_fmt_num(len(self.runs))} report(s)  |  "
            f"Baseline (B): {self.baseline_id or '-'}  |  After (N): {self.after_id or '-'}"
        )
    )
    if self._is_narrow():
        table.add_columns("ID", "SRC", "STATUS", "TOTAL")
    else:
        table.add_columns(
            "ID", "TIMESTAMP", "SOURCE", "SCANNER", "STATUS", "TOTAL", "ROLE"
        )

    for r in self.runs:
        role_parts = []
        if r.id == self.baseline_id:
            role_parts.append("BEFORE")
        if r.id == self.after_id:
            role_parts.append("AFTER")
        role = ",".join(role_parts) or "-"
        count = "N/A" if r.status == ScanStatus.ERROR else _fmt_num(r.finding_count)
        if self._is_narrow():
            table.add_row(truncate(r.id, 16), r.source, r.status.value, count, key=r.id)
        else:
            table.add_row(
                truncate(r.id, 18),
                truncate(r.finished_at, 20),
                r.source,
                truncate(r.scanner_version, 12),
                r.status.value,
                count,
                role,
                key=r.id,
            )

    status_box.update(
        Text(
            "Enter Details  |  B Set baseline  |  N Set after  |  E Export baseline JSON"
        )
    )


def _active_history_run(self: TrivyScanApp) -> ScanRun | None:
    table = self.query_one("#history-table", DataTable)
    if not self.runs:
        return None
    idx = table.cursor_row
    if 0 <= idx < len(self.runs):
        return self.runs[idx]
    return None


def action_set_before_run(self: TrivyScanApp) -> None:
    if self._is_typing():
        return
    if self.current_view == "history":
        run = self._active_history_run()
        if run:
            self.baseline_id = run.id
            self.selected_finding_ids.clear()
            self._reload_findings()
            self._recompute_comparison()
            self._rebuild_plan(simulate=False)
            self.status_message = f"Set baseline (before) to {run.id}."
            self._refresh_all()
    elif self.current_view == "compare":
        self._switch_to("history")


def action_set_after_run(self: TrivyScanApp) -> None:
    if self._is_typing():
        return
    if self.current_view == "history":
        run = self._active_history_run()
        if run:
            self.after_id = run.id
            self._recompute_comparison()
            self.status_message = f"Set after report to {run.id}."
            self._refresh_all()
    elif self.current_view == "compare":
        self._switch_to("history")


def action_export_current(self: TrivyScanApp) -> None:
    if self._is_typing():
        return
    out_dir = default_data_dir() / "exports"
    if self.current_view == "compare" and self.current_comparison is not None:
        c = self.current_comparison
        jpath = export_comparison_json(
            c, out_dir / f"compare_{c.before_id}_{c.after_id}.json"
        )
        cpath = export_comparison_csv(
            c, out_dir / f"compare_{c.before_id}_{c.after_id}.csv"
        )
        self.status_message = f"Exported comparison locally: {jpath.name}, {cpath.name}"
        self._render_footer()
    elif self.current_view == "history":
        b = self._get_run(self.baseline_id)
        if b:
            jpath = export_findings_json(
                b, self.storage.get_findings(b.id), out_dir / f"findings_{b.id}.json"
            )
            self.status_message = f"Exported findings locally: {jpath.name}"
            self._render_footer()
