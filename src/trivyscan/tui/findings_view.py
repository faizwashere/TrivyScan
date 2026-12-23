"""Findings view responsibilities for the Textual application."""

from __future__ import annotations

from typing import TYPE_CHECKING

from rich.text import Text
from textual.coordinate import Coordinate
from textual.screen import ModalScreen
from textual.widgets import DataTable, Input, Static

from trivyscan.models import (
    Finding,
    ScanStatus,
)
from trivyscan.planner.selection import FixSelection
from trivyscan.sanitize import sanitize_text, truncate
from trivyscan.tui.details import finding_guidance
from trivyscan.tui.presentation import (
    FILTER_PRESETS,
    _elig_style,
    _fmt_num,
    _sev_style,
)

if TYPE_CHECKING:
    from trivyscan.tui.app import TrivyScanApp


def _render_findings(self: TrivyScanApp) -> None:
    preset_label, _ = FILTER_PRESETS[self.filter_idx]
    search_label = self.search_query if self.search_query else "<all>"
    sel_count = len(self.selected_finding_ids)
    self.query_one("#findings-filter-label", Static).update(
        Text(
            f"Filter: {preset_label}   Search: {search_label}   Selected: {sel_count}   "
            f"{_fmt_num(len(self.filtered_findings))} of {_fmt_num(len(self.baseline_findings))}"
        )
    )

    table = self.query_one("#findings-table", DataTable)
    if self._table_unchanged("findings", self.filtered_findings):
        return
    prev_row = table.cursor_row if table.row_count else 0
    table.clear(columns=True)
    narrow = self._is_narrow()
    if narrow:
        table.add_columns("SEL", "SEV", "PACKAGE", "STATUS")
    else:
        table.add_columns(
            "SEL", "SEVERITY", "PACKAGE", "INSTALLED", "VULN ID", "STATUS"
        )

    for f in self.filtered_findings:
        mark = "[x]" if f.id in self.selected_finding_ids else "[ ]"
        sev_txt = Text(f.severity.value, style=_sev_style(f.severity.value))
        elig_txt = Text(
            f.eligibility.value.replace("_", " "), style=_elig_style(f.eligibility)
        )
        if narrow:
            table.add_row(
                Text(mark), sev_txt, truncate(f.package_name, 18), elig_txt, key=f.id
            )
        else:
            table.add_row(
                Text(mark),
                sev_txt,
                truncate(f.package_name, 20),
                truncate(f.installed_version, 14),
                truncate(f.vulnerability_id, 18),
                elig_txt,
                key=f.id,
            )

    if table.row_count:
        target = min(max(0, prev_row), table.row_count - 1)
        table.move_cursor(row=target)
    self._update_selected_finding_detail()


def _active_finding(self: TrivyScanApp) -> Finding | None:
    table = self.query_one("#findings-table", DataTable)
    if not self.filtered_findings:
        return None
    idx = table.cursor_row
    if 0 <= idx < len(self.filtered_findings):
        return self.filtered_findings[idx]
    return None


def _update_selected_finding_detail(self: TrivyScanApp) -> None:
    detail = self.query_one("#findings-detail-text", Static)
    f = self._active_finding()
    if f is None:
        baseline = self._get_run(self.baseline_id)
        if baseline is None:
            detail.update(
                Text(
                    "SELECTED FINDING\nNo report loaded. Press [S] Scan or [I] Import."
                )
            )
        elif baseline.status == ScanStatus.ERROR:
            detail.update(
                Text(
                    f"SELECTED FINDING\nScan {baseline.id} failed (ERROR).\n"
                    f"Reason: {baseline.error_detail or 'unknown'}\n"
                    "Press [S] to retry scan or [I] to import a report."
                )
            )
        elif baseline.finding_count == 0:
            detail.update(
                Text(
                    f"SELECTED FINDING\n0 findings reported in scan {baseline.id} "
                    f"[{baseline.status.value}].\nScope: {baseline.normalized_scope}"
                )
            )
        else:
            detail.update(
                Text("SELECTED FINDING\nNo findings match active filter/search.")
            )
        return
    lines = [
        "SELECTED FINDING (Tab + ↑↓ to scroll)",
        f"ID: {f.vulnerability_id}",
        f"Severity: {f.severity.value}",
        f"Package: {f.package_name}",
        f"Installed: {f.installed_version or '-'}",
        f"Scanner fixed: {f.fixed_version or '-'}",
        f"Verified cand: {f.verified_candidate or '-'}",
        f"Eligibility: {f.eligibility.value}",
        f"Reason: {f.eligibility_reason}",
        f"Remediation: {finding_guidance(f)}",
        f"Target: {f.target}",
    ]
    if f.location:
        lines.append(f"Location: {sanitize_text(f.location, max_length=180)}")
    lines.extend(
        [
            f"Class/Type: {f.result_class or '-'}/{f.package_type or '-'}",
            f"Title: {f.title or '-'}",
        ]
    )
    if f.advisory_uri:
        lines.append(f"Advisory: {f.advisory_uri}")
    detail.update(Text("\n".join(lines)))


def action_focus_search(self: TrivyScanApp) -> None:
    if self._is_typing() or self.current_view != "findings":
        return
    inp = self.query_one("#search-input", Input)
    inp.add_class("visible")
    inp.can_focus = True
    self.search_active = True
    inp.focus()


def on_input_changed(self: TrivyScanApp, event: Input.Changed) -> None:
    if event.input.id == "search-input":
        self.search_query = event.value
        self._apply_findings_filter()
        self._render_findings()


def on_input_submitted(self: TrivyScanApp, event: Input.Submitted) -> None:
    if event.input.id == "search-input":
        self.search_active = False
        event.input.remove_class("visible")
        event.input.can_focus = False
        self.query_one("#findings-table", DataTable).focus()


def action_cycle_filter(self: TrivyScanApp) -> None:
    if self._is_typing() or self.current_view != "findings":
        return
    self.filter_idx = (self.filter_idx + 1) % len(FILTER_PRESETS)
    self._apply_findings_filter()
    self._render_findings()


def action_toggle_select(self: TrivyScanApp) -> None:
    if self.current_view == "plan" and not isinstance(self.screen, ModalScreen):
        self._change_fixes()
        return
    if self._is_typing() or self.current_view != "findings":
        return
    f = self._active_finding()
    if f is None:
        return
    if f.id in self.selected_finding_ids:
        self.selected_finding_ids.remove(f.id)
    else:
        self.selected_finding_ids.add(f.id)
    # A changed selection invalidates any prior approval immediately.
    self.current_plan = None
    self.fix_selection = FixSelection()
    self._plan_simulated = False
    table = self.query_one("#findings-table", DataTable)
    mark = "[x]" if f.id in self.selected_finding_ids else "[ ]"
    table.update_cell_at(Coordinate(table.cursor_row, 0), Text(mark))
    self._render_findings()


def action_open_plan_from_selection(self: TrivyScanApp) -> None:
    if self._is_typing() or self.current_view != "findings":
        return
    self._rebuild_plan(simulate=False)
    self._switch_to("plan")
