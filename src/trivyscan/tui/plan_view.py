"""Plan view responsibilities for the Textual application."""

from __future__ import annotations

from typing import TYPE_CHECKING

from rich.text import Text
from textual.coordinate import Coordinate
from textual.screen import ModalScreen
from textual.widgets import DataTable, Static

from trivyscan.models import (
    Eligibility,
    PlanItem,
)
from trivyscan.sanitize import truncate
from trivyscan.tui.presentation import (
    _elig_style,
)

if TYPE_CHECKING:
    from trivyscan.tui.app import TrivyScanApp


def _fix_mark(self: TrivyScanApp, item: PlanItem) -> Text:
    if (
        item.eligibility != Eligibility.ELIGIBLE
        or item.package_name not in self.fix_selection.requires
    ):
        return Text(" - ", style="#8a94a6")
    if item.package_name in self.fix_selection.requested:
        return Text("[x]", style="bold #7bd88f")
    if item.package_name in self.fix_selection.selected:
        return Text("[+]", style="bold #88c0d0")
    return Text("[ ]")


def _fix_reason(self: TrivyScanApp, item: PlanItem) -> str:
    name = item.package_name
    if name in self.fix_selection.blocked:
        return self.fix_selection.blocked[name]
    if name in self.fix_selection.selected and name not in self.fix_selection.requested:
        parents = sorted(
            p
            for p in self.fix_selection.selected
            if name in self.fix_selection.requires[p]
        )
        return (
            "Auto-selected for "
            + ", ".join(parents)
            + ". Clearing this also clears dependent fixes."
        )
    deps = self.fix_selection.requires.get(name)
    if deps:
        return "Requires " + ", ".join(sorted(deps)) + ". " + item.reason
    return item.reason


def _render_plan(self: TrivyScanApp) -> None:
    if self.current_plan is None:
        self._rebuild_plan(simulate=False)
    p = self.current_plan
    if self._table_unchanged("plan", p):
        return
    header = self.query_one("#plan-header", Static)
    table = self.query_one("#plan-table", DataTable)
    status_box = self.query_one("#plan-status-text", Static)
    table.clear(columns=True)

    if p is None:
        header.update(Text("Plan: none  |  No baseline loaded"))
        status_box.update(Text("No report loaded. Import a report or run demo first."))
        return

    if self._is_narrow():
        table.add_columns("SEL", "PACKAGE", "CUR->PROP", "STATUS")
    else:
        table.add_columns(
            "SEL", "PACKAGE", "CURRENT", "PROPOSED", "STATUS", "VULNS", "ACTION"
        )

    reported_fixes = {f.id for f in self.baseline_findings if f.fixed_version}
    for item in p.items:
        eligibility = item.eligibility
        if item.package_name in self.fix_selection.blocked:
            eligibility = Eligibility.REVIEW
        label = {
            Eligibility.ELIGIBLE: "Fix available",
            Eligibility.REVIEW: "Manual review",
            Eligibility.NO_FIX: (
                "Awaiting vendor fix"
                if not p.is_synthetic and reported_fixes.isdisjoint(item.finding_ids)
                else "No fix available"
            ),
        }.get(eligibility, eligibility.value)
        elig_txt = Text(label, style=_elig_style(eligibility))
        if self._is_narrow():
            table.add_row(
                self._fix_mark(item),
                truncate(item.package_name, 18),
                f"{truncate(item.installed_version, 8)}->{truncate(item.proposed_version, 8)}",
                elig_txt,
            )
        else:
            table.add_row(
                self._fix_mark(item),
                truncate(item.package_name, 22),
                truncate(item.installed_version, 14),
                truncate(item.proposed_version, 14),
                elig_txt,
                truncate(",".join(item.vuln_ids), 24),
                item.action,
            )

    self._update_plan_status()


def _update_plan_status(self: TrivyScanApp) -> None:
    p = self.current_plan
    if p is None:
        return
    selected = len(self.fix_selection.selected)
    total = len(self.fix_selection.requires)
    header = f"Plan {p.id} | {p.status.value} | {selected}/{total} fixes selected | Ctrl+A All/none"
    if self._windows_report_only():
        header = (
            "Plan | Windows report review only | APT actions require Ubuntu or Debian"
        )
    self.query_one("#plan-header", Static).update(Text(header))
    idx = self.query_one("#plan-table", DataTable).cursor_row
    reason = "No packages in this plan."
    if 0 <= idx < len(p.items):
        item = p.items[idx]
        reason = f"{item.package_name}: {self._fix_reason(item)}"
    status_box = self.query_one("#plan-status-text", Static)
    hash_short = p.plan_hash[:20] + "…"
    status_box.update(
        Text(
            f"{reason}\n"
            f"Simulation: {p.simulation_status}  |  Hash: {hash_short}  |  Expires: {p.expires_at}\n"
            f"Impact: {p.simulation_summary}"
        )
    )


def action_toggle_all_fixes(self: TrivyScanApp) -> None:
    if self.current_view == "plan" and not isinstance(self.screen, ModalScreen):
        self._change_fixes(all_fixes=True)


def _change_fixes(self: TrivyScanApp, *, all_fixes: bool = False) -> None:
    if self._windows_report_only():
        return
    plan = self.current_plan
    if plan is None or not plan.items:
        return
    table = self.query_one("#plan-table", DataTable)
    choices = self.fix_selection
    before = choices.selected.copy()
    previous_requests = choices.requested.copy()
    if all_fixes:
        choices.toggle_all()
    else:
        choices.toggle(plan.items[table.cursor_row].package_name)
    changed = (before ^ choices.selected) | (previous_requests ^ choices.requested)
    for idx, item in enumerate(plan.items):
        if item.package_name in changed:
            table.update_cell_at(Coordinate(idx, 0), self._fix_mark(item))
    if changed:
        linked = len(choices.selected - choices.requested)
        self.status_message = f"{len(choices.selected)} selected | {linked} required [+] | Ctrl+A All/none | A Review"
    elif not self._plan_simulated:
        self.status_message = "Press D for a dry-run before selecting fixes."
    else:
        self.status_message = "No selectable fix here. Press Enter for details."
    self._update_plan_status()
    self._render_footer()
