"""Authoritative Rev02 Textual TUI for TrivyScan."""

from __future__ import annotations

from collections.abc import Callable, Sequence

from rich.text import Text
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Container, Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import DataTable, Input, Static

from trivyscan.compare import compare_scans
from trivyscan.inventory import InventoryAdapter
from trivyscan.models import (
    Comparison,
    Finding,
    Plan,
    PlanItem,
    ScanRun,
    TrivyStatus,
    TrivyStatusKind,
)
from trivyscan.planner import (
    PlanApprovalCheck,
    build_plan,
)
from trivyscan.planner.selection import FixSelection
from trivyscan.sanitize import truncate
from trivyscan.scanner import (
    LocalScanRequest,
)
from trivyscan.scanner.runner import AsyncRunnerFn
from trivyscan.setup import detect_trivy
from trivyscan.storage import Storage
from trivyscan.tui import (
    compare_view,
    details,
    findings_view,
    history_view,
    overview_view,
    plan_view,
    plan_workflow,
    scan_workflow,
)
from trivyscan.tui.modals import ApprovalModal, DetailModal, ImportModal
from trivyscan.tui.presentation import (
    FILTER_PRESETS,
    MIN_HEIGHT,
    MIN_WIDTH,
    NARROW_BREAKPOINT,
    VIEW_LABELS,
    VIEW_NAMES,
)


# Keep modal imports available to callers of the original app module.
__all__ = ["TrivyScanApp", "ApprovalModal", "DetailModal", "ImportModal"]


class TrivyScanApp(App[None]):
    """Original terminal-native TrivyScan frontend (Rev02)."""

    CSS_PATH = "styles.tcss"
    TITLE = "TrivyScan"

    BINDINGS = [
        Binding("left", "prev_view", "Prev View", show=False, priority=True),
        Binding("right", "next_view", "Next View", show=False, priority=True),
        Binding("1", "switch_view('overview')", "Overview", show=False),
        Binding("2", "switch_view('findings')", "Findings", show=False),
        Binding("3", "switch_view('plan')", "Plan", show=False),
        Binding("4", "switch_view('compare')", "Compare", show=False),
        Binding("5", "switch_view('history')", "History", show=False),
        Binding("q", "quit_app", "Quit", show=False),
        Binding("?", "show_help", "Help", show=False),
        Binding("escape", "handle_escape", "Back", show=False),
        Binding("s", "scan_notice", "Scan", show=False),
        Binding("i", "open_import", "Import", show=False),
        Binding("slash", "focus_search", "Search", show=False),
        Binding("f", "cycle_filter", "Filter", show=False),
        Binding("space", "toggle_select", "Select", show=False),
        Binding("ctrl+a", "toggle_all_fixes", "All fixes", show=False),
        Binding("p", "open_plan_from_selection", "Plan", show=False),
        Binding("d", "run_dry_run", "Dry-run", show=False),
        Binding("a", "review_approval", "Approval", show=False),
        Binding("b", "set_before_run", "Baseline", show=False),
        Binding("n", "set_after_run", "After", show=False),
        Binding("e", "export_current", "Export", show=False),
        Binding("enter", "open_details", "Details", show=False),
    ]

    def __init__(
        self,
        storage: Storage,
        *,
        trivy_status: TrivyStatus | None = None,
        inventory: InventoryAdapter | None = None,
        async_scan_runner: AsyncRunnerFn | None = None,
        priv_runner: Callable[[Sequence[str]], int] | None = None,
        demo_mode: bool = False,
        initial_view: str = "overview",
        baseline_id: str | None = None,
        after_id: str | None = None,
    ) -> None:
        super().__init__()
        # Skip animated scroll frames on remote terminals.
        self.animation_level = "none"
        self.storage = storage
        self.inventory: InventoryAdapter = (
            inventory if inventory is not None else InventoryAdapter()
        )
        self.trivy_status: TrivyStatus = (
            trivy_status
            if trivy_status is not None
            else detect_trivy(inventory=self.inventory)
        )
        self._async_scan_runner = async_scan_runner
        self._priv_runner = priv_runner
        self.demo_mode = demo_mode
        self.current_view = initial_view if initial_view in VIEW_NAMES else "overview"

        self.runs: list[ScanRun] = []
        self.baseline_id: str | None = baseline_id
        self.after_id: str | None = after_id
        self.baseline_findings: list[Finding] = []
        self.filtered_findings: list[Finding] = []
        self.selected_finding_ids: set[str] = set()
        self.filter_idx: int = 0
        self.search_query: str = ""
        self.search_active: bool = False
        self.current_plan: Plan | None = None
        self.fix_selection = FixSelection()
        self._plan_simulated: bool = False
        self.current_comparison: Comparison | None = None
        self.status_message: str = ""
        self._last_scan_request: LocalScanRequest | None = None
        self._rendered_tables: dict[
            str, tuple[object, bool, tuple[str | None, ...]]
        ] = {}
        self._load_state_from_storage()

    def check_action(self, action: str, parameters: tuple[object, ...]) -> bool | None:
        """Disable main-screen priority shortcuts while inside a modal or typing in search."""
        if action in ("prev_view", "next_view"):
            if isinstance(self.screen, ModalScreen) or self._is_typing():
                return False
        return True

    def _load_state_from_storage(self) -> None:
        self._rendered_tables.clear()
        self.runs = self.storage.list_scans()
        if self.runs:
            run_ids = {r.id for r in self.runs}
            if self.baseline_id not in run_ids:
                if "demo-before" in run_ids:
                    self.baseline_id = "demo-before"
                else:
                    self.baseline_id = self.runs[0].id
            if self.after_id not in run_ids and len(self.runs) >= 2:
                if "demo-after" in run_ids and self.baseline_id != "demo-after":
                    self.after_id = "demo-after"
                else:
                    for r in self.runs:
                        if r.id != self.baseline_id:
                            self.after_id = r.id
                            break
        else:
            self.baseline_id = None
            self.after_id = None

        self._plan_simulated = False
        self._reload_findings()
        self._recompute_comparison()
        self._rebuild_plan(simulate=False)

    def _get_run(self, run_id: str | None) -> ScanRun | None:
        if not run_id:
            return None
        for r in self.runs:
            if r.id == run_id:
                return r
        return None

    def _is_demo_active(self) -> bool:
        baseline = self._get_run(self.baseline_id)
        if baseline is not None:
            return baseline.is_synthetic
        return self.demo_mode

    def _reload_findings(self) -> None:
        if self.baseline_id:
            self.baseline_findings = self.storage.get_findings(self.baseline_id)
        else:
            self.baseline_findings = []
        self._apply_findings_filter()

    def _apply_findings_filter(self) -> None:
        _, allowed = FILTER_PRESETS[self.filter_idx]
        q = self.search_query.strip().lower()
        out: list[Finding] = []
        for f in self.baseline_findings:
            if allowed is not None and f.severity not in allowed:
                continue
            if q:
                haystack = f"{f.vulnerability_id} {f.package_name} {f.installed_version} {f.target} {f.location} {f.title}".lower()
                if q not in haystack:
                    continue
            out.append(f)
        self.filtered_findings = out

    def _recompute_comparison(self) -> None:
        b = self._get_run(self.baseline_id)
        a = self._get_run(self.after_id)
        if b and a and b.id != a.id:
            b_findings = self.storage.get_findings(b.id)
            a_findings = self.storage.get_findings(a.id)
            upgrades = self.storage.list_completed_upgrades_between(b.id, a.finished_at)
            self.current_comparison = compare_scans(
                b,
                b_findings,
                a,
                a_findings,
                verified_upgrades=upgrades,
            )
        else:
            self.current_comparison = None

    def _rebuild_plan(self, *, simulate: bool = False) -> None:
        self.fix_selection = FixSelection()
        b = self._get_run(self.baseline_id)
        if not b:
            self.current_plan = None
            self._plan_simulated = False
            return
        selected = [
            f for f in self.baseline_findings if f.id in self.selected_finding_ids
        ]
        if not selected:
            selected = self.baseline_findings
        inv = None if b.is_synthetic else self.inventory
        self.current_plan = build_plan(b, selected, inventory=inv, simulate=simulate)
        self._plan_simulated = simulate

    def _windows_report_only(self) -> bool:
        return (
            self.inventory.distro.system == "Windows"
            and self.current_plan is not None
            and not self.current_plan.is_synthetic
        )

    def compose(self) -> ComposeResult:
        yield Static("", id="header-bar")
        yield Static("", id="size-warning")
        yield Static("", id="nav-bar")
        with Container(id="main-content"):
            # 1 Overview (VerticalScroll so Up/Down arrows scroll on compact terminals)
            with VerticalScroll(id="view-overview", classes="view-pane"):
                with Horizontal(id="overview-metrics"):
                    yield Static("", id="metric-critical", classes="metric-box")
                    yield Static("", id="metric-high", classes="metric-box")
                    yield Static("", id="metric-total", classes="metric-box")
                    yield Static("", id="metric-fixability", classes="metric-box")
                with Horizontal(id="overview-middle"):
                    yield Static("", id="overview-left")
                    yield Static("", id="overview-right")
                yield Static("", id="overview-comparison")

            # 2 Findings (Left DataTable + Right focusable VerticalScroll for keyboard scrolling)
            with Vertical(id="view-findings", classes="view-pane"):
                with Horizontal(id="findings-toolbar"):
                    yield Static("", id="findings-filter-label")
                    yield Input(placeholder="Search pkg / CVE...", id="search-input")
                with Horizontal(id="findings-body"):
                    yield DataTable(id="findings-table", cursor_type="row")
                    with VerticalScroll(id="findings-detail"):
                        yield Static("", id="findings-detail-text")

            # 3 Plan
            with Vertical(id="view-plan", classes="view-pane"):
                yield Static("", id="plan-header")
                yield DataTable(id="plan-table", cursor_type="row")
                with VerticalScroll(id="plan-status"):
                    yield Static("", id="plan-status-text")

            # 4 Compare
            with Vertical(id="view-compare", classes="view-pane"):
                yield Static("", id="compare-header")
                yield DataTable(id="compare-table", cursor_type="row")
                yield DataTable(id="compare-transitions", cursor_type="row")
                with VerticalScroll(id="compare-status"):
                    yield Static("", id="compare-status-text")

            # 5 History
            with Vertical(id="view-history", classes="view-pane"):
                yield Static("", id="history-header")
                yield DataTable(id="history-table", cursor_type="row")
                yield Static("", id="history-status")

        yield Static("", id="footer-bar")

    def on_mount(self) -> None:
        self.query_one("#search-input", Input).can_focus = False
        self._apply_responsive_layout()
        self._switch_to(self.current_view)

    def on_resize(self) -> None:
        # Textual updates App.size after dispatching the resize event.
        self.call_after_refresh(self._refresh_layout)

    def _refresh_layout(self) -> None:
        self._apply_responsive_layout()
        self._refresh_all()

    def _is_narrow(self) -> bool:
        return self.size.width < NARROW_BREAKPOINT

    def _apply_responsive_layout(self) -> None:
        w, h = self.size.width, self.size.height
        warn = self.query_one("#size-warning", Static)
        if w < MIN_WIDTH or h < MIN_HEIGHT:
            warn.styles.display = "block"
            warn.update(
                f"Terminal {w}x{h} below recommended {MIN_WIDTH}x{MIN_HEIGHT}; "
                "read-only navigation active. Avoid confirming actions when truncated."
            )
        else:
            warn.styles.display = "none"

        narrow = self._is_narrow()
        ftable = self.query_one("#findings-table", DataTable)
        fdetail = self.query_one("#findings-detail", VerticalScroll)
        ftable.set_class(narrow, "narrow")
        fdetail.set_class(narrow, "hidden")
        fdetail.can_focus = not narrow

    def _is_typing(self) -> bool:
        return self.search_active and isinstance(self.focused, Input)

    def _switch_to(self, view_name: str) -> None:
        self.current_view = view_name
        for name in VIEW_NAMES:
            pane = self.query_one(f"#view-{name}")
            pane.set_class(name == view_name, "active")
        self._refresh_all()
        if view_name == "overview":
            self.query_one("#view-overview", VerticalScroll).focus()
        elif view_name == "findings":
            self.query_one("#findings-table", DataTable).focus()
        elif view_name == "plan":
            self.query_one("#plan-table", DataTable).focus()
        elif view_name == "compare":
            self.query_one("#compare-transitions", DataTable).focus()
        elif view_name == "history":
            self.query_one("#history-table", DataTable).focus()

    def _refresh_all(self) -> None:
        self._render_header()
        self._render_nav()
        self._render_footer()
        if self.current_view == "overview":
            self._render_overview()
        elif self.current_view == "findings":
            self._render_findings()
        elif self.current_view == "plan":
            self._render_plan()
        elif self.current_view == "compare":
            self._render_compare()
        elif self.current_view == "history":
            self._render_history()

    def _render_header(self) -> None:
        narrow = self._is_narrow()
        sep = " | " if narrow else "  |  "
        t = Text()
        t.append("TRIVYSCAN", style="bold #88c0d0")
        t.append(f"{sep}local{sep}", style="#6f7c8e")
        trivy_style = {
            TrivyStatusKind.INSTALLED: "#7bd88f",
            TrivyStatusKind.MISSING: "#ffad5c",
            TrivyStatusKind.INCOMPATIBLE: "#ffad5c",
            TrivyStatusKind.ERROR: "#ff6b6b",
        }[self.trivy_status.kind]
        trivy_lbl = (
            self.trivy_status.version
            if (
                narrow
                and self.trivy_status.kind == TrivyStatusKind.INSTALLED
                and self.trivy_status.version
            )
            else self.trivy_status.label
        )
        t.append(f"Trivy: {trivy_lbl}", style=trivy_style)
        if self.baseline_id:
            t.append(sep, style="#6f7c8e")
            base_prefix = "base" if narrow else "baseline"
            t.append(
                f"{base_prefix}: {truncate(self.baseline_id, 14 if narrow else 24)}",
                style="#d8dee9",
            )
        if self._is_demo_active():
            t.append(f"{sep}DEMO", style="bold #f0d060")
        self.query_one("#header-bar", Static).update(t)

    def _render_nav(self) -> None:
        t = Text()
        for idx, (num, label) in enumerate(VIEW_LABELS):
            if idx:
                t.append("  ")
            active = VIEW_NAMES[idx] == self.current_view
            if active:
                t.append(f"[{num} {label}]", style="bold #10151c on #88c0d0")
            else:
                t.append(f"[{num} {label}]", style="#9aa7b8")
        self.query_one("#nav-bar", Static).update(t)

    def _render_footer(self) -> None:
        if self.status_message:
            self.query_one("#footer-bar", Static).update(
                Text(
                    truncate(self.status_message, max(40, self.size.width - 2)),
                    style="#f0d060",
                )
            )
            return

        narrow = self._is_narrow()
        if self.current_view == "overview":
            hint = "1-5 / Left/Right Views  Up/Down Scroll  S Scan  I Import  ? Help  Q Quit"
            if narrow:
                hint = "1-5/←→ Views  ↑↓ Scroll  S Scan  I Import  ? Help  Q Quit"
        elif self.current_view == "findings":
            hint = (
                "←→ Views  ↑↓ Rows  Enter Detail  / Search  F Filter  Spc Sel  P Plan  Q Quit"
                if narrow
                else "←→ Views  ↑↓ Navigate  Tab Detail Scroll  Enter Details  / Search  F Filter  Space Select  P Plan  ? Help  Q Quit"
            )
        elif self.current_view == "plan":
            hint = "↑↓ Rows  Space Toggle  Ctrl+A All/none  Enter Details  D Dry-run  A Review  Esc Back  Q Quit"
            if narrow:
                hint = "↑↓ Rows  Space Toggle  Ctrl+A All/none  Enter Info  D Dry-run  A Review  Q Quit"
            if self._windows_report_only():
                hint = "↑↓ Rows  Enter Details  ←→ Views  Q Quit"
        elif self.current_view == "compare":
            hint = "←→ Views  ↑↓ Rows  Tab Pane  Enter Drilldown  B Baseline  N After  E Export  Q Quit"
            if narrow:
                hint = (
                    "←→ Views  ↑↓ Rows  Enter Detail  B Base  N After  E Export  Q Quit"
                )
        else:
            hint = "←→ Views  ↑↓ Rows  Enter Details  B Baseline  N After  E Export  ? Help  Q Quit"
            if narrow:
                hint = (
                    "←→ Views  ↑↓ Rows  Enter Detail  B Base  N After  E Export  Q Quit"
                )
        self.query_one("#footer-bar", Static).update(Text(hint, style="#9aa7b8"))

    def _render_overview(self) -> None:
        overview_view._render_overview(self)

    def _table_unchanged(self, name: str, rows: object, *roles: str | None) -> bool:
        # Filters and data reloads replace the row collection. Identity checks
        # avoid walking thousands of records on every tab switch.
        previous = self._rendered_tables.get(name)
        narrow = self._is_narrow()
        if previous and previous[0] is rows and previous[1:] == (narrow, roles):
            return True
        self._rendered_tables[name] = (rows, narrow, roles)
        return False

    def _render_findings(self) -> None:
        findings_view._render_findings(self)

    def _active_finding(self) -> Finding | None:
        return findings_view._active_finding(self)

    def _update_selected_finding_detail(self) -> None:
        findings_view._update_selected_finding_detail(self)

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        if event.data_table.id == "findings-table" and self.current_view == "findings":
            if (
                not self._is_narrow()
                and event.cursor_row == event.data_table.cursor_row
            ):
                self._update_selected_finding_detail()
        elif event.data_table.id == "plan-table" and self.current_view == "plan":
            if event.cursor_row == event.data_table.cursor_row:
                self._update_plan_status()

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        if event.data_table.id in (
            "findings-table",
            "plan-table",
            "history-table",
            "compare-transitions",
        ):
            self.action_open_details()

    def _fix_mark(self, item: PlanItem) -> Text:
        return plan_view._fix_mark(self, item)

    def _fix_reason(self, item: PlanItem) -> str:
        return plan_view._fix_reason(self, item)

    def _render_plan(self) -> None:
        plan_view._render_plan(self)

    def _update_plan_status(self) -> None:
        plan_view._update_plan_status(self)

    def _render_compare(self) -> None:
        compare_view._render_compare(self)

    def _render_history(self) -> None:
        history_view._render_history(self)

    # ---- Actions ----

    def action_prev_view(self) -> None:
        if self._is_typing() or isinstance(self.screen, ModalScreen):
            return
        idx = VIEW_NAMES.index(self.current_view)
        self.status_message = ""
        self._switch_to(VIEW_NAMES[(idx - 1) % len(VIEW_NAMES)])

    def action_next_view(self) -> None:
        if self._is_typing() or isinstance(self.screen, ModalScreen):
            return
        idx = VIEW_NAMES.index(self.current_view)
        self.status_message = ""
        self._switch_to(VIEW_NAMES[(idx + 1) % len(VIEW_NAMES)])

    def action_switch_view(self, view_name: str) -> None:
        if self._is_typing():
            return
        self.status_message = ""
        self._switch_to(view_name)

    def action_quit_app(self) -> None:
        if self._is_typing():
            return
        self.exit()

    def action_handle_escape(self) -> None:
        if self._is_typing():
            inp = self.query_one("#search-input", Input)
            inp.remove_class("visible")
            inp.can_focus = False
            self.search_active = False
            self.query_one("#findings-table", DataTable).focus()
            return
        self.status_message = ""
        if self.current_view != "overview":
            self._switch_to("overview")

    def action_show_help(self) -> None:
        details.action_show_help(self)

    def action_scan_notice(self) -> None:
        scan_workflow.action_scan_notice(self)

    def _launch_scan_with_loading(
        self,
        req: LocalScanRequest,
        *,
        is_post_apply_rescan: bool = False,
    ) -> None:
        scan_workflow._launch_scan_with_loading(
            self, req, is_post_apply_rescan=is_post_apply_rescan
        )

    def action_open_import(self) -> None:
        scan_workflow.action_open_import(self)

    def action_focus_search(self) -> None:
        findings_view.action_focus_search(self)

    def on_input_changed(self, event: Input.Changed) -> None:
        findings_view.on_input_changed(self, event)

    def on_input_submitted(self, event: Input.Submitted) -> None:
        findings_view.on_input_submitted(self, event)

    def action_cycle_filter(self) -> None:
        findings_view.action_cycle_filter(self)

    def action_toggle_all_fixes(self) -> None:
        plan_view.action_toggle_all_fixes(self)

    def _change_fixes(self, *, all_fixes: bool = False) -> None:
        plan_view._change_fixes(self, all_fixes=all_fixes)

    def action_toggle_select(self) -> None:
        findings_view.action_toggle_select(self)

    def action_open_plan_from_selection(self) -> None:
        findings_view.action_open_plan_from_selection(self)

    def action_run_dry_run(self) -> None:
        plan_workflow.action_run_dry_run(self)

    def action_review_approval(self) -> None:
        plan_workflow.action_review_approval(self)

    def _open_approval(self, plan_ref: Plan, check: PlanApprovalCheck) -> None:
        plan_workflow._open_approval(self, plan_ref, check)

    def _active_history_run(self) -> ScanRun | None:
        return history_view._active_history_run(self)

    def action_set_before_run(self) -> None:
        history_view.action_set_before_run(self)

    def action_set_after_run(self) -> None:
        history_view.action_set_after_run(self)

    def action_export_current(self) -> None:
        history_view.action_export_current(self)

    def action_open_details(self) -> None:
        details.action_open_details(self)
