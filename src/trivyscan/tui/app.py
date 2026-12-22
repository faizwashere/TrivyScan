"""Authoritative Rev02 Textual TUI for TrivyScan."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from typing import Callable, Sequence, TypeVar

from rich.text import Text
from textual import events
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Container, Horizontal, Vertical, VerticalScroll
from textual.coordinate import Coordinate
from textual.screen import ModalScreen
from textual.widgets import Button, DataTable, Input, Static

from trivyscan.compare import compare_scans
from trivyscan.executor import ExecutionBlockedError, execute_approved_plan
from trivyscan.export import export_comparison_csv, export_comparison_json, export_findings_json
from trivyscan.inventory import InventoryAdapter
from trivyscan.models import (
    Approval,
    Comparison,
    Eligibility,
    Finding,
    Plan,
    PlanItem,
    SEVERITY_ORDER,
    ScanRun,
    ScanStatus,
    Severity,
    TrivyStatus,
    TrivyStatusKind,
)
from trivyscan.planner import (
    PlanApprovalCheck,
    build_plan,
    enrich_findings_with_inventory,
    validate_plan_for_approval,
)
from trivyscan.planner.selection import FixSelection
from trivyscan.sanitize import sanitize_text, truncate
from trivyscan.scanner import (
    ImportErrorDetail,
    LocalScanRequest,
    ScanBlockedError,
    estimate_scan_duration,
    import_trivy_file,
    prepare_local_scan,
)
from trivyscan.scanner.runner import AsyncRunnerFn
from trivyscan.setup import UPSTREAM_INSTALL_GUIDE, detect_trivy
from trivyscan.storage import Storage, default_data_dir
from trivyscan.tui.progress_modal import ScanProgressModal, ScanProgressOutcome, TaskLoadingModal
from trivyscan.tui.scan_modal import ScanModal, ScanModalSelection

VIEW_NAMES = ("overview", "findings", "plan", "compare", "history")
VIEW_LABELS = (
    ("1", "Overview"),
    ("2", "Findings"),
    ("3", "Plan"),
    ("4", "Compare"),
    ("5", "History"),
)

FILTER_PRESETS: tuple[tuple[str, set[Severity] | None], ...] = (
    ("ALL", None),
    ("CRITICAL,HIGH", {Severity.CRITICAL, Severity.HIGH}),
    ("CRITICAL", {Severity.CRITICAL}),
    ("HIGH", {Severity.HIGH}),
    ("MEDIUM", {Severity.MEDIUM}),
    ("LOW,UNKNOWN", {Severity.LOW, Severity.UNKNOWN}),
)

NARROW_BREAKPOINT = 100
MIN_WIDTH = 80
MIN_HEIGHT = 24

_ModalResultT = TypeVar("_ModalResultT")


def _sev_style(sev: str) -> str:
    return {
        "CRITICAL": "bold #ff6b6b",
        "HIGH": "bold #ffad5c",
        "MEDIUM": "#f0d060",
        "LOW": "#a8b3c2",
        "UNKNOWN": "#8a94a6",
    }.get(sev, "#d8dee9")


def _elig_style(elig: Eligibility) -> str:
    return {
        Eligibility.ELIGIBLE: "bold #7bd88f",
        Eligibility.REVIEW: "#ffad5c",
        Eligibility.NO_FIX: "#9aa7b8",
        Eligibility.UNSUPPORTED: "#8a94a6",
        Eligibility.ERROR: "bold #ff6b6b",
    }.get(elig, "#d8dee9")


def _fmt_num(value: int) -> str:
    return f"{value:,}"


class _KeyboardModal(ModalScreen[_ModalResultT]):
    """Base modal supporting Up/Down body scrolling and Left/Right option selection."""

    def _enabled_buttons(self) -> list[Button]:
        return [b for b in self.query("#modal-actions Button") if not b.disabled]

    def _move_button_focus(self, delta: int) -> bool:
        buttons = self._enabled_buttons()
        if not buttons:
            return False
        focused = self.focused
        if isinstance(focused, Button) and focused in buttons:
            idx = buttons.index(focused)
            target = buttons[(idx + delta) % len(buttons)]
        else:
            target = buttons[0]
        target.focus()
        return True

    def _scroll_body(self, dy: int) -> bool:
        matches = list(self.query("#modal-scroll"))
        if not matches:
            return False
        scroller = matches[0]
        if isinstance(scroller, VerticalScroll):
            scroller.scroll_relative(y=dy, animate=False)
            return True
        return False

    def on_key(self, event: events.Key) -> None:
        in_input = isinstance(self.focused, Input)

        if event.key in ("left", "right") and not in_input:
            delta = -1 if event.key == "left" else 1
            if self._move_button_focus(delta):
                event.stop()
                event.prevent_default()
            return

        if event.key == "down":
            if in_input:
                cancel_btns = list(self.query("#btn-cancel"))
                if cancel_btns:
                    cancel_btns[0].focus()
                else:
                    self._move_button_focus(0)
                event.stop()
                event.prevent_default()
                return
            if self._scroll_body(2):
                event.stop()
                event.prevent_default()
            return

        if event.key == "up" and not in_input:
            scrollers = list(self.query("#modal-scroll"))
            scroller = scrollers[0] if scrollers and isinstance(scrollers[0], VerticalScroll) else None
            if scroller is not None and scroller.scroll_y > 0:
                scroller.scroll_relative(y=-2, animate=False)
                event.stop()
                event.prevent_default()
                return
            inputs = list(self.query("#import-path-input"))
            if inputs:
                inputs[0].focus()
                event.stop()
                event.prevent_default()
                return
            if self._scroll_body(-2):
                event.stop()
                event.prevent_default()
            return

        if event.key in ("pageup", "pagedown") and not in_input:
            step = -8 if event.key == "pageup" else 8
            if self._scroll_body(step):
                event.stop()
                event.prevent_default()
            return

        if event.key in ("home", "end") and not in_input:
            scrollers = list(self.query("#modal-scroll"))
            if scrollers and isinstance(scrollers[0], VerticalScroll):
                if event.key == "home":
                    scrollers[0].scroll_home(animate=False)
                else:
                    scrollers[0].scroll_end(animate=False)
                event.stop()
                event.prevent_default()


class DetailModal(_KeyboardModal[None]):
    """Read-only modal overlay for details, help, or notices (Up/Down scrolls body)."""

    BINDINGS = [
        Binding("escape", "close", "Close"),
        Binding("enter", "close", "Close"),
    ]

    def __init__(self, title: str, body: str) -> None:
        super().__init__()
        self._title = title
        self._body = body

    def compose(self) -> ComposeResult:
        with Vertical(id="modal-box"):
            yield Static(Text(self._title), id="modal-title")
            with VerticalScroll(id="modal-scroll", can_focus=False):
                yield Static(Text(self._body), id="modal-body")
            with Horizontal(id="modal-actions"):
                yield Button("Close (Esc)", id="btn-close", variant="primary")

    def on_mount(self) -> None:
        self.query_one("#btn-close", Button).focus()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "btn-close":
            self.dismiss(None)

    def action_close(self) -> None:
        self.dismiss(None)


class ImportModal(_KeyboardModal[str | None]):
    """Modal dialog for importing a local Trivy JSON report."""

    BINDINGS = [Binding("escape", "cancel", "Cancel")]

    def compose(self) -> ComposeResult:
        with Vertical(id="modal-box"):
            yield Static(Text("Import Local Trivy JSON Report"), id="modal-title")
            with VerticalScroll(id="modal-scroll", can_focus=False):
                yield Static(
                    Text(
                        "Enter path to a local Trivy JSON report. Reports are validated "
                        "read-only and raw bytes are preserved by SHA-256.\n"
                        "(Tip: Down arrow moves to Cancel/Import buttons; Left/Right selects option.)"
                    ),
                    id="modal-body",
                )
            yield Input(placeholder="fixtures/before.synthetic.json", id="import-path-input")
            with Horizontal(id="modal-actions"):
                yield Button("Cancel (default)", id="btn-cancel", variant="primary")
                yield Button("Import", id="btn-import")

    def on_mount(self) -> None:
        self.query_one("#btn-cancel", Button).focus()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        self.dismiss(event.value.strip() or None)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "btn-import":
            val = self.query_one("#import-path-input", Input).value.strip()
            self.dismiss(val or None)
        else:
            self.dismiss(None)

    def action_cancel(self) -> None:
        self.dismiss(None)


class ApprovalModal(_KeyboardModal[bool]):
    """Explicit attended confirmation modal; default focus is ALWAYS Cancel."""

    BINDINGS = [Binding("escape", "cancel", "Cancel")]

    def __init__(self, plan: Plan, check: PlanApprovalCheck) -> None:
        super().__init__()
        self._plan = plan
        self._check = check

    def compose(self) -> ComposeResult:
        gate_line = (
            "PASS (Dry-run & drift checks verified)"
            if self._check.allowed
            else f"BLOCKED ({self._check.status.value})"
        )
        lines = [
            f"Plan ID: {self._plan.id}  |  Baseline: {self._plan.baseline_scan_id}",
            f"Status: {self._plan.status.value}  |  Gate Check: {gate_line}",
            f"Policy: {self._plan.policy_version}",
            f"Plan Hash: {self._plan.plan_hash[:28]}…",
            f"Inventory Digest: {self._plan.inventory_digest[:16]}…  |  Sim Digest: {self._plan.simulation_digest[:16]}…",
            f"Expires: {self._plan.expires_at}",
            "",
            "Proposed package operations (Up/Down scrolls, Left/Right chooses option):",
        ]
        if not self._plan.items:
            lines.append("  (no items selected)")
        for item in self._plan.items:
            lines.append(
                f"  - {item.package_name}: {item.installed_version} -> {item.proposed_version} "
                f"[{item.eligibility.value}] {item.action} ({truncate(item.reason, 48)})"
            )
        lines.append("")
        for reason in self._check.reasons:
            lines.append(f"Gate Note: {reason}")
        lines.extend(
            [
                "",
                "Guardrail: Trivy itself is excluded from all host remediation plans.",
                "Approving executes ONLY pinned `apt-get --only-upgrade` via OS sudo authorization.",
            ]
        )
        with Vertical(id="modal-box"):
            yield Static(Text("Review Exact Plan & Approval"), id="modal-title")
            with VerticalScroll(id="modal-scroll", can_focus=False):
                yield Static(Text("\n".join(lines)), id="modal-body")
            with Horizontal(id="modal-actions"):
                yield Button("Cancel (default)", id="btn-cancel", variant="primary")
                yield Button(
                    "Approve & Apply Plan",
                    id="btn-approve",
                    disabled=not self._check.allowed,
                )

    def on_mount(self) -> None:
        # Always default focus to Cancel.
        self.query_one("#btn-cancel", Button).focus()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.dismiss(event.button.id == "btn-approve" and self._check.allowed)

    def action_cancel(self) -> None:
        self.dismiss(False)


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
        self.inventory: InventoryAdapter = inventory if inventory is not None else InventoryAdapter()
        self.trivy_status: TrivyStatus = (
            trivy_status if trivy_status is not None else detect_trivy(inventory=self.inventory)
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
        self._rendered_tables: dict[str, tuple[object, bool, tuple[str | None, ...]]] = {}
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
                haystack = f"{f.vulnerability_id} {f.package_name} {f.installed_version} {f.target} {f.title}".lower()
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
        selected = [f for f in self.baseline_findings if f.id in self.selected_finding_ids]
        if not selected:
            selected = self.baseline_findings
        inv = None if b.is_synthetic else self.inventory
        self.current_plan = build_plan(b, selected, inventory=inv, simulate=simulate)
        self._plan_simulated = simulate

    def _windows_report_only(self) -> bool:
        return (self.inventory.distro.system == "Windows" and self.current_plan is not None
                and not self.current_plan.is_synthetic)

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
            if (narrow and self.trivy_status.kind == TrivyStatusKind.INSTALLED and self.trivy_status.version)
            else self.trivy_status.label
        )
        t.append(f"Trivy: {trivy_lbl}", style=trivy_style)
        if self.baseline_id:
            t.append(sep, style="#6f7c8e")
            base_prefix = "base" if narrow else "baseline"
            t.append(f"{base_prefix}: {truncate(self.baseline_id, 14 if narrow else 24)}", style="#d8dee9")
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
                Text(truncate(self.status_message, max(40, self.size.width - 2)), style="#f0d060")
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
                hint = "←→ Views  ↑↓ Rows  Enter Detail  B Base  N After  E Export  Q Quit"
        else:
            hint = "←→ Views  ↑↓ Rows  Enter Details  B Baseline  N After  E Export  ? Help  Q Quit"
            if narrow:
                hint = "←→ Views  ↑↓ Rows  Enter Detail  B Base  N After  E Export  Q Quit"
        self.query_one("#footer-bar", Static).update(Text(hint, style="#9aa7b8"))

    def _render_overview(self) -> None:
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
                    Text.assemble(("CRITICAL\n", "bold #ff6b6b"), ("   ERROR", "bold #ff6b6b"))
                )
                self.query_one("#metric-high", Static).update(
                    Text.assemble(("HIGH\n", "bold #ffad5c"), ("   ERROR", "bold #ffad5c"))
                )
                self.query_one("#metric-total", Static).update(
                    Text.assemble(("TOTAL\n", "#88c0d0"), ("  FAILED", "bold #ff6b6b"))
                )
                self.query_one("#metric-fixability", Static).update(
                    Text.assemble(("FIXABILITY\n", "#9aa7b8"), ("Scan failed", "bold #ff6b6b"))
                )
            else:
                crit = baseline.severity_counts.get("CRITICAL", 0)
                high = baseline.severity_counts.get("HIGH", 0)
                total = baseline.finding_count
                self.query_one("#metric-critical", Static).update(
                    Text.assemble(("CRITICAL\n", "bold #ff6b6b"), (f"{_fmt_num(crit):>8}", "bold #ff6b6b"))
                )
                self.query_one("#metric-high", Static).update(
                    Text.assemble(("HIGH\n", "bold #ffad5c"), (f"{_fmt_num(high):>8}", "bold #ffad5c"))
                )
                self.query_one("#metric-total", Static).update(
                    Text.assemble(("TOTAL\n", "#88c0d0"), (f"{_fmt_num(total):>8}", "bold #e5e9f0"))
                )
                if baseline.is_synthetic:
                    fix_label = "Not assessed"
                elif total == 0 and baseline.status == ScanStatus.COMPLETE:
                    fix_label = "0 findings"
                elif self.current_plan and self._plan_simulated:
                    elig_cnt = len(self.fix_selection.requires)
                    fix_label = f"{elig_cnt} eligible"
                elif self.current_plan:
                    cand_cnt = sum(1 for i in self.current_plan.items if i.proposed_version not in ("", "-"))
                    fix_label = f"{cand_cnt} candidate(s)" if cand_cnt else "0 candidates"
                else:
                    fix_label = "Not assessed"
                self.query_one("#metric-fixability", Static).update(
                    Text.assemble(("FIXABILITY\n", "#9aa7b8"), (fix_label, "#d8dee9"))
                )
            unique = "N/A" if baseline.status == ScanStatus.ERROR else _fmt_num(baseline.unique_vuln_count)
            left_lines = [
                "LAST SCAN",
                f"ID: {baseline.id} ({baseline.status.value})",
                f"Completed: {baseline.finished_at}",
                f"Source: {baseline.source} | Unique CVEs: {unique}",
            ]
            if baseline.status == ScanStatus.COMPLETE and baseline.finding_count == 0:
                left_lines.append("Result: 0 vulnerabilities detected in scanned scope.")
            if baseline.error_detail and baseline.status in (ScanStatus.PARTIAL, ScanStatus.ERROR):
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
        if self.trivy_status.kind in (TrivyStatusKind.MISSING, TrivyStatusKind.INCOMPATIBLE):
            right_lines.append("Note: Offline import/demo available.")
        self.query_one("#overview-right", Static).update(Text("\n".join(right_lines)))

        comp_box = self.query_one("#overview-comparison", Static)
        if self.current_comparison is None:
            comp_box.update(
                Text("LAST COMPARISON\nNo comparison selected. Choose a before and after report from History.")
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
            table.add_columns("SEL", "SEVERITY", "PACKAGE", "INSTALLED", "VULN ID", "STATUS")

        for f in self.filtered_findings:
            mark = "[x]" if f.id in self.selected_finding_ids else "[ ]"
            sev_txt = Text(f.severity.value, style=_sev_style(f.severity.value))
            elig_txt = Text(f.eligibility.value.replace("_", " "), style=_elig_style(f.eligibility))
            if narrow:
                table.add_row(Text(mark), sev_txt, truncate(f.package_name, 18), elig_txt, key=f.id)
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

    def _active_finding(self) -> Finding | None:
        table = self.query_one("#findings-table", DataTable)
        if not self.filtered_findings:
            return None
        idx = table.cursor_row
        if 0 <= idx < len(self.filtered_findings):
            return self.filtered_findings[idx]
        return None

    def _update_selected_finding_detail(self) -> None:
        detail = self.query_one("#findings-detail-text", Static)
        f = self._active_finding()
        if f is None:
            baseline = self._get_run(self.baseline_id)
            if baseline is None:
                detail.update(Text("SELECTED FINDING\nNo report loaded. Press [S] Scan or [I] Import."))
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
                detail.update(Text("SELECTED FINDING\nNo findings match active filter/search."))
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
            f"Target: {f.target}",
            f"Class/Type: {f.result_class or '-'}/{f.package_type or '-'}",
            f"Title: {f.title or '-'}",
        ]
        if f.advisory_uri:
            lines.append(f"Advisory: {f.advisory_uri}")
        detail.update(Text("\n".join(lines)))

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        if event.data_table.id == "findings-table" and self.current_view == "findings":
            if not self._is_narrow() and event.cursor_row == event.data_table.cursor_row:
                self._update_selected_finding_detail()
        elif event.data_table.id == "plan-table" and self.current_view == "plan":
            if event.cursor_row == event.data_table.cursor_row:
                self._update_plan_status()

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        if event.data_table.id in ("findings-table", "plan-table", "history-table", "compare-transitions"):
            self.action_open_details()

    def _fix_mark(self, item: PlanItem) -> Text:
        if item.eligibility != Eligibility.ELIGIBLE or item.package_name not in self.fix_selection.requires:
            return Text(" - ", style="#8a94a6")
        if item.package_name in self.fix_selection.requested:
            return Text("[x]", style="bold #7bd88f")
        if item.package_name in self.fix_selection.selected:
            return Text("[+]", style="bold #88c0d0")
        return Text("[ ]")

    def _fix_reason(self, item: PlanItem) -> str:
        name = item.package_name
        if name in self.fix_selection.blocked:
            return self.fix_selection.blocked[name]
        if name in self.fix_selection.selected and name not in self.fix_selection.requested:
            parents = sorted(p for p in self.fix_selection.selected if name in self.fix_selection.requires[p])
            return "Auto-selected for " + ", ".join(parents) + ". Clearing this also clears dependent fixes."
        deps = self.fix_selection.requires.get(name)
        if deps:
            return "Requires " + ", ".join(sorted(deps)) + ". " + item.reason
        return item.reason

    def _render_plan(self) -> None:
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
            table.add_columns("SEL", "PACKAGE", "CURRENT", "PROPOSED", "STATUS", "VULNS", "ACTION")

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

    def _update_plan_status(self) -> None:
        p = self.current_plan
        if p is None:
            return
        selected = len(self.fix_selection.selected)
        total = len(self.fix_selection.requires)
        header = f"Plan {p.id} | {p.status.value} | {selected}/{total} fixes selected | Ctrl+A All/none"
        if self._windows_report_only():
            header = "Plan | Windows report review only | APT actions require Ubuntu or Debian"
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

    def _render_compare(self) -> None:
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
            header.update(Text("Compare: choose before (B) and after (N) reports from History"))
            status_box.update(Text("Need two distinct reports to compare."))
            return

        header.update(
            Text(f"Before: {c.before_id}  |  After: {c.after_id}  |  Scope: {c.comparability_status.value}")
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
                Text(f"{diff_str:>10}", style="#7bd88f" if d < 0 else ("#ffad5c" if d > 0 else "#9aa7b8")),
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
                    "Verified fixed" if tr.outcome.value == "VERIFIED_REMEDIATED" else truncate(tr.outcome.value, 18),
                    truncate(tr.vulnerability_id, 16),
                    truncate(tr.package_name, 16),
                )
            else:
                tr_table.add_row(
                    "Verified fixed" if tr.outcome.value == "VERIFIED_REMEDIATED" else tr.outcome.value,
                    truncate(tr.vulnerability_id, 18),
                    truncate(tr.package_name, 18),
                    f"{tr.before_severity or '-'} {tr.before_version or ''}".strip(),
                    f"{tr.after_severity or '-'} {tr.after_version or ''}".strip(),
                    truncate(tr.note, 36),
                )

        notes = " | ".join(c.uncertainty_notes) if c.uncertainty_notes else "Scope/DB metadata matched."
        status_box.update(
            Text(
                f"Candidate resolved: {c.outcome_counts.get('CANDIDATE_RESOLVED', 0)}  |  "
                f"Still present: {c.outcome_counts.get('STILL_PRESENT', 0)}  |  "
                f"New: {c.outcome_counts.get('NEW', 0)}  |  "
                f"Verified remediated: {c.outcome_counts.get('VERIFIED_REMEDIATED', 0)}\n"
                f"Uncertainty: {notes}"
            )
        )

    def _render_history(self) -> None:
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
            table.add_columns("ID", "TIMESTAMP", "SOURCE", "SCANNER", "STATUS", "TOTAL", "ROLE")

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

        status_box.update(Text("Enter Details  |  B Set baseline  |  N Set after  |  E Export baseline JSON"))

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

    def action_scan_notice(self) -> None:
        if self._is_typing():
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
        self,
        req: LocalScanRequest,
        *,
        is_post_apply_rescan: bool = False,
    ) -> None:
        """Open ScanProgressModal loading screen and ingest results asynchronously."""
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
                    enriched = enrich_findings_with_inventory(res.run, res.findings, self.inventory)
                    return res.run, enriched

                return await asyncio.to_thread(_work)

            def _after_ingest(saved: tuple[ScanRun, tuple[Finding, ...]]) -> None:
                saved_run, enriched_findings = saved
                self.storage.save_scan(saved_run, enriched_findings, res.raw_content)
                self.demo_mode = False
                self.selected_finding_ids.clear()
                if is_post_apply_rescan and prev_baseline is not None and not prev_baseline.is_synthetic:
                    self.baseline_id = prev_baseline.id
                    self.after_id = saved_run.id
                    self._load_state_from_storage()
                    self._switch_to("compare")
                    self.status_message = (
                        f"Post-update rescan {saved_run.id} complete: comparing against baseline {prev_baseline.id}."
                    )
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

    def action_open_import(self) -> None:
        if self._is_typing():
            return

        def _after_import(path_str: str | None) -> None:
            if not path_str:
                return
            try:
                res = import_trivy_file(path_str)
                self.inventory.clear_cache()
                enriched = enrich_findings_with_inventory(res.run, res.findings, self.inventory)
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

    def action_focus_search(self) -> None:
        if self._is_typing() or self.current_view != "findings":
            return
        inp = self.query_one("#search-input", Input)
        inp.add_class("visible")
        inp.can_focus = True
        self.search_active = True
        inp.focus()

    def on_input_changed(self, event: Input.Changed) -> None:
        if event.input.id == "search-input":
            self.search_query = event.value
            self._apply_findings_filter()
            self._render_findings()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        if event.input.id == "search-input":
            self.search_active = False
            event.input.remove_class("visible")
            event.input.can_focus = False
            self.query_one("#findings-table", DataTable).focus()

    def action_cycle_filter(self) -> None:
        if self._is_typing() or self.current_view != "findings":
            return
        self.filter_idx = (self.filter_idx + 1) % len(FILTER_PRESETS)
        self._apply_findings_filter()
        self._render_findings()

    def action_toggle_all_fixes(self) -> None:
        if self.current_view == "plan" and not isinstance(self.screen, ModalScreen):
            self._change_fixes(all_fixes=True)

    def _change_fixes(self, *, all_fixes: bool = False) -> None:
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
            self.status_message = (
                f"{len(choices.selected)} selected | {linked} required [+] | Ctrl+A All/none | A Review"
            )
        elif not self._plan_simulated:
            self.status_message = "Press D for a dry-run before selecting fixes."
        else:
            self.status_message = "No selectable fix here. Press Enter for details."
        self._update_plan_status()
        self._render_footer()

    def action_toggle_select(self) -> None:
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

    def action_open_plan_from_selection(self) -> None:
        if self._is_typing() or self.current_view != "findings":
            return
        self._rebuild_plan(simulate=False)
        self._switch_to("plan")

    def action_run_dry_run(self) -> None:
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

        def _after_sim(result: tuple[Plan, FixSelection]) -> None:
            plan, self.fix_selection = result
            if not plan.is_synthetic and self.storage.get_scan(plan.baseline_scan_id):
                try:
                    self.storage.save_plan(plan)
                except Exception:
                    pass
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
                                verified_candidate="" if pi.proposed_version == "-" else pi.proposed_version,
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
                "Space Toggle  Ctrl+A All/none  Enter Details  A Review"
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

    def action_review_approval(self) -> None:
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
                self.status_message = "No fixes selected. Use Space or Ctrl+A to select eligible upgrades."
                self._render_footer()
                return
            self._open_approval(plan, validate_plan_for_approval(plan, inventory=self.inventory))
            return

        async def review() -> tuple[Plan, PlanApprovalCheck]:
            return await asyncio.to_thread(
                self.fix_selection.review, plan, baseline, self.baseline_findings, self.inventory,
            )

        def reviewed(result: tuple[Plan, PlanApprovalCheck]) -> None:
            self._open_approval(*result)

        self.push_screen(TaskLoadingModal(
            "Checking selected upgrades", "Rechecking package versions and APT simulation.", review,
        ), reviewed)

    def _open_approval(self, plan_ref: Plan, check: PlanApprovalCheck) -> None:
        def _after_modal(approved: bool) -> None:
            now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            if not (approved and check.allowed):
                try:
                    self.storage.save_plan(plan_ref)
                except Exception:
                    pass
                try:
                    self.storage.save_approval(
                        Approval(
                            plan_id=plan_ref.id,
                            plan_hash=plan_ref.plan_hash,
                            approved_at=now_iso,
                            operator_local_identifier="local-operator",
                            decision="CANCELLED",
                        )
                    )
                except Exception:
                    self.storage.record_audit(
                        now_iso,
                        "PLAN_APPROVAL_CANCELLED",
                        plan_ref.id,
                        f"status={check.status.value}",
                    )
                self.status_message = "Approval cancelled/blocked. No changes have been made."
                self._render_footer()
                return

            # Execute narrowly scoped, revalidated APT upgrade
            try:
                if self._priv_runner is not None:
                    rep = execute_approved_plan(
                        plan_ref,
                        approval_hash_confirmed=plan_ref.plan_hash,
                        inventory=self.inventory,
                        storage=self.storage,
                        priv_runner=self._priv_runner,
                    )
                else:
                    with self.suspend():
                        rep = execute_approved_plan(
                            plan_ref,
                            approval_hash_confirmed=plan_ref.plan_hash,
                            inventory=self.inventory,
                            storage=self.storage,
                        )
            except ExecutionBlockedError as exc:
                self.status_message = f"Execution blocked (zero packages changed): {exc}"
                self._refresh_all()
                return

            self.status_message = rep.summary
            self._refresh_all()

            # Automatically run a comparable post-update rescan if upgrades completed and Trivy is ready
            if rep.completed_count > 0 and self.trivy_status.kind == TrivyStatusKind.INSTALLED:
                req = self._last_scan_request
                if req is None:
                    try:
                        req = prepare_local_scan("/", mode="rootfs", trivy_status=self.trivy_status)
                    except ScanBlockedError:
                        req = None
                if req is not None:
                    self._launch_scan_with_loading(req, is_post_apply_rescan=True)

        self.push_screen(ApprovalModal(plan_ref, check), _after_modal)

    def _active_history_run(self) -> ScanRun | None:
        table = self.query_one("#history-table", DataTable)
        if not self.runs:
            return None
        idx = table.cursor_row
        if 0 <= idx < len(self.runs):
            return self.runs[idx]
        return None

    def action_set_before_run(self) -> None:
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

    def action_set_after_run(self) -> None:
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

    def action_export_current(self) -> None:
        if self._is_typing():
            return
        out_dir = default_data_dir() / "exports"
        if self.current_view == "compare" and self.current_comparison is not None:
            c = self.current_comparison
            jpath = export_comparison_json(c, out_dir / f"compare_{c.before_id}_{c.after_id}.json")
            cpath = export_comparison_csv(c, out_dir / f"compare_{c.before_id}_{c.after_id}.csv")
            self.status_message = f"Exported comparison locally: {jpath.name}, {cpath.name}"
            self._render_footer()
        elif self.current_view == "history":
            b = self._get_run(self.baseline_id)
            if b:
                jpath = export_findings_json(b, self.storage.get_findings(b.id), out_dir / f"findings_{b.id}.json")
                self.status_message = f"Exported findings locally: {jpath.name}"
                self._render_footer()

    def action_open_details(self) -> None:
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
                body = "\n".join([
                    f"Eligibility: {item.eligibility.value}",
                    f"Reason: {self._fix_reason(item)}",
                    f"Evidence: {item.evidence}",
                    f"Impact: {item.impact}",
                    f"Installed: {item.installed_version}",
                    f"Proposed: {item.proposed_version}",
                    f"Action: {item.action}",
                ])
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
