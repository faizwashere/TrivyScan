"""Keyboard-accessible detail, import, and exact-plan approval dialogs."""

from __future__ import annotations

from rich.text import Text
from textual import events
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Button, Input, Static

from trivyscan.executor import (
    APPROVAL_TTL_MINUTES,
    confirmation_code,
)
from trivyscan.models import (
    Plan,
)
from trivyscan.planner import (
    PlanApprovalCheck,
)
from trivyscan.sanitize import truncate
from typing import TypeVar

_ModalResultT = TypeVar("_ModalResultT")


class _KeyboardModal(ModalScreen[_ModalResultT]):
    """Base modal supporting Up/Down body scrolling and Left/Right option selection."""

    def _enabled_buttons(self) -> list[Button]:
        return [
            b for b in self.query_one("#modal-actions").query(Button) if not b.disabled
        ]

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
            scroller = (
                scrollers[0]
                if scrollers and isinstance(scrollers[0], VerticalScroll)
                else None
            )
            if scroller is not None and scroller.scroll_y > 0:
                scroller.scroll_relative(y=-2, animate=False)
                event.stop()
                event.prevent_default()
                return
            inputs = list(self.query(Input))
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
            yield Input(
                placeholder="fixtures/before.synthetic.json", id="import-path-input"
            )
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


class ApprovalModal(_KeyboardModal[str | None]):
    """Explicit attended confirmation modal; default focus is ALWAYS Cancel.

    Approving requires typing the plan's confirmation code (a prefix of its hash),
    so the recorded approval is bound to the exact plan shown here.
    """

    BINDINGS = [Binding("escape", "cancel", "Cancel")]

    def __init__(self, plan: Plan, check: PlanApprovalCheck) -> None:
        super().__init__()
        self._plan = plan
        self._check = check
        self._code = confirmation_code(plan)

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
                f"To approve, type the confirmation code {self._code} below. "
                f"The approval expires after {APPROVAL_TTL_MINUTES} minutes.",
            ]
        )
        with Vertical(id="modal-box"):
            yield Static(Text("Review Exact Plan & Approval"), id="modal-title")
            with VerticalScroll(id="modal-scroll", can_focus=False):
                yield Static(Text("\n".join(lines)), id="modal-body")
            yield Input(
                placeholder=f"Confirmation code ({len(self._code)} characters)",
                id="approval-code-input",
                disabled=not self._check.allowed,
            )
            yield Static("", id="approval-error")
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

    def _try_approve(self) -> None:
        if not self._check.allowed:
            return
        typed = self.query_one("#approval-code-input", Input).value.strip()
        if typed.lower() != self._code.lower():
            self.query_one("#approval-error", Static).update(
                Text(
                    "Confirmation code does not match. Nothing was approved.",
                    style="#ff6b6b",
                )
            )
            self.query_one("#approval-code-input", Input).focus()
            return
        self.dismiss(typed)

    def on_input_submitted(self, event: Input.Submitted) -> None:
        event.stop()
        self._try_approve()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "btn-approve":
            self._try_approve()
        else:
            self.dismiss(None)

    def action_cancel(self) -> None:
        self.dismiss(None)
