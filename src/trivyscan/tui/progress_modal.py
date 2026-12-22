"""Non-blocking loading screens for local Trivy scanning and APT dry-run simulation.

Progress display
- Visible elapsed time and truthful activity phase (indeterminate pulse, never fake percentages).
- Live sanitized log stream from upstream Trivy.
- Safe Esc / Cancel action for read-only scans.
"""

from __future__ import annotations

import asyncio
import time
from collections import deque
from dataclasses import dataclass
from typing import Awaitable, Callable, Generic, TypeVar

from rich.text import Text
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.screen import ModalScreen
from textual.timer import Timer
from textual.widgets import Button, Static

from trivyscan.sanitize import sanitize_text, truncate
from trivyscan.scanner.estimator import ScanTimeEstimate, estimate_scan_duration
from trivyscan.scanner.importer import ImportResult
from trivyscan.scanner.runner import (
    AsyncRunnerFn,
    LocalScanRequest,
    ScanCancelledError,
    ScanExecutionError,
    _default_async_runner,
    execute_local_scan_async,
)

_SPINNER_FRAMES: tuple[str, ...] = ("⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏")
_PULSE_WIDTH = 28
_PULSE_BLOCK = 7

_T = TypeVar("_T")


def _render_pulse_bar(tick: int, width: int = _PULSE_WIDTH) -> str:
    cycle = max(1, (width - _PULSE_BLOCK) * 2)
    pos = tick % cycle
    if pos > (width - _PULSE_BLOCK):
        pos = cycle - pos
    chars = ["─"] * width
    for i in range(pos, min(width, pos + _PULSE_BLOCK)):
        chars[i] = "━"
    return "[" + "".join(chars) + "]"


def _format_elapsed(seconds: float) -> str:
    whole = max(0, int(seconds))
    mins, secs = divmod(whole, 60)
    return f"{mins:02d}:{secs:02d}"


@dataclass(frozen=True)
class ScanProgressOutcome:
    result: ImportResult | None = None
    cancelled: bool = False
    error: ScanExecutionError | None = None


class ScanProgressModal(ModalScreen[ScanProgressOutcome]):
    """Live loading screen displayed while upstream Trivy executes a read-only local scan."""

    BINDINGS = [
        Binding("escape", "cancel_scan", "Cancel Scan"),
    ]

    def __init__(
        self,
        request: LocalScanRequest,
        *,
        estimate: ScanTimeEstimate | None = None,
        async_runner_fn: AsyncRunnerFn | None = None,
        auto_start: bool = True,
    ) -> None:
        super().__init__()
        self.request = request
        self.estimate: ScanTimeEstimate = estimate or estimate_scan_duration(
            request.target_path,
            mode=request.mode,
            pkg_types=request.pkg_types,
            skip_dirs=request.skip_dirs,
            offline_db=request.offline_db,
        )
        self._runner_fn: AsyncRunnerFn = async_runner_fn or _default_async_runner
        self._auto_start = auto_start
        self._cancel_event = asyncio.Event()
        self._started_monotonic = time.monotonic()
        self._tick = 0
        self._phase = "Starting upstream Trivy scanner…"
        self._logs: deque[str] = deque(maxlen=8)
        self._logs.append(f"Command: {request.display_command}")
        self._cancelling = False
        self._timer: Timer | None = None
        self._scan_task: asyncio.Task[None] | None = None

    def compose(self) -> ComposeResult:
        with Vertical(id="progress-modal-box"):
            yield Static("", id="progress-title")
            yield Static("", id="progress-scope")
            yield Static("", id="progress-indicator")
            yield Static(
                Text("LIVE SCANNER ACTIVITY (sanitized upstream Trivy output)", style="bold #6f7c8e"),
                id="progress-log-heading",
            )
            yield Static("", id="progress-log-box")
            with Horizontal(id="modal-actions"):
                yield Button("Cancel Scan (Esc)", id="btn-cancel-scan", variant="primary")

    def on_mount(self) -> None:
        self._started_monotonic = time.monotonic()
        self._render_all()
        self.query_one("#btn-cancel-scan", Button).focus()
        self._timer = self.set_interval(0.15, self._on_tick)
        if self._auto_start:
            self._scan_task = asyncio.create_task(self._run_scan_worker())

    def on_unmount(self) -> None:
        if self._timer is not None:
            self._timer.stop()
        if self._scan_task is not None and not self._scan_task.done():
            self._cancel_event.set()

    def _on_tick(self) -> None:
        self._tick += 1
        self._render_indicator()

    def record_progress(self, phase: str, log_line: str) -> None:
        """Receive live sanitized progress updates from the Trivy runner."""
        if phase and not self._cancelling:
            self._phase = sanitize_text(phase, max_length=96)
        clean_line = sanitize_text(log_line, max_length=120)
        if clean_line:
            self._logs.append(clean_line)
        if self.is_mounted:
            self._render_indicator()
            self._render_logs()

    def _render_all(self) -> None:
        title = self.query_one("#progress-title", Static)
        title.update(
            Text(
                f"Scanning Local System  |  Trivy {self.request.scanner_version} (read-only)",
                style="bold #88c0d0",
            )
        )
        scope = self.query_one("#progress-scope", Static)
        pkgs = ",".join(self.request.pkg_types)
        t = Text(no_wrap=True, overflow="ellipsis")
        t.append("Target: ", style="#9aa7b8")
        t.append(truncate(self.request.target_path, 40), style="bold #7bd88f")
        t.append(f"  |  Mode: {self.request.mode}  |  Types: {pkgs}\n", style="#d8dee9")
        t.append(
            f"Est. total: {self.estimate.range_label} ({truncate(self.estimate.basis, 52)})",
            style="#f0d060" if self.estimate.wsl_mnt_warning else "#8a94a6",
        )
        scope.update(t)
        self._render_indicator()
        self._render_logs()

    def _render_indicator(self) -> None:
        if not self.is_mounted:
            return
        spinner = _SPINNER_FRAMES[self._tick % len(_SPINNER_FRAMES)]
        pulse = _render_pulse_bar(self._tick, width=12) if self.app.size.width >= 94 else ""
        elapsed_sec = time.monotonic() - self._started_monotonic
        elapsed = _format_elapsed(elapsed_sec)
        rem_str = (
            "cancelling…"
            if self._cancelling
            else self.estimate.format_remaining(elapsed_sec)
        )

        t = Text(no_wrap=True, overflow="ellipsis")
        t.append(f" {spinner} ", style="bold #88c0d0")
        t.append(pulse, style="bold #88c0d0" if not self._cancelling else "bold #ffad5c")
        t.append(f"  Elapsed: {elapsed}", style="bold #e5e9f0")
        t.append(f"  |  Est. left: {rem_str}\n", style="bold #88c0d0")
        t.append(
            f"   Status: {self._phase}",
            style="bold #ffad5c" if self._cancelling else "#d8dee9",
        )
        self.query_one("#progress-indicator", Static).update(t)

    def _render_logs(self) -> None:
        if not self.is_mounted:
            return
        lines = list(self._logs)
        while len(lines) < 6:
            lines.append("")
        t = Text()
        for idx, ln in enumerate(lines[-6:]):
            if idx:
                t.append("\n")
            t.append(f"  {truncate(ln, 82)}" if ln else "", style="#9aa7b8")
        self.query_one("#progress-log-box", Static).update(t)

    async def _run_scan_worker(self) -> None:
        try:
            res = await execute_local_scan_async(
                self.request,
                on_progress=self.record_progress,
                cancel_event=self._cancel_event,
                async_runner_fn=self._runner_fn,
            )
            self.dismiss(ScanProgressOutcome(result=res))
        except ScanCancelledError:
            self.dismiss(ScanProgressOutcome(cancelled=True))
        except ScanExecutionError as exc:
            self.dismiss(ScanProgressOutcome(error=exc))

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "btn-cancel-scan":
            self.action_cancel_scan()

    def action_cancel_scan(self) -> None:
        if self._cancelling:
            return
        self._cancelling = True
        self._phase = "Cancelling read-only Trivy subprocess safely…"
        self._logs.append("Operator requested cancellation; terminating Trivy process…")
        btn = self.query_one("#btn-cancel-scan", Button)
        btn.disabled = True
        btn.label = "Cancelling…"
        self._render_indicator()
        self._render_logs()
        if not self._auto_start:
            self.dismiss(ScanProgressOutcome(cancelled=True))
            return
        self._cancel_event.set()


class TaskLoadingModal(ModalScreen[_T], Generic[_T]):
    """Compact non-blocking loading overlay for background inventory / APT dry-run tasks."""

    def __init__(self, title: str, detail: str, worker_fn: Callable[[], Awaitable[_T]]) -> None:
        super().__init__()
        self._title = title
        self._detail = detail
        self._worker_fn = worker_fn
        self._started = time.monotonic()
        self._tick = 0
        self._timer: Timer | None = None

    def compose(self) -> ComposeResult:
        with Vertical(id="task-loading-box"):
            yield Static(Text(self._title, style="bold #88c0d0"), id="progress-title")
            yield Static("", id="task-loading-indicator")
            yield Static(Text(self._detail, style="#9aa7b8"), id="task-loading-detail")

    def on_mount(self) -> None:
        self._started = time.monotonic()
        self._update_spin()
        self._timer = self.set_interval(0.15, self._on_tick)
        asyncio.create_task(self._run())

    def on_unmount(self) -> None:
        if self._timer is not None:
            self._timer.stop()

    def _on_tick(self) -> None:
        self._tick += 1
        self._update_spin()

    def _update_spin(self) -> None:
        if not self.is_mounted:
            return
        sp = _SPINNER_FRAMES[self._tick % len(_SPINNER_FRAMES)]
        bar = _render_pulse_bar(self._tick, width=22)
        el = _format_elapsed(time.monotonic() - self._started)
        self.query_one("#task-loading-indicator", Static).update(
            Text(f" {sp} {bar}  Elapsed: {el}", style="bold #e5e9f0")
        )

    async def _run(self) -> None:
        result = await self._worker_fn()
        self.dismiss(result)
