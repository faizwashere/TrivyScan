"""Interactive Scan Scope Modal with tickable options and Yazi-style directory picker."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from rich.text import Text
from textual import events
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.screen import ModalScreen
from textual.widget import Widget
from textual.widgets import Button, Static

from trivyscan.models import TrivyStatus
from trivyscan.sanitize import sanitize_text, truncate
from trivyscan.scanner.runner import DEFAULT_VIRTUAL_SKIP_DIRS


@dataclass(frozen=True)
class ScanModalSelection:
    """User-reviewed local scan target and ticked options."""

    target_path: str
    mode: str  # "rootfs" | "filesystem"
    pkg_types: tuple[str, ...]
    skip_dirs: tuple[str, ...]
    offline_db: bool


def _default_root_path(start_dir: Path | None = None) -> Path:
    if start_dir is not None and start_dir.exists():
        return start_dir.resolve()
    posix_root = Path("/")
    if os.name != "nt" and posix_root.is_dir():
        return posix_root
    anchor = Path.cwd().anchor
    return Path(anchor) if anchor else Path.cwd().resolve()


def _list_subdirs(directory: Path, *, show_hidden: bool = False, limit: int = 400) -> tuple[list[Path], str]:
    """Read directory children safely without failing on permission-denied paths."""
    try:
        entries: list[Path] = []
        with os.scandir(directory) as it:
            for entry in it:
                name = entry.name
                if not show_hidden and name.startswith("."):
                    continue
                try:
                    is_dir = entry.is_dir(follow_symlinks=False)
                except OSError:
                    is_dir = False
                if is_dir:
                    entries.append(Path(entry.path))
                    if len(entries) >= limit:
                        break
        entries.sort(key=lambda p: p.name.lower())
        return entries, ""
    except PermissionError:
        return [], "permission denied"
    except OSError as exc:
        return [], sanitize_text(exc, max_length=60) or "unreadable"


def _preview_directory(directory: Path, *, show_hidden: bool = False, max_lines: int = 10) -> list[str]:
    """Return a concise Yazi-style right-pane preview for a highlighted directory."""
    try:
        dirs: list[str] = []
        files: list[str] = []
        with os.scandir(directory) as it:
            for entry in it:
                if not show_hidden and entry.name.startswith("."):
                    continue
                try:
                    if entry.is_dir(follow_symlinks=False):
                        dirs.append(entry.name + "/")
                    else:
                        files.append(entry.name)
                except OSError:
                    continue
                if len(dirs) + len(files) >= 80:
                    break
        dirs.sort(key=str.lower)
        files.sort(key=str.lower)
        lines: list[str] = []
        for d in dirs[:max_lines]:
            lines.append(f"  {d}")
        remaining_slots = max(0, max_lines - len(lines))
        for f in files[:remaining_slots]:
            lines.append(f"  {f}")
        if not lines:
            return ["  (empty directory)"]
        extra = (len(dirs) + len(files)) - len(lines)
        if extra > 0:
            lines.append(f"  … +{extra} more")
        return lines
    except PermissionError:
        return ["  (permission denied)"]
    except OSError:
        return ["  (unreadable)"]


_OPTION_DEFS: tuple[tuple[str, str], ...] = (
    ("scan_all", "Scan All — Entire System (rootfs)"),
    ("pkg_os", "OS Packages (dpkg / APT system packages)"),
    ("pkg_lib", "Language & App Libraries (lockfiles, venvs, jars)"),
    ("skip_virtual", "Skip Virtual Filesystems (/proc, /sys, /dev, /run)"),
    ("offline_db", "Offline Mode (--skip-db-update --offline-scan)"),
)


class ScanOptionsChecklist(Widget, can_focus=True):
    """Keyboard-navigable checklist of scan options (Up/Down move, Space/Enter tick)."""

    def __init__(self, on_toggle: Callable[[str], None], on_move_down_out: Callable[[], None]) -> None:
        super().__init__(id="scan-options-list")
        self._on_toggle = on_toggle
        self._on_move_down_out = on_move_down_out
        self.cursor_idx: int = 0
        self.values: dict[str, bool] = {
            "scan_all": True,
            "pkg_os": True,
            "pkg_lib": True,
            "skip_virtual": True,
            "offline_db": False,
        }

    def render(self) -> Text:
        has_focus = self.has_focus
        avail_rows = max(3, self.size.height if self.size.height > 0 else len(_OPTION_DEFS))
        start = 0
        if avail_rows < len(_OPTION_DEFS):
            start = max(0, min(self.cursor_idx - avail_rows // 2, len(_OPTION_DEFS) - avail_rows))
        visible = _OPTION_DEFS[start : start + avail_rows]

        out = Text()
        for rel_i, (key, label) in enumerate(visible):
            idx = start + rel_i
            if rel_i:
                out.append("\n")
            checked = self.values.get(key, False)
            active_row = has_focus and idx == self.cursor_idx
            pointer = "> " if active_row else "  "
            box = "[x] " if checked else "[ ] "
            row_style = (
                "bold #10151c on #88c0d0"
                if active_row
                else ("#e5e9f0" if checked else "#8a94a6")
            )
            box_style = row_style if active_row else ("bold #7bd88f" if checked else "#6f7c8e")
            out.append(pointer, style=row_style)
            out.append(box, style=box_style)
            out.append(label, style=row_style)
        return out

    def on_focus(self) -> None:
        self.refresh()

    def on_blur(self) -> None:
        self.refresh()

    def on_key(self, event: events.Key) -> None:
        if event.key in ("up", "k"):
            if self.cursor_idx > 0:
                self.cursor_idx -= 1
                self.refresh()
            event.stop()
            event.prevent_default()
        elif event.key in ("down", "j"):
            if self.cursor_idx < len(_OPTION_DEFS) - 1:
                self.cursor_idx += 1
                self.refresh()
            elif event.key == "down":
                self._on_move_down_out()
            event.stop()
            event.prevent_default()
        elif event.key in ("space", "enter"):
            key = _OPTION_DEFS[self.cursor_idx][0]
            self._on_toggle(key)
            self.refresh()
            event.stop()
            event.prevent_default()


class YaziDirectoryPicker(Widget, can_focus=True):
    """Yazi-inspired 3-pane Miller-column directory browser.

    Controls:
      - Up/Down (or k/j): move directory cursor
      - Right/l/Enter: enter highlighted subdirectory
      - Left/h/Backspace: go up to parent directory
      - Space: tick/select highlighted folder (or current directory on row 0)
      - . (period): toggle hidden dot-directories
    """

    def __init__(
        self,
        root_dir: Path,
        *,
        on_select_dir: Callable[[Path | None], None],
        on_move_up_out: Callable[[], None],
        on_move_down_out: Callable[[], None],
    ) -> None:
        super().__init__(id="yazi-picker")
        self.root_dir = root_dir
        self.current_dir = root_dir
        self.selected_dir: Path | None = None
        self.show_hidden: bool = False
        self.cursor_idx: int = 0  # 0 = "[.] <current_dir>", 1..N = subdirs
        self._subdirs: list[Path] = []
        self._err: str = ""
        self._on_select_dir = on_select_dir
        self._on_move_up_out = on_move_up_out
        self._on_move_down_out = on_move_down_out
        self._reload_dir()

    def compose(self) -> ComposeResult:
        with Horizontal(id="yazi-columns"):
            yield Static("", id="yazi-parent")
            yield Static("", id="yazi-current")
            yield Static("", id="yazi-preview")

    def on_mount(self) -> None:
        self._render_columns()

    def on_resize(self) -> None:
        self._render_columns()

    def on_focus(self) -> None:
        self._render_columns()

    def on_blur(self) -> None:
        self._render_columns()

    def clear_selection(self) -> None:
        self.selected_dir = None
        self._render_columns()

    def active_directory(self) -> Path:
        if self.cursor_idx == 0 or not self._subdirs:
            return self.current_dir
        sub_idx = min(self.cursor_idx - 1, len(self._subdirs) - 1)
        return self._subdirs[sub_idx]

    def _reload_dir(self, *, highlight_child: Path | None = None) -> None:
        self._subdirs, self._err = _list_subdirs(self.current_dir, show_hidden=self.show_hidden)
        if highlight_child is not None:
            for i, p in enumerate(self._subdirs):
                if p == highlight_child:
                    self.cursor_idx = i + 1
                    return
        total_rows = 1 + len(self._subdirs)
        if self.cursor_idx >= total_rows:
            self.cursor_idx = max(0, total_rows - 1)
        elif len(self._subdirs) > 0 and self.cursor_idx == 0 and highlight_child is None:
            self.cursor_idx = 1

    def _visible_row_budget(self) -> int:
        h = self.size.height
        return max(3, (h - 3) if h > 4 else 4)

    def _render_columns(self) -> None:
        if not self.is_mounted:
            return
        parent_box = self.query_one("#yazi-parent", Static)
        curr_box = self.query_one("#yazi-current", Static)
        prev_box = self.query_one("#yazi-preview", Static)

        narrow = self.app.size.width < 96
        parent_box.set_class(narrow, "hidden")

        budget = self._visible_row_budget()
        has_focus = self.has_focus

        # 1. Parent pane
        if not narrow:
            p_text = Text()
            parent = self.current_dir.parent
            if parent == self.current_dir:
                p_text.append("PARENT\n", style="bold #6f7c8e")
                p_text.append("  (at root /)", style="#6f7c8e")
            else:
                p_text.append(f"UP: {truncate(parent.name or str(parent), 14)}\n", style="bold #6f7c8e")
                siblings, _ = _list_subdirs(parent, show_hidden=self.show_hidden, limit=60)
                cur_sib = 0
                for idx, s in enumerate(siblings):
                    if s == self.current_dir:
                        cur_sib = idx
                        break
                start = max(0, min(cur_sib - budget // 2, max(0, len(siblings) - budget)))
                for s in siblings[start : start + budget]:
                    is_cur = s == self.current_dir
                    lbl = truncate(s.name + "/", 16)
                    p_text.append(
                        f"{'> ' if is_cur else '  '}{lbl}\n",
                        style="bold #88c0d0" if is_cur else "#8a94a6",
                    )
            parent_box.update(p_text)

        # 2. Current directory pane
        c_text = Text()
        total_rows = 1 + len(self._subdirs)
        dir_label = truncate(str(self.current_dir), 22 if narrow else 28)
        dot_tag = " [.*]" if self.show_hidden else ""
        c_text.append(
            f"DIR: {dir_label}{dot_tag} ({self.cursor_idx + 1}/{total_rows})\n",
            style="bold #88c0d0" if has_focus else "bold #9aa7b8",
        )

        all_rows: list[tuple[Path, str]] = [
            (self.current_dir, f". (this dir: {self.current_dir.name or '/'})")
        ] + [(p, p.name + "/") for p in self._subdirs]

        start = max(0, min(self.cursor_idx - budget // 2, max(0, len(all_rows) - budget)))
        col_w = 24 if narrow else 28
        for row_idx in range(start, min(len(all_rows), start + budget)):
            path_obj, disp_name = all_rows[row_idx]
            is_cursor = row_idx == self.cursor_idx
            is_ticked = self.selected_dir is not None and path_obj == self.selected_dir
            mark = "[x] " if is_ticked else "[ ] "
            ptr = "> " if (has_focus and is_cursor) else ("* " if is_cursor else "  ")
            line_str = f"{ptr}{mark}{truncate(disp_name, col_w)}\n"
            if has_focus and is_cursor:
                c_text.append(line_str, style="bold #10151c on #88c0d0")
            elif is_ticked:
                c_text.append(line_str, style="bold #7bd88f")
            elif is_cursor:
                c_text.append(line_str, style="bold #d8dee9")
            else:
                c_text.append(line_str, style="#d8dee9")

        if self._err:
            c_text.append(f"  ({self._err})", style="#ffad5c")
        curr_box.update(c_text)

        # 3. Preview pane
        target_preview = self.active_directory()
        pr_text = Text()
        pr_text.append(
            f"PREVIEW: {truncate(target_preview.name or str(target_preview), 18)}\n",
            style="bold #6f7c8e",
        )
        for line in _preview_directory(target_preview, show_hidden=self.show_hidden, max_lines=budget):
            pr_text.append(truncate(line, 22 if narrow else 24) + "\n", style="#9aa7b8")
        prev_box.update(pr_text)

    def _enter_selected_subdir(self) -> None:
        if self.cursor_idx == 0:
            self._toggle_tick_active()
            return
        if not self._subdirs:
            return
        child = self._subdirs[min(self.cursor_idx - 1, len(self._subdirs) - 1)]
        _, err = _list_subdirs(child, show_hidden=self.show_hidden, limit=1)
        if err == "permission denied":
            return
        self.current_dir = child
        self.cursor_idx = 0
        self._reload_dir()
        self._render_columns()

    def _go_parent_dir(self) -> None:
        parent = self.current_dir.parent
        if parent == self.current_dir:
            return
        prev = self.current_dir
        self.current_dir = parent
        self._reload_dir(highlight_child=prev)
        self._render_columns()

    def _toggle_tick_active(self) -> None:
        target = self.active_directory()
        if self.selected_dir is not None and self.selected_dir == target:
            self.selected_dir = None
        else:
            self.selected_dir = target
        self._on_select_dir(self.selected_dir)
        self._render_columns()

    def on_key(self, event: events.Key) -> None:
        total_rows = 1 + len(self._subdirs)
        if event.key in ("down", "j"):
            if self.cursor_idx < total_rows - 1:
                self.cursor_idx += 1
                self._render_columns()
            elif event.key == "down":
                self._on_move_down_out()
            event.stop()
            event.prevent_default()
        elif event.key in ("up", "k"):
            if self.cursor_idx > 0:
                self.cursor_idx -= 1
                self._render_columns()
            elif event.key == "up":
                self._on_move_up_out()
            event.stop()
            event.prevent_default()
        elif event.key in ("right", "l", "enter"):
            self._enter_selected_subdir()
            event.stop()
            event.prevent_default()
        elif event.key in ("left", "h", "backspace"):
            self._go_parent_dir()
            event.stop()
            event.prevent_default()
        elif event.key == "space":
            self._toggle_tick_active()
            event.stop()
            event.prevent_default()
        elif event.character == ".":
            self.show_hidden = not self.show_hidden
            self._reload_dir()
            self._render_columns()
            event.stop()
            event.prevent_default()
        elif event.character == "~":
            home = Path.home()
            if home.is_dir():
                self.current_dir = home.resolve()
                self.cursor_idx = 0
                self._reload_dir()
                self._render_columns()
            event.stop()
            event.prevent_default()
        elif event.character == "/":
            self.current_dir = self.root_dir
            self.cursor_idx = 0
            self._reload_dir()
            self._render_columns()
            event.stop()
            event.prevent_default()
        elif event.key in ("pageup", "pagedown"):
            step = -6 if event.key == "pageup" else 6
            self.cursor_idx = max(0, min(total_rows - 1, self.cursor_idx + step))
            self._render_columns()
            event.stop()
            event.prevent_default()


class ScanModal(ModalScreen[ScanModalSelection | None]):
    """Scope-review modal with tickable Trivy scan options and Yazi-style directory picker.

    Defaults safely to `Scan All` (entire system rootfs) with focus on `Cancel (default)`.
    """

    BINDINGS = [Binding("escape", "cancel", "Cancel")]

    def __init__(self, trivy_status: TrivyStatus, *, start_dir: Path | None = None) -> None:
        super().__init__()
        self._trivy = trivy_status
        self._root_path = _default_root_path(start_dir)

    def compose(self) -> ComposeResult:
        with Vertical(id="scan-modal-box"):
            yield Static("", id="scan-modal-title")
            yield Static("", id="scan-scope-banner")
            yield Static(
                Text("1. TICK SCAN OPTIONS (↑↓ move, Space tick, Tab next section)", style="bold #88c0d0"),
                id="scan-options-heading",
            )
            yield ScanOptionsChecklist(
                on_toggle=self._handle_option_toggle,
                on_move_down_out=self._focus_yazi,
            )
            yield Static(
                Text(
                    "2. DIRECTORY PICKER — Yazi-style (↑↓/jk move, ←→/hl parent/enter, Space select, . hidden)",
                    style="bold #88c0d0",
                ),
                id="yazi-heading",
            )
            yield YaziDirectoryPicker(
                self._root_path,
                on_select_dir=self._handle_dir_selected,
                on_move_up_out=self._focus_options_bottom,
                on_move_down_out=self._focus_cancel_btn,
            )
            with Horizontal(id="modal-actions"):
                yield Button("Cancel (default)", id="btn-cancel", variant="primary")
                yield Button("Start Read-Only Scan", id="btn-start-scan")

    def on_mount(self) -> None:
        self._apply_modal_responsive()
        self._refresh_banner()
        # Safety invariant: always focus Cancel by default!
        self.query_one("#btn-cancel", Button).focus()

    def on_resize(self) -> None:
        self._apply_modal_responsive()
        self._refresh_banner()

    def _apply_modal_responsive(self) -> None:
        compact = self.app.size.height < 30
        self.query_one("#scan-options-list", ScanOptionsChecklist).set_class(compact, "compact")
        self.query_one("#yazi-picker", YaziDirectoryPicker).set_class(compact, "compact")

    def _focus_yazi(self) -> None:
        self.query_one("#yazi-picker", YaziDirectoryPicker).focus()

    def _focus_options_bottom(self) -> None:
        opts = self.query_one("#scan-options-list", ScanOptionsChecklist)
        opts.cursor_idx = len(_OPTION_DEFS) - 1
        opts.focus()

    def _focus_cancel_btn(self) -> None:
        self.query_one("#btn-cancel", Button).focus()

    def _active_pkg_types(self) -> tuple[str, ...]:
        opts = self.query_one("#scan-options-list", ScanOptionsChecklist)
        pkgs: list[str] = []
        if opts.values.get("pkg_os", True):
            pkgs.append("os")
        if opts.values.get("pkg_lib", True):
            pkgs.append("library")
        return tuple(pkgs)

    def _current_selection(self) -> ScanModalSelection | None:
        opts = self.query_one("#scan-options-list", ScanOptionsChecklist)
        picker = self.query_one("#yazi-picker", YaziDirectoryPicker)
        pkgs = self._active_pkg_types()
        if not pkgs:
            return None

        scan_all = opts.values.get("scan_all", True)
        if scan_all or picker.selected_dir is None:
            target = str(self._root_path)
            mode = "rootfs" if target == "/" else "filesystem"
        else:
            target = str(picker.selected_dir)
            mode = "rootfs" if target == "/" else "filesystem"

        skips = DEFAULT_VIRTUAL_SKIP_DIRS if opts.values.get("skip_virtual", True) else ()
        offline = opts.values.get("offline_db", False)
        return ScanModalSelection(
            target_path=target,
            mode=mode,
            pkg_types=pkgs,
            skip_dirs=skips,
            offline_db=offline,
        )

    def _handle_option_toggle(self, key: str) -> None:
        opts = self.query_one("#scan-options-list", ScanOptionsChecklist)
        picker = self.query_one("#yazi-picker", YaziDirectoryPicker)
        new_val = not opts.values.get(key, False)
        opts.values[key] = new_val

        if key == "scan_all":
            if new_val:
                picker.clear_selection()
            else:
                picked = picker.active_directory()
                picker.selected_dir = picked
                picker._render_columns()

        self._refresh_banner()

    def _handle_dir_selected(self, chosen: Path | None) -> None:
        opts = self.query_one("#scan-options-list", ScanOptionsChecklist)
        opts.values["scan_all"] = chosen is None
        opts.refresh()
        self._refresh_banner()

    def _refresh_banner(self) -> None:
        title_box = self.query_one("#scan-modal-title", Static)
        banner_box = self.query_one("#scan-scope-banner", Static)
        start_btn = self.query_one("#btn-start-scan", Button)

        title_box.update(
            Text(
                f"Review Local Trivy Scan Scope  |  Trivy {self._trivy.version} (read-only, unprivileged)",
                style="bold #88c0d0",
            )
        )
        sel = self._current_selection()
        if sel is None:
            start_btn.disabled = True
            banner_box.update(
                Text(
                    "Invalid scope: tick at least one package type (OS Packages or Language & App Libraries).",
                    style="bold #ff6b6b",
                )
            )
            return

        start_btn.disabled = False
        opts = self.query_one("#scan-options-list", ScanOptionsChecklist)
        scope_tag = f"ALL ({sel.target_path})" if opts.values.get("scan_all", True) else sel.target_path
        pkgs_str = ",".join(sel.pkg_types)
        flags_preview = f"trivy {sel.mode} --scanners vuln --pkg-types {pkgs_str}"
        if sel.offline_db:
            flags_preview += " --skip-db-update --offline-scan"
        if sel.skip_dirs:
            flags_preview += " --skip-dirs /proc,/sys,/dev,/run"
        flags_preview += f" -- {sel.target_path}"

        t = Text()
        t.append("Target: ", style="#9aa7b8")
        t.append(scope_tag, style="bold #7bd88f")
        t.append(f"  |  Mode: {sel.mode}  |  Types: {pkgs_str}\n", style="#d8dee9")
        t.append(f"Cmd: {truncate(flags_preview, 84)}", style="#8a94a6")
        banner_box.update(t)

    def on_key(self, event: events.Key) -> None:
        focused = self.focused
        if isinstance(focused, Button):
            buttons = [b for b in self.query("#modal-actions Button") if not b.disabled]
            if event.key in ("left", "right") and buttons:
                idx = buttons.index(focused) if focused in buttons else 0
                delta = -1 if event.key == "left" else 1
                buttons[(idx + delta) % len(buttons)].focus()
                event.stop()
                event.prevent_default()
            elif event.key == "up":
                self._focus_yazi()
                event.stop()
                event.prevent_default()
            elif event.key == "down":
                self.query_one("#scan-options-list", ScanOptionsChecklist).focus()
                event.stop()
                event.prevent_default()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "btn-start-scan":
            self.dismiss(self._current_selection())
        else:
            self.dismiss(None)

    def action_cancel(self) -> None:
        self.dismiss(None)
