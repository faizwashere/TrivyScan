"""User-friendly Scan Scope Modal with quick presets, filterable folder browser, tickable options, and live ETA."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterable

from rich.text import Text
from textual import events
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.screen import ModalScreen
from textual.widget import Widget
from textual.widgets import Button, Input, Static

from trivyscan.models import ScanRun, TrivyStatus
from trivyscan.sanitize import sanitize_text, truncate
from trivyscan.scanner.estimator import ScanTimeEstimate, estimate_scan_duration
from trivyscan.scanner.runner import DEFAULT_VIRTUAL_SKIP_DIRS

EXTERNAL_MOUNT_SKIP_DIRS: tuple[str, ...] = ("/mnt", "/media")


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


def _list_subdirs(
    directory: Path,
    *,
    show_hidden: bool = False,
    name_filter: str = "",
    limit: int = 400,
) -> tuple[list[Path], str]:
    """Read directory children safely without failing on permission-denied paths."""
    needle = name_filter.strip().lower()
    try:
        entries: list[Path] = []
        with os.scandir(directory) as it:
            for entry in it:
                name = entry.name
                if not show_hidden and name.startswith("."):
                    continue
                if needle and needle not in name.lower():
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


def _preview_directory(directory: Path, *, show_hidden: bool = False, max_lines: int = 8) -> list[str]:
    """Return a concise right-pane folder summary and child preview."""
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
                if len(dirs) + len(files) >= 100:
                    break
        dirs.sort(key=str.lower)
        files.sort(key=str.lower)
        summary = f"  {len(dirs)} folder(s), {len(files)} file(s)"
        lines: list[str] = [summary]
        slot_budget = max(1, max_lines - 1)
        for d in dirs[:slot_budget]:
            lines.append(f"  ▸ {d}")
        rem_slots = max(0, slot_budget - len(dirs))
        for f in files[:rem_slots]:
            lines.append(f"    {f}")
        if not dirs and not files:
            return ["  (empty folder)"]
        extra = (len(dirs) + len(files)) - (len(lines) - 1)
        if extra > 0:
            lines.append(f"  … +{extra} more")
        return lines
    except PermissionError:
        return ["  (permission denied)"]
    except OSError:
        return ["  (unreadable)"]


_OPTION_DEFS: tuple[tuple[str, str], ...] = (
    ("scan_all", "Scan Entire System (rootfs /)"),
    ("pkg_os", "OS Packages (dpkg / APT system packages)"),
    ("pkg_lib", "Language & App Libraries (lockfiles, venvs, jars)"),
    ("skip_virtual", "Skip Virtual Filesystems (/proc, /sys, /dev, /run)"),
    ("offline_db", "Offline Mode (--skip-db-update --offline-scan)"),
    ("skip_external", "Skip External / WSL Mounts (/mnt, /media)"),
)


class ScanOptionsChecklist(Widget, can_focus=True):
    """Mouse-clickable & keyboard-navigable checklist of scan options (Up/Down + Space/Click)."""

    def __init__(
        self,
        on_toggle: Callable[[str], None],
        on_move_up_out: Callable[[], None],
        on_move_down_out: Callable[[], None],
    ) -> None:
        super().__init__(id="scan-options-list")
        self._on_toggle = on_toggle
        self._on_move_up_out = on_move_up_out
        self._on_move_down_out = on_move_down_out
        self.cursor_idx: int = 0
        self._view_start: int = 0
        has_mnt = Path("/mnt").is_dir()
        self.values: dict[str, bool] = {
            "scan_all": True,
            "pkg_os": True,
            "pkg_lib": True,
            "skip_virtual": True,
            "offline_db": False,
            "skip_external": has_mnt,
        }

    def render(self) -> Text:
        has_focus = self.has_focus
        avail_rows = max(3, self.size.height if self.size.height > 0 else len(_OPTION_DEFS))
        start = 0
        if avail_rows < len(_OPTION_DEFS):
            start = max(0, min(self.cursor_idx - avail_rows // 2, len(_OPTION_DEFS) - avail_rows))
        self._view_start = start
        visible = _OPTION_DEFS[start : start + avail_rows]

        out = Text()
        for rel_i, (key, label) in enumerate(visible):
            idx = start + rel_i
            if rel_i:
                out.append("\n")
            checked = self.values.get(key, False)
            active_row = has_focus and idx == self.cursor_idx
            pointer = "▸ " if active_row else "  "
            box = "[✓] " if checked else "[ ] "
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

    def on_click(self, event: events.Click) -> None:
        self.focus()
        clicked_idx = self._view_start + max(0, event.y)
        if 0 <= clicked_idx < len(_OPTION_DEFS):
            self.cursor_idx = clicked_idx
            key = _OPTION_DEFS[self.cursor_idx][0]
            self._on_toggle(key)
            self.refresh()
        event.stop()

    def on_key(self, event: events.Key) -> None:
        if event.key in ("up", "k"):
            if self.cursor_idx > 0:
                self.cursor_idx -= 1
                self.refresh()
            elif event.key == "up":
                self._on_move_up_out()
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
    """Intuitive, forgiving folder browser (supports mouse click, `/` filter, presets, and Yazi keys).

    Designed so users never get stuck:
    - Explicit `⬆ .. (Go up to parent)` row at the top when inside a subfolder.
    - Opening a folder (`Enter`, `Right`, `l`, or double-click) also selects it.
    - Pressing `Space` on any folder selects that folder immediately without even opening it.
    - Pressing `/` filters folders in the current directory by typing; `Esc` clears filter.
    - Pressing `Left`, `Backspace`, or `h` goes up to the parent folder.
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
        self.filter_text: str = ""
        self.cursor_idx: int = 0
        self._view_start: int = 0
        self._rows: list[tuple[str, Path, str]] = []  # (kind: "this"|"up"|"sub", path, label)
        self._subdirs: list[Path] = []
        self._err: str = ""
        self._on_select_dir = on_select_dir
        self._on_move_up_out = on_move_up_out
        self._on_move_down_out = on_move_down_out
        self._reload_dir()

    def compose(self) -> ComposeResult:
        with Horizontal(id="yazi-columns"):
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

    def jump_to_directory(self, directory: Path, *, select: bool = True) -> bool:
        try:
            resolved = directory.expanduser().resolve(strict=True)
            if not resolved.is_dir():
                return False
        except (OSError, RuntimeError, ValueError):
            return False
        self.current_dir = resolved
        self._reset_filter()
        self.cursor_idx = 0
        self._reload_dir()
        if select:
            self.selected_dir = None if resolved == self.root_dir else resolved
            self._on_select_dir(self.selected_dir)
        self._render_columns()
        return True

    def _reset_filter(self) -> None:
        self.filter_text = ""
        field = self.screen.query_one("#dir-filter-input", Input)
        with field.prevent(Input.Changed):
            field.value = ""

    def apply_filter(self, text: str) -> None:
        self.filter_text = text
        self.cursor_idx = 0
        self._reload_dir()
        self._render_columns()

    def active_directory(self) -> Path:
        if not self._rows:
            return self.current_dir
        idx = max(0, min(self.cursor_idx, len(self._rows) - 1))
        return self._rows[idx][1]

    def _build_rows(self) -> None:
        rows: list[tuple[str, Path, str]] = []
        cur_name = self.current_dir.name or str(self.current_dir)
        rows.append(("this", self.current_dir, f"Use This Folder ({cur_name})"))
        if self.current_dir.parent != self.current_dir:
            parent_lbl = self.current_dir.parent.name or str(self.current_dir.parent)
            rows.append(("up", self.current_dir.parent, f"⬆  ..  (Up to {parent_lbl})"))
        for sub in self._subdirs:
            rows.append(("sub", sub, f"▸  {sub.name}/"))
        self._rows = rows

    def _reload_dir(self, *, highlight_child: Path | None = None) -> None:
        self._subdirs, self._err = _list_subdirs(
            self.current_dir,
            show_hidden=self.show_hidden,
            name_filter=self.filter_text,
        )
        self._build_rows()
        if highlight_child is not None:
            for idx, (kind, p, _) in enumerate(self._rows):
                if kind == "sub" and p == highlight_child:
                    self.cursor_idx = idx
                    return
        first_sub = next((i for i, (k, _, _) in enumerate(self._rows) if k == "sub"), 0)
        if self.cursor_idx >= len(self._rows):
            self.cursor_idx = max(0, len(self._rows) - 1)
        elif self.cursor_idx == 0 and first_sub > 0 and highlight_child is None:
            self.cursor_idx = first_sub

    def _visible_row_budget(self) -> int:
        h = self.size.height
        return max(1, h - 1)

    def _render_columns(self) -> None:
        if not self.is_mounted:
            return
        curr_box = self.query_one("#yazi-current", Static)
        prev_box = self.query_one("#yazi-preview", Static)

        narrow = self.app.size.width < 92
        prev_box.set_class(narrow, "hidden")
        curr_box.set_class(narrow, "full-width")

        budget = self._visible_row_budget()
        has_focus = self.has_focus

        # 1. Folder list pane
        c_text = Text(no_wrap=True, overflow="ellipsis")
        dir_label = truncate(str(self.current_dir), 32 if narrow else 42)
        filt_tag = f" [filter: {self.filter_text}]" if self.filter_text else ""
        dot_tag = " [.*]" if self.show_hidden else ""
        c_text.append(
            f"FOLDER: {dir_label}{filt_tag}{dot_tag}  ({len(self._subdirs)} dirs)\n",
            style="bold #88c0d0" if has_focus else "bold #9aa7b8",
        )

        start = max(0, min(self.cursor_idx - budget // 2, max(0, len(self._rows) - budget)))
        self._view_start = start
        col_w = 56 if narrow else 44
        for row_idx in range(start, min(len(self._rows), start + budget)):
            kind, path_obj, disp_name = self._rows[row_idx]
            is_cursor = row_idx == self.cursor_idx
            is_selected = self.selected_dir is not None and path_obj == self.selected_dir and kind != "up"
            if kind == "up":
                badge = "    "
            elif is_selected:
                badge = "[✓] "
            else:
                badge = "[ ] "
            ptr = "▸ " if (has_focus and is_cursor) else ("• " if is_cursor else "  ")
            line_str = f"{ptr}{badge}{truncate(disp_name, col_w)}\n"
            if has_focus and is_cursor:
                c_text.append(line_str, style="bold #10151c on #88c0d0")
            elif is_selected:
                c_text.append(line_str, style="bold #7bd88f")
            elif kind == "up":
                c_text.append(line_str, style="#88c0d0")
            else:
                c_text.append(line_str, style="#d8dee9")

        if not self._subdirs and self.filter_text:
            c_text.append("  (no folders match filter — press Esc to clear)", style="#ffad5c")
        elif self._err:
            c_text.append(f"  ({self._err})", style="#ffad5c")
        curr_box.update(c_text)

        # 2. Preview pane
        if not narrow:
            target_preview = self.active_directory()
            pr_text = Text()
            pr_text.append(
                f"INSIDE: {truncate(target_preview.name or str(target_preview), 20)}\n",
                style="bold #6f7c8e",
            )
            for line in _preview_directory(target_preview, show_hidden=self.show_hidden, max_lines=budget):
                pr_text.append(truncate(line, 28) + "\n", style="#9aa7b8")
            prev_box.update(pr_text)

    def _activate_row(self, *, enter_subdir: bool) -> None:
        if not self._rows:
            return
        kind, target, _ = self._rows[self.cursor_idx]
        if kind == "up":
            self._go_parent_dir()
            return
        if kind == "this":
            if self.selected_dir == target:
                self.selected_dir = None
            else:
                self.selected_dir = target
            self._on_select_dir(self.selected_dir)
            self._render_columns()
            return

        # kind == "sub"
        if enter_subdir:
            _, err = _list_subdirs(target, show_hidden=self.show_hidden, limit=1)
            if err == "permission denied":
                return
            self.current_dir = target
            self._reset_filter()
            self.cursor_idx = 0
            self._reload_dir()
            # Automatically select the opened folder so what you open is what gets scanned!
            self.selected_dir = target
            self._on_select_dir(self.selected_dir)
            self._render_columns()
        else:
            # Space toggles selection right on the highlighted child folder without entering it
            if self.selected_dir is not None and self.selected_dir == target:
                self.selected_dir = None
            else:
                self.selected_dir = target
            self._on_select_dir(self.selected_dir)
            self._render_columns()

    def _go_parent_dir(self) -> None:
        parent = self.current_dir.parent
        if parent == self.current_dir:
            return
        prev = self.current_dir
        self.current_dir = parent
        self._reset_filter()
        self._reload_dir(highlight_child=prev)
        if self.selected_dir is not None:
            self.selected_dir = None if parent == self.root_dir else parent
            self._on_select_dir(self.selected_dir)
        self._render_columns()

    def on_click(self, event: events.Click) -> None:
        self.focus()
        # Line 0 is the `FOLDER: ...` header; rows start at y == 1
        pane = self.query_one("#yazi-current", Static)
        x, y = event.screen_x, event.screen_y
        row = y - pane.content_region.y - 1
        if pane.content_region.contains(x, y) and row >= 0:
            row_idx = self._view_start + row
            if 0 <= row_idx < len(self._rows):
                self.cursor_idx = row_idx
                # Single click selects; clicking `..` or double-clicking opens subfolder
                kind = self._rows[row_idx][0]
                if kind == "up" or event.chain >= 2:
                    self._activate_row(enter_subdir=True)
                else:
                    self._activate_row(enter_subdir=False)
        event.stop()

    def on_key(self, event: events.Key) -> None:
        total_rows = len(self._rows)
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
            self._activate_row(enter_subdir=True)
            event.stop()
            event.prevent_default()
        elif event.key in ("left", "h", "backspace"):
            self._go_parent_dir()
            event.stop()
            event.prevent_default()
        elif event.key == "space":
            self._activate_row(enter_subdir=False)
            event.stop()
            event.prevent_default()
        elif event.character == ".":
            self.show_hidden = not self.show_hidden
            self._reload_dir()
            self._render_columns()
            event.stop()
            event.prevent_default()
        elif event.character == "~":
            self.jump_to_directory(Path.home(), select=True)
            event.stop()
            event.prevent_default()
        elif event.key in ("pageup", "pagedown"):
            step = -5 if event.key == "pageup" else 5
            self.cursor_idx = max(0, min(total_rows - 1, self.cursor_idx + step))
            self._render_columns()
            event.stop()
            event.prevent_default()


class ScanModal(ModalScreen[ScanModalSelection | None]):
    """User-friendly Scan Scope & Options dialog with quick presets, folder filter, and live ETA."""

    BINDINGS = [Binding("escape", "handle_escape", "Cancel")]

    def __init__(
        self,
        trivy_status: TrivyStatus,
        *,
        start_dir: Path | None = None,
        past_runs: Iterable[ScanRun] = (),
    ) -> None:
        super().__init__()
        self._trivy = trivy_status
        self._root_path = _default_root_path(start_dir)
        self._past_runs = tuple(past_runs)

    def compose(self) -> ComposeResult:
        with Vertical(id="scan-modal-box"):
            yield Static("", id="scan-modal-title")
            yield Static("", id="scan-scope-banner")
            with Horizontal(id="scan-presets"):
                yield Button("✓ Entire System (/)", id="preset-all")
                yield Button("Current Folder", id="preset-cwd")
                yield Button("Home (~)", id="preset-home")
                yield Input(placeholder="/ Filter or path", id="dir-filter-input")
            yield Static(
                Text("1. SCAN OPTIONS (Click or ↑↓ + Space to tick)", style="bold #88c0d0"),
                id="scan-options-heading",
            )
            yield ScanOptionsChecklist(
                on_toggle=self._handle_option_toggle,
                on_move_up_out=self._focus_presets,
                on_move_down_out=self._focus_yazi,
            )
            yield Static(
                Text(
                    "2. FOLDERS  ↑↓ Move  → Open  ← Parent  Space Select  / Filter  . Hidden",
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
        self.query_one("#dir-filter-input", Input).can_focus = True
        self._apply_modal_responsive()
        self._update_preset_labels()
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

    def _focus_presets(self) -> None:
        self.query_one("#preset-all", Button).focus()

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

    def _active_skip_dirs(self) -> tuple[str, ...]:
        opts = self.query_one("#scan-options-list", ScanOptionsChecklist)
        skips: list[str] = []
        if opts.values.get("skip_virtual", True):
            skips.extend(DEFAULT_VIRTUAL_SKIP_DIRS)
        if opts.values.get("skip_external", False):
            skips.extend(EXTERNAL_MOUNT_SKIP_DIRS)
        return tuple(skips)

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

        return ScanModalSelection(
            target_path=target,
            mode=mode,
            pkg_types=pkgs,
            skip_dirs=self._active_skip_dirs(),
            offline_db=opts.values.get("offline_db", False),
        )

    def current_estimate(self) -> ScanTimeEstimate | None:
        sel = self._current_selection()
        if sel is None:
            return None
        return estimate_scan_duration(
            sel.target_path,
            mode=sel.mode,
            pkg_types=sel.pkg_types,
            skip_dirs=sel.skip_dirs,
            offline_db=sel.offline_db,
            past_runs=self._past_runs,
        )

    def _update_preset_labels(self) -> None:
        opts = self.query_one("#scan-options-list", ScanOptionsChecklist)
        picker = self.query_one("#yazi-picker", YaziDirectoryPicker)
        is_all = opts.values.get("scan_all", True) or picker.selected_dir is None
        sel_path = picker.selected_dir
        cwd = Path.cwd().resolve()
        home = Path.home().resolve()

        btn_all = self.query_one("#preset-all", Button)
        btn_cwd = self.query_one("#preset-cwd", Button)
        btn_home = self.query_one("#preset-home", Button)

        btn_all.label = "✓ Entire System (/)" if is_all else "Entire System (/)"
        btn_cwd.label = "✓ Current Folder" if (not is_all and sel_path == cwd) else "Current Folder"
        btn_home.label = "✓ Home (~)" if (not is_all and sel_path == home) else "Home (~)"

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

        self._update_preset_labels()
        self._refresh_banner()

    def _handle_dir_selected(self, chosen: Path | None) -> None:
        opts = self.query_one("#scan-options-list", ScanOptionsChecklist)
        opts.values["scan_all"] = chosen is None
        opts.refresh()
        self._update_preset_labels()
        self._refresh_banner()

    def _refresh_banner(self) -> None:
        title_box = self.query_one("#scan-modal-title", Static)
        banner_box = self.query_one("#scan-scope-banner", Static)
        start_btn = self.query_one("#btn-start-scan", Button)

        title_box.update(
            Text(
                f"Configure Local Trivy Scan  |  Trivy {self._trivy.version} (read-only, unprivileged)",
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
        est = self.current_estimate()
        opts = self.query_one("#scan-options-list", ScanOptionsChecklist)
        scope_tag = f"ALL — Entire System ({sel.target_path})" if opts.values.get("scan_all", True) else sel.target_path
        pkgs_str = ",".join(sel.pkg_types)
        est_str = est.range_label if est else "~5s–20s"
        basis_str = f" ({truncate(est.basis, 20)})" if est and self.app.size.width >= 110 else ""

        t = Text()
        t.append("Target: ", style="#9aa7b8")
        t.append(truncate(scope_tag, 28 if self.app.size.width < 110 else 36), style="bold #7bd88f")
        t.append("   |   Est. time: ", style="#9aa7b8")
        t.append(
            f"{est_str}{basis_str}\n",
            style="bold #ffad5c" if (est and est.wsl_mnt_warning) else "bold #f0d060",
        )
        skip_note = f" | skips: {','.join(sel.skip_dirs)}" if sel.skip_dirs else ""
        t.append(
            truncate(f"Mode: {sel.mode} | Types: {pkgs_str}{skip_note}", 90),
            style="#8a94a6",
        )
        banner_box.update(t)

    def on_input_changed(self, event: Input.Changed) -> None:
        if event.input.id == "dir-filter-input":
            self.query_one("#yazi-picker", YaziDirectoryPicker).apply_filter(event.value)

    def on_input_submitted(self, event: Input.Submitted) -> None:
        if event.input.id == "dir-filter-input":
            val = event.value.strip()
            picker = self.query_one("#yazi-picker", YaziDirectoryPicker)
            # A path and a folder-name filter share the same input.
            if val.startswith(("/", "~")) or (len(val) >= 2 and val[1] == ":"):
                if not picker.jump_to_directory(Path(val)):
                    self.query_one("#yazi-current", Static).update(
                        Text("Folder unavailable. Edit the path or press Esc.", style="bold #ffad5c")
                    )
                    return
            elif val and not picker._subdirs:
                return
            picker.focus()

    def on_key(self, event: events.Key) -> None:
        focused = self.focused
        if isinstance(focused, Input):
            if event.key == "down":
                self._focus_yazi()
                event.stop()
                event.prevent_default()
            return

        if event.character == "/":
            inp = self.query_one("#dir-filter-input", Input)
            inp.focus()
            event.stop()
            event.prevent_default()
            return

        if isinstance(focused, Button):
            preset_btns = list(self.query("#scan-presets Button"))
            action_btns = [b for b in self.query("#modal-actions Button") if not b.disabled]

            if focused in action_btns:
                if event.key in ("left", "right") and action_btns:
                    idx = action_btns.index(focused)
                    delta = -1 if event.key == "left" else 1
                    action_btns[(idx + delta) % len(action_btns)].focus()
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
            elif focused in preset_btns:
                if event.key in ("left", "right"):
                    idx = preset_btns.index(focused)
                    delta = -1 if event.key == "left" else 1
                    preset_btns[(idx + delta) % len(preset_btns)].focus()
                    event.stop()
                    event.prevent_default()
                elif event.key == "down":
                    self.query_one("#scan-options-list", ScanOptionsChecklist).focus()
                    event.stop()
                    event.prevent_default()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        bid = event.button.id
        picker = self.query_one("#yazi-picker", YaziDirectoryPicker)
        opts = self.query_one("#scan-options-list", ScanOptionsChecklist)
        if bid == "preset-all":
            opts.values["scan_all"] = True
            opts.refresh()
            picker.clear_selection()
            self._update_preset_labels()
            self._refresh_banner()
        elif bid == "preset-cwd":
            picker.jump_to_directory(Path.cwd(), select=True)
            if Path.cwd().resolve() == self._root_path:
                picker.selected_dir = self._root_path
                self._handle_dir_selected(self._root_path)
        elif bid == "preset-home":
            picker.jump_to_directory(Path.home(), select=True)
        elif bid == "btn-start-scan":
            self.dismiss(self._current_selection())
        elif bid == "btn-cancel":
            self.dismiss(None)

    def action_handle_escape(self) -> None:
        inp = self.query_one("#dir-filter-input", Input)
        if isinstance(self.focused, Input) or inp.value:
            inp.value = ""
            self.query_one("#yazi-picker", YaziDirectoryPicker).apply_filter("")
            self._focus_yazi()
            return
        self.dismiss(None)
