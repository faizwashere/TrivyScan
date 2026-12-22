"""Data-backed scan duration estimator (historical runs + local DB cache & workload probe).

Display guidelines
- Never emits fake completion percentages.
- Clearly qualifies estimates (`~`) and discloses the basis (prior scan history, DB cache status,
  OS package count, library scan scope, and external `/mnt` mount inclusion).
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Iterable, Sequence

from trivyscan.models import ScanRun, ScanStatus


@dataclass(frozen=True)
class ScanTimeEstimate:
    min_seconds: int
    max_seconds: int
    db_cached: bool
    basis: str
    wsl_mnt_warning: bool = False

    @property
    def range_label(self) -> str:
        return f"~{_fmt_short_duration(self.min_seconds)}–{_fmt_short_duration(self.max_seconds)}"

    def format_remaining(self, elapsed_seconds: float) -> str:
        """Show the remaining range only while the original estimate is valid."""
        el = max(0, int(elapsed_seconds))
        if el >= self.max_seconds:
            return "unknown (estimate exceeded)"
        upper = _fmt_short_duration(self.max_seconds - el)
        if el >= self.min_seconds:
            return f"up to ~{upper}"
        return f"~{_fmt_short_duration(self.min_seconds - el)}–{upper}"



def _fmt_short_duration(seconds: int) -> str:
    s = max(1, int(seconds))
    if s < 60:
        return f"{s}s"
    mins, rem = divmod(s, 60)
    if rem == 0:
        return f"{mins}m"
    return f"{mins}m{rem:02d}s"


def is_trivy_db_cached(cache_dir: Path | None = None) -> bool:
    """Check read-only whether upstream Trivy already has a local vulnerability DB cached."""
    candidates: list[Path] = []
    if cache_dir is not None:
        candidates.append(cache_dir)
    xdg = os.environ.get("XDG_CACHE_HOME")
    if xdg:
        candidates.append(Path(xdg) / "trivy")
    candidates.append(Path.home() / ".cache" / "trivy")

    for base in candidates:
        for rel in (Path("db") / "trivy.db", Path("db") / "metadata.json"):
            p = base / rel
            try:
                if p.is_file() and p.stat().st_size > 0:
                    return True
            except OSError:
                continue
    return False


def _count_dpkg_installed_fast(status_path: Path = Path("/var/lib/dpkg/status")) -> int:
    """Count installed Debian/Ubuntu packages in <5ms by scanning dpkg status headers."""
    try:
        if not status_path.is_file():
            return 0
        raw = status_path.read_bytes()
        return raw.count(b"\nPackage: ") + (1 if raw.startswith(b"Package: ") else 0)
    except OSError:
        return 0


def _sample_directory_entries(target: Path, skip_dirs: Sequence[str], *, cap: int = 1200) -> int:
    """Perform a strictly bounded shallow breadth sample (<30ms) to gauge target directory scale."""
    skip_set = {str(Path(s)) for s in skip_dirs if s}
    skip_names = {"proc", "sys", "dev", "run"}
    total = 0
    queue: list[tuple[Path, int]] = [(target, 0)]
    visited = 0

    while queue and total < cap and visited < 60:
        cur, depth = queue.pop(0)
        visited += 1
        try:
            with os.scandir(cur) as it:
                for entry in it:
                    if total >= cap:
                        break
                    total += 1
                    if depth < 2:
                        try:
                            if entry.is_dir(follow_symlinks=False):
                                full_str = entry.path
                                if full_str in skip_set or (depth == 0 and entry.name in skip_names):
                                    continue
                                queue.append((Path(full_str), depth + 1))
                        except OSError:
                            continue
        except OSError:
            continue
    return total


def _historical_duration_seconds(
    target_path: str,
    mode: str,
    pkg_types: Sequence[str],
    past_runs: Iterable[ScanRun],
) -> int | None:
    """Return median/most-recent duration in seconds if a comparable completed scan exists."""
    want_pkgs = "pkg-types=" + ",".join(pkg_types)
    for run in past_runs:
        if run.is_synthetic or run.source != "scan":
            continue
        if run.status not in (ScanStatus.COMPLETE, ScanStatus.PARTIAL):
            continue
        if not run.normalized_scope.startswith(f"{target_path} |"):
            continue
        if f"mode={mode}" not in run.normalized_options or want_pkgs not in run.normalized_options:
            continue
        try:
            t0 = datetime.strptime(run.started_at, "%Y-%m-%dT%H:%M:%SZ")
            t1 = datetime.strptime(run.finished_at, "%Y-%m-%dT%H:%M:%SZ")
            dur = int((t1 - t0).total_seconds())
            if 1 <= dur <= 7200:
                return dur
        except ValueError:
            continue
    return None


def estimate_scan_duration(
    target_path: str | Path,
    *,
    mode: str = "rootfs",
    pkg_types: Sequence[str] = ("os", "library"),
    skip_dirs: Sequence[str] = (),
    offline_db: bool = False,
    past_runs: Iterable[ScanRun] = (),
    db_cached_override: bool | None = None,
) -> ScanTimeEstimate:
    """Estimate realistic wall-clock scan duration range without blocking the UI."""
    resolved_str = str(target_path)
    db_cached = db_cached_override if db_cached_override is not None else is_trivy_db_cached()

    # Check if scanning `/` on WSL/Linux without `/mnt` skipped when `/mnt/c` exists
    skip_norm = {s.rstrip("/") or "/" for s in skip_dirs}
    has_wsl_mnt = Path("/mnt/c").is_dir()
    includes_wsl_mnt = (
        has_wsl_mnt
        and (resolved_str == "/" or resolved_str.startswith("/mnt"))
        and "/mnt" not in skip_norm
        and "/mnt/c" not in skip_norm
    )

    # 1. Use historical duration from SQLite when available for the exact same scope/options
    hist = _historical_duration_seconds(resolved_str, mode, pkg_types, past_runs)
    if hist is not None and not includes_wsl_mnt:
        lo = max(2, int(hist * 0.75))
        hi = max(lo + 3, int(hist * 1.35) + 2)
        if not db_cached and not offline_db:
            lo += 12
            hi += 30
            return ScanTimeEstimate(
                min_seconds=lo,
                max_seconds=hi,
                db_cached=False,
                basis=f"prior scan ({hist}s) + initial Trivy DB download",
            )
        return ScanTimeEstimate(
            min_seconds=lo,
            max_seconds=hi,
            db_cached=db_cached,
            basis=f"prior scan of this target took {hist}s",
        )

    # 2. Heuristic model from real local package/filesystem signals
    basis_parts: list[str] = []
    lo = 2
    hi = 5

    if not db_cached and not offline_db:
        lo += 12
        hi += 30
        basis_parts.append("initial Trivy DB download")
    else:
        basis_parts.append("cached Trivy DB" if db_cached else "offline DB")

    has_os = "os" in pkg_types
    has_lib = "library" in pkg_types

    if has_os:
        pkg_cnt = _count_dpkg_installed_fast()
        if pkg_cnt > 0:
            lo += max(1, pkg_cnt // 450)
            hi += max(3, pkg_cnt // 180)
            basis_parts.append(f"{pkg_cnt:,} dpkg pkgs")
        else:
            lo += 1
            hi += 3
            basis_parts.append("OS pkgs")

    if includes_wsl_mnt:
        lo += 150
        hi += 480
        basis_parts.append("includes WSL /mnt Windows drive!")
        return ScanTimeEstimate(
            min_seconds=lo,
            max_seconds=hi,
            db_cached=db_cached,
            basis=", ".join(basis_parts),
            wsl_mnt_warning=True,
        )

    if has_lib:
        target_p = Path(resolved_str)
        sampled = _sample_directory_entries(target_p, skip_dirs) if target_p.exists() else 0
        if resolved_str == "/":
            lo += 8
            hi += 25
            basis_parts.append("rootfs library walk")
        elif sampled >= 1000:
            lo += 5
            hi += 18
            basis_parts.append("large folder tree")
        elif sampled >= 150:
            lo += 2
            hi += 8
            basis_parts.append("medium folder")
        else:
            lo += 1
            hi += 4
            basis_parts.append("small folder")

    return ScanTimeEstimate(
        min_seconds=lo,
        max_seconds=max(lo + 3, hi),
        db_cached=db_cached,
        basis=", ".join(basis_parts),
        wsl_mnt_warning=False,
    )
