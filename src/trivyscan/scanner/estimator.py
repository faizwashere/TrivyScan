"""Display duration ranges from recent local run history."""

from __future__ import annotations

import os
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from statistics import median
from typing import Iterable, Sequence

from trivyscan.models import ScanRun, ScanStatus


@dataclass(frozen=True)
class ScanTimeEstimate:
    min_seconds: int | None
    max_seconds: int | None
    db_cached: bool
    basis: str
    wsl_mnt_warning: bool = False

    @property
    def range_label(self) -> str:
        if self.min_seconds is None or self.max_seconds is None:
            return "unknown"
        return f"~{_fmt_short_duration(self.min_seconds)}–{_fmt_short_duration(self.max_seconds)}"

    def format_remaining(self, elapsed_seconds: float) -> str:
        """Show the remaining range only while the original estimate is valid."""
        if self.min_seconds is None or self.max_seconds is None:
            return "unknown"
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


def _recent_durations(
    target: str, options: str, past_runs: Iterable[ScanRun],
) -> list[int]:
    """Storage returns newest first. Only compare identical recorded options."""
    durations = []
    for run in past_runs:
        if run.is_synthetic or run.source != "scan":
            continue
        if run.status not in (ScanStatus.COMPLETE, ScanStatus.PARTIAL):
            continue
        if run.normalized_scope.partition(" | ")[0] != target or run.normalized_options != options:
            continue
        try:
            elapsed = datetime.fromisoformat(run.finished_at) - datetime.fromisoformat(run.started_at)
        except (ValueError, TypeError):
            continue
        seconds = int(elapsed.total_seconds())
        if seconds > 0:
            durations.append(seconds)
            if len(durations) == 5:
                break
    return durations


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
    """Avoid predicting throughput from directory samples or package counts."""
    cached = db_cached_override if db_cached_override is not None else is_trivy_db_cached()
    target = str(target_path)
    options = f"mode={mode} scanners=vuln pkg-types={','.join(pkg_types)}"
    if offline_db:
        options += " offline=true"
    if skip_dirs:
        options += " skip-dirs=" + ",".join(skip_dirs)
    durations = _recent_durations(target, options, past_runs)
    mounts = target == "/" and "/mnt" not in skip_dirs and Path("/mnt/c").is_dir()
    if not durations:
        reason = "no matching history"
        if mounts:
            reason += " (includes /mnt)"
        return ScanTimeEstimate(None, None, cached, reason, mounts)
    if not cached and not offline_db:
        return ScanTimeEstimate(None, None, cached, "database download time unknown", mounts)

    typical = int(median(durations))
    # Account for observed variation. One fast run must not hide slower ones.
    low = max(1, min(min(durations), int(typical * 0.75)))
    high = max(max(durations), int(typical * 1.35) + 2)
    basis = (
        f"prior scan took {_fmt_short_duration(typical)}"
        if len(durations) == 1
        else f"median of {len(durations)} matching runs: {_fmt_short_duration(typical)}"
    )
    return ScanTimeEstimate(low, high, cached, basis, mounts)
