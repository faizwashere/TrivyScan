"""Read-only local Trivy scan runner (sync and async streaming, never modifies Trivy)."""

from __future__ import annotations

import asyncio
import hashlib
import os
import platform
import subprocess
import tempfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Awaitable, Callable, Sequence

from trivyscan.models import ScanRun, ScanStatus, TrivyStatus, TrivyStatusKind
from trivyscan.sanitize import sanitize_text
from trivyscan.scanner.importer import (
    MAX_LOCAL_OUTPUT_BYTES,
    ImportErrorDetail,
    ImportResult,
    import_trivy_bytes,
    read_report_bytes,
)
from trivyscan.setup.doctor import detect_trivy

DEFAULT_SCAN_TIMEOUT_SECONDS = 600
ALLOWED_SCAN_MODES = ("rootfs", "filesystem")
ALLOWED_PKG_TYPES = ("os", "library")
DEFAULT_VIRTUAL_SKIP_DIRS: tuple[str, ...] = ("/proc", "/sys", "/dev", "/run")

_PERMISSION_INDICATORS = (
    "permission denied",
    "operation not permitted",
    "access denied",
    "unable to open",
)


class ScanBlockedError(RuntimeError):
    """Raised when local scanning cannot start due to missing/incompatible Trivy or invalid scope."""


class ScanCancelledError(RuntimeError):
    """Raised when an operator cancels an active read-only Trivy scan."""


class ScanExecutionError(RuntimeError):
    """Raised when Trivy scan execution fails or produces unusable output (fail closed)."""

    def __init__(self, message: str, *, failed_run: ScanRun | None = None) -> None:
        super().__init__(message)
        self.failed_run = failed_run


@dataclass(frozen=True)
class LocalScanRequest:
    """Explicit, user-reviewable local scan scope and exact command arguments."""

    mode: str  # "rootfs" | "filesystem"
    target_path: str
    executable_path: str
    scanner_version: str
    pkg_types: tuple[str, ...] = ("os", "library")
    skip_dirs: tuple[str, ...] = ()
    offline_db: bool = False
    timeout_seconds: int = DEFAULT_SCAN_TIMEOUT_SECONDS

    def build_args(self, output_json_path: str) -> list[str]:
        args = [
            self.executable_path,
            self.mode,
            "--scanners",
            "vuln",
            "--pkg-types",
            ",".join(self.pkg_types),
            "--format",
            "json",
            "--output",
            output_json_path,
            "--no-progress",
        ]
        if self.offline_db:
            args.extend(["--skip-db-update", "--offline-scan"])
        for skip_dir in self.skip_dirs:
            args.extend(["--skip-dirs", skip_dir])
        args.extend(["--", self.target_path])
        return args

    @property
    def normalized_options(self) -> str:
        opts = [
            f"mode={self.mode}",
            "scanners=vuln",
            "pkg-types=" + ",".join(self.pkg_types),
        ]
        if self.offline_db:
            opts.append("offline=true")
        if self.skip_dirs:
            opts.append("skip-dirs=" + ",".join(self.skip_dirs))
        return " ".join(opts)

    @property
    def display_command(self) -> str:
        preview = [
            Path(self.executable_path).name or "trivy",
            self.mode,
            "--scanners",
            "vuln",
            "--pkg-types",
            ",".join(self.pkg_types),
            "--format",
            "json",
            "--output",
            "<temp-report.json>",
            "--no-progress",
        ]
        if self.offline_db:
            preview.extend(["--skip-db-update", "--offline-scan"])
        for skip_dir in self.skip_dirs:
            preview.extend(["--skip-dirs", skip_dir])
        preview.extend(["--", self.target_path])
        return " ".join(preview)


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def classify_trivy_log_phase(line: str) -> str:
    """Derive a truthful human-readable activity phase from an upstream Trivy stderr line."""
    low = line.lower()
    if "downloading" in low or "need to update db" in low or "vulnerability db" in low:
        return "Updating / verifying upstream Trivy vulnerability DB…"
    if "detected os" in low or "detecting" in low and ("ubuntu" in low or "debian" in low or "os" in low):
        return "Analyzing installed OS packages against advisories…"
    if "number of language-specific" in low or "analyzing" in low or "library" in low:
        return "Analyzing language & application dependency files…"
    if "vulnerability scanning is enabled" in low:
        return "Initializing Trivy vulnerability scanner…"
    if "warn" in low or "permission denied" in low:
        return "Scanning filesystem (skipping unreadable paths)…"
    return "Running local Trivy vulnerability scan…"


def validate_local_target(target_path: str | Path, *, mode: str = "filesystem") -> str:
    """Validate a local scan path safely without shell expansion or option injection."""
    if mode not in ALLOWED_SCAN_MODES:
        raise ScanBlockedError(f"Unsupported scan mode '{sanitize_text(mode)}'. Allowed: rootfs, filesystem.")

    raw_str = str(target_path).strip()
    if not raw_str:
        raise ScanBlockedError("Target path must not be empty.")
    if raw_str.startswith("-"):
        raise ScanBlockedError("Target path must not start with '-'.")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_str):
        raise ScanBlockedError("Target path contains control characters.")

    resolved = Path(raw_str).expanduser().resolve()
    if not resolved.exists():
        raise ScanBlockedError(f"Target path does not exist: {sanitize_text(resolved)}")
    if not (resolved.is_dir() or resolved.is_file()):
        raise ScanBlockedError(f"Target path is not a regular directory or file: {sanitize_text(resolved)}")
    return str(resolved)


def prepare_local_scan(
    target_path: str | Path = "/",
    *,
    mode: str = "rootfs",
    pkg_types: Sequence[str] = ("os", "library"),
    skip_dirs: Sequence[str] = DEFAULT_VIRTUAL_SKIP_DIRS,
    offline_db: bool = False,
    timeout_seconds: int = DEFAULT_SCAN_TIMEOUT_SECONDS,
    trivy_status: TrivyStatus | None = None,
) -> LocalScanRequest:
    """Build a validated, read-only local scan request using the existing upstream Trivy."""
    if platform.system() != "Linux":
        raise ScanBlockedError("Live scans require Linux. Use trivyscan import for offline report review.")
    status = trivy_status if trivy_status is not None else detect_trivy()
    if status.kind == TrivyStatusKind.MISSING:
        raise ScanBlockedError(
            "Upstream Trivy executable is missing. TrivyScan does not bundle or auto-install Trivy; "
            "install upstream Trivy manually or use `trivyscan import` / `trivyscan demo`."
        )
    if status.kind == TrivyStatusKind.INCOMPATIBLE:
        raise ScanBlockedError(
            f"Installed Trivy ({status.version}) is incompatible. "
            "TrivyScan never modifies or upgrades existing Trivy installations."
        )
    if status.kind != TrivyStatusKind.INSTALLED or not status.executable_path:
        raise ScanBlockedError(f"Trivy is not ready: {status.message or status.kind.value}")

    cleaned_pkgs: list[str] = []
    for pt in pkg_types:
        val = str(pt).strip().lower()
        if not val:
            continue
        if val not in ALLOWED_PKG_TYPES:
            raise ScanBlockedError(f"Unsupported package type '{sanitize_text(val)}'. Allowed: os, library.")
        if val not in cleaned_pkgs:
            cleaned_pkgs.append(val)
    if not cleaned_pkgs:
        raise ScanBlockedError("At least one package type (os or library) must be ticked.")

    validated_target = validate_local_target(target_path, mode=mode)
    cleaned_skips: list[str] = []
    for d in skip_dirs:
        s = str(d).strip()
        if not s:
            continue
        if s.startswith("-") or any(ord(c) < 32 or ord(c) == 127 for c in s):
            raise ScanBlockedError("Invalid skip-dirs entry.")
        cleaned_skips.append(s)

    return LocalScanRequest(
        mode=mode,
        target_path=validated_target,
        executable_path=status.executable_path,
        scanner_version=status.version or "unknown",
        pkg_types=tuple(cleaned_pkgs),
        skip_dirs=tuple(cleaned_skips),
        offline_db=offline_db,
        timeout_seconds=max(5, int(timeout_seconds)),
    )


RunnerFn = Callable[[Sequence[str], int], subprocess.CompletedProcess[str]]
ProgressCallback = Callable[[str, str], None]  # (phase, sanitized_log_line)
AsyncRunnerFn = Callable[
    [Sequence[str], int, ProgressCallback | None, asyncio.Event | None],
    Awaitable[tuple[int, str]],
]


def _default_runner(args: Sequence[str], timeout_seconds: int) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        list(args),
        capture_output=True,
        text=True,
        timeout=timeout_seconds,
        check=False,
        shell=False,
    )


async def _default_async_runner(
    args: Sequence[str],
    timeout_seconds: int,
    on_progress: ProgressCallback | None,
    cancel_event: asyncio.Event | None,
) -> tuple[int, str]:
    """Spawn upstream Trivy asynchronously (`shell=False`) and stream sanitized stderr lines."""
    proc = await asyncio.create_subprocess_exec(
        *args,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    stderr_lines: list[str] = []

    async def _read_stream(stream: asyncio.StreamReader | None, is_err: bool) -> None:
        if stream is None:
            return
        while True:
            raw = await stream.readline()
            if not raw:
                break
            decoded = raw.decode("utf-8", errors="replace").strip()
            if not decoded:
                continue
            clean = sanitize_text(decoded, max_length=240)
            if is_err:
                stderr_lines.append(clean)
            if on_progress and clean:
                on_progress(classify_trivy_log_phase(clean), clean)

    async def _wait_proc() -> int:
        await asyncio.gather(
            _read_stream(proc.stdout, False),
            _read_stream(proc.stderr, True),
        )
        return await proc.wait()

    wait_task = asyncio.create_task(_wait_proc())
    cancel_task: asyncio.Task[bool] | None = None
    if cancel_event is not None:
        cancel_task = asyncio.create_task(cancel_event.wait())

    try:
        watch_set: set[asyncio.Task[object]] = {wait_task}
        if cancel_task is not None:
            watch_set.add(cancel_task)

        done, _ = await asyncio.wait(
            watch_set,
            timeout=timeout_seconds,
            return_when=asyncio.FIRST_COMPLETED,
        )
        if not done:
            # Timeout expired
            try:
                proc.kill()
            except ProcessLookupError:
                pass
            await proc.wait()
            raise subprocess.TimeoutExpired(cmd=list(args), timeout=timeout_seconds)

        if cancel_task is not None and cancel_task in done:
            try:
                proc.terminate()
            except ProcessLookupError:
                pass
            try:
                await asyncio.wait_for(proc.wait(), timeout=2.0)
            except asyncio.TimeoutError:
                try:
                    proc.kill()
                except ProcessLookupError:
                    pass
                await proc.wait()
            raise ScanCancelledError("Local scan cancelled by operator.")

        rc = await wait_task
        return rc, "\n".join(stderr_lines)
    finally:
        if cancel_task is not None and not cancel_task.done():
            cancel_task.cancel()
        if not wait_task.done():
            wait_task.cancel()


def _make_error_run(
    request: LocalScanRequest,
    started_at: str,
    finished_at: str,
    error_detail: str,
) -> ScanRun:
    err_bytes = f"ERROR:{started_at}:{request.target_path}:{error_detail}".encode("utf-8")
    digest = hashlib.sha256(err_bytes).hexdigest()
    return ScanRun(
        id=f"err-{digest[:12]}",
        host_local_id="local",
        started_at=started_at,
        finished_at=finished_at,
        scanner_version=request.scanner_version,
        vulnerability_db_metadata="unknown",
        source="scan",
        scan_type=request.mode,
        normalized_scope=f"{request.target_path} | {request.mode}",
        normalized_options=request.normalized_options,
        input_digest=digest,
        status=ScanStatus.ERROR,
        report_path="",
        label="Failed local scan",
        is_synthetic=False,
        error_detail=sanitize_text(error_detail, max_length=320),
        finding_count=0,
        unique_vuln_count=0,
        severity_counts={},
    )


def _finalize_scan_output(
    request: LocalScanRequest,
    *,
    started_at: str,
    finished_at: str,
    returncode: int,
    stderr_raw: str,
    out_file: Path,
) -> ImportResult:
    stderr_clean = sanitize_text(stderr_raw or "", max_length=320)
    if returncode != 0:
        detail = f"Trivy exited with status {returncode}: {stderr_clean or 'no error message'}"
        raise ScanExecutionError(
            detail,
            failed_run=_make_error_run(request, started_at, finished_at, detail),
        )

    if not out_file.is_file():
        detail = "Trivy exited 0 but produced no JSON report file."
        raise ScanExecutionError(
            detail,
            failed_run=_make_error_run(request, started_at, finished_at, detail),
        )

    try:
        imported = import_trivy_bytes(
            read_report_bytes(out_file, limit=MAX_LOCAL_OUTPUT_BYTES),
            source="scan",
            report_path="",
            label=f"scan:{Path(request.target_path).name or 'rootfs'}",
            is_synthetic=False,
            timestamp=finished_at,
            scanner_version=request.scanner_version,
        )
    except ImportErrorDetail as exc:
        detail = f"{exc} (Trivy output failed validation)"
        raise ScanExecutionError(
            detail,
            failed_run=_make_error_run(request, started_at, finished_at, detail),
        ) from exc

    stderr_lower = (stderr_raw or "").lower()
    perm_limited = any(ind in stderr_lower for ind in _PERMISSION_INDICATORS)
    warnings = list(imported.warnings)
    status = imported.run.status
    if perm_limited:
        status = ScanStatus.PARTIAL
        warnings.insert(0, f"Unprivileged scan encountered unreadable paths: {stderr_clean}")

    # Include timestamp in scan run ID so repeat rescans of the exact same scope get unique chronological IDs
    ts_hash = hashlib.sha256(f"{finished_at}:{imported.run.input_digest}".encode("utf-8")).hexdigest()[:10]
    updated_run = ScanRun(
        id=f"scan-{ts_hash}",
        host_local_id=imported.run.host_local_id,
        started_at=started_at,
        finished_at=finished_at,
        scanner_version=imported.run.scanner_version,
        vulnerability_db_metadata=imported.run.vulnerability_db_metadata,
        source="scan",
        scan_type=request.mode,
        normalized_scope=f"{request.target_path} | {imported.run.normalized_scope}",
        normalized_options=request.normalized_options,
        input_digest=imported.run.input_digest,
        status=status,
        report_path="",
        label=imported.run.label,
        is_synthetic=False,
        error_detail="; ".join(warnings[:5]) if warnings else "",
        finding_count=imported.run.finding_count,
        unique_vuln_count=imported.run.unique_vuln_count,
        severity_counts=imported.run.severity_counts,
    )
    updated_findings = tuple(
        type(f)(
            id=hashlib.sha256(f"{updated_run.id}:{f.id}".encode("utf-8")).hexdigest()[:16],
            scan_id=updated_run.id,
            target=f.target,
            result_class=f.result_class,
            package_type=f.package_type,
            vulnerability_id=f.vulnerability_id,
            package_name=f.package_name,
            package_identity=f.package_identity,
            installed_version=f.installed_version,
            fixed_version=f.fixed_version,
            severity=f.severity,
            title=f.title,
            advisory_uri=f.advisory_uri,
            location=f.location,
            source="scan",
            fingerprint=f.fingerprint,
            eligibility=f.eligibility,
            eligibility_reason=f.eligibility_reason,
            verified_candidate=f.verified_candidate,
        )
        for f in imported.findings
    )
    return ImportResult(
        run=updated_run,
        findings=updated_findings,
        raw_content=imported.raw_content,
        warnings=tuple(warnings),
    )


def execute_local_scan(
    request: LocalScanRequest,
    *,
    runner_fn: RunnerFn = _default_runner,
    temp_dir: str | Path | None = None,
) -> ImportResult:
    """Run upstream Trivy synchronously into a private temp JSON file and validate the output."""
    started_at = _now_iso()
    with tempfile.TemporaryDirectory(prefix="trivyscan-", dir=temp_dir) as tmp:
        try:
            os.chmod(tmp, 0o700)
        except OSError:
            pass
        out_file = Path(tmp) / "trivy-report.json"
        args = request.build_args(str(out_file))

        try:
            proc = runner_fn(args, request.timeout_seconds)
        except subprocess.TimeoutExpired as exc:
            finished_at = _now_iso()
            detail = f"Trivy scan timed out after {request.timeout_seconds}s."
            raise ScanExecutionError(
                detail,
                failed_run=_make_error_run(request, started_at, finished_at, detail),
            ) from exc
        except OSError as exc:
            finished_at = _now_iso()
            detail = f"Failed to invoke Trivy executable: {sanitize_text(exc, max_length=200)}"
            raise ScanExecutionError(
                detail,
                failed_run=_make_error_run(request, started_at, finished_at, detail),
            ) from exc

        finished_at = _now_iso()
        return _finalize_scan_output(
            request,
            started_at=started_at,
            finished_at=finished_at,
            returncode=proc.returncode,
            stderr_raw=proc.stderr or "",
            out_file=out_file,
        )


async def execute_local_scan_async(
    request: LocalScanRequest,
    *,
    on_progress: ProgressCallback | None = None,
    cancel_event: asyncio.Event | None = None,
    async_runner_fn: AsyncRunnerFn = _default_async_runner,
    temp_dir: str | Path | None = None,
) -> ImportResult:
    """Run upstream Trivy asynchronously with live progress callbacks and safe cancellation."""
    started_at = _now_iso()
    if on_progress:
        on_progress("Starting upstream Trivy process…", f"Scope: {request.target_path} ({request.mode})")

    with tempfile.TemporaryDirectory(prefix="trivyscan-", dir=temp_dir) as tmp:
        try:
            os.chmod(tmp, 0o700)
        except OSError:
            pass
        out_file = Path(tmp) / "trivy-report.json"
        args = request.build_args(str(out_file))

        try:
            rc, stderr_text = await async_runner_fn(
                args,
                request.timeout_seconds,
                on_progress,
                cancel_event,
            )
        except ScanCancelledError:
            raise
        except subprocess.TimeoutExpired as exc:
            finished_at = _now_iso()
            detail = f"Trivy scan timed out after {request.timeout_seconds}s."
            raise ScanExecutionError(
                detail,
                failed_run=_make_error_run(request, started_at, finished_at, detail),
            ) from exc
        except OSError as exc:
            finished_at = _now_iso()
            detail = f"Failed to invoke Trivy executable: {sanitize_text(exc, max_length=200)}"
            raise ScanExecutionError(
                detail,
                failed_run=_make_error_run(request, started_at, finished_at, detail),
            ) from exc

        if on_progress:
            on_progress("Validating & normalizing Trivy JSON report…", "Parsing output report…")

        finished_at = _now_iso()
        return _finalize_scan_output(
            request,
            started_at=started_at,
            finished_at=finished_at,
            returncode=rc,
            stderr_raw=stderr_text,
            out_file=out_file,
        )
