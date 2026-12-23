"""Read-only Trivy executable and version detection (never installs or upgrades Trivy)."""

from __future__ import annotations

import os
import platform
import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from trivyscan.inventory.linux import DistroInfo, InventoryAdapter, detect_distro
from trivyscan.models import TrivyStatus, TrivyStatusKind
from trivyscan.sanitize import sanitize_text

MIN_TRIVY_VERSION = (0, 45, 0)
_SEMVER_RE = re.compile(r"(?:Version:\s*)?v?(\d+)\.(\d+)\.(\d+)")

UPSTREAM_INSTALL_GUIDE = "https://trivy.dev/  |  https://github.com/aquasecurity/trivy"


@dataclass(frozen=True)
class DoctorReport:
    platform_name: str
    distro_name: str
    supported_os: bool
    python_version: str
    trivy: TrivyStatus
    guidance: str


def parse_version_tuple(raw: str) -> tuple[int, int, int] | None:
    match = _SEMVER_RE.search(raw or "")
    if not match:
        return None
    return (int(match.group(1)), int(match.group(2)), int(match.group(3)))


def _default_which(name: str) -> str | None:
    if platform.system() == "Windows":
        # Avoid implicit current-directory lookup and batch-file wrappers.
        for entry in os.get_exec_path():
            directory = Path(entry.strip('"'))
            if directory.is_absolute():
                candidate = directory / "trivy.exe"
                if candidate.is_file():
                    return str(candidate)
        return None
    return shutil.which(name)


def _default_run_version(executable: str) -> tuple[int, str]:
    try:
        proc = subprocess.run(
            [executable, "--version"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
            check=False,
            shell=False,
        )
        output = (proc.stdout or "") + "\n" + (proc.stderr or "")
        return proc.returncode, output
    except (OSError, subprocess.SubprocessError) as exc:
        return 1, str(exc)


def detect_trivy(
    *,
    which_fn: Callable[[str], str | None] = _default_which,
    run_version_fn: Callable[[str], tuple[int, str]] = _default_run_version,
    inventory: InventoryAdapter | None = None,
) -> TrivyStatus:
    """Inspect local Trivy executable read-only without changing system state."""
    exe = which_fn("trivy")
    if not exe:
        cand_avail = False
        cand_origin = ""
        cand_ver = ""
        if inventory is not None and inventory.distro.supported:
            cand = inventory.get_apt_candidate("trivy")
            if cand.candidate_version and cand.trusted_origin:
                cand_trivy_ver = parse_version_tuple(cand.candidate_version)
                if cand_trivy_ver is None or cand_trivy_ver >= MIN_TRIVY_VERSION:
                    cand_avail = True
                    cand_origin = cand.origin_summary
                    cand_ver = cand.candidate_version

        extra = (
            f" Configured APT repository candidate detected: trivy {cand_ver} ({cand_origin})."
            if cand_avail
            else ""
        )
        return TrivyStatus(
            kind=TrivyStatusKind.MISSING,
            message=(
                "Trivy executable not found on PATH. Import/demo mode remains available."
                f"{extra} Install upstream Trivy manually: {UPSTREAM_INSTALL_GUIDE}"
            ),
            trusted_candidate_available=cand_avail,
            trusted_candidate_origin=cand_origin,
            trusted_candidate_version=cand_ver,
        )

    code, output = run_version_fn(exe)
    if code != 0:
        return TrivyStatus(
            kind=TrivyStatusKind.ERROR,
            executable_path=sanitize_text(exe, max_length=256),
            message=f"Trivy returned exit code {code}: {sanitize_text(output, max_length=160)}",
        )

    ver_tuple = parse_version_tuple(output)
    if ver_tuple is None:
        return TrivyStatus(
            kind=TrivyStatusKind.ERROR,
            executable_path=sanitize_text(exe, max_length=256),
            message="Could not parse Trivy version output.",
        )

    ver_str = f"{ver_tuple[0]}.{ver_tuple[1]}.{ver_tuple[2]}"
    db_line = ""
    for line in output.splitlines():
        if "Vulnerability DB" in line or "UpdatedAt" in line:
            db_line = sanitize_text(line, max_length=120)
            break

    if ver_tuple < MIN_TRIVY_VERSION:
        min_str = ".".join(str(x) for x in MIN_TRIVY_VERSION)
        return TrivyStatus(
            kind=TrivyStatusKind.INCOMPATIBLE,
            version=ver_str,
            executable_path=sanitize_text(exe, max_length=256),
            db_info=db_line,
            message=(
                f"Trivy {ver_str} is older than minimum {min_str}. "
                "TrivyScan will NOT upgrade existing Trivy installations automatically; "
                "update via your normal upstream method if desired."
            ),
        )

    return TrivyStatus(
        kind=TrivyStatusKind.INSTALLED,
        version=ver_str,
        executable_path=sanitize_text(exe, max_length=256),
        db_info=db_line,
        message="Compatible upstream Trivy installation detected (reused read-only).",
    )


def run_doctor(
    *,
    trivy_status: TrivyStatus | None = None,
    distro: DistroInfo | None = None,
) -> DoctorReport:
    dist = distro if distro is not None else detect_distro()
    inv = InventoryAdapter(distro=dist)
    plat = f"{platform.system()} {platform.release()} ({platform.machine()})"
    status = trivy_status if trivy_status is not None else detect_trivy(inventory=inv)

    if dist.system == "Windows":
        guidance = {
            TrivyStatusKind.INSTALLED: "Windows trivy.exe detected.",
            TrivyStatusKind.MISSING: "No trivy.exe on PATH. Report import and demo work without it.",
            TrivyStatusKind.INCOMPATIBLE: status.message,
            TrivyStatusKind.ERROR: status.message,
        }[status.kind]
        guidance += " Offline report review, comparison and export are available. Live scans require Linux. APT actions require Ubuntu or Debian."
    elif status.kind == TrivyStatusKind.INSTALLED:
        guidance = (
            "Ready for read-only local Trivy scan, report import, and APT dry-run planning. "
            "Existing Trivy remains user-managed."
        )
    elif status.kind == TrivyStatusKind.MISSING:
        if status.trusted_candidate_available:
            guidance = (
                f"Trivy missing, but configured APT candidate '{status.trusted_candidate_version}' "
                f"is available from ({status.trusted_candidate_origin}). Offline import/demo works now."
            )
        else:
            guidance = (
                "Offline import/demo mode works without Trivy. "
                f"For live scans, install upstream Trivy manually ({UPSTREAM_INSTALL_GUIDE})."
            )
    elif status.kind == TrivyStatusKind.INCOMPATIBLE:
        guidance = (
            "TrivyScan will never modify or upgrade Trivy. Review upstream guidance "
            "or continue with offline report import."
        )
    else:
        guidance = "Verify local Trivy executable permissions/output or continue in import-only mode."

    if not dist.supported and dist.system != "Windows":
        guidance = f"{dist.reason} " + guidance

    return DoctorReport(
        platform_name=sanitize_text(plat, max_length=128),
        distro_name=dist.pretty_name or dist.system,
        supported_os=dist.supported,
        python_version=platform.python_version(),
        trivy=status,
        guidance=guidance,
    )
