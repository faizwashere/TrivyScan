"""Read-only Linux Ubuntu/Debian OS inventory, Debian version semantics, and APT dry-run simulator."""

from __future__ import annotations

import hashlib
import json
import platform
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Sequence

from trivyscan.sanitize import sanitize_text

SUPPORTED_DISTRO_IDS = frozenset({"ubuntu", "debian"})
_DEB_PKG_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9+.\-]{0,127}$")
_DEB_VER_RE = re.compile(r"^(?:(\d+):)?([A-Za-z0-9.+:~-]+?)(?:-([A-Za-z0-9.+~]+))?$")

CmdRunner = Callable[[Sequence[str]], tuple[int, str, str]]


def _default_cmd_runner(args: Sequence[str]) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(
            list(args),
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
            shell=False,
        )
        return proc.returncode, proc.stdout or "", proc.stderr or ""
    except (OSError, subprocess.SubprocessError) as exc:
        return 1, "", str(exc)


def is_valid_debian_package_name(name: str) -> bool:
    """Validate strict Debian package naming rules (blocks option/command injection)."""
    base = name.split(":", 1)[0].strip()
    return bool(_DEB_PKG_NAME_RE.match(base))


# ---- Debian Policy §5.6.12 native version comparison ----


def _char_order(ch: str) -> int:
    if ch == "~":
        return -1
    if ch == "":
        return 0
    if ch.isalpha():
        return ord(ch)
    return ord(ch) + 256


def _cmp_non_digit_prefix(a: str, b: str) -> int:
    max_len = max(len(a), len(b))
    for i in range(max_len):
        ca = a[i] if i < len(a) else ""
        cb = b[i] if i < len(b) else ""
        oa, ob = _char_order(ca), _char_order(cb)
        if oa != ob:
            return -1 if oa < ob else 1
    return 0


def _cmp_deb_part(a: str, b: str) -> int:
    ia, ib = 0, 0
    while ia < len(a) or ib < len(b):
        # Compare leading non-digit run
        sa = ia
        while ia < len(a) and not a[ia].isdigit():
            ia += 1
        sb = ib
        while ib < len(b) and not b[ib].isdigit():
            ib += 1
        c = _cmp_non_digit_prefix(a[sa:ia], b[sb:ib])
        if c != 0:
            return c

        # Compare leading digit run numerically
        da = ia
        while ia < len(a) and a[ia].isdigit():
            ia += 1
        db = ib
        while ib < len(b) and b[ib].isdigit():
            ib += 1
        na = int(a[da:ia]) if ia > da else 0
        nb = int(b[db:ib]) if ib > db else 0
        if na != nb:
            return -1 if na < nb else 1
    return 0


def parse_debian_version(version: str) -> tuple[int, str, str]:
    """Parse a Debian version string into (epoch, upstream_version, debian_revision).

    Raises ValueError on malformed or empty inputs so callers fail closed.
    """
    v = version.strip()
    if not v or any(ch.isspace() for ch in v):
        raise ValueError(f"Invalid empty/whitespace Debian version: {version!r}")

    epoch = 0
    rest = v
    if ":" in rest:
        epoch_str, rest = rest.split(":", 1)
        if not epoch_str.isdigit():
            raise ValueError(f"Invalid Debian epoch in version: {version!r}")
        epoch = int(epoch_str)

    if "-" in rest:
        upstream, revision = rest.rsplit("-", 1)
    else:
        upstream, revision = rest, "0"

    if not upstream or not re.match(r"^[A-Za-z0-9.+:~-]+$", upstream):
        raise ValueError(f"Invalid Debian upstream version: {version!r}")
    if not re.match(r"^[A-Za-z0-9.+~]+$", revision):
        raise ValueError(f"Invalid Debian revision: {version!r}")
    return epoch, upstream, revision


def compare_debian_versions(left: str, right: str) -> int:
    """Compare two Debian versions per Debian Policy §5.6.12.

    Returns -1 if left < right, 0 if equal, +1 if left > right.
    Raises ValueError on invalid version syntax (fail closed).
    """
    e1, u1, r1 = parse_debian_version(left)
    e2, u2, r2 = parse_debian_version(right)
    if e1 != e2:
        return -1 if e1 < e2 else 1
    c = _cmp_deb_part(u1, u2)
    if c != 0:
        return c
    return _cmp_deb_part(r1, r2)


# ---- Distro, dpkg inventory, apt-cache policy, and apt-get -s simulation ----


@dataclass(frozen=True)
class DistroInfo:
    system: str
    distro_id: str
    version_id: str
    codename: str
    pretty_name: str
    has_dpkg: bool
    has_apt: bool
    supported: bool
    reason: str = ""


@dataclass(frozen=True)
class InstalledPackage:
    name: str
    version: str
    architecture: str
    source_package: str = ""
    distro_id: str = "debian"

    @property
    def canonical_identity(self) -> str:
        arch = self.architecture or "all"
        return f"{self.distro_id}:{self.name}:{arch}"


@dataclass(frozen=True)
class AptCandidate:
    package_name: str
    installed_version: str
    candidate_version: str
    origin_summary: str
    trusted_origin: bool
    reason: str = ""


@dataclass(frozen=True)
class AptSimulationResult:
    ok: bool
    requested_packages: tuple[str, ...]
    upgraded_packages: dict[str, tuple[str, str]] = field(default_factory=dict)  # pkg -> (old, new)
    newly_installed: tuple[str, ...] = ()
    removed_packages: tuple[str, ...] = ()
    kept_back: tuple[str, ...] = ()
    blocked_reasons: tuple[str, ...] = ()
    restart_notes: tuple[str, ...] = ()
    raw_summary: str = ""
    simulation_digest: str = "not-run"


def parse_os_release(text: str) -> dict[str, str]:
    data: dict[str, str] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        v = v.strip().strip('"').strip("'")
        data[k.strip()] = sanitize_text(v, max_length=128)
    return data


def detect_distro(
    *,
    os_release_path: Path = Path("/etc/os-release"),
    system_name: str | None = None,
    which_fn: Callable[[str], str | None] = shutil.which,
) -> DistroInfo:
    sys_val = system_name if system_name is not None else platform.system()
    if sys_val != "Linux":
        return DistroInfo(
            system=sanitize_text(sys_val),
            distro_id="",
            version_id="",
            codename="",
            pretty_name=sanitize_text(sys_val),
            has_dpkg=False,
            has_apt=False,
            supported=False,
            reason=f"Non-Linux host ({sanitize_text(sys_val)}); APT planning/simulation requires Ubuntu or Debian.",
        )

    if not os_release_path.is_file():
        return DistroInfo(
            system="Linux",
            distro_id="unknown",
            version_id="",
            codename="",
            pretty_name="Linux (unknown)",
            has_dpkg=False,
            has_apt=False,
            supported=False,
            reason="/etc/os-release missing; refusing to guess distro.",
        )

    fields = parse_os_release(os_release_path.read_text(encoding="utf-8", errors="replace"))
    distro_id = fields.get("ID", "").lower()
    version_id = fields.get("VERSION_ID", "")
    codename = fields.get("VERSION_CODENAME", "") or fields.get("UBUNTU_CODENAME", "")
    pretty = fields.get("PRETTY_NAME", "") or f"{distro_id} {version_id}".strip()

    has_dpkg = bool(which_fn("dpkg-query"))
    has_apt = bool(which_fn("apt-cache")) and bool(which_fn("apt-get"))

    if distro_id not in SUPPORTED_DISTRO_IDS:
        return DistroInfo(
            system="Linux",
            distro_id=distro_id,
            version_id=version_id,
            codename=codename,
            pretty_name=pretty,
            has_dpkg=has_dpkg,
            has_apt=has_apt,
            supported=False,
            reason=f"Distro '{distro_id or 'unknown'}' is unsupported in MVP (Ubuntu/Debian only).",
        )

    if not (has_dpkg and has_apt):
        return DistroInfo(
            system="Linux",
            distro_id=distro_id,
            version_id=version_id,
            codename=codename,
            pretty_name=pretty,
            has_dpkg=has_dpkg,
            has_apt=has_apt,
            supported=False,
            reason="Required package tools (dpkg-query / apt-cache / apt-get) not found.",
        )

    return DistroInfo(
        system="Linux",
        distro_id=distro_id,
        version_id=version_id,
        codename=codename,
        pretty_name=pretty,
        has_dpkg=True,
        has_apt=True,
        supported=True,
        reason="Supported Ubuntu/Debian APT environment.",
    )


class InventoryAdapter:
    """Mockable read-only adapter for dpkg inventory, apt-cache policy, and apt-get -s dry-run."""

    def __init__(
        self,
        *,
        distro: DistroInfo | None = None,
        cmd_runner: CmdRunner = _default_cmd_runner,
    ) -> None:
        self.distro = distro if distro is not None else detect_distro()
        self._run = cmd_runner
        self._installed_cache: dict[str, InstalledPackage | None] = {}
        self._candidate_cache: dict[str, AptCandidate] = {}

    def clear_cache(self) -> None:
        self._installed_cache.clear()
        self._candidate_cache.clear()

    def prefetch_packages(self, package_names: Sequence[str]) -> None:
        """Batch-query dpkg-query and apt-cache policy for fast multi-package enrichment."""
        if not self.distro.supported:
            return
        valid = sorted(
            {
                p.split(":", 1)[0].strip()
                for p in package_names
                if p and is_valid_debian_package_name(p)
            }
        )
        missing_inst = [p for p in valid if p not in self._installed_cache]
        if len(missing_inst) > 1:
            _, stdout, stderr = self._run(
                [
                    "dpkg-query",
                    "-W",
                    "-f=${Status}\t${Package}\t${Version}\t${Architecture}\t${Source}\n",
                    "--",
                    *missing_inst,
                ]
            )
            seen: set[str] = set()
            for line in stdout.splitlines():
                parts = line.split("\t")
                if len(parts) < 4:
                    continue
                status_str, pkg, ver, arch = parts[0], parts[1], parts[2], parts[3]
                src = parts[4].strip() if len(parts) >= 5 else ""
                clean_pkg = sanitize_text(pkg, max_length=128)
                if clean_pkg:
                    seen.add(clean_pkg)
                    if "install ok installed" in status_str:
                        self._installed_cache[clean_pkg] = InstalledPackage(
                            name=clean_pkg,
                            version=sanitize_text(ver, max_length=128),
                            architecture=sanitize_text(arch, max_length=32),
                            source_package=sanitize_text(src.split()[0] if src else clean_pkg, max_length=128),
                            distro_id=self.distro.distro_id or "debian",
                        )
                    else:
                        self._installed_cache[clean_pkg] = None
            # Mark explicitly reported missing packages from dpkg-query stderr as None
            for err_line in stderr.splitlines():
                for p in missing_inst:
                    if p not in seen and p in err_line:
                        self._installed_cache[p] = None

        missing_cand = [p for p in valid if p not in self._candidate_cache]
        if len(missing_cand) > 1:
            code, stdout, _ = self._run(["apt-cache", "policy", "--", *missing_cand])
            if code == 0 and stdout.strip():
                blocks = parse_multi_apt_cache_policy(stdout)
                for p in missing_cand:
                    if p in blocks:
                        self._candidate_cache[p] = blocks[p]

    def get_installed_package(self, package_name: str) -> InstalledPackage | None:
        base_pkg = package_name.split(":", 1)[0].strip()
        if not self.distro.supported or not is_valid_debian_package_name(base_pkg):
            return None
        if base_pkg in self._installed_cache:
            return self._installed_cache[base_pkg]
        code, stdout, _ = self._run(
            [
                "dpkg-query",
                "-W",
                "-f=${Status}\t${Package}\t${Version}\t${Architecture}\t${Source}\n",
                "--",
                base_pkg,
            ]
        )
        if code != 0 or not stdout.strip():
            self._installed_cache[base_pkg] = None
            return None
        first_line = stdout.splitlines()[0]
        parts = first_line.split("\t")
        if len(parts) < 4:
            self._installed_cache[base_pkg] = None
            return None
        status_str, pkg, ver, arch = parts[0], parts[1], parts[2], parts[3]
        src = parts[4].strip() if len(parts) >= 5 else ""
        if "install ok installed" not in status_str:
            self._installed_cache[base_pkg] = None
            return None
        res = InstalledPackage(
            name=sanitize_text(pkg, max_length=128),
            version=sanitize_text(ver, max_length=128),
            architecture=sanitize_text(arch, max_length=32),
            source_package=sanitize_text(src.split()[0] if src else pkg, max_length=128),
            distro_id=self.distro.distro_id or "debian",
        )
        self._installed_cache[base_pkg] = res
        return res

    def get_apt_candidate(self, package_name: str) -> AptCandidate:
        base_pkg = package_name.split(":", 1)[0].strip()
        if not self.distro.supported:
            return AptCandidate(
                package_name=base_pkg,
                installed_version="",
                candidate_version="",
                origin_summary="",
                trusted_origin=False,
                reason=self.distro.reason or "Unsupported OS.",
            )
        if not is_valid_debian_package_name(base_pkg):
            return AptCandidate(
                package_name=sanitize_text(base_pkg),
                installed_version="",
                candidate_version="",
                origin_summary="",
                trusted_origin=False,
                reason="Invalid Debian package name.",
            )
        if base_pkg in self._candidate_cache:
            return self._candidate_cache[base_pkg]

        code, stdout, stderr = self._run(["apt-cache", "policy", "--", base_pkg])
        if code != 0 or not stdout.strip():
            res = AptCandidate(
                package_name=base_pkg,
                installed_version="",
                candidate_version="",
                origin_summary="",
                trusted_origin=False,
                reason=f"apt-cache policy failed: {sanitize_text(stderr, max_length=120) or 'no output'}",
            )
            self._candidate_cache[base_pkg] = res
            return res
        res = parse_apt_cache_policy(base_pkg, stdout)
        self._candidate_cache[base_pkg] = res
        return res

    def compute_inventory_digest(self, package_names: Sequence[str], *, fresh: bool = False) -> str:
        if fresh:
            self.clear_cache()
        self.prefetch_packages(package_names)
        records: list[dict[str, str]] = []
        for name in sorted(set(package_names)):
            inst = self.get_installed_package(name)
            cand = self.get_apt_candidate(name)
            records.append(
                {
                    "pkg": name,
                    "installed": inst.version if inst else "<absent>",
                    "arch": inst.architecture if inst else "",
                    "candidate": cand.candidate_version,
                    "origin": cand.origin_summary,
                }
            )
        raw = json.dumps(records, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(raw).hexdigest()

    def simulate_upgrade(
        self,
        package_names: Sequence[str],
        *,
        is_protected_fn: Callable[[str], bool],
        versions: dict[str, str] | None = None,
    ) -> AptSimulationResult:
        cleaned = sorted({p.split(":", 1)[0].strip() for p in package_names if p.strip()})
        if not cleaned:
            return AptSimulationResult(
                ok=False,
                requested_packages=(),
                blocked_reasons=("No eligible packages selected for dry-run simulation.",),
                raw_summary="No packages requested.",
            )
        if not self.distro.supported:
            return AptSimulationResult(
                ok=False,
                requested_packages=tuple(cleaned),
                blocked_reasons=(self.distro.reason or "Unsupported OS for APT simulation.",),
                raw_summary="Simulation skipped on unsupported platform.",
            )
        for pkg in cleaned:
            if not is_valid_debian_package_name(pkg):
                return AptSimulationResult(
                    ok=False,
                    requested_packages=tuple(cleaned),
                    blocked_reasons=(f"Invalid Debian package identifier: {sanitize_text(pkg)}",),
                )
            if is_protected_fn(pkg):
                return AptSimulationResult(
                    ok=False,
                    requested_packages=tuple(cleaned),
                    blocked_reasons=(f"Protected package '{pkg}' cannot be simulated or upgraded.",),
                )

        specs = cleaned
        if versions is not None:
            try:
                if set(versions) != set(cleaned):
                    raise ValueError("Package set changed")
                for version in versions.values():
                    parse_debian_version(version)
            except ValueError:
                return AptSimulationResult(
                    ok=False, requested_packages=tuple(cleaned),
                    blocked_reasons=("Invalid or incomplete version pins for APT dry-run.",),
                )
            specs = [f"{pkg}={versions[pkg]}" for pkg in cleaned]

        args = [
            "apt-get",
            "-s",
            "-o",
            "Debug::NoLocking=true",
            "--only-upgrade",
            "--no-install-recommends",
            "install",
            "--",
            *specs,
        ]
        code, stdout, stderr = self._run(args)
        return parse_apt_simulation_output(
            cleaned,
            returncode=code,
            stdout=stdout,
            stderr=stderr,
            is_protected_fn=is_protected_fn,
        )


def parse_multi_apt_cache_policy(output: str) -> dict[str, AptCandidate]:
    """Split multi-package `apt-cache policy` stdout into per-package AptCandidate records."""
    blocks: dict[str, list[str]] = {}
    current_pkg = ""
    for line in output.splitlines():
        if line and not line[0].isspace() and line.rstrip().endswith(":"):
            header = line.rstrip()[:-1].split(":", 1)[0].strip()
            if is_valid_debian_package_name(header):
                current_pkg = header
                blocks[current_pkg] = [line]
                continue
        if current_pkg:
            blocks[current_pkg].append(line)
    return {pkg: parse_apt_cache_policy(pkg, "\n".join(lines)) for pkg, lines in blocks.items()}


def parse_apt_cache_policy(package_name: str, output: str) -> AptCandidate:
    """Parse `apt-cache policy <pkg>` output to identify candidate version and repository origin."""
    installed = ""
    candidate = ""
    lines = output.splitlines()
    in_table = False
    active_for_candidate = False
    candidate_origins: list[str] = []

    for line in lines:
        stripped = line.strip()
        if stripped.startswith("Installed:"):
            val = stripped.split(":", 1)[1].strip()
            installed = "" if val == "(none)" else sanitize_text(val, max_length=128)
        elif stripped.startswith("Candidate:"):
            val = stripped.split(":", 1)[1].strip()
            candidate = "" if val == "(none)" else sanitize_text(val, max_length=128)
        elif stripped.startswith("Version table:"):
            in_table = True
        elif in_table and line.startswith((" *** ", "     ")) and stripped:
            tokens = stripped.split()
            # Version lines start with `*** <ver> <pin>` or `<ver> <pin>`
            if tokens[0] == "***" and len(tokens) >= 2:
                ver_tok = tokens[1]
                active_for_candidate = bool(candidate and ver_tok == candidate)
            elif not tokens[0].isdigit() or (len(tokens) >= 2 and tokens[1].isdigit() and "." in tokens[0] or ":" in tokens[0] or "-" in tokens[0]):
                # Could be a version header line `<ver> <pin>` vs origin line `<pin> <url> <suite>`
                pass
            if len(tokens) >= 2 and not tokens[0].isdigit() and tokens[0] != "***":
                active_for_candidate = bool(candidate and tokens[0] == candidate)
            elif active_for_candidate and tokens[0].isdigit() and len(tokens) >= 2:
                origin_desc = " ".join(tokens[1:])
                if "/var/lib/dpkg/status" not in origin_desc:
                    candidate_origins.append(sanitize_text(origin_desc, max_length=160))

    if not candidate:
        return AptCandidate(
            package_name=package_name,
            installed_version=installed,
            candidate_version="",
            origin_summary="",
            trusted_origin=False,
            reason="No APT candidate version available.",
        )

    origin_summary = "; ".join(candidate_origins)
    trusted = bool(candidate_origins)
    reason = (
        f"Configured APT repository candidate ({origin_summary})"
        if trusted
        else "Candidate exists only in local dpkg status (no configured APT repository origin)."
    )
    return AptCandidate(
        package_name=package_name,
        installed_version=installed,
        candidate_version=candidate,
        origin_summary=origin_summary,
        trusted_origin=trusted,
        reason=reason,
    )


_INST_RE = re.compile(r"^Inst\s+(\S+)\s+(?:\[([^\]]+)\]\s+)?\(([^\s\)]+)(?:\s+([^\)]+))?\)")
_REMV_RE = re.compile(r"^Remv\s+(\S+)")
_RESTART_SENSITIVE_PREFIXES = ("libc6", "libssl", "openssl", "libpam", "dbus", "libdbus", "ca-certificates")


def parse_apt_simulation_output(
    requested_packages: Sequence[str],
    *,
    returncode: int,
    stdout: str,
    stderr: str,
    is_protected_fn: Callable[[str], bool],
) -> AptSimulationResult:
    """Validate `apt-get -s` output against strict safety gates (fail closed)."""
    digest = hashlib.sha256(
        f"{returncode}\n{stdout}\n{stderr}".encode("utf-8", errors="replace")
    ).hexdigest()

    if returncode != 0:
        err = sanitize_text(stderr or stdout, max_length=240) or f"exit status {returncode}"
        return AptSimulationResult(
            ok=False,
            requested_packages=tuple(requested_packages),
            blocked_reasons=(f"apt-get dry-run failed: {err}",),
            raw_summary=err,
            simulation_digest=digest,
        )

    upgraded: dict[str, tuple[str, str]] = {}
    newly_installed: list[str] = []
    removed: list[str] = []
    blocked: list[str] = []
    restart_notes: list[str] = []
    summary_line = ""

    for raw_line in stdout.splitlines():
        line = raw_line.strip()
        if "upgraded," in line and "newly installed," in line and "to remove" in line:
            summary_line = sanitize_text(line, max_length=200)
            continue

        m_remv = _REMV_RE.match(line)
        if m_remv:
            pkg = sanitize_text(m_remv.group(1), max_length=128)
            removed.append(pkg)
            continue

        m_inst = _INST_RE.match(line)
        if m_inst:
            pkg = sanitize_text(m_inst.group(1), max_length=128)
            old_ver = sanitize_text(m_inst.group(2) or "", max_length=128)
            new_ver = sanitize_text(m_inst.group(3) or "", max_length=128)
            if is_protected_fn(pkg):
                blocked.append(f"Simulation touches protected package '{pkg}'.")
            if not old_ver:
                newly_installed.append(pkg)
            else:
                upgraded[pkg] = (old_ver, new_ver)
                try:
                    if compare_debian_versions(new_ver, old_ver) < 0:
                        blocked.append(f"Simulation proposes downgrade for '{pkg}' ({old_ver} -> {new_ver}).")
                except ValueError:
                    blocked.append(f"Unparsable Debian version in simulation for '{pkg}'.")

            lowered = pkg.lower()
            if any(lowered.startswith(p) for p in _RESTART_SENSITIVE_PREFIXES):
                restart_notes.append(f"Upgrading '{pkg}' may require dependent service restarts.")

    if removed:
        blocked.append(f"Package removals are prohibited ({', '.join(removed[:5])}).")
    if newly_installed:
        blocked.append(
            f"Unexpected new dependency installations require manual review ({', '.join(newly_installed[:5])})."
        )

    requested_set = set(requested_packages)
    extra_upgrades = sorted(set(upgraded) - requested_set)
    if extra_upgrades:
        restart_notes.append(f"Tightly coupled binary subpackages also upgraded: {', '.join(extra_upgrades[:5])}.")

    if not upgraded and not blocked:
        blocked.append("APT simulation proposed zero package upgrades.")

    return AptSimulationResult(
        ok=len(blocked) == 0 and len(upgraded) > 0,
        requested_packages=tuple(requested_packages),
        upgraded_packages=upgraded,
        newly_installed=tuple(newly_installed),
        removed_packages=tuple(removed),
        blocked_reasons=tuple(blocked),
        restart_notes=tuple(restart_notes),
        raw_summary=summary_line or f"{len(upgraded)} upgraded, {len(newly_installed)} new, {len(removed)} removed",
        simulation_digest=digest,
    )
