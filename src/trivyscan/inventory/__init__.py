"""Linux OS and APT/dpkg inventory package."""

from trivyscan.inventory.linux import (
    SUPPORTED_DISTRO_IDS,
    AptCandidate,
    AptSimulationResult,
    DistroInfo,
    InstalledPackage,
    InventoryAdapter,
    compare_debian_versions,
    detect_distro,
    is_valid_debian_package_name,
    parse_apt_cache_policy,
    parse_apt_simulation_output,
    parse_debian_version,
    parse_os_release,
)

__all__ = [
    "AptCandidate",
    "AptSimulationResult",
    "DistroInfo",
    "InstalledPackage",
    "InventoryAdapter",
    "SUPPORTED_DISTRO_IDS",
    "compare_debian_versions",
    "detect_distro",
    "is_valid_debian_package_name",
    "parse_apt_cache_policy",
    "parse_apt_simulation_output",
    "parse_debian_version",
    "parse_os_release",
]
