"""Setup and dependency readiness package."""

from trivyscan.setup.doctor import (
    MIN_TRIVY_VERSION,
    UPSTREAM_INSTALL_GUIDE,
    DoctorReport,
    detect_trivy,
    parse_version_tuple,
    run_doctor,
)

__all__ = [
    "DoctorReport",
    "MIN_TRIVY_VERSION",
    "UPSTREAM_INSTALL_GUIDE",
    "detect_trivy",
    "parse_version_tuple",
    "run_doctor",
]
