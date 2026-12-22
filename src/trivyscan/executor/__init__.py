"""Constrained local remediation executor package."""

from trivyscan.executor.apt_executor import (
    ExecutionBlockedError,
    ExecutionReport,
    build_narrow_apt_install_command,
    execute_approved_plan,
)

__all__ = [
    "ExecutionBlockedError",
    "ExecutionReport",
    "build_narrow_apt_install_command",
    "execute_approved_plan",
]
