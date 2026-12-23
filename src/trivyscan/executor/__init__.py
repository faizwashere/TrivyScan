"""Constrained local remediation executor package."""

from trivyscan.executor.approval import (
    APPROVAL_TTL_MINUTES,
    confirmation_code,
    record_plan_approval,
    record_plan_decision,
    require_valid_approval,
)
from trivyscan.executor.apt_executor import (
    ExecutionReport,
    build_narrow_apt_install_command,
    execute_approved_plan,
)
from trivyscan.executor.errors import ExecutionBlockedError

__all__ = [
    "APPROVAL_TTL_MINUTES",
    "ExecutionBlockedError",
    "ExecutionReport",
    "build_narrow_apt_install_command",
    "confirmation_code",
    "execute_approved_plan",
    "record_plan_approval",
    "record_plan_decision",
    "require_valid_approval",
]
