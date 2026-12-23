"""Executor exceptions shared by approval and execution."""

from __future__ import annotations


class ExecutionBlockedError(RuntimeError):
    """Raised when approval, revalidation or audit persistence prevents further execution."""


__all__ = ["ExecutionBlockedError"]
