"""Sanitization helpers for untrusted report data and exports."""

from __future__ import annotations

import re

# Strip ANSI escape sequences and C0/C1 control characters (keep tab/newline only when allowed).
_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07]*\x07|\x1b[()][AB012]|\x1b.")
_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")
_CTRL_ALL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def sanitize_text(value: object, *, max_length: int = 512, allow_newlines: bool = False) -> str:
    """Convert an untrusted value into safe, control-char-free display text."""
    if value is None:
        return ""
    text = str(value)
    text = _ANSI_RE.sub("", text)
    if allow_newlines:
        text = _CTRL_RE.sub("", text)
    else:
        text = _CTRL_ALL_RE.sub(" ", text)
    text = " ".join(text.split()) if not allow_newlines else text.strip()
    if max_length > 0 and len(text) > max_length:
        return text[: max(0, max_length - 1)] + "…"
    return text


def sanitize_url(value: object) -> str:
    """Allow only http/https advisory URIs; reject javascript/file/other schemes."""
    text = sanitize_text(value, max_length=1024)
    if not text:
        return ""
    lowered = text.lower()
    if lowered.startswith(("https://", "http://")):
        return text
    return ""


def sanitize_csv_cell(value: object) -> str:
    """Neutralize spreadsheet formula injection while preserving safe text."""
    text = sanitize_text(value, max_length=4096)
    if text and text.startswith(_FORMULA_PREFIXES):
        return "'" + text
    return text


def truncate(text: str, width: int) -> str:
    """Truncate text to fit a terminal column with an ellipsis."""
    if width <= 0:
        return ""
    if len(text) <= width:
        return text
    if width == 1:
        return "…"
    return text[: width - 1] + "…"
