"""Shared view labels, layout thresholds, and terminal formatting."""

from __future__ import annotations

from trivyscan.models import Eligibility, Severity

VIEW_NAMES = ("overview", "findings", "plan", "compare", "history")
VIEW_LABELS = (
    ("1", "Overview"),
    ("2", "Findings"),
    ("3", "Plan"),
    ("4", "Compare"),
    ("5", "History"),
)

FILTER_PRESETS: tuple[tuple[str, set[Severity] | None], ...] = (
    ("ALL", None),
    ("CRITICAL,HIGH", {Severity.CRITICAL, Severity.HIGH}),
    ("CRITICAL", {Severity.CRITICAL}),
    ("HIGH", {Severity.HIGH}),
    ("MEDIUM", {Severity.MEDIUM}),
    ("LOW,UNKNOWN", {Severity.LOW, Severity.UNKNOWN}),
)

NARROW_BREAKPOINT = 100
MIN_WIDTH = 80
MIN_HEIGHT = 24


def _sev_style(sev: str) -> str:
    return {
        "CRITICAL": "bold #ff6b6b",
        "HIGH": "bold #ffad5c",
        "MEDIUM": "#f0d060",
        "LOW": "#a8b3c2",
        "UNKNOWN": "#8a94a6",
    }.get(sev, "#d8dee9")


def _elig_style(elig: Eligibility) -> str:
    return {
        Eligibility.ELIGIBLE: "bold #7bd88f",
        Eligibility.REVIEW: "#ffad5c",
        Eligibility.NO_FIX: "#9aa7b8",
        Eligibility.UNSUPPORTED: "#8a94a6",
        Eligibility.ERROR: "bold #ff6b6b",
    }.get(elig, "#d8dee9")


def _fmt_num(value: int) -> str:
    return f"{value:,}"
