"""Output formatters for text, JSON, and GitHub Actions annotations."""

from __future__ import annotations

import json
import os
import sys

from dotenv_guard.rules import Finding, Severity, ValidationReport

_RESET = "\033[0m"
_RED = "\033[31m"
_YELLOW = "\033[33m"
_GREEN = "\033[32m"
_CYAN = "\033[36m"
_DIM = "\033[2m"


def _use_color(color: bool | None) -> bool:
    if color is not None:
        return color
    if os.environ.get("NO_COLOR"):
        return False
    return hasattr(sys.stdout, "isatty") and sys.stdout.isatty()


def _format_location(finding: Finding) -> str:
    if finding.line is not None:
        return f"{finding.file}:{finding.line}"
    return finding.file


def format_report_text(report: ValidationReport, *, color: bool | None = None) -> str:
    """Format ValidationReport for human-readable terminal output."""
    styled = _use_color(color)
    lines: list[str] = []

    if not report.findings:
        msg = "PASS: No issues found."
        if styled:
            msg = f"{_GREEN}{msg}{_RESET}"
        checked = ", ".join(report.checked_files)
        lines.append(msg)
        if checked:
            detail = f"Checked: {checked}"
            lines.append(f"{_DIM}{detail}{_RESET}" if styled else detail)
        return "\n".join(lines)

    for finding in report.findings:
        loc = _format_location(finding)
        tag = finding.severity.value.upper()
        if styled:
            sev_color = _RED if finding.severity == Severity.ERROR else _YELLOW
            lines.append(
                f"{sev_color}{tag:<7}{_RESET} {_CYAN}{loc}{_RESET} "
                f"[{finding.code}] {finding.message}"
            )
        else:
            lines.append(f"{tag:<7} {loc} [{finding.code}] {finding.message}")

    status = "PASS" if report.ok else "FAIL"
    summary = (
        f"\n{status}: {report.error_count} error(s), "
        f"{report.warning_count} warning(s) across {len(report.checked_files)} file(s)."
    )
    if styled:
        status_color = _GREEN if report.ok else _RED
        summary = f"{status_color}{summary}{_RESET}"
    lines.append(summary)
    return "\n".join(lines)


def format_report_json(report: ValidationReport) -> str:
    """Format ValidationReport as indented JSON."""
    return json.dumps(report.to_dict(), indent=2, ensure_ascii=False)


def format_report_github(report: ValidationReport) -> str:
    """Format ValidationReport as GitHub Actions workflow commands."""
    lines: list[str] = []
    for finding in report.findings:
        level = "error" if finding.severity == Severity.ERROR else "warning"
        attrs = [f"file={finding.file}"]
        if finding.line is not None:
            attrs.append(f"line={finding.line}")
        attrs.append(f"title={finding.code}")
        escaped_msg = finding.message.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
        lines.append(f"::{level} {','.join(attrs)}::{escaped_msg}")
    return "\n".join(lines)


def format_report(
    report: ValidationReport,
    fmt: str = "text",
    *,
    color: bool | None = None,
) -> str:
    """Dispatch report formatting to the requested output format."""
    if fmt == "json":
        return format_report_json(report)
    if fmt == "github":
        return format_report_github(report)
    return format_report_text(report, color=color)
