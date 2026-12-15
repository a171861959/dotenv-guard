"""Validation rules and orchestration for dotenv-guard."""

from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from urllib.parse import urlparse

from dotenv_guard.parser import EnvEntry, EnvFile, SchemaRule, parse_env_file
from dotenv_guard.secrets import is_placeholder, is_sensitive_key, scan_entry_for_secrets

_BOOL_VALUES = frozenset({"true", "false", "1", "0", "yes", "no", "on", "off"})
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


class Severity(str, Enum):
    """Severity levels for validation findings."""

    ERROR = "error"
    WARNING = "warning"
    INFO = "info"


@dataclass(frozen=True)
class Finding:
    """A single validation or security finding."""

    severity: Severity
    code: str
    message: str
    file: str
    line: int | None = None
    key: str | None = None

    def to_dict(self) -> dict[str, object]:
        return {
            "severity": self.severity.value,
            "code": self.code,
            "message": self.message,
            "file": self.file,
            "line": self.line,
            "key": self.key,
        }


@dataclass
class ValidationReport:
    """Aggregated findings from running dotenv-guard checks or scans."""

    findings: list[Finding] = field(default_factory=list)
    checked_files: list[str] = field(default_factory=list)

    @property
    def error_count(self) -> int:
        return sum(1 for item in self.findings if item.severity == Severity.ERROR)

    @property
    def warning_count(self) -> int:
        return sum(1 for item in self.findings if item.severity == Severity.WARNING)

    @property
    def ok(self) -> bool:
        return self.error_count == 0

    def to_dict(self) -> dict[str, object]:
        return {
            "ok": self.ok,
            "checked_files": self.checked_files,
            "summary": {
                "errors": self.error_count,
                "warnings": self.warning_count,
                "total": len(self.findings),
            },
            "findings": [item.to_dict() for item in self.findings],
        }


def _add_parse_findings(env_file: EnvFile, findings: list[Finding], *, strict: bool) -> None:
    for issue in env_file.issues:
        severity = Severity.WARNING if issue.code == "SCHEMA_INVALID_ANNOTATION" and not strict else Severity.ERROR
        findings.append(
            Finding(
                severity=severity,
                code=issue.code,
                message=issue.message,
                file=env_file.path,
                line=issue.line_no,
            )
        )

    dup_severity = Severity.ERROR if strict else Severity.WARNING
    for first, second in env_file.duplicates:
        findings.append(
            Finding(
                severity=dup_severity,
                code="DUPLICATE_KEY",
                message=f"Duplicate key '{second.key}' (previously defined on line {first.line_no})",
                file=env_file.path,
                line=second.line_no,
                key=second.key,
            )
        )


def _validate_schema_type(entry: EnvEntry, schema: SchemaRule) -> str | None:
    """Validate an entry's value against its SchemaRule. Returns error message or None."""
    val = entry.value.strip()
    if not val or not schema.value_type:
        return None

    vtype = schema.value_type
    if vtype == "str":
        return None
    if vtype == "int":
        try:
            int(val)
        except ValueError:
            return f"Expected integer for '{entry.key}', got {val!r}"
        return None
    if vtype == "float":
        try:
            float(val)
        except ValueError:
            return f"Expected float for '{entry.key}', got {val!r}"
        return None
    if vtype == "bool":
        if val.lower() not in _BOOL_VALUES:
            return f"Expected boolean (true/false/1/0/yes/no) for '{entry.key}', got {val!r}"
        return None
    if vtype == "port":
        try:
            port = int(val)
        except ValueError:
            return f"Expected TCP/UDP port (1-65535) for '{entry.key}', got {val!r}"
        if not (1 <= port <= 65535):
            return f"Port out of range (1-65535) for '{entry.key}', got {port}"
        return None
    if vtype == "url":
        parsed = urlparse(val)
        if not parsed.scheme or not parsed.netloc:
            return f"Expected valid URL with scheme and host for '{entry.key}', got {val!r}"
        return None
    if vtype == "email":
        if not _EMAIL_RE.match(val):
            return f"Expected valid email address for '{entry.key}', got {val!r}"
        return None
    if vtype == "enum":
        if val not in schema.enum_values:
            allowed = ", ".join(schema.enum_values)
            return f"Expected one of [{allowed}] for '{entry.key}', got {val!r}"
        return None
    if vtype == "regex" and schema.regex_pattern:
        if not re.search(schema.regex_pattern, val):
            return f"Value for '{entry.key}' does not match pattern /{schema.regex_pattern}/"
        return None
    return None


def _check_git_safety(env_path: Path) -> list[Finding]:
    """Check whether a local .env file is tracked by git or missing from .gitignore."""
    findings: list[Finding] = []
    cwd = env_path.parent if env_path.parent.exists() else Path.cwd()

    # Check if inside a git work tree
    inside = subprocess.run(
        ["git", "rev-parse", "--is-inside-work-tree"],
        cwd=cwd,
        capture_output=True,
        text=True,
        check=False,
    )
    if inside.returncode != 0:
        return findings

    # 1. Is the file tracked by git?
    tracked = subprocess.run(
        ["git", "ls-files", "--error-unmatch", str(env_path.name)],
        cwd=cwd,
        capture_output=True,
        text=True,
        check=False,
    )
    if tracked.returncode == 0:
        findings.append(
            Finding(
                severity=Severity.ERROR,
                code="GIT_TRACKED_ENV",
                message=f"'{env_path}' is tracked by Git! Remove it from version control with `git rm --cached {env_path}`.",
                file=str(env_path),
            )
        )
        return findings

    # 2. Is the file ignored by .gitignore?
    ignored = subprocess.run(
        ["git", "check-ignore", "-q", str(env_path.name)],
        cwd=cwd,
        capture_output=True,
        text=True,
        check=False,
    )
    if ignored.returncode != 0:
        findings.append(
            Finding(
                severity=Severity.WARNING,
                code="GIT_UNIGNORED_ENV",
                message=f"'{env_path}' is not ignored by .gitignore; add it to .gitignore to avoid accidental commits.",
                file=str(env_path),
            )
        )

    return findings


def check_env_files(
    env_file: EnvFile,
    example_file: EnvFile,
    *,
    strict: bool = False,
    allow_extra: bool = False,
    check_git: bool = False,
) -> ValidationReport:
    """Validate an EnvFile against a reference .env.example EnvFile."""
    findings: list[Finding] = []
    report = ValidationReport(findings=findings, checked_files=[example_file.path, env_file.path])

    _add_parse_findings(example_file, findings, strict=strict)
    _add_parse_findings(env_file, findings, strict=strict)

    # Scan .env.example for accidentally committed real secrets
    for ex_entry in example_file.entries:
        for match in scan_entry_for_secrets(ex_entry, check_heuristics=True):
            findings.append(
                Finding(
                    severity=Severity.ERROR,
                    code=match.rule_id,
                    message=(
                        f"Possible {match.description} exposed in template file "
                        f"for '{ex_entry.key}' ({match.masked_value})"
                    ),
                    file=example_file.path,
                    line=ex_entry.line_no,
                    key=ex_entry.key,
                )
            )

    env_map = env_file.by_key
    example_map = example_file.by_key

    # Check required keys, emptiness, types, and leftover placeholders
    for key, ex_entry in example_map.items():
        schema = ex_entry.schema
        if key not in env_map:
            if schema.required:
                findings.append(
                    Finding(
                        severity=Severity.ERROR,
                        code="MISSING_KEY",
                        message=f"Missing required key '{key}' (defined in {example_file.path}:{ex_entry.line_no})",
                        file=env_file.path,
                        key=key,
                    )
                )
            continue

        actual = env_map[key]
        if not actual.value.strip():
            if schema.required:
                findings.append(
                    Finding(
                        severity=Severity.ERROR,
                        code="EMPTY_VALUE",
                        message=f"Required key '{key}' has an empty value",
                        file=env_file.path,
                        line=actual.line_no,
                        key=key,
                    )
                )
            continue

        # Schema type validation
        type_error = _validate_schema_type(actual, schema)
        if type_error:
            findings.append(
                Finding(
                    severity=Severity.ERROR,
                    code="TYPE_MISMATCH",
                    message=type_error,
                    file=env_file.path,
                    line=actual.line_no,
                    key=key,
                )
            )

        # Warn if sensitive key still holds a placeholder value in .env
        if is_sensitive_key(key) and is_placeholder(actual.value):
            findings.append(
                Finding(
                    severity=Severity.ERROR if strict else Severity.WARNING,
                    code="PLACEHOLDER_VALUE",
                    message=f"Key '{key}' still uses a placeholder value ({actual.value!r})",
                    file=env_file.path,
                    line=actual.line_no,
                    key=key,
                )
            )

    # Extra keys in .env not documented in .env.example
    if not allow_extra:
        extra_severity = Severity.ERROR if strict else Severity.WARNING
        for key, actual in env_map.items():
            if key not in example_map:
                findings.append(
                    Finding(
                        severity=extra_severity,
                        code="EXTRA_KEY",
                        message=f"Key '{key}' is not documented in {example_file.path}",
                        file=env_file.path,
                        line=actual.line_no,
                        key=key,
                    )
                )

    if check_git and env_file.path != "<memory>":
        findings.extend(_check_git_safety(Path(env_file.path)))

    return report


def scan_env_file(
    env_file: EnvFile,
    *,
    strict: bool = False,
    check_heuristics: bool = True,
) -> ValidationReport:
    """Scan an EnvFile for exposed secrets and syntax issues."""
    findings: list[Finding] = []
    report = ValidationReport(findings=findings, checked_files=[env_file.path])

    _add_parse_findings(env_file, findings, strict=strict)

    for entry in env_file.entries:
        for match in scan_entry_for_secrets(entry, check_heuristics=check_heuristics):
            severity = Severity.ERROR if match.confidence == "high" or strict else Severity.WARNING
            findings.append(
                Finding(
                    severity=severity,
                    code=match.rule_id,
                    message=f"Detected {match.description} in '{entry.key}' ({match.masked_value})",
                    file=env_file.path,
                    line=entry.line_no,
                    key=entry.key,
                )
            )

    return report


def generate_example_content(env_file: EnvFile) -> str:
    """Generate a sanitized .env.example template from an existing EnvFile."""
    lines = [
        "# Environment variables template generated by dotenv-guard",
        "# Fill in real values in your local .env file (never commit .env!).",
        "",
    ]
    seen: set[str] = set()
    for entry in env_file.entries:
        if entry.key in seen:
            continue
        seen.add(entry.key)

        has_secret = bool(scan_entry_for_secrets(entry, check_heuristics=True))
        if has_secret or is_sensitive_key(entry.key):
            placeholder = f"<your_{entry.key.lower()}>"
            lines.append(f"{entry.key}={placeholder}")
        else:
            value = entry.value
            if entry.quoted and entry.quote_char:
                lines.append(f"{entry.key}={entry.quote_char}{value}{entry.quote_char}")
            else:
                lines.append(f"{entry.key}={value}")
    lines.append("")
    return "\n".join(lines)


def diff_env_files(file_a: EnvFile, file_b: EnvFile) -> dict[str, list[str]]:
    """Compare keys between two .env files without revealing sensitive values."""
    keys_a = set(file_a.by_key)
    keys_b = set(file_b.by_key)

    only_in_a = sorted(keys_a - keys_b)
    only_in_b = sorted(keys_b - keys_a)
    common = sorted(keys_a & keys_b)
    different_values = [
        key for key in common if file_a.by_key[key].value != file_b.by_key[key].value
    ]
    identical = [key for key in common if file_a.by_key[key].value == file_b.by_key[key].value]

    return {
        "only_in_a": only_in_a,
        "only_in_b": only_in_b,
        "different_values": different_values,
        "identical": identical,
    }


def load_and_check(
    env_path: str | Path,
    example_path: str | Path,
    *,
    strict: bool = False,
    allow_extra: bool = False,
    check_git: bool = False,
) -> ValidationReport:
    """Convenience helper to parse two files from disk and validate them."""
    env_file = parse_env_file(env_path)
    example_file = parse_env_file(example_path)
    return check_env_files(
        env_file,
        example_file,
        strict=strict,
        allow_extra=allow_extra,
        check_git=check_git,
    )
