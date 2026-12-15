"""Parser for .env files with line tracking and lightweight schema annotations."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_EXPORT_RE = re.compile(r"^export\s+(.+)$")
_TYPE_ANNOTATION_RE = re.compile(r"@type\s*:\s*([^\s#]+(?:\([^)]*\))?)", re.IGNORECASE)
_OPTIONAL_RE = re.compile(r"@optional\b", re.IGNORECASE)
_REQUIRED_RE = re.compile(r"@required\b", re.IGNORECASE)
_ENUM_RE = re.compile(r"^enum\((.+)\)$", re.IGNORECASE)
_REGEX_RE = re.compile(r"^regex\((.+)\)$", re.IGNORECASE)

VALID_SIMPLE_TYPES = frozenset({"str", "string", "int", "float", "bool", "port", "url", "email"})


@dataclass(frozen=True)
class SchemaRule:
    """Validation constraints attached to a variable in .env.example."""

    required: bool = True
    value_type: str | None = None
    enum_values: tuple[str, ...] = ()
    regex_pattern: str | None = None


@dataclass(frozen=True)
class EnvEntry:
    """A single parsed key-value assignment in a .env file."""

    key: str
    value: str
    line_no: int
    raw_line: str
    quoted: bool = False
    quote_char: str | None = None
    schema: SchemaRule = field(default_factory=SchemaRule)


@dataclass(frozen=True)
class ParseIssue:
    """A syntax or structural issue found while parsing a .env file."""

    line_no: int
    code: str
    message: str
    raw_line: str


@dataclass
class EnvFile:
    """Structured representation of a parsed .env file."""

    path: str
    entries: list[EnvEntry] = field(default_factory=list)
    duplicates: list[tuple[EnvEntry, EnvEntry]] = field(default_factory=list)
    issues: list[ParseIssue] = field(default_factory=list)

    @property
    def by_key(self) -> dict[str, EnvEntry]:
        """Return mapping from key to its latest entry (matching dotenv precedence)."""
        return {entry.key: entry for entry in self.entries}


def _parse_annotation_comment(comments: list[str]) -> tuple[SchemaRule, list[str]]:
    """Extract @type/@optional/@required directives from adjacent comments."""
    required = True
    value_type: str | None = None
    enum_values: tuple[str, ...] = ()
    regex_pattern: str | None = None
    warnings: list[str] = []

    for comment in comments:
        if _OPTIONAL_RE.search(comment):
            required = False
        if _REQUIRED_RE.search(comment):
            required = True

        type_match = _TYPE_ANNOTATION_RE.search(comment)
        if type_match:
            spec = type_match.group(1).strip()
            spec_lower = spec.lower()
            enum_match = _ENUM_RE.match(spec)
            regex_match = _REGEX_RE.match(spec)

            if spec_lower in VALID_SIMPLE_TYPES:
                value_type = "str" if spec_lower == "string" else spec_lower
                enum_values = ()
                regex_pattern = None
            elif enum_match:
                raw_items = [item.strip() for item in enum_match.group(1).split(",") if item.strip()]
                if raw_items:
                    value_type = "enum"
                    enum_values = tuple(raw_items)
                    regex_pattern = None
                else:
                    warnings.append(f"Invalid empty enum annotation: '{spec}'")
            elif regex_match:
                pattern = regex_match.group(1)
                try:
                    re.compile(pattern)
                except re.error as exc:
                    warnings.append(f"Invalid regex annotation '{pattern}': {exc}")
                else:
                    value_type = "regex"
                    regex_pattern = pattern
                    enum_values = ()
            else:
                warnings.append(f"Unknown @type annotation '{spec}'")

    return (
        SchemaRule(
            required=required,
            value_type=value_type,
            enum_values=enum_values,
            regex_pattern=regex_pattern,
        ),
        warnings,
    )


def _unescape_double_quoted(raw: str) -> str:
    """Process standard double-quoted escape sequences."""
    out: list[str] = []
    i = 0
    length = len(raw)
    escapes = {
        "n": "\n",
        "r": "\r",
        "t": "\t",
        '"': '"',
        "\\": "\\",
    }
    while i < length:
        ch = raw[i]
        if ch == "\\" and i + 1 < length:
            nxt = raw[i + 1]
            if nxt in escapes:
                out.append(escapes[nxt])
                i += 2
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def _parse_value(raw_value: str) -> tuple[str, bool, str | None, str | None, str | None]:
    """Parse raw right-hand side into (value, quoted, quote_char, inline_comment, error)."""
    stripped = raw_value.lstrip()
    if not stripped:
        return "", False, None, None, None

    if stripped[0] in ("'", '"'):
        quote = stripped[0]
        i = 1
        escaped = False
        while i < len(stripped):
            ch = stripped[i]
            if quote == '"' and ch == "\\" and not escaped:
                escaped = True
                i += 1
                continue
            if ch == quote and not escaped:
                inner = stripped[1:i]
                remainder = stripped[i + 1 :].strip()
                inline_comment: str | None = None
                if remainder:
                    if remainder.startswith("#"):
                        inline_comment = remainder[1:].strip()
                    else:
                        return (
                            inner,
                            True,
                            quote,
                            None,
                            f"Unexpected trailing characters after closing quote: {remainder!r}",
                        )
                val = _unescape_double_quoted(inner) if quote == '"' else inner
                return val, True, quote, inline_comment, None
            escaped = False
            i += 1
        return stripped[1:], True, quote, None, f"Unterminated {quote} quote"

    # Unquoted value: an inline comment starts at `#` preceded by whitespace
    inline_comment = None
    value_part = stripped
    for idx, ch in enumerate(stripped):
        if ch == "#" and idx > 0 and stripped[idx - 1].isspace():
            value_part = stripped[:idx]
            inline_comment = stripped[idx + 1 :].strip()
            break

    return value_part.strip(), False, None, inline_comment, None


def parse_env_text(content: str, path: str = "<memory>") -> EnvFile:
    """Parse .env text content into a structured EnvFile."""
    env_file = EnvFile(path=path)
    seen: dict[str, EnvEntry] = {}
    pending_comments: list[str] = []

    for line_no, raw_line in enumerate(content.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped:
            pending_comments.clear()
            continue

        if stripped.startswith("#"):
            pending_comments.append(stripped[1:].strip())
            continue

        body = stripped
        export_match = _EXPORT_RE.match(body)
        if export_match:
            body = export_match.group(1).strip()

        if "=" not in body:
            env_file.issues.append(
                ParseIssue(
                    line_no=line_no,
                    code="SYNTAX_NO_EQUALS",
                    message="Expected KEY=VALUE assignment (missing '=')",
                    raw_line=raw_line,
                )
            )
            pending_comments.clear()
            continue

        raw_key, raw_value = body.split("=", 1)
        key = raw_key.strip()

        if not _KEY_RE.match(key):
            env_file.issues.append(
                ParseIssue(
                    line_no=line_no,
                    code="SYNTAX_INVALID_KEY",
                    message=f"Invalid environment variable name: {key!r}",
                    raw_line=raw_line,
                )
            )
            pending_comments.clear()
            continue

        value, quoted, quote_char, inline_comment, val_error = _parse_value(raw_value)
        if val_error:
            env_file.issues.append(
                ParseIssue(
                    line_no=line_no,
                    code="SYNTAX_INVALID_VALUE",
                    message=val_error,
                    raw_line=raw_line,
                )
            )

        all_comments = list(pending_comments)
        if inline_comment:
            all_comments.append(inline_comment)
        pending_comments.clear()

        schema, annotation_warnings = _parse_annotation_comment(all_comments)
        for warning in annotation_warnings:
            env_file.issues.append(
                ParseIssue(
                    line_no=line_no,
                    code="SCHEMA_INVALID_ANNOTATION",
                    message=warning,
                    raw_line=raw_line,
                )
            )

        entry = EnvEntry(
            key=key,
            value=value,
            line_no=line_no,
            raw_line=raw_line,
            quoted=quoted,
            quote_char=quote_char,
            schema=schema,
        )
        if key in seen:
            env_file.duplicates.append((seen[key], entry))
        seen[key] = entry
        env_file.entries.append(entry)

    return env_file


def parse_env_file(path: str | Path) -> EnvFile:
    """Read and parse a .env file from disk."""
    file_path = Path(path)
    content = file_path.read_text(encoding="utf-8")
    return parse_env_text(content, path=str(file_path))
