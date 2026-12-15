"""Secret and credential leak detection for .env files."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from urllib.parse import urlparse

from dotenv_guard.parser import EnvEntry


@dataclass(frozen=True)
class SecretMatch:
    """A detected potential secret or credential."""

    rule_id: str
    description: str
    masked_value: str
    confidence: str  # "high" or "medium"


@dataclass(frozen=True)
class _SecretPattern:
    rule_id: str
    description: str
    regex: re.Pattern[str]


_PROVIDER_PATTERNS: tuple[_SecretPattern, ...] = (
    _SecretPattern(
        rule_id="SECRET_AWS_ACCESS_KEY",
        description="AWS Access Key ID",
        regex=re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ),
    _SecretPattern(
        rule_id="SECRET_GITHUB_TOKEN",
        description="GitHub Personal Access Token",
        regex=re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,})\b"),
    ),
    _SecretPattern(
        rule_id="SECRET_ANTHROPIC_KEY",
        description="Anthropic API Key",
        regex=re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b"),
    ),
    _SecretPattern(
        rule_id="SECRET_OPENAI_KEY",
        description="OpenAI API Key",
        regex=re.compile(r"\bsk-(?!ant-)(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}\b"),
    ),
    _SecretPattern(
        rule_id="SECRET_STRIPE_KEY",
        description="Stripe Live API Key",
        regex=re.compile(r"\b(?:sk|rk)_live_[0-9A-Za-z]{20,}\b"),
    ),
    _SecretPattern(
        rule_id="SECRET_SLACK_TOKEN",
        description="Slack API Token",
        regex=re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"),
    ),
    _SecretPattern(
        rule_id="SECRET_GOOGLE_API_KEY",
        description="Google API Key",
        regex=re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"),
    ),
    _SecretPattern(
        rule_id="SECRET_PRIVATE_KEY",
        description="PEM Private Key Material",
        regex=re.compile(r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----"),
    ),
    _SecretPattern(
        rule_id="SECRET_JWT",
        description="JSON Web Token (JWT)",
        regex=re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    ),
)

_DB_SCHEMES = frozenset(
    {"postgres", "postgresql", "mysql", "mariadb", "mongodb", "mongodb+srv", "redis", "rediss", "amqp", "amqps"}
)

_SENSITIVE_KEY_TOKENS = (
    "SECRET",
    "TOKEN",
    "PASSWORD",
    "PASSWD",
    "API_KEY",
    "APIKEY",
    "ACCESS_KEY",
    "PRIVATE_KEY",
    "AUTH_KEY",
    "SIGNING_KEY",
    "ENCRYPTION_KEY",
    "CLIENT_SECRET",
    "BEARER",
    "CREDENTIAL",
    "DB_PASS",
    "WEBHOOK_SECRET",
)

_NON_SECRET_SUFFIXES = (
    "_TIMEOUT",
    "_TTL",
    "_EXPIRES",
    "_EXPIRY",
    "_ENABLED",
    "_ENABLE",
    "_DISABLED",
    "_PATH",
    "_FILE",
    "_DIR",
    "_HOST",
    "_PORT",
    "_NAME",
    "_USER",
    "_USERNAME",
    "_PREFIX",
    "_HEADER",
    "_LENGTH",
    "_ALGO",
    "_ALGORITHM",
    "_MODE",
    "_TYPE",
    "_COUNT",
    "_MAX",
    "_MIN",
    "_INTERVAL",
    "_DAYS",
    "_SECONDS",
    "_MS",
)

_EXACT_PLACEHOLDERS = frozenset(
    {
        "changeme",
        "change_me",
        "change-me",
        "replace_me",
        "replace-me",
        "replaceme",
        "placeholder",
        "example",
        "sample",
        "dummy",
        "fake",
        "test",
        "testing",
        "todo",
        "tbd",
        "none",
        "null",
        "nil",
        "secret",
        "password",
        "pass",
        "root",
        "admin",
        "dev",
        "development",
        "local",
        "localhost",
    }
)

_PLACEHOLDER_PATTERNS = (
    re.compile(r"^<[^<>]+>$"),
    re.compile(r"^\$\{[^}]+\}$"),
    re.compile(r"^\{\{[^}]+\}\}$"),
    re.compile(r"^\[[^\[\]]+\]$"),
    re.compile(r"^(?:your|my|example|sample|dummy|fake|test|placeholder)[_-].+", re.IGNORECASE),
    re.compile(r".+[_-](?:here|placeholder|example|sample|changeme|replaceme)$", re.IGNORECASE),
    re.compile(r"^(?:x{3,}|\*{3,}|\.{3,}|_{3,}|-{3,})$", re.IGNORECASE),
)


def mask_value(value: str) -> str:
    """Mask a secret value so logs never leak sensitive material."""
    if not value:
        return "<empty>"
    if len(value) <= 6:
        return "*" * len(value)
    if len(value) <= 12:
        return f"{value[:2]}{'*' * (len(value) - 4)}{value[-2:]}"
    return f"{value[:4]}****{value[-4:]}"


def shannon_entropy(text: str) -> float:
    """Calculate Shannon entropy (bits per character) of a string."""
    if not text:
        return 0.0
    length = len(text)
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    entropy = 0.0
    for count in counts.values():
        prob = count / length
        entropy -= prob * math.log2(prob)
    return entropy


def is_placeholder(value: str) -> bool:
    """Return True if value looks like an intentional template placeholder."""
    stripped = value.strip()
    if not stripped:
        return True
    lowered = stripped.lower()
    if lowered in _EXACT_PLACEHOLDERS:
        return True
    if len(set(stripped)) == 1 and len(stripped) >= 3:
        return True
    return any(pattern.match(stripped) for pattern in _PLACEHOLDER_PATTERNS)


def is_sensitive_key(key: str) -> bool:
    """Return True if an environment variable name likely holds sensitive material."""
    upper = key.upper()
    if any(upper.endswith(suffix) for suffix in _NON_SECRET_SUFFIXES):
        return False
    return any(token in upper for token in _SENSITIVE_KEY_TOKENS)


def _check_database_url_secret(value: str) -> SecretMatch | None:
    """Detect database/broker URLs with embedded non-placeholder passwords."""
    if "://" not in value:
        return None
    try:
        parsed = urlparse(value)
    except ValueError:
        return None
    if parsed.scheme.lower() not in _DB_SCHEMES:
        return None
    if parsed.password and not is_placeholder(parsed.password):
        return SecretMatch(
            rule_id="SECRET_DATABASE_URL_PASSWORD",
            description=f"Embedded password in {parsed.scheme} connection URL",
            masked_value=mask_value(parsed.password),
            confidence="high",
        )
    return None


def scan_entry_for_secrets(entry: EnvEntry, *, check_heuristics: bool = True) -> list[SecretMatch]:
    """Scan a single EnvEntry for exposed secrets or credentials."""
    value = entry.value.strip()
    if not value:
        return []

    matches: list[SecretMatch] = []

    # 1. Provider-specific high-confidence signatures
    # Check Anthropic before OpenAI because sk-ant-* also starts with sk-
    matched_anthropic = False
    for pattern in _PROVIDER_PATTERNS:
        if pattern.rule_id == "SECRET_OPENAI_KEY" and matched_anthropic:
            continue
        found = pattern.regex.search(value)
        if found:
            if pattern.rule_id == "SECRET_ANTHROPIC_KEY":
                matched_anthropic = True
            matches.append(
                SecretMatch(
                    rule_id=pattern.rule_id,
                    description=pattern.description,
                    masked_value=mask_value(found.group(0)),
                    confidence="high",
                )
            )

    # 2. Database URL with non-placeholder embedded password
    db_match = _check_database_url_secret(value)
    if db_match:
        matches.append(db_match)

    if matches or not check_heuristics:
        return matches

    # 3. Heuristic check for sensitive keys holding real-looking values
    if is_sensitive_key(entry.key) and not is_placeholder(value):
        entropy = shannon_entropy(value)
        has_alpha = any(ch.isalpha() for ch in value)
        has_digit = any(ch.isdigit() for ch in value)
        if len(value) >= 12 and (entropy >= 3.3 or (has_alpha and has_digit)):
            matches.append(
                SecretMatch(
                    rule_id="SECRET_SENSITIVE_VALUE",
                    description=f"High-entropy or credential-like value assigned to sensitive key '{entry.key}'",
                    masked_value=mask_value(value),
                    confidence="medium",
                )
            )

    return matches
