"""dotenv-guard: Zero-dependency .env validator and secret leak detector."""

from dotenv_guard.parser import EnvEntry, EnvFile, SchemaRule, parse_env_file, parse_env_text
from dotenv_guard.rules import Finding, Severity, ValidationReport, check_env_files, scan_env_file
from dotenv_guard.secrets import SecretMatch, mask_value, scan_entry_for_secrets

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "EnvEntry",
    "EnvFile",
    "Finding",
    "SchemaRule",
    "SecretMatch",
    "Severity",
    "ValidationReport",
    "check_env_files",
    "mask_value",
    "parse_env_file",
    "parse_env_text",
    "scan_entry_for_secrets",
    "scan_env_file",
]
