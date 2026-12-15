"""Command-line interface for dotenv-guard."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path
from typing import Sequence

from dotenv_guard import __version__
from dotenv_guard.parser import parse_env_file
from dotenv_guard.reporter import format_report
from dotenv_guard.rules import (
    Finding,
    Severity,
    ValidationReport,
    check_env_files,
    diff_env_files,
    generate_example_content,
    scan_env_file,
)


def _is_env_filename(path: Path) -> bool:
    name = path.name
    return name == ".env" or name.startswith(".env.") or name.endswith(".env")


def _is_example_filename(path: Path) -> bool:
    lower = path.name.lower()
    return any(marker in lower for marker in (".example", ".sample", ".template", ".dist"))


def _get_staged_files() -> list[Path]:
    result = subprocess.run(
        ["git", "diff", "--cached", "--name-only", "--diff-filter=ACMR"],
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip() or "Failed to inspect git staged files.")
    return [Path(line.strip()) for line in result.stdout.splitlines() if line.strip()]


def _cmd_check(args: argparse.Namespace) -> int:
    env_path = Path(args.env)
    example_path = Path(args.example)

    for label, path in (("Example file", example_path), ("Env file", env_path)):
        if not path.is_file():
            print(f"Error: {label} not found: {path}", file=sys.stderr)
            return 2

    env_file = parse_env_file(env_path)
    example_file = parse_env_file(example_path)
    report = check_env_files(
        env_file,
        example_file,
        strict=args.strict,
        allow_extra=args.allow_extra,
        check_git=args.check_git,
    )
    output = format_report(report, fmt=args.format, color=False if args.no_color else None)
    if output:
        print(output)
    return 0 if report.ok else 1


def _cmd_scan(args: argparse.Namespace) -> int:
    targets: list[Path] = []
    findings: list[Finding] = []
    checked_files: list[str] = []

    if args.staged:
        try:
            staged = _get_staged_files()
        except RuntimeError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2

        for path in staged:
            if not _is_env_filename(path):
                continue
            if not _is_example_filename(path):
                checked_files.append(str(path))
                findings.append(
                    Finding(
                        severity=Severity.ERROR,
                        code="STAGED_ENV_FILE",
                        message=(
                            f"Refusing to commit non-example env file '{path}'. "
                            f"Unstage it with `git reset HEAD {path}`."
                        ),
                        file=str(path),
                    )
                )
            if path.is_file():
                targets.append(path)

    for raw_file in args.files:
        path = Path(raw_file)
        if not path.is_file():
            print(f"Error: File not found: {path}", file=sys.stderr)
            return 2
        if path not in targets:
            targets.append(path)

    if not targets and not args.staged:
        default_example = Path(".env.example")
        if default_example.is_file():
            targets.append(default_example)
        else:
            print("Error: Provide at least one file to scan or use --staged.", file=sys.stderr)
            return 2

    for target in targets:
        env_file = parse_env_file(target)
        sub_report = scan_env_file(
            env_file,
            strict=args.strict,
            check_heuristics=not args.no_heuristics,
        )
        if str(target) not in checked_files:
            checked_files.append(str(target))
        findings.extend(sub_report.findings)

    report = ValidationReport(findings=findings, checked_files=checked_files)
    output = format_report(report, fmt=args.format, color=False if args.no_color else None)
    if output:
        print(output)
    return 0 if report.ok else 1


def _cmd_init(args: argparse.Namespace) -> int:
    env_path = Path(args.env)
    output_path = Path(args.output)

    if not env_path.is_file():
        print(f"Error: Source env file not found: {env_path}", file=sys.stderr)
        return 2
    if output_path.exists() and not args.force:
        print(
            f"Error: Target file already exists: {output_path} (use --force to overwrite)",
            file=sys.stderr,
        )
        return 2

    env_file = parse_env_file(env_path)
    content = generate_example_content(env_file)
    output_path.write_text(content, encoding="utf-8")
    print(f"Generated sanitized template: {output_path} ({len(env_file.by_key)} keys)")
    return 0


def _cmd_diff(args: argparse.Namespace) -> int:
    path_a = Path(args.file_a)
    path_b = Path(args.file_b)
    for path in (path_a, path_b):
        if not path.is_file():
            print(f"Error: File not found: {path}", file=sys.stderr)
            return 2

    env_a = parse_env_file(path_a)
    env_b = parse_env_file(path_b)
    diff = diff_env_files(env_a, env_b)

    if args.format == "json":
        print(
            json.dumps(
                {"file_a": str(path_a), "file_b": str(path_b), **diff},
                indent=2,
                ensure_ascii=False,
            )
        )
    else:
        print(f"Comparing {path_a} vs {path_b} (values redacted)")
        print(f"  Only in {path_a}: {', '.join(diff['only_in_a']) or '(none)'}")
        print(f"  Only in {path_b}: {', '.join(diff['only_in_b']) or '(none)'}")
        print(f"  Different values: {', '.join(diff['different_values']) or '(none)'}")
        print(f"  Identical keys:   {len(diff['identical'])}")

    has_key_drift = bool(diff["only_in_a"] or diff["only_in_b"])
    return 1 if (args.fail_on_diff and has_key_drift) else 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dotenv-guard",
        description=(
            "Zero-dependency CLI tool to validate .env files against .env.example, "
            "detect missing keys, and catch exposed secrets before committing."
        ),
    )
    parser.add_argument(
        "-V",
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    # check
    p_check = subparsers.add_parser(
        "check",
        help="Validate a .env file against a .env.example schema.",
    )
    p_check.add_argument("--env", default=".env", help="Path to the .env file (default: .env)")
    p_check.add_argument(
        "--example",
        default=".env.example",
        help="Path to the template file (default: .env.example)",
    )
    p_check.add_argument(
        "--strict",
        action="store_true",
        help="Treat warnings (extra keys, duplicates, placeholders) as errors.",
    )
    p_check.add_argument(
        "--allow-extra",
        action="store_true",
        help="Allow keys in .env that are not listed in .env.example.",
    )
    p_check.add_argument(
        "--check-git",
        action="store_true",
        help="Verify that the .env file is ignored and not tracked by Git.",
    )
    p_check.add_argument(
        "--format",
        choices=("text", "json", "github"),
        default="text",
        help="Output format (default: text)",
    )
    p_check.add_argument("--no-color", action="store_true", help="Disable ANSI colors.")
    p_check.set_defaults(func=_cmd_check)

    # scan
    p_scan = subparsers.add_parser(
        "scan",
        help="Scan .env or template files (or git-staged files) for leaked secrets.",
    )
    p_scan.add_argument("files", nargs="*", help="Files to scan (defaults to .env.example).")
    p_scan.add_argument(
        "--staged",
        action="store_true",
        help="Inspect git-staged .env* files (ideal for pre-commit hooks).",
    )
    p_scan.add_argument(
        "--strict",
        action="store_true",
        help="Treat heuristic medium-confidence matches and warnings as errors.",
    )
    p_scan.add_argument(
        "--no-heuristics",
        action="store_true",
        help="Only match high-confidence provider secret signatures.",
    )
    p_scan.add_argument(
        "--format",
        choices=("text", "json", "github"),
        default="text",
        help="Output format (default: text)",
    )
    p_scan.add_argument("--no-color", action="store_true", help="Disable ANSI colors.")
    p_scan.set_defaults(func=_cmd_scan)

    # init
    p_init = subparsers.add_parser(
        "init",
        help="Generate a safe, redacted .env.example from an existing .env file.",
    )
    p_init.add_argument("--env", default=".env", help="Source .env file (default: .env)")
    p_init.add_argument(
        "--output",
        default=".env.example",
        help="Destination template path (default: .env.example)",
    )
    p_init.add_argument("--force", action="store_true", help="Overwrite output file if it exists.")
    p_init.set_defaults(func=_cmd_init)

    # diff
    p_diff = subparsers.add_parser(
        "diff",
        help="Compare keys between two .env files without revealing values.",
    )
    p_diff.add_argument("file_a", help="First .env file")
    p_diff.add_argument("file_b", help="Second .env file")
    p_diff.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Output format (default: text)",
    )
    p_diff.add_argument(
        "--fail-on-diff",
        action="store_true",
        help="Exit with code 1 if keys differ between the two files.",
    )
    p_diff.set_defaults(func=_cmd_diff)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
