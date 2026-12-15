# Changelog

All notable changes to `dotenv-guard` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-15

### Added
- Spec-compliant `.env` parser supporting quotes, escapes, `export` prefixes, inline comments, duplicate detection, and line-level syntax diagnostics.
- Lightweight comment-based schema annotations (`@type: int|float|bool|port|url|email|enum(...)|regex(...)`, `@optional`, `@required`).
- Secret leak scanner for provider credentials (AWS, GitHub, OpenAI, Anthropic, Stripe, Slack, Google, PEM private keys, JWTs, database URLs with embedded passwords) plus entropy heuristics with automatic value masking.
- CLI commands: `check`, `scan` (including `--staged` for pre-commit hooks), `init`, and `diff`.
- Output formatters for terminal text, JSON, and GitHub Actions workflow annotations.
