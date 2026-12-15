# dotenv-guard

[![CI](https://github.com/a171861959/dotenv-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/a171861959/dotenv-guard/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](pyproject.toml)

A **zero-dependency** Python CLI tool to validate `.env` files against `.env.example`, catch missing or mistyped configuration values early, and prevent leaked secrets from ever being committed.

## Why dotenv-guard?

- **Zero dependencies** — Pure Python 3.10+ standard library; fast startup and trivial to run in CI or pre-commit hooks.
- **Schema validation via comments** — Annotate `.env.example` with `@type:` (`int`, `float`, `bool`, `port`, `url`, `email`, `enum(...)`, `regex(...)`) and `@optional` without maintaining a separate config file.
- **Secret leak detection** — Catches AWS, GitHub, OpenAI, Anthropic, Stripe, Slack, Google, JWT, PEM private keys, database passwords in URLs, and high-entropy sensitive values—while masking secrets in output logs.
- **Git & CI native** — Supports `--staged` pre-commit scanning, `--check-git` ignore verification, JSON output, and native GitHub Actions annotations (`--format github`).

## Installation

Install directly from GitHub:

```bash
pip install git+https://github.com/a171861959/dotenv-guard.git
```

Or clone and install locally:

```bash
git clone https://github.com/a171861959/dotenv-guard.git
cd dotenv-guard
pip install -e .
```

You can also run it without installing:

```bash
PYTHONPATH=src python3 -m dotenv_guard --help
```

## Quick Start

### 1. Annotate `.env.example` (optional)

```dotenv
# @type: enum(development,staging,production)
APP_ENV=development

# @type: port
PORT=8000

# @type: bool
DEBUG=true

# @type: url
APP_URL=http://localhost:8000

# Secrets should always use placeholders in .env.example
API_SECRET=<your_api_secret>

# @optional
SENTRY_DSN=
```

### 2. Validate `.env` against `.env.example`

```bash
dotenv-guard check
```

Common flags:
- `--env PATH` / `--example PATH` — Custom file paths (defaults: `.env`, `.env.example`).
- `--strict` — Treat warnings (extra keys, duplicate keys, unchanged placeholders) as errors.
- `--allow-extra` — Ignore keys present in `.env` that are not listed in `.env.example`.
- `--check-git` — Verify that `.env` is ignored by `.gitignore` and not tracked by Git.
- `--format text|json|github` — Choose output format.

### 3. Scan files or staged Git changes for exposed secrets

```bash
# Scan template files in CI
dotenv-guard scan .env.example --strict

# Use in a Git pre-commit hook to block committing .env or leaked secrets
dotenv-guard scan --staged
```

### 4. Generate a safe `.env.example` from `.env`

```bash
dotenv-guard init --env .env --output .env.example
```

Sensitive keys and detected secrets are automatically replaced with safe placeholders such as `<your_api_secret>`.

### 5. Compare two `.env` files safely (without exposing values)

```bash
dotenv-guard diff .env.example .env --fail-on-diff
```

## GitHub Actions Integration

```yaml
- name: Guard environment templates
  run: |
    pip install git+https://github.com/a171861959/dotenv-guard.git
    dotenv-guard scan .env.example --strict --format github
```

## Git Pre-commit Hook

Add the following to `.git/hooks/pre-commit` (and `chmod +x .git/hooks/pre-commit`):

```bash
#!/usr/bin/env sh
dotenv-guard scan --staged --strict
```

## Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Passed (no errors) |
| `1` | Validation or security findings detected |
| `2` | CLI usage error or file not found |

## Development

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md) for guidelines.

## License

[MIT](LICENSE)
