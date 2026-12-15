# Contributing to dotenv-guard

Contributions, bug reports, and feature suggestions are welcome!

## Design Principles

- **Zero runtime dependencies**: Everything in `src/dotenv_guard/` must rely solely on the Python standard library (Python 3.10+).
- **Safe by default**: Never print raw secret values in error messages, logs, or generated templates.
- **Clear exit codes**: `0` for pass, `1` for validation/security findings, `2` for usage or I/O errors.

## Local Development

```bash
git clone https://github.com/a171861959/dotenv-guard.git
cd dotenv-guard

# Run the full test suite (no external test runner required)
PYTHONPATH=src python3 -m unittest discover -s tests -v

# Editable install (optional)
pip install -e .
```

## Submitting a Pull Request

1. Fork the repository and create a feature branch from `main`.
2. Add unit tests covering new behavior or bug fixes.
3. Ensure synthetic test fixtures in `tests/` never contain real credentials.
4. Open a pull request describing the motivation and verification steps.
