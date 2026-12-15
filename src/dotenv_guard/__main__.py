"""Module entry point for `python -m dotenv_guard`."""

import sys

from dotenv_guard.cli import main

if __name__ == "__main__":
    sys.exit(main())
