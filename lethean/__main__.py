"""python -m lethean <command> — the CLI entry point (v0.4.30)."""
import sys
from .cli import main

if __name__ == "__main__":
    sys.exit(main())
