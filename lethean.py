"""Top-level entry: python lethean.py <command>   (same as: python -m lethean)"""
import sys
from lethean.cli import main

if __name__ == "__main__":
    sys.exit(main())
