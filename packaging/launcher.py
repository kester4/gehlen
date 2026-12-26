"""PyInstaller entry point for the schat desktop application."""

import sys

from schat.gui import main

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
