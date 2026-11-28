"""Entry point of sniffer.exe (the command line, and the window's capture process)."""

import sys

from sniffer.cli import main

if __name__ == "__main__":
    sys.exit(main())
