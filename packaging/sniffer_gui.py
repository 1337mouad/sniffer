"""Entry point of SnifferApp.exe (the window, without a console)."""

import sys

from sniffer.ui.app import main

if __name__ == "__main__":
    sys.exit(main())
