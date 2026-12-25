#!/usr/bin/env python3
"""
Starts 0ver from a source checkout:
    python 0ver.py          desktop interface
    python 0ver.py --cli    console interface
"""
import sys

if __name__ == "__main__":
    if "--cli" in sys.argv[1:]:
        from zerover.app import main
    else:
        try:
            from zerover.gui import main
            import PyQt6.QtWidgets  # noqa: F401
        except ImportError:
            print("PyQt6 is not installed: starting the console interface (pip install PyQt6).")
            from zerover.app import main
    sys.exit(main([a for a in sys.argv[1:] if a != "--cli"]))
