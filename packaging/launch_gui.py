"""PyInstaller entry point: desktop interface (0ver-vX.Y.Z.exe)."""
import sys

from zerover.gui import main

if __name__ == "__main__":
    sys.exit(main())
