"""PyInstaller entry point: console interface (0ver-cli-vX.Y.Z.exe)."""
import sys

from zerover.app import main

if __name__ == "__main__":
    sys.exit(main())
