"""Desktop interface (PyQt6)."""
import argparse
import os
import sys

from zerover import __app_name__, __description__, __version__, winapi


def main(argv=None):
    parser = argparse.ArgumentParser(prog=__app_name__, description=__description__)
    parser.add_argument("--version", action="version", version=f"{__app_name__} {__version__}")
    parser.add_argument("--language", choices=["it", "en"])
    parser.add_argument("--screenshot", help=argparse.SUPPRESS)   # save the window as PNG and quit
    args, qt_args = parser.parse_known_args(argv)

    from PyQt6 import QtCore, QtGui, QtWidgets

    from zerover.gui import theme
    from zerover.gui.window import MainWindow, resource
    from zerover.i18n import T, set_language

    if sys.platform == "win32":
        # own taskbar icon instead of the Python one
        import ctypes
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("StefFriend.0ver")
    app = QtWidgets.QApplication([sys.argv[0], *qt_args])
    app.setApplicationName(__app_name__)
    app.setApplicationVersion(__version__)
    app.setWindowIcon(QtGui.QIcon(resource("icon.png")))
    theme.apply(app)
    set_language(args.language or ("it" if QtCore.QLocale.system().name().startswith("it") else "en"))

    if args.screenshot and not os.path.exists(resource("icon.png")):
        return 3                                      # the package was built without its resources
    if not winapi.IS_WINDOWS:
        if not args.screenshot:
            QtWidgets.QMessageBox.critical(None, __app_name__, T("windows_only"))
        return 1
    window = MainWindow()
    window.show()
    if args.screenshot:
        def capture():
            window.grab().save(args.screenshot)
            app.quit()
        QtCore.QTimer.singleShot(1500, capture)
    return app.exec()
