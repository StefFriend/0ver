# -*- mode: python ; coding: utf-8 -*-
"""
PyInstaller spec for the standalone Windows programs, in dist/:
  0ver-vX.Y.Z.exe       desktop interface
  0ver-cli-vX.Y.Z.exe   console interface

Build:  pyinstaller packaging/0ver.spec --noconfirm --clean
"""
import os
import sys

if sys.platform == "win32":
    from PyInstaller.utils.win32.versioninfo import (
        FixedFileInfo, StringFileInfo, StringStruct, StringTable, VarFileInfo, VarStruct, VSVersionInfo)

ROOT = os.path.abspath(os.path.join(SPECPATH, ".."))
sys.path.insert(0, ROOT)

import zerover

NUMBERS = tuple(int(n) for n in zerover.__version__.split(".")) + (0,)


def version_info(description, filename):
    return VSVersionInfo(
        ffi=FixedFileInfo(filevers=NUMBERS, prodvers=NUMBERS),
        kids=[
            StringFileInfo([StringTable("040904B0", [
                StringStruct("CompanyName", zerover.__author__),
                StringStruct("FileDescription", description),
                StringStruct("FileVersion", zerover.__version__),
                StringStruct("InternalName", zerover.__app_name__),
                StringStruct("LegalCopyright", f"{zerover.__copyright__} - {zerover.__license__}"),
                StringStruct("OriginalFilename", filename),
                StringStruct("ProductName", zerover.__app_name__),
                StringStruct("ProductVersion", zerover.__version__),
            ])]),
            VarFileInfo([VarStruct("Translation", [0x0409, 1200])]),
        ],
    )


DATAS = [(os.path.join(ROOT, "zerover", "languages.json"), "zerover"),
         (os.path.join(ROOT, "zerover", "resources"), os.path.join("zerover", "resources"))]
EXCLUDES = ["tkinter", "_tkinter", "IPython", "numpy", "pandas", "matplotlib", "PIL", "pytest", "rich"]


def program(script, name, description, console, excludes=()):
    a = Analysis([os.path.join(SPECPATH, script)], pathex=[ROOT], datas=DATAS,
                 excludes=EXCLUDES + list(excludes))
    # Not needed by a widgets application: software OpenGL, shader compiler, Qt's own translations
    unused = ("opengl32sw.dll", "d3dcompiler_47.dll")
    a.binaries = [b for b in a.binaries if os.path.basename(b[0]).lower() not in unused]
    a.datas = [d for d in a.datas if "translations" not in d[0].replace("\\", "/").split("/")]
    filename = f"{name}-v{zerover.__version__}"
    return EXE(
        PYZ(a.pure), a.scripts, a.binaries, a.datas, [],
        name=filename,
        icon=os.path.join(SPECPATH, "icon.ico"),
        version=version_info(description, filename + ".exe") if sys.platform == "win32" else None,
        console=console,
        uac_admin=True,  # physical drives need administrator rights: ask for them at start
        upx=False,
    )


gui = program("launch_gui.py", "0ver", f"{zerover.__app_name__} - {zerover.__description__}", console=False)
cli = program("launch_cli.py", "0ver-cli", f"{zerover.__app_name__} (console) - {zerover.__description__}",
              console=True, excludes=["PyQt6"])
