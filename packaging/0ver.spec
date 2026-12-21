# -*- mode: python ; coding: utf-8 -*-
"""
PyInstaller spec for the standalone Windows program: dist/0ver-vX.Y.Z.exe

Build:  pyinstaller packaging/0ver.spec --noconfirm --clean
"""
import os
import sys

from PyInstaller.utils.win32.versioninfo import (
    FixedFileInfo, StringFileInfo, StringStruct, StringTable, VarFileInfo, VarStruct, VSVersionInfo)

ROOT = os.path.abspath(os.path.join(SPECPATH, ".."))
sys.path.insert(0, ROOT)

import zerover

NUMBERS = tuple(int(n) for n in zerover.__version__.split(".")) + (0,)

version_info = VSVersionInfo(
    ffi=FixedFileInfo(filevers=NUMBERS, prodvers=NUMBERS),
    kids=[
        StringFileInfo([StringTable("040904B0", [
            StringStruct("CompanyName", zerover.__author__),
            StringStruct("FileDescription", f"{zerover.__app_name__} - {zerover.__description__}"),
            StringStruct("FileVersion", zerover.__version__),
            StringStruct("InternalName", zerover.__app_name__),
            StringStruct("LegalCopyright", f"{zerover.__copyright__} - {zerover.__license__}"),
            StringStruct("OriginalFilename", f"0ver-v{zerover.__version__}.exe"),
            StringStruct("ProductName", zerover.__app_name__),
            StringStruct("ProductVersion", zerover.__version__),
        ])]),
        VarFileInfo([VarStruct("Translation", [0x0409, 1200])]),
    ],
)

a = Analysis(
    [os.path.join(ROOT, "0ver.py")],
    pathex=[ROOT],
    datas=[(os.path.join(ROOT, "zerover", "languages.json"), "zerover")],
    excludes=["tkinter", "_tkinter", "IPython", "numpy", "pandas", "matplotlib", "PIL", "pytest", "rich"],
)
exe = EXE(
    PYZ(a.pure), a.scripts, a.binaries, a.datas, [],
    name=f"0ver-v{zerover.__version__}",
    icon=os.path.join(SPECPATH, "icon.ico"),
    version=version_info,
    console=True,
    uac_admin=True,  # physical drives need administrator rights: ask for them at start
    upx=False,
)
