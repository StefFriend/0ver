"""
End-to-end test on a real Windows drive: a small virtual disk (VHD) that is
created, attached, partitioned and formatted for the occasion.

It needs administrator rights and runs only with ZEROVER_VHD_TEST=1 (set by the
CI workflows). ZEROVER_EXE makes it drive the standalone executable instead of
the Python sources.
"""
import os
import pathlib
import subprocess
import sys
import time

import pytest

from zerover import app, engine, winapi, workflow

pytestmark = pytest.mark.skipif(
    sys.platform != "win32" or os.environ.get("ZEROVER_VHD_TEST") != "1",
    reason="requires Windows, administrator rights and ZEROVER_VHD_TEST=1")

ROOT = pathlib.Path(__file__).resolve().parent.parent
SECRET = b"0VER-SECRET-EVIDENCE" * 400


def run(*command, **kw):
    done = subprocess.run(command, capture_output=True, timeout=300, **kw)
    out = done.stdout.decode("utf-8", "replace") + done.stderr.decode("utf-8", "replace")
    print(out)
    assert done.returncode == 0, out
    return out


def diskpart(tmp_path, *lines):
    script = tmp_path / "diskpart.txt"
    script.write_text("\n".join(lines) + "\n")
    run("diskpart", "/s", str(script))


def powershell(command):
    return run("powershell", "-NoProfile", "-Command", command).strip()


@pytest.fixture
def vhd(tmp_path):
    """(drive, drive letter) of a freshly formatted 64 MB disk holding a file."""
    image = tmp_path / "test.vhd"
    diskpart(tmp_path, f'create vdisk file="{image}" maximum=64 type=fixed', f'select vdisk file="{image}"',
             "attach vdisk", "create partition primary", "format fs=ntfs quick label=ZEROVER", "assign")
    try:
        index = int(powershell(f"(Get-DiskImage -ImagePath '{image}' | Get-Disk).Number"))
        drive = next(d for d in winapi.list_drives()[0] if d.index == index)
        assert drive.size == 64 * 1024 * 1024 and drive.mount_points
        letter = drive.mount_points[0]
        with open(f"{letter}\\secret.txt", "wb") as f:
            f.write(SECRET)
            f.flush()
            os.fsync(f.fileno())
        yield drive, letter
    finally:
        diskpart(tmp_path, f'select vdisk file="{image}"', "detach vdisk")


def content(drive):
    data = b""
    with open(drive.path, "rb", buffering=0) as f:
        while len(data) < drive.size:
            data += f.read(min(1024 * 1024, drive.size - len(data)))
    return data


def session(tmp_path, drive, *answers):
    """Run the program as a user would and return its log."""
    log = tmp_path / f"run{len(list(tmp_path.glob('run*.log')))}.log"
    number = [d.index for d in winapi.list_drives()[0]].index(drive.index) + 1
    exe = os.environ.get("ZEROVER_EXE")
    command = [exe] if exe else [sys.executable, str(ROOT / "0ver.py"), "--cli"]
    lines = ["2", str(number), str(log), "1", "y", *answers]
    run(*command, input=("\n".join(lines) + "\n").encode())
    text = log.read_text(encoding="utf-8")
    print(text)
    return text


def test_drive_details(vhd):
    drive, letter = vhd
    assert drive.sector_size == 512 and "Virtual" in drive.model and drive.writable and not drive.system
    assert drive.index in winapi.disks_of_path(f"{letter}\\any.log")
    system = winapi.system_disks()
    assert system and drive.index not in system
    assert set(winapi.disks_of_path(winapi.windows_directory())) <= system
    assert winapi.same_drive(drive)


def test_scan_wipe_verify(vhd, tmp_path):
    drive, _ = vhd
    assert SECRET[:512] in content(drive)
    log = session(tmp_path, drive, "y", f"PhysicalDrive{drive.index}")
    assert "THE DRIVE CONTAINS NON-ZERO SECTORS" in log
    assert "WIPE VERIFIED" in log and "ALL SECTORS OF THE DRIVE ARE ZERO" in log and "ERROR" not in log
    data = content(drive)
    left = engine.nonzero_ranges(data, 0, 512)
    assert left == [], [(offset, data[offset:offset + 512]) for offset, _ in left[:4]]
    # An independent second run certifies the drive without writing anything
    again = session(tmp_path, drive)
    assert "ALL SECTORS OF THE DRIVE ARE ZERO." in again and "WIPE" not in again


def test_volume_in_use_is_left_untouched(vhd, tmp_path):
    drive, letter = vhd
    with open(f"{letter}\\secret.txt", "rb"):
        log = session(tmp_path, drive, "y", f"PhysicalDrive{drive.index}")
    assert "is in use and cannot be locked" in log and "WIPE" not in log
    with open(f"{letter}\\secret.txt", "rb") as f:
        assert f.read() == SECRET


def test_windows_refuses_writes_to_a_mounted_volume(vhd):
    """The reason why volumes have to be locked and dismounted first."""
    drive, letter = vhd
    offset = int(powershell(f"(Get-Partition -DriveLetter {letter[0]}).Offset"))
    with open(drive.path, "r+b", buffering=0) as f:
        f.seek(offset + 1024 * 1024)
        with pytest.raises(OSError):
            f.write(bytes(512))


def test_system_disk_is_refused(tmp_path, monkeypatch, capsys):
    index = min(winapi.system_disks())
    drive = winapi.read_drive(index)
    found = engine.Ranges()
    found.add(0, 512)
    scan = engine.ScanResult(drive.size, 512, found, engine.Ranges(), processed=drive.size)
    monkeypatch.setattr(engine, "wipe", lambda *a, **k: pytest.fail("the system disk must never be written"))
    monkeypatch.setattr("builtins.input", lambda *_: pytest.fail("no confirmation must be asked"))
    log = workflow.Log(str(tmp_path / "x.log"), 512, True)
    app.offer_wipe(drive, scan, log, app.ConsoleUI(512))
    log.close()
    assert "0ver" in capsys.readouterr().out


def test_desktop_interface(vhd, tmp_path, monkeypatch):
    """Scan, wipe and verification driven through the window, on the real drive."""
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PyQt6 import QtWidgets

    from zerover import i18n
    from zerover.gui import theme, window

    drive, _ = vhd
    app = QtWidgets.QApplication.instance() or QtWidgets.QApplication([])
    theme.apply(app)
    i18n.set_language("en")
    w = window.MainWindow()
    w.show()

    def wait(condition):
        end = time.monotonic() + 300
        while not condition():
            app.processEvents()
            time.sleep(0.01)
            assert time.monotonic() < end, "timeout"

    card = next(c for c in w.card_widgets if c.drive.index == drive.index)
    card.clicked.emit(card.drive)
    w.log_path, w.log_custom = str(tmp_path / "gui.log"), True
    w.start_button.click()
    wait(lambda: w.worker is None and w.scan is not None)
    verdict = " ".join(text for _, text in w.banner.lines)
    assert "THE DRIVE CONTAINS NON-ZERO SECTORS" in verdict and w.wipe_button.isEnabled()

    monkeypatch.setattr(window.WipeDialog, "ask", classmethod(lambda cls, *a: True))
    w.wipe_button.click()
    wait(lambda: w.worker is None and w.wiped)
    verdict = " ".join(text for _, text in w.banner.lines)
    print((tmp_path / "gui.log").read_text(encoding="utf-8"))
    assert verdict.endswith("ALL SECTORS OF THE DRIVE ARE ZERO."), verdict
    assert not any(content(drive))
    w.close()
