"""The desktop interface on a disk image, with the Windows layer replaced (Qt offscreen)."""
import contextlib
import os
import time
import types

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
QtWidgets = pytest.importorskip("PyQt6.QtWidgets")

from zerover import i18n, winapi  # noqa: E402
from zerover.gui import theme, widgets  # noqa: E402
from zerover.gui import window as gui  # noqa: E402

MB = 1024 * 1024
DATA = bytes(MB) + b"secret" + bytes(3 * MB - 6)


@pytest.fixture(scope="module")
def app():
    application = QtWidgets.QApplication.instance() or QtWidgets.QApplication([])
    theme.apply(application)
    return application


class Fake:
    def __init__(self, tmp_path, monkeypatch):
        self.image = tmp_path / "disk.img"
        self.image.write_bytes(DATA)
        self.system = {0}
        self.locked = 0
        fake = self

        class Drive(winapi.Drive):
            path = property(lambda d: str(fake.image) if d.index == 1 else d.__dict__.get("_p", "x"))

        self.drives = [Drive(0, 500 * 1024 ** 3, 512, "Samsung SSD 990 PRO 1TB", "S7KNNJ0W", "NVMe",
                             system=True, mount_points=["C:"]),
                       Drive(1, len(DATA), 512, "SanDisk Ultra USB 3.0", "4C530001", "USB", mount_points=["E:"])]

        @contextlib.contextmanager
        def lock(index):
            fake.locked += 1
            yield types.SimpleNamespace(count=0)

        for name, value in {"IS_WINDOWS": True, "is_admin": lambda: True, "system_disks": lambda: fake.system,
                            "same_drive": lambda d: True, "LockedVolumes": lock, "windows_directory": lambda: "",
                            "disks_of_path": lambda p: (), "list_drives": lambda: (fake.drives, [])}.items():
            monkeypatch.setattr(winapi, name, value)
        i18n.set_language("en")


def wait(app, condition, timeout=30):
    end = time.monotonic() + timeout
    while not condition():
        app.processEvents()
        time.sleep(0.005)
        assert time.monotonic() < end, "timeout"
    app.processEvents()


def scan(app, tmp_path, w, index=1):
    w.select(w.drives[index])
    w.log_path, w.log_custom = str(tmp_path / "gui.log"), True
    w.start_button.click()
    wait(app, lambda: w.worker is None and w.scan is not None)


def banner(w):
    return " ".join(text for _, text in w.banner.lines)


def test_scan_wipe_verify(app, tmp_path, monkeypatch):
    fake = Fake(tmp_path, monkeypatch)
    w = gui.MainWindow()
    w.show()
    assert len(w.card_widgets) == 2 and not w.start_button.isEnabled()
    scan(app, tmp_path, w)
    assert "THE DRIVE CONTAINS NON-ZERO SECTORS" in banner(w)
    assert w.tiles["tile_nonzero"].value.text() == "1"
    assert w.map.counts()[widgets.DATA] == 1         # only the cell holding the data, not its whole block
    assert w.wipe_button.isVisible() and w.wipe_button.isEnabled() and not w.language.isEnabled()

    monkeypatch.setattr(gui.WipeDialog, "ask", classmethod(lambda cls, *a: True))
    w.wipe_button.click()
    wait(app, lambda: w.worker is None and w.wiped)
    assert banner(w).endswith("ALL SECTORS OF THE DRIVE ARE ZERO.") and "WIPE VERIFIED" in banner(w)
    assert not any(fake.image.read_bytes()) and fake.locked == 1 and not w.wipe_button.isVisible()
    assert w.map.counts()[widgets.DATA] == 0 and w.map.counts()[widgets.VERIFIED] == 1
    assert "Offset 1048576 - 1049087 rewritten to zero" in (tmp_path / "gui.log").read_text(encoding="utf-8")

    w.new_button.click()
    assert w.stack.currentIndex() == 0 and w.language.isEnabled() and w.log is None
    w.close()


def test_cancelled_wipe_writes_nothing(app, tmp_path, monkeypatch):
    fake = Fake(tmp_path, monkeypatch)
    w = gui.MainWindow()
    w.show()
    scan(app, tmp_path, w)
    monkeypatch.setattr(gui.WipeDialog, "ask", classmethod(lambda cls, *a: False))
    w.wipe_button.click()
    assert w.worker is None and fake.image.read_bytes() == DATA and fake.locked == 0
    w.close()


def test_system_disk_cannot_be_wiped(app, tmp_path, monkeypatch):
    fake = Fake(tmp_path, monkeypatch)
    fake.system = {1}
    w = gui.MainWindow()
    w.show()
    scan(app, tmp_path, w)
    assert w.wipe_button.isVisible() and not w.wipe_button.isEnabled()
    assert "system disk" in w.blocker.text()
    w.close()


def test_existing_log_is_refused(app, tmp_path, monkeypatch):
    Fake(tmp_path, monkeypatch)
    (tmp_path / "gui.log").write_text("evidence")
    shown = []
    monkeypatch.setattr(QtWidgets.QMessageBox, "warning", lambda *a: shown.append(a[2]))
    w = gui.MainWindow()
    w.show()
    w.select(w.drives[1])
    w.log_path, w.log_custom = str(tmp_path / "gui.log"), True
    w.start_button.click()
    assert shown and "already exists" in shown[0] and w.stack.currentIndex() == 0
    assert (tmp_path / "gui.log").read_text() == "evidence"
    w.close()


def test_wipe_dialog_needs_the_drive_name(app, tmp_path, monkeypatch):
    fake = Fake(tmp_path, monkeypatch)
    from zerover import engine
    found = engine.Ranges()
    found.add(0, 512)
    result = engine.ScanResult(MB, 512, found, engine.Ranges(), processed=MB)
    dialog = gui.WipeDialog(fake.drives[1], result)
    for text, ok in (("", False), ("PhysicalDrive0", False), ("physicaldrive1", True), (" PhysicalDrive1 ", True)):
        dialog.entry.setText(text)
        assert dialog.go.isEnabled() is ok


def test_language_switch(app, tmp_path, monkeypatch):
    Fake(tmp_path, monkeypatch)
    w = gui.MainWindow()
    w.show()
    w.select(w.drives[1])
    w.language.setCurrentIndex(0)
    assert w.start_button.text() == "Avvia scansione" and w.card_widgets[0].property("selected") is not True
    assert w.card_widgets[1].property("selected") is True
    w.language.setCurrentIndex(1)
    assert w.start_button.text() == "Start scan"
    w.close()
