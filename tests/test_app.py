"""Console sessions on a disk image, with the Windows layer replaced."""
import builtins
import contextlib
import json
import pathlib
import re
import string
import struct
import types

import pytest

from zerover import __version__, app, engine, i18n, winapi

MB = 1024 * 1024


class Lab:
    """A fake PhysicalDrive1 backed by an image."""

    def __init__(self, tmp_path, monkeypatch):
        self.image = tmp_path / "disk.img"
        self.folder = tmp_path
        self.monkeypatch = monkeypatch
        self.present = True
        self.system = {0}
        self.locked = 0
        self.busy = False
        self.volumes = 0
        self.late_write = 0
        self.log_disks = ()
        lab = self
        monkeypatch.chdir(tmp_path)

        class FakeDrive(winapi.Drive):
            path = property(lambda _: str(lab.image))

        self.make = FakeDrive

        @contextlib.contextmanager
        def lock(index):
            if lab.busy:
                raise winapi.VolumeBusy("E:", "access denied")
            lab.locked += 1
            if lab.late_write:                      # what NTFS does while being dismounted
                with open(lab.image, "r+b") as f:
                    f.seek(lab.late_write)
                    f.write(b"metadata")
            yield types.SimpleNamespace(count=lab.volumes)

        for name, value in {
            "IS_WINDOWS": True, "disable_quickedit": lambda: None, "is_admin": lambda: True,
            "system_disks": lambda: lab.system, "same_drive": lambda d: lab.present,
            "LockedVolumes": lock, "windows_directory": lambda: "",
            "disks_of_path": lambda p: lab.log_disks,
        }.items():
            monkeypatch.setattr(winapi, name, value)

    def run(self, *answers, data=None, **drive):
        if data is not None:
            self.image.write_bytes(data)
        self.drive = self.make(1, self.image.stat().st_size, 512, "ACME Disk", "SN42", "USB", **drive)
        self.monkeypatch.setattr(winapi, "list_drives", lambda: ([self.drive], []))
        queue = list(answers)
        self.monkeypatch.setattr(builtins, "input", lambda prompt="": print(prompt) or queue.pop(0))
        code = app.main([])
        assert not queue, f"unused answers: {queue}"
        return code

    def log(self, name="t.log"):
        return (self.folder / name).read_text(encoding="utf-8")


@pytest.fixture
def lab(tmp_path, monkeypatch):
    return Lab(tmp_path, monkeypatch)


DATA = bytes(MB) + b"secret" + bytes(2 * MB - 6)


def test_clean_drive(lab):
    assert lab.run("2", "1", "t.log", "1", "y", data=bytes(2 * MB)) == 0
    log = lab.log()
    assert "ALL SECTORS OF THE DRIVE ARE ZERO." in log
    assert "Model: ACME Disk" in log and "Serial number: SN42" in log and f"0ver v{__version__}" in log


def test_wipe_and_verification_in_italian(lab):
    assert lab.run("1", "1", "t.log", "1", "s", "s", "physicaldrive1", data=DATA) == 0
    log = lab.log()
    assert f"Offset {MB} NON ZERO" in log                       # detailed mode works in Italian too
    assert f"Offset {MB} - {MB + 511} riscritto a zero (1 settori)" in log
    assert "AZZERAMENTO VERIFICATO" in log and "TUTTI I SETTORI DEL DISCO SONO A ZERO" in log
    assert not any(lab.image.read_bytes()) and lab.locked == 1


def test_sectors_written_after_the_scan_are_wiped_too(lab):
    lab.volumes, lab.late_write = 1, 5120
    lab.run("2", "1", "t.log", "1", "y", "y", "PhysicalDrive1", data=DATA)
    log = lab.log()
    assert not any(lab.image.read_bytes())
    assert "read-back of the whole drive" in log and "1 more sectors to wipe" in log
    assert log.rstrip().endswith("ALL SECTORS OF THE DRIVE ARE ZERO.")


@pytest.mark.parametrize("answers", [["n"], ["y", "no"], ["y", "PhysicalDrive2"], ["y", ""]])
def test_nothing_is_written_without_full_confirmation(lab, answers):
    lab.run("2", "1", "t.log", "2", "y", *answers, data=DATA)
    assert lab.image.read_bytes() == DATA and lab.locked == 0
    assert "THE DRIVE CONTAINS NON-ZERO SECTORS" in lab.log()
    assert "Offset" not in lab.log()                            # summary mode


@pytest.mark.parametrize("system", [{1}, set()])                # system disk, or unknown
def test_system_disk_is_never_wiped(lab, system, capsys):
    lab.system = system
    lab.run("2", "1", "t.log", "2", "y", data=DATA)
    assert lab.image.read_bytes() == DATA and "system disk" in capsys.readouterr().out


def test_read_only_drive(lab, capsys):
    lab.run("2", "1", "t.log", "2", "y", data=DATA, writable=False)
    assert lab.image.read_bytes() == DATA and "READ-ONLY" in capsys.readouterr().out


def test_replaced_drive(lab):
    lab.present = False
    lab.run("2", "1", "t.log", "2", "y", "y", "PhysicalDrive1", data=DATA)
    assert lab.image.read_bytes() == DATA and "has been replaced" in lab.log()


def test_volume_in_use(lab):
    lab.busy = True
    lab.run("2", "1", "t.log", "2", "y", "y", "PhysicalDrive1", data=DATA)
    assert lab.image.read_bytes() == DATA and "in use" in lab.log()


def test_unreadable_drive_is_not_certified(lab, monkeypatch):
    from tests.faulty import FaultyFile
    monkeypatch.setattr(engine, "_open", lambda p, m: FaultyFile(p, m, bad_read=[7]))
    lab.run("2", "1", "t.log", "1", "y", "n", data=bytes(MB))
    log = lab.log()
    assert "NOT CERTIFIABLE" in log and "ARE ZERO" not in log
    assert f"Offset {7 * 512} - {8 * 512 - 1} UNREADABLE" in log


def test_interrupted_scan(lab, monkeypatch):
    original = engine.examine

    def interrupting(f, offset, *a):
        if offset == 3 * MB:
            interrupted.append(1)
        return original(f, offset, *a)

    interrupted = []
    monkeypatch.setattr(engine, "examine", interrupting)
    flag = engine.interrupt_flag

    @contextlib.contextmanager
    def patched():
        with flag() as stop:
            class Stop:
                is_set = staticmethod(lambda: bool(interrupted) or stop.is_set())
            yield Stop
    monkeypatch.setattr(engine, "interrupt_flag", patched)
    lab.run("2", "1", "t.log", "1", "y", data=bytes(200 * MB))
    log = lab.log()
    assert "INCOMPLETE SCAN" in log and "ARE ZERO" not in log


def test_existing_log_is_kept(lab):
    (lab.folder / "old.log").write_text("evidence")
    lab.run("2", "1", "old.log", "new.log", "2", "y", data=bytes(MB))
    assert lab.log("old.log") == "evidence" and "ARE ZERO" in lab.log("new.log")


def test_log_cannot_be_on_the_target(lab, monkeypatch):
    places = iter([(1,), (0,)])
    monkeypatch.setattr(winapi, "disks_of_path", lambda p: next(places))
    lab.run("2", "1", "bad.log", "t.log", "2", "y", data=bytes(MB))
    assert not (lab.folder / "bad.log").exists() and "ARE ZERO" in lab.log()


def test_translations():
    root = pathlib.Path(app.__file__).parent
    table = json.loads((root / "languages.json").read_text(encoding="utf-8"))
    source = "".join(p.read_text(encoding="utf-8") for p in root.rglob("*.py"))
    assert set(re.findall(r"""\bT\(\s*["'](\w+)["']""", source)) <= set(table)
    assert [key for key in table if not re.search(rf"""["']{key}["']""", source)] == []  # none left over

    def fields(text):
        return sorted((name, spec) for _, name, spec, _ in string.Formatter().parse(text) if name is not None)
    for key, entry in table.items():
        assert set(entry) == {"it", "en"}, key
        assert fields(entry["it"]) == fields(entry["en"]), key
    i18n.set_language("en")


def test_format_size():
    assert [app.format_size(n) for n in (0, 1023, 1024, 5 * MB, 1000204886016, 2 ** 50)] == \
        ["0 B", "1023 B", "1.00 KB", "5.00 MB", "931.51 GB", "1024.00 TB"]


def test_windows_structures():
    geometry = struct.pack("<qIIII", 1000, 12, 255, 63, 4096)
    assert winapi.parse_geometry(geometry) == 4096
    text = b"ACME    \0Disk 1TB  \0r1\0  SN42 \0"
    descriptor = struct.pack("<IIBBBBIIIIII", 40, 100, 0, 0, 0, 0, 36, 45, 56, 59, 7, 0)[:36] + text
    assert winapi.parse_descriptor(descriptor) == ("ACME Disk 1TB", "SN42", "USB")
    extents = struct.pack("<I4x", 2) + struct.pack("<I4xqq", 3, 0, 1) + struct.pack("<I4xqq", 1, 0, 1)
    assert winapi.parse_extents(extents) == (1, 3)
