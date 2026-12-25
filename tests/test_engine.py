import random
import signal
import threading
import tracemalloc

import pytest

from tests.faulty import FaultyFile
from zerover import engine

MB = 1024 * 1024


def image(tmp_path, size, spots=()):
    data = bytearray(size)
    for offset, content in spots:
        data[offset:offset + len(content)] = content
    path = tmp_path / "disk.img"
    path.write_bytes(data)
    return str(path)


def scan(path, size, sector=512, workers=3, stop=None, **kw):
    return engine.scan(path, size, sector, workers, stop or threading.Event(), **kw)


def break_sectors(monkeypatch, **kw):
    monkeypatch.setattr(engine, "_open", lambda path, mode: FaultyFile(path, mode, **kw))


def test_clean_drive_is_certified(tmp_path):
    r = scan(image(tmp_path, 5 * MB + 1536), 5 * MB + 1536)
    assert r.all_zero and r.complete and r.processed == 5 * MB + 1536


@pytest.mark.parametrize("sector", [512, 4096])
def test_ranges_match_a_naive_scan(tmp_path, sector):
    rng = random.Random(1)
    size = 6 * MB + 3 * sector
    spots = [(rng.randrange(size - 5000), bytes([rng.randrange(1, 256)]) * rng.randrange(1, 5000)) for _ in range(300)]
    path = image(tmp_path, size, spots + [(0, b"x"), (size - 1, b"x"), (MB - 1, b"xx")])
    data = open(path, "rb").read()
    expected = {o for o in range(0, size, sector) if any(data[o:o + sector])}
    r = scan(path, size, sector)
    found = [o for start, length in r.nonzero for o in range(start, start + length, sector)]
    assert found == sorted(expected)          # same sectors, in order, no duplicates
    assert r.nonzero.sectors(sector) == len(expected)
    assert all(a + n < b for (a, n), (b, _) in zip(list(r.nonzero), list(r.nonzero)[1:]))  # merged


def test_unknown_size_is_refused(tmp_path):
    with pytest.raises(ValueError):
        scan(image(tmp_path, MB, [(0, b"data")]), 0)


def test_unreadable_sectors_are_never_reported_as_zero(tmp_path, monkeypatch):
    path = image(tmp_path, 4 * MB, [(MB + 512, b"x")])
    break_sectors(monkeypatch, bad_read=[2049 + 5, 2049 + 6])
    r = scan(path, 4 * MB)
    assert list(r.unreadable) == [(2054 * 512, 1024)]   # only the bad sectors, not the whole block
    assert list(r.nonzero) == [(MB + 512, 512)]         # data in the same block is still found
    assert r.complete and not r.all_zero


def test_drive_shorter_than_declared(tmp_path):
    r = scan(image(tmp_path, MB), 3 * MB)
    assert not r.all_zero and list(r.unreadable) == [(MB, 2 * MB)]


def test_disconnected_drive_stops_the_scan(tmp_path):
    r = scan(image(tmp_path, MB), 50 * MB, still_present=lambda: False)
    assert r.status == engine.FAILED and not r.complete and not r.all_zero


def test_missing_drive(tmp_path):
    r = scan(str(tmp_path / "none"), MB)
    assert r.status == engine.FAILED and not r.all_zero


def test_interrupted_scan_is_not_certified(tmp_path):
    stop = threading.Event()
    r = scan(image(tmp_path, 40 * MB), 40 * MB, stop=stop,
             on_progress=lambda o, n, res: res.processed >= 5 * MB and stop.set())
    assert r.status == engine.INTERRUPTED and r.processed == 5 * MB
    assert not r.complete and not r.all_zero


def test_ctrl_c_becomes_a_flag():
    with engine.interrupt_flag() as stop:
        signal.raise_signal(signal.SIGINT)
        assert stop.is_set()
    with pytest.raises(KeyboardInterrupt):
        signal.raise_signal(signal.SIGINT)


def test_memory_does_not_grow_with_the_data(tmp_path):
    path = tmp_path / "full.img"
    path.write_bytes(b"\xff" * (64 * MB))
    tracemalloc.start()
    r = scan(str(path), 64 * MB, workers=2)
    peak = tracemalloc.get_traced_memory()[1]
    # The whole drive is one range: it is wiped in 1 MB requests, not in one 64 MB buffer
    w = engine.wipe(str(path), r.nonzero, 512, threading.Event())
    tracemalloc.stop()
    assert list(r.nonzero) == [(0, 64 * MB)]
    assert peak < 20 * MB and w.written == 64 * MB
    assert not any(path.read_bytes())


def test_wipe_touches_only_the_requested_ranges(tmp_path):
    path = image(tmp_path, 3 * MB, [(0, b"KEEP"), (MB - 512, b"A" * 1024), (2 * MB, b"B")])
    targets = engine.Ranges()
    targets.add(MB - 512, 1024)
    targets.add(2 * MB, 512)
    log = []
    w = engine.wipe(path, targets, 512, threading.Event(), on_written=lambda *a: log.append(a))
    data = open(path, "rb").read()
    assert w.status == engine.COMPLETED and w.written == 1536 and log == list(targets)
    assert len(data) == 3 * MB and data[:4] == b"KEEP" and not any(data[4:])
    assert engine.verify(path, targets, 512, threading.Event()).all_zero


def test_write_errors_do_not_stop_the_rest(tmp_path, monkeypatch):
    path = image(tmp_path, 3 * MB, [(0, b"\x01" * 3 * MB)])
    r = scan(path, 3 * MB)
    break_sectors(monkeypatch, bad_write=[3000])
    w = engine.wipe(path, r.nonzero, 512, threading.Event())
    assert list(w.failed) == [(3000 * 512, 512)] and w.written == 3 * MB - 512
    check = engine.verify(path, r.nonzero, 512, threading.Event())
    assert list(check.nonzero) == [(3000 * 512, 512)] and not check.all_zero


def test_drive_refusing_all_writes_is_abandoned(tmp_path, monkeypatch):
    size = 5 * MB
    path = image(tmp_path, size, [(0, b"\x01" * size)])
    r = scan(path, size)
    monkeypatch.setattr(engine, "MAX_FAILED_BLOCKS", 2)
    break_sectors(monkeypatch, bad_write=range(size // 512))
    w = engine.wipe(path, r.nonzero, 512, threading.Event())
    assert w.status == engine.FAILED and w.written == 0


def test_verify_detects_a_drive_that_ignores_writes(tmp_path):
    path = image(tmp_path, MB, [(4096, b"data")])
    r = scan(path, MB)
    check = engine.verify(path, r.nonzero, 512, threading.Event())
    assert check.complete and not check.all_zero


def test_growth():
    r = engine.Ranges()
    r.add(0, 512)
    new, seen = r.growth()
    assert new == [(0, 512)]
    r.add(512, 512)            # extends the last range
    r.add(4096, 512)
    r.add(8192, 1024)
    new, seen = r.growth(seen)
    assert new == [(512, 512), (4096, 512), (8192, 1024)]
    assert r.growth(seen) == ([], seen)


def test_merged():
    a, b = engine.Ranges(), engine.Ranges()
    a.add(0, 512)
    a.add(4096, 512)
    b.add(512, 512)
    assert list(engine.merged(a, b)) == [(0, 1024), (4096, 512)]
