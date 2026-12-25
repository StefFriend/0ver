"""
Scan, wipe and verification engine.

Works on any path that can be opened as a binary file (a physical drive or a
disk image) and does not depend on Windows, so it can be tested everywhere.

Two rules hold throughout:
  * an area that could not be read is never reported as zero;
  * results are stored as byte ranges, not as lists of sectors, so memory does
    not grow with the amount of data found on the drive.
"""
import concurrent.futures
import contextlib
import os
import signal
import threading
import time
from array import array
from collections import deque
from dataclasses import dataclass, field

BLOCK_SIZE = 1024 * 1024      # bytes per read/write request
RETRY_SIZE = 64 * 1024        # first subdivision of a block that failed
MAX_FAILED_BLOCKS = 64        # consecutive blocks refusing every write before giving up

COMPLETED = "completed"
INTERRUPTED = "interrupted"
FAILED = "failed"

_ZEROS = bytes(BLOCK_SIZE)


class DeviceLost(OSError):
    """The drive disappeared, or is no longer the one that was selected."""


class Ranges:
    """Ordered (start, length) byte ranges; contiguous additions are merged."""

    def __init__(self, on_closed=None):
        self._starts = array("Q")
        self._lengths = array("Q")
        self._on_closed = on_closed
        self.total = 0

    def add(self, start, length):
        if length <= 0:
            return
        self.total += length
        if self._starts and self._starts[-1] + self._lengths[-1] == start:
            self._lengths[-1] += length
            return
        self.close()
        self._starts.append(start)
        self._lengths.append(length)

    def close(self):
        """Report the last range, which cannot grow any more."""
        if self._on_closed and self._starts:
            self._on_closed(self._starts[-1], self._lengths[-1])

    def growth(self, seen=(0, 0)):
        """
        Ranges added since `seen`, a token returned by an earlier call:
        returns (list of (start, length), new token).
        """
        count, last = seen
        new = []
        if 0 < count <= len(self._starts) and self._lengths[count - 1] > last:
            new.append((self._starts[count - 1] + last, self._lengths[count - 1] - last))
        new += zip(self._starts[count:], self._lengths[count:])
        return new, (len(self._starts), self._lengths[-1] if self._lengths else 0)

    def sectors(self, sector_size):
        return sum(-(-n // sector_size) for n in self._lengths)

    def __iter__(self):
        return iter(zip(self._starts, self._lengths))

    def __len__(self):
        return len(self._starts)


def merged(*groups):
    """One Ranges with the content of several non-overlapping ones, sorted by offset."""
    result = Ranges()
    for start, length in sorted(item for group in groups for item in group):
        result.add(start, length)
    return result


@dataclass
class ScanResult:
    total_size: int
    sector_size: int
    nonzero: Ranges
    unreadable: Ranges
    processed: int = 0
    status: str = COMPLETED
    error: str = ""
    elapsed: float = 0.0

    @property
    def complete(self):
        return self.status == COMPLETED and self.total_size > 0 and self.processed == self.total_size

    @property
    def all_zero(self):
        """True only if every byte of the drive was read, and was zero."""
        return self.complete and not self.nonzero.total and not self.unreadable.total


@dataclass
class WipeResult:
    requested: int
    written: int = 0
    failed: Ranges = field(default_factory=Ranges)
    status: str = COMPLETED
    error: str = ""
    elapsed: float = 0.0


@contextlib.contextmanager
def interrupt_flag():
    """
    Turn Ctrl+C into a flag that is checked between blocks, so that an
    interruption never leaves the counters or the log half updated.
    """
    event = threading.Event()
    if threading.current_thread() is not threading.main_thread():
        yield event
        return
    previous = signal.signal(signal.SIGINT, lambda *_: event.set())
    try:
        yield event
    finally:
        signal.signal(signal.SIGINT, previous)


def nonzero_ranges(data, base, sector_size):
    """Sectors of `data` holding at least one non-zero byte, as (offset, length)."""
    size = len(data)
    if data == (_ZEROS if size == BLOCK_SIZE else bytes(size)):
        return []
    zero = bytes(sector_size)
    found = []
    start = None
    for pos in range(0, size, sector_size):
        sector = data[pos:pos + sector_size]
        if sector == zero or not any(sector):
            if start is not None:
                found.append((base + start, pos - start))
                start = None
        elif start is None:
            start = pos
    if start is not None:
        found.append((base + start, size - start))
    return found


def _read(f, offset, length):
    """Read `length` bytes; fewer are returned only at the end of the device."""
    f.seek(offset)
    data = f.read(length) or b""
    while len(data) < length:
        more = f.read(length - len(data))
        if not more:
            break
        data += more
    return data


def _write_zeros(f, offset, length):
    f.seek(offset)
    view = memoryview(_ZEROS)[:length]
    while view:
        written = f.write(view)
        if not written:
            raise OSError("no data written")
        view = view[written:]


def _smaller(length, sector_size):
    return RETRY_SIZE if length > RETRY_SIZE > sector_size else sector_size


def examine(f, offset, length, sector_size):
    """
    Return (nonzero, unreadable) lists of (offset, length) for one area.
    An area that fails is read again in smaller pieces, down to one sector.
    """
    try:
        data = _read(f, offset, length)
    except OSError:
        if length <= sector_size:
            return [], [(offset, length)]
        step = _smaller(length, sector_size)
        nonzero, unreadable = [], []
        for pos in range(offset, offset + length, step):
            part = examine(f, pos, min(step, offset + length - pos), sector_size)
            nonzero += part[0]
            unreadable += part[1]
        return nonzero, unreadable
    missing = length - len(data)
    return (nonzero_ranges(data, offset, sector_size),
            [(offset + len(data), missing)] if missing else [])


def _open(path, mode):
    # Unbuffered: requests reach the drive exactly as issued, aligned to its
    # sectors, and never extend past its end.
    return open(path, mode, buffering=0)


def scan(path, total_size, sector_size, workers, stop,
         on_progress=None, on_nonzero=None, on_unreadable=None, still_present=None):
    """Read the whole drive with `workers` threads, collecting the results in order."""
    if total_size <= 0:
        raise ValueError("unknown drive size")
    result = ScanResult(total_size, sector_size, Ranges(on_nonzero), Ranges(on_unreadable))
    started = time.monotonic()
    local = threading.local()
    handles = []

    def work(offset, length):
        if not hasattr(local, "f"):
            local.f = _open(path, "rb")
            handles.append(local.f)
        return examine(local.f, offset, length, sector_size)

    pending = deque()
    next_offset = 0
    executor = concurrent.futures.ThreadPoolExecutor(max_workers=workers)
    try:
        while next_offset < total_size or pending:
            if stop.is_set():
                result.status = INTERRUPTED
                break
            while next_offset < total_size and len(pending) < workers * 4:
                length = min(BLOCK_SIZE, total_size - next_offset)
                pending.append((next_offset, length, executor.submit(work, next_offset, length)))
                next_offset += length
            offset, length, future = pending[0]
            # A bounded wait keeps Ctrl+C responsive while the drive retries
            if not concurrent.futures.wait([future], timeout=0.5).done:
                continue
            nonzero, unreadable = future.result()
            pending.popleft()
            if sum(n for _, n in unreadable) == length and still_present and not still_present():
                raise DeviceLost("drive disconnected")
            for item in nonzero:
                result.nonzero.add(*item)
            for item in unreadable:
                result.unreadable.add(*item)
            result.processed += length
            if on_progress:
                on_progress(offset, length, result)
    except OSError as exc:
        result.status = FAILED
        result.error = str(exc)
    finally:
        executor.shutdown(wait=True, cancel_futures=True)
        for f in handles:
            f.close()
        result.nonzero.close()
        result.unreadable.close()
        result.elapsed = time.monotonic() - started
    return result


def wipe(path, ranges, sector_size, stop, on_progress=None, on_written=None, still_present=None):
    """Overwrite `ranges` with zeros. The outcome must then be checked with verify()."""
    result = WipeResult(requested=ranges.total)
    started = time.monotonic()
    written = Ranges(on_written)
    failed_blocks = 0
    try:
        with _open(path, "r+b") as f:
            for offset, length in _blocks(ranges):
                if stop.is_set():
                    result.status = INTERRUPTED
                    break
                before = written.total
                _wipe_area(f, offset, length, sector_size, written, result.failed)
                if written.total > before:
                    failed_blocks = 0
                else:
                    failed_blocks += 1
                    if still_present and not still_present():
                        raise DeviceLost("drive disconnected")
                    if failed_blocks >= MAX_FAILED_BLOCKS:
                        raise OSError("the drive refuses all writes")
                if on_progress:
                    on_progress(offset, length, result)
            os.fsync(f.fileno())
    except OSError as exc:
        result.status = FAILED
        result.error = str(exc)
    finally:
        written.close()
        result.written = written.total
        result.elapsed = time.monotonic() - started
    return result


def _wipe_area(f, offset, length, sector_size, written, failed):
    try:
        _write_zeros(f, offset, length)
        written.add(offset, length)
    except OSError:
        if length <= sector_size:
            failed.add(offset, length)
            return
        step = _smaller(length, sector_size)
        for pos in range(offset, offset + length, step):
            _wipe_area(f, pos, min(step, offset + length - pos), sector_size, written, failed)


def verify(path, ranges, sector_size, stop, on_progress=None, on_nonzero=None, on_unreadable=None):
    """Read `ranges` back from the drive and report what is still not zero."""
    result = ScanResult(ranges.total, sector_size, Ranges(on_nonzero), Ranges(on_unreadable))
    started = time.monotonic()
    try:
        with _open(path, "rb") as f:
            for offset, length in _blocks(ranges):
                if stop.is_set():
                    result.status = INTERRUPTED
                    break
                nonzero, unreadable = examine(f, offset, length, sector_size)
                for item in nonzero:
                    result.nonzero.add(*item)
                for item in unreadable:
                    result.unreadable.add(*item)
                result.processed += length
                if on_progress:
                    on_progress(offset, length, result)
    except OSError as exc:
        result.status = FAILED
        result.error = str(exc)
    finally:
        result.nonzero.close()
        result.unreadable.close()
        result.elapsed = time.monotonic() - started
    return result


def _blocks(ranges):
    for start, length in ranges:
        for offset in range(start, start + length, BLOCK_SIZE):
            yield offset, min(BLOCK_SIZE, start + length - offset)
