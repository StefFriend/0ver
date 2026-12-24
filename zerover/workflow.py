"""
The work itself - scan, wipe, verification and their log - shared by the
console and the desktop interface.

Each interface passes a `ui` object with three members:
  phase(kind, total, targets=None) context manager yielding the stop Event;
      kind is "scan", "wipe" or "verify", targets the ranges about to be wiped
  advance(kind, offset, length, result)  called after every block
  message(text, level=None)  outcome lines; level is "ok", "data", "warn" or
      "bad" for verdicts, None for plain information
"""
import datetime
import os
import sys

from zerover import __app_name__, __url__, __version__, engine, winapi
from zerover.i18n import T


def format_size(size):
    """Readable size in binary units."""
    value = float(size)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024 or unit == "TB":
            return f"{size} B" if unit == "B" else f"{value:.2f} {unit}"
        value /= 1024


def timestamp():
    return datetime.datetime.now().astimezone().isoformat(sep=" ", timespec="seconds")


def sectors(length, sector_size):
    return -(-length // sector_size)


class Log:
    """The scan log. An existing file is never overwritten."""

    def __init__(self, path, sector_size, detailed):
        self.path = path
        self.sector_size = sector_size
        self.detailed = detailed
        self._file = open(path, "x", encoding="utf-8")

    def line(self, text=""):
        self._file.write(text + "\n")

    def section(self, title):
        self.line(f"\n{title}")
        self._file.flush()

    def range(self, key, start, length):
        self.line(T(key, start, start + length - 1, sectors(length, self.sector_size)))

    def nonzero(self, start, length):
        if not self.detailed:
            return
        if length <= self.sector_size:
            self.line(T("log_nonzero_one", start))
        else:
            self.range("log_nonzero_range", start, length)

    def written(self, start, length):
        if self.detailed:
            self.range("log_written_range", start, length)

    def unreadable(self, start, length):  # logged in both modes
        self.range("log_unreadable_range", start, length)

    def flush(self):
        self._file.flush()

    def close(self):
        self._file.close()


def say(log, ui, text, level=None):
    """Same wording on screen and in the log."""
    log.line(text)
    ui.message(text, level)


PHASE_TITLES = {"scan": "bar_scan", "wipe": "bar_wipe", "verify": "bar_verify"}


def mode_name(detailed):
    return T("log_mode_detailed_name" if detailed else "log_mode_summary_name")


def problem_reason(exc):
    """Why a drive listed by winapi.list_drives() cannot be used."""
    if exc is None:
        return T("no_media")
    if exc.winerror == winapi.ERROR_ACCESS_DENIED:
        return T("insufficient_permissions")
    return exc.strerror


# --- Where the log goes ------------------------------------------------------

def default_folder():
    """Current folder, unless an elevated start has moved it inside Windows."""
    folder = os.getcwd()
    windows = winapi.windows_directory()
    if windows and os.path.normcase(folder + os.sep).startswith(os.path.normcase(windows + os.sep)):
        folder = os.path.dirname(os.path.abspath(sys.executable if getattr(sys, "frozen", False) else sys.argv[0]))
    return folder


def default_log_name(drive):
    now = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    return f"non_zero_sectors_drive{drive.index}_{now}.log"


def log_path_problem(drive, path):
    """Message explaining why `path` cannot hold the log, or None."""
    if drive.index in winapi.disks_of_path(path):
        return T("log_on_target", path)
    if os.path.exists(path):
        return T("log_exists", path)
    return None


# --- Scan --------------------------------------------------------------------

def log_header(log, drive):
    unknown = T("log_not_available")
    log.line(f"{__app_name__} v{__version__} - {__url__}")
    log.line(T("log_scan_start", drive.path))
    log.line(T("log_start", timestamp()))
    log.line(T("log_model", drive.model or unknown))
    log.line(T("log_serial", drive.serial or unknown))
    log.line(T("log_bus", drive.bus or unknown))
    log.line(T("size", format_size(drive.size), drive.size))
    log.line(T("sector_size", drive.sector_size))
    log.line(T("log_total_sectors", drive.size // drive.sector_size))
    log.line(T("log_mode", mode_name(log.detailed)))
    log.section("=" * 38)


def log_status(log, ui, result):
    if result.status == engine.INTERRUPTED:
        say(log, ui, T("log_interrupted"))
    elif result.status == engine.FAILED:
        say(log, ui, T("log_error", result.error))


def present(drive):
    return lambda: winapi.same_drive(drive)


def run_scan(drive, log, ui):
    log_header(log, drive)
    with ui.phase("scan", drive.size) as stop:
        result = engine.scan(
            drive.path, drive.size, drive.sector_size, os.cpu_count() or 4, stop,
            on_progress=lambda o, n, r: ui.advance("scan", o, n, r),
            on_nonzero=log.nonzero, on_unreadable=log.unreadable, still_present=present(drive))

    nonzero = result.nonzero.sectors(drive.sector_size)
    unreadable = result.unreadable.sectors(drive.sector_size)
    examined = sectors(result.processed, drive.sector_size)
    percent = 100 * result.processed / result.total_size
    log.section(T("log_scan_result"))
    log.line(T("log_end", timestamp()))
    log_status(log, ui, result)
    say(log, ui, T("log_time_taken", result.elapsed))
    say(log, ui, T("log_bytes_processed", result.processed, result.total_size, percent))
    say(log, ui, T("log_nonzero_sectors", nonzero, len(result.nonzero), 100 * nonzero / examined if examined else 0))
    say(log, ui, T("log_unreadable_sectors", unreadable))
    if not result.complete:
        say(log, ui, T("result_incomplete", percent), "warn")
    if nonzero:
        say(log, ui, T("result_nonzero"), "data")
    elif result.complete and unreadable:
        say(log, ui, T("result_unreadable", unreadable), "warn")
    elif result.all_zero:
        say(log, ui, T("result_all_zero"), "ok")
    log.flush()
    return result


# --- Wipe --------------------------------------------------------------------

def needs_wipe(scan):
    return bool(scan.nonzero.total or scan.unreadable.total)


def wipe_blocker(drive):
    """
    Translation key of the reason why the drive cannot be wiped, or None.
    The state of the drive is read again: it may have changed during the scan.
    """
    system = winapi.system_disks()
    if not system or drive.index in system:
        return "wipe_system_disk"
    if not drive.writable:
        return "wipe_read_only"
    return None


def perform_wipe(drive, scan, log, ui):
    """Wipe after the user has confirmed: identify the drive again, lock its volumes, wipe, verify."""
    if not winapi.same_drive(drive):
        say(log, ui, T("drive_changed"), "bad")
        return
    try:
        with winapi.LockedVolumes(drive.index) as volumes:
            run_wipe(drive, scan, log, ui, had_volumes=volumes.count > 0)
    except winapi.VolumeBusy as exc:
        say(log, ui, T("volume_busy", exc), "bad")
    log.flush()


def run_wipe(drive, scan, log, ui, had_volumes):
    """
    Wipe and check, with the volumes of the drive locked.

    If the drive had volumes, their file systems were still running during the
    scan, and may have written to sectors already found to be zero (typically
    while being dismounted). Reading back the rewritten sectors is not enough
    then: the whole drive is read again, and anything new is wiped as well.
    """
    targets = engine.merged(scan.nonzero, scan.unreadable)
    if not wipe_pass(drive, targets, log, ui):
        return
    if had_volumes and scan.complete:
        check = check_pass(drive, None, log, ui)
        if check.complete and not check.all_zero:
            targets = engine.merged(check.nonzero, check.unreadable)
            say(log, ui, T("second_pass", targets.sectors(drive.sector_size)))
            if not wipe_pass(drive, targets, log, ui):
                return
            check = check_pass(drive, targets, log, ui)
    else:
        check = check_pass(drive, targets, log, ui)

    if check.nonzero.total or check.unreadable.total:
        say(log, ui, T("result_wipe_bad", check.nonzero.sectors(drive.sector_size),
                       check.unreadable.sectors(drive.sector_size)), "bad")
    if not check.complete:
        say(log, ui, T("result_verify_incomplete"), "warn")
    elif check.all_zero:
        say(log, ui, T("result_wipe_ok"), "ok")
        if scan.complete:
            say(log, ui, T("result_all_zero"), "ok")


def wipe_pass(drive, targets, log, ui):
    """Overwrite `targets`; return False if the operation was not carried through."""
    size = drive.sector_size
    log.section(T("log_rewrite_start"))
    log.line(T("log_start", timestamp()))
    log.line(T("log_sectors_to_rewrite", targets.sectors(size)))
    with ui.phase("wipe", targets.total, targets) as stop:
        result = engine.wipe(drive.path, targets, size, stop,
                             on_progress=lambda o, n, r: ui.advance("wipe", o, n, r),
                             on_written=log.written, still_present=present(drive))
    log.section(T("log_rewrite_result"))
    log.line(T("log_end", timestamp()))
    log_status(log, ui, result)
    say(log, ui, T("log_time_taken", result.elapsed))
    say(log, ui, T("log_sectors_rewritten", sectors(result.written, size), targets.sectors(size)))
    if result.failed.total:
        say(log, ui, T("log_write_errors", result.failed.sectors(size)))
        for start, length in result.failed:
            log.range("log_write_failed_range", start, length)
    if result.status != engine.COMPLETED:
        say(log, ui, T("result_wipe_incomplete"), "bad")
        return False
    return True


def check_pass(drive, targets, log, ui):
    """Read back `targets`, or the whole drive if None."""
    log.section(T("log_verify_start") if targets else T("log_verify_full_start"))
    log.line(T("log_start", timestamp()))
    total = targets.total if targets else drive.size
    with ui.phase("verify", total, targets) as stop:
        options = {"on_progress": lambda o, n, r: ui.advance("verify", o, n, r),
                   "on_nonzero": log.nonzero, "on_unreadable": log.unreadable}
        if targets:
            result = engine.verify(drive.path, targets, drive.sector_size, stop, **options)
        else:
            result = engine.scan(drive.path, drive.size, drive.sector_size, os.cpu_count() or 4, stop,
                                 still_present=present(drive), **options)
    log.section(T("log_verify_result"))
    log.line(T("log_end", timestamp()))
    log_status(log, ui, result)
    say(log, ui, T("log_time_taken", result.elapsed))
    say(log, ui, T("log_bytes_processed", result.processed, result.total_size, 100 * result.processed / total))
    return result
