"""Interactive console interface."""
import argparse
import datetime
import os
import sys

from tqdm import tqdm

from zerover import __app_name__, __author__, __description__, __url__, __version__, engine, winapi
from zerover.i18n import T, set_language


def format_size(size):
    """Readable size in binary units."""
    value = float(size)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024 or unit == "TB":
            return f"{size} B" if unit == "B" else f"{value:.2f} {unit}"
        value /= 1024


def timestamp():
    return datetime.datetime.now().astimezone().isoformat(sep=" ", timespec="seconds")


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

    def both(self, text):
        """Same wording on screen and in the log."""
        print(text)
        self.line(text)

    def range(self, key, start, length):
        self.line(T(key, start, start + length - 1, -(-length // self.sector_size)))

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

    def close(self):
        self._file.close()


def progress_bar(total, title):
    return tqdm(total=total, desc=title, unit="B", unit_scale=True, unit_divisor=1024, mininterval=0.5)


def ask(prompt, choices):
    while True:
        answer = input(prompt).strip()
        if answer in choices:
            return answer
        print(T("invalid_choice"))


def confirm(prompt):
    return input(prompt).strip().lower() == T("yes")


# --- Drive and log selection -------------------------------------------------

def describe(drive):
    parts = [drive.path, drive.model or T("unknown_model"), format_size(drive.size)]
    if drive.serial:
        parts.append(T("serial", drive.serial))
    if drive.bus:
        parts.append(drive.bus)
    if drive.mount_points:
        parts.append(" ".join(drive.mount_points))
    text = " - ".join(parts)
    if drive.system:
        text += f"  [{T('tag_system')}]"
    if not drive.writable:
        text += f"  [{T('tag_read_only')}]"
    return text


def select_drive():
    print(T("searching_drives"))
    drives, problems = winapi.list_drives()
    if drives:
        print(f"\n{T('available_drives')}")
        for number, drive in enumerate(drives, 1):
            print(f"  {number}. {describe(drive)}")
    else:
        print(T("no_drives_found"))
    if problems:
        print(f"\n{T('inaccessible_drives')}")
        for path, exc in problems:
            if exc is None:
                reason = T("no_media")
            elif exc.winerror == winapi.ERROR_ACCESS_DENIED:
                reason = T("insufficient_permissions")
            else:
                reason = exc.strerror
            print(f"  - {path}: {reason}")
    if not drives:
        return None
    choice = ask(f"\n{T('select_drive', len(drives))}", [str(n) for n in range(1, len(drives) + 1)])
    return drives[int(choice) - 1]


def default_folder():
    """Current folder, unless an elevated start has moved it inside Windows."""
    folder = os.getcwd()
    windows = winapi.windows_directory()
    if windows and os.path.normcase(folder + os.sep).startswith(os.path.normcase(windows + os.sep)):
        folder = os.path.dirname(os.path.abspath(sys.executable if getattr(sys, "frozen", False) else sys.argv[0]))
    return folder


def choose_log(drive):
    """Ask for the log path and mode."""
    now = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    default = f"non_zero_sectors_drive{drive.index}_{now}.log"
    while True:
        name = input(f"\n{T('enter_log_file', default)}").strip().strip('"') or default
        path = os.path.abspath(os.path.join(default_folder(), name))
        if drive.index in winapi.disks_of_path(path):
            print(T("log_on_target", path))
            continue
        if os.path.exists(path):
            print(T("log_exists", path))
            continue
        break
    print(f"\n{T('choose_log_mode')}")
    print(T("log_mode_detailed"))
    print(T("log_mode_summary"))
    detailed = ask(T("select_log_mode"), ("1", "2")) == "1"
    return path, detailed


# --- Scan --------------------------------------------------------------------

def mode_name(detailed):
    return T("log_mode_detailed_name" if detailed else "log_mode_summary_name")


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


def log_status(log, result):
    if result.status == engine.INTERRUPTED:
        log.both(T("log_interrupted"))
    elif result.status == engine.FAILED:
        log.both(T("log_error", result.error))


def run_scan(drive, log):
    log_header(log, drive)
    print(f"\n{T('press_ctrl_c')}")
    with progress_bar(drive.size, T("bar_scan")) as bar, engine.interrupt_flag() as stop:
        def progress(length, result):
            bar.set_postfix({T("bar_found"): result.nonzero.total // drive.sector_size}, refresh=False)
            bar.update(length)

        result = engine.scan(
            drive.path, drive.size, drive.sector_size, os.cpu_count() or 4, stop,
            on_progress=progress, on_nonzero=log.nonzero, on_unreadable=log.unreadable,
            still_present=lambda: winapi.same_drive(drive))

    nonzero = result.nonzero.sectors(drive.sector_size)
    unreadable = result.unreadable.sectors(drive.sector_size)
    examined = -(-result.processed // drive.sector_size)
    percent = 100 * result.processed / result.total_size
    print()
    log.section(T("log_scan_result"))
    log.line(T("log_end", timestamp()))
    log_status(log, result)
    log.both(T("log_time_taken", result.elapsed))
    log.both(T("log_bytes_processed", result.processed, result.total_size, percent))
    log.both(T("log_nonzero_sectors", nonzero, len(result.nonzero), 100 * nonzero / examined if examined else 0))
    log.both(T("log_unreadable_sectors", unreadable))
    if not result.complete:
        log.both(T("result_incomplete", percent))
    if nonzero:
        log.both(T("result_nonzero"))
    elif result.complete and unreadable:
        log.both(T("result_unreadable", unreadable))
    elif result.all_zero:
        log.both(T("result_all_zero"))
    return result


# --- Wipe --------------------------------------------------------------------

def offer_wipe(drive, scan, log):
    """Ask for confirmation, then wipe the non-zero and unreadable sectors."""
    size = drive.sector_size
    nonzero, unreadable = scan.nonzero.sectors(size), scan.unreadable.sectors(size)
    if not nonzero and not unreadable:
        return
    print()
    # The state of the drive is read again: it may have changed during the scan
    system = winapi.system_disks()
    if not system or drive.index in system:
        print(T("wipe_system_disk"))
        return
    if not drive.writable:
        print(T("wipe_read_only"))
        return
    if not scan.complete:
        print(T("wipe_partial"))
    if not confirm(T("rewrite_sectors", nonzero, unreadable)):
        print(T("rewrite_cancelled"))
        return
    if drive.mount_points:
        print(T("wipe_volumes", " ".join(drive.mount_points)))
    expected = f"PhysicalDrive{drive.index}"
    answer = input(T("wipe_confirm", drive.path, drive.model or T("unknown_model"), expected)).strip()
    if answer.lower() != expected.lower():
        print(T("rewrite_cancelled"))
        return
    if not winapi.same_drive(drive):
        log.both(T("drive_changed"))
        return
    try:
        with winapi.LockedVolumes(drive.index) as volumes:
            run_wipe(drive, scan, log, had_volumes=volumes.count > 0)
    except winapi.VolumeBusy as exc:
        log.both(T("volume_busy", exc))


def run_wipe(drive, scan, log, had_volumes):
    """
    Wipe and check, with the volumes of the drive locked.

    If the drive had volumes, their file systems were still running during the
    scan, and may have written to sectors already found to be zero (typically
    while being dismounted). Reading back the rewritten sectors is not enough
    then: the whole drive is read again, and anything new is wiped as well.
    """
    targets = engine.merged(scan.nonzero, scan.unreadable)
    if not wipe_pass(drive, targets, log):
        return
    if had_volumes and scan.complete:
        check = check_pass(drive, None, log)
        if check.complete and not check.all_zero:
            targets = engine.merged(check.nonzero, check.unreadable)
            log.both(T("second_pass", targets.sectors(drive.sector_size)))
            if not wipe_pass(drive, targets, log):
                return
            check = check_pass(drive, targets, log)
    else:
        check = check_pass(drive, targets, log)

    if check.nonzero.total or check.unreadable.total:
        log.both(T("result_wipe_bad", check.nonzero.sectors(drive.sector_size),
                   check.unreadable.sectors(drive.sector_size)))
    if not check.complete:
        log.both(T("result_verify_incomplete"))
    elif check.all_zero:
        log.both(T("result_wipe_ok"))
        if scan.complete:
            log.both(T("result_all_zero"))


def wipe_pass(drive, targets, log):
    """Overwrite `targets`; return False if the operation was not carried through."""
    size = drive.sector_size
    log.section(T("log_rewrite_start"))
    log.line(T("log_start", timestamp()))
    log.line(T("log_sectors_to_rewrite", targets.sectors(size)))
    print(f"\n{T('press_ctrl_c')}")
    with progress_bar(targets.total, T("bar_wipe")) as bar, engine.interrupt_flag() as stop:
        result = engine.wipe(drive.path, targets, size, stop, on_progress=lambda n, _: bar.update(n),
                             on_written=log.written, still_present=lambda: winapi.same_drive(drive))
    print()
    log.section(T("log_rewrite_result"))
    log.line(T("log_end", timestamp()))
    log_status(log, result)
    log.both(T("log_time_taken", result.elapsed))
    log.both(T("log_sectors_rewritten", -(-result.written // size), targets.sectors(size)))
    if result.failed.total:
        log.both(T("log_write_errors", result.failed.sectors(size)))
        for start, length in result.failed:
            log.range("log_write_failed_range", start, length)
    if result.status != engine.COMPLETED:
        log.both(T("result_wipe_incomplete"))
        return False
    return True


def check_pass(drive, targets, log):
    """Read back `targets`, or the whole drive if None."""
    log.section(T("log_verify_start") if targets else T("log_verify_full_start"))
    log.line(T("log_start", timestamp()))
    total = targets.total if targets else drive.size
    with progress_bar(total, T("bar_verify")) as bar, engine.interrupt_flag() as stop:
        options = {"on_progress": lambda n, _: bar.update(n),
                   "on_nonzero": log.nonzero, "on_unreadable": log.unreadable}
        if targets:
            result = engine.verify(drive.path, targets, drive.sector_size, stop, **options)
        else:
            result = engine.scan(drive.path, drive.size, drive.sector_size, os.cpu_count() or 4, stop,
                                 still_present=lambda: winapi.same_drive(drive), **options)
    print()
    log.section(T("log_verify_result"))
    log.line(T("log_end", timestamp()))
    log_status(log, result)
    log.both(T("log_time_taken", result.elapsed))
    log.both(T("log_bytes_processed", result.processed, result.total_size, 100 * result.processed / total))
    return result


# --- Entry point -------------------------------------------------------------

def session():
    winapi.disable_quickedit()
    print("=" * 70)
    print(f"{__app_name__} v{__version__} - {__description__}")
    print(f"{__author__} - {__url__}")
    print("=" * 70)
    print("\nSelect language / Seleziona la lingua:")
    print("  1. Italiano")
    print("  2. English")
    while True:
        choice = input("Enter your choice / Inserisci la tua scelta [1/2]: ").strip()
        if choice in ("1", "2"):
            break
        print("Invalid choice / Scelta non valida")
    set_language("it" if choice == "1" else "en")
    print()

    if not winapi.is_admin():
        print(T("admin_warning"))
        print(T("admin_suggestion"))
    drive = select_drive()
    if drive is None:
        return 1
    path, detailed = choose_log(drive)

    print(f"\n{T('about_to_scan', drive.path, drive.model or T('unknown_model'))}")
    print(T("size", format_size(drive.size), drive.size))
    print(T("sector_size", drive.sector_size))
    print(T("log_file_mode", path, mode_name(detailed)))
    if not confirm(f"\n{T('start_scan')}"):
        print(T("operation_cancelled"))
        return 0
    try:
        log = Log(path, drive.sector_size, detailed)
    except OSError as exc:
        print(T("cannot_open_log", exc))
        return 1
    try:
        offer_wipe(drive, run_scan(drive, log), log)
    except (Exception, KeyboardInterrupt) as exc:
        # Whatever happens, the log must say that the work was not finished
        log.line(T("log_interrupted") if isinstance(exc, KeyboardInterrupt) else T("log_error", repr(exc)))
        raise
    finally:
        log.close()
        print(f"\n{T('log_saved', path)}")
    print(T("program_terminated"))
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(prog=__app_name__, description=__description__)
    parser.add_argument("--version", action="version", version=f"{__app_name__} {__version__}")
    parser.parse_args(argv)
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    if not winapi.IS_WINDOWS:
        print(T("windows_only"))
        return 1
    try:
        code = session()
    except (KeyboardInterrupt, EOFError):
        print(f"\n{T('operation_interrupted')}")
        code = 130
    except Exception as exc:
        print(f"\n{T('error_occurred', exc)}")
        code = 1
    # The standalone program opens its own window, which would close at once
    if getattr(sys, "frozen", False) and sys.stdin and sys.stdin.isatty():
        try:
            input(f"\n{T('press_enter')}")
        except (KeyboardInterrupt, EOFError):
            pass
    return code
