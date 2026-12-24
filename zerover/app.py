"""Interactive console interface (0ver --cli, and 0ver-cli.exe)."""
import argparse
import contextlib
import os
import sys

from tqdm import tqdm

from zerover import __app_name__, __author__, __description__, __url__, __version__, engine, winapi, workflow
from zerover.i18n import T, set_language
from zerover.workflow import format_size


class ConsoleUI:
    """Progress bars and messages on the console; Ctrl+C stops the current phase."""

    def __init__(self, sector_size):
        self.sector_size = sector_size
        self._bar = None

    @contextlib.contextmanager
    def phase(self, kind, total, targets=None):
        print(f"\n{T('press_ctrl_c')}")
        with tqdm(total=total, desc=T(workflow.PHASE_TITLES[kind]), unit="B", unit_scale=True, unit_divisor=1024,
                  mininterval=0.5) as self._bar, engine.interrupt_flag() as stop:
            yield stop
        print()

    def advance(self, kind, offset, length, result):
        if kind == "scan":
            self._bar.set_postfix({T("bar_found"): result.nonzero.total // self.sector_size}, refresh=False)
        self._bar.update(length)

    def message(self, text, level=None):
        print(text)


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
            print(f"  - {path}: {workflow.problem_reason(exc)}")
    if not drives:
        return None
    choice = ask(f"\n{T('select_drive', len(drives))}", [str(n) for n in range(1, len(drives) + 1)])
    return drives[int(choice) - 1]


def choose_log(drive):
    """Ask for the log path and mode."""
    default = workflow.default_log_name(drive)
    while True:
        name = input(f"\n{T('enter_log_file', default)}").strip().strip('"') or default
        path = os.path.abspath(os.path.join(workflow.default_folder(), name))
        problem = workflow.log_path_problem(drive, path)
        if not problem:
            break
        print(problem)
    print(f"\n{T('choose_log_mode')}")
    print(T("log_mode_detailed"))
    print(T("log_mode_summary"))
    detailed = ask(T("select_log_mode"), ("1", "2")) == "1"
    return path, detailed


# --- Wipe --------------------------------------------------------------------

def offer_wipe(drive, scan, log, ui):
    """Ask for confirmation, then wipe the non-zero and unreadable sectors."""
    if not workflow.needs_wipe(scan):
        return
    print()
    blocker = workflow.wipe_blocker(drive)
    if blocker:
        print(T(blocker))
        return
    if not scan.complete:
        print(T("wipe_partial"))
    size = drive.sector_size
    if not confirm(T("rewrite_sectors", scan.nonzero.sectors(size), scan.unreadable.sectors(size))):
        print(T("rewrite_cancelled"))
        return
    if drive.mount_points:
        print(T("wipe_volumes", " ".join(drive.mount_points)))
    expected = f"PhysicalDrive{drive.index}"
    answer = input(T("wipe_confirm", drive.path, drive.model or T("unknown_model"), expected)).strip()
    if answer.lower() != expected.lower():
        print(T("rewrite_cancelled"))
        return
    workflow.perform_wipe(drive, scan, log, ui)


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
    print(T("log_file_mode", path, workflow.mode_name(detailed)))
    if not confirm(f"\n{T('start_scan')}"):
        print(T("operation_cancelled"))
        return 0
    try:
        log = workflow.Log(path, drive.sector_size, detailed)
    except OSError as exc:
        print(T("cannot_open_log", exc))
        return 1
    ui = ConsoleUI(drive.sector_size)
    try:
        offer_wipe(drive, workflow.run_scan(drive, log, ui), log, ui)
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
    parser = argparse.ArgumentParser(prog=f"{__app_name__}-cli", description=__description__)
    parser.add_argument("--version", action="version", version=f"{__app_name__} {__version__}")
    parser.add_argument("--cli", action="store_true", help=argparse.SUPPRESS)
    parser.parse_args(argv)
    for stream in (sys.stdout, sys.stderr):
        if stream and hasattr(stream, "reconfigure"):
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
