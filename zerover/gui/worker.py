"""Runs scans and wipes in a background thread and reports to the window."""
import contextlib
import threading
import time

from PyQt6 import QtCore

from zerover import engine, workflow
from zerover.gui import widgets
from zerover.i18n import T


class Worker(QtCore.QThread):
    phase_started = QtCore.pyqtSignal(str, object)        # kind, total bytes
    progress = QtCore.pyqtSignal(str, object, object)     # kind, [(offset, length, state)], stats
    message = QtCore.pyqtSignal(str, str)                 # text, level ("" for information)
    done = QtCore.pyqtSignal(str, object)                 # job, scan result (or None)

    INTERVAL = 0.05  # seconds between two updates of the window

    def __init__(self, job, drive, log, scan=None, parent=None):
        super().__init__(parent)
        self.job, self.drive, self.log, self.scan = job, drive, log, scan
        self.stop = threading.Event()
        self._batch = []
        self._sent = 0.0
        self._done = 0
        self._seen = {}
        self._totals = (0, 0)

    # --- the ui object expected by zerover.workflow ---

    @contextlib.contextmanager
    def phase(self, kind, total, targets=None):
        self._batch, self._done, self._seen, self._totals = [], 0, {}, (0, 0)
        self.phase_started.emit(kind, total)
        try:
            yield self.stop
        finally:
            self._flush(kind, None)

    def advance(self, kind, offset, length, result):
        # The block first, then exactly where data or errors were found in it
        if kind == "wipe":
            self._batch.append((offset, length, widgets.WIPED))
            found = [(result.failed, widgets.UNREADABLE)]
            self._totals = (0, result.failed.total)
        else:
            self._batch.append((offset, length, widgets.ZERO if kind == "scan" else widgets.VERIFIED))
            found = [(result.nonzero, widgets.DATA), (result.unreadable, widgets.UNREADABLE)]
            self._totals = (result.nonzero.total, result.unreadable.total)
        for ranges, state in found:
            new, self._seen[state] = ranges.growth(self._seen.get(state, (0, 0)))
            self._batch += [(start, n, state) for start, n in new]
        self._done += length
        stats = {"nonzero": self._totals[0], "unreadable": self._totals[1]}
        if time.monotonic() - self._sent >= self.INTERVAL:
            self._flush(kind, stats)

    def message_(self, text, level=None):
        self.message.emit(text, level or "")

    def _flush(self, kind, stats):
        if stats is None:
            stats = {"nonzero": self._totals[0], "unreadable": self._totals[1]}
        stats["done"] = self._done
        self.progress.emit(kind, self._batch, stats)
        self._batch = []
        self._sent = time.monotonic()

    # --- thread ---

    def run(self):
        ui = _UI(self)
        result = None
        try:
            if self.job == "scan":
                result = workflow.run_scan(self.drive, self.log, ui)
            else:
                workflow.perform_wipe(self.drive, self.scan, self.log, ui)
        except Exception as exc:  # the log must say that the work was not finished
            self.log.line(T("log_error", repr(exc)))
            self.log.flush()
            self.message.emit(T("error_occurred", exc), "bad")
        self.done.emit(self.job, result)


class _UI:
    """Adapter: the workflow calls message(), which on a QThread is a signal name."""

    def __init__(self, worker):
        self.phase = worker.phase
        self.advance = worker.advance
        self.message = worker.message_
