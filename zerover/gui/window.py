"""Main window: drive selection, then the scan / wipe dashboard."""
import collections
import html
import os
import time

from PyQt6 import QtCore, QtGui, QtWidgets

from zerover import __app_name__, __author__, __copyright__, __license__, __url__, __version__, winapi, workflow
from zerover.gui import theme
from zerover.gui.widgets import Banner, DriveCard, Legend, SectorMap, StatTile, pill
from zerover.gui.worker import Worker
from zerover.i18n import T, get_language, set_language
from zerover.workflow import format_size

LANGUAGES = [("it", "Italiano"), ("en", "English")]


def resource(name):
    return os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "resources", name)


def duration(seconds):
    seconds = int(seconds)
    return f"{seconds // 3600}:{seconds // 60 % 60:02d}:{seconds % 60:02d}"


class WipeDialog(QtWidgets.QDialog):
    """The last check before writing: the user types the name of the drive."""

    def __init__(self, drive, scan, parent=None):
        super().__init__(parent)
        self.expected = f"PhysicalDrive{drive.index}"
        self.setWindowTitle(T("wipe_dialog_title"))
        self.setMinimumWidth(520)
        layout = QtWidgets.QVBoxLayout(self)
        layout.setContentsMargins(24, 22, 24, 20)
        layout.setSpacing(12)

        heading = QtWidgets.QLabel(f"⚠  {T('wipe_dialog_heading')}")
        heading.setStyleSheet(f"color: {theme.RED}; font-size: 15pt; font-weight: 700;")
        layout.addWidget(heading)
        size = drive.sector_size
        layout.addWidget(self._wrap(T("wipe_dialog_text", scan.nonzero.sectors(size), scan.unreadable.sectors(size))))

        box = QtWidgets.QFrame()
        box.setObjectName("panel")
        grid = QtWidgets.QFormLayout(box)
        grid.setContentsMargins(14, 10, 14, 10)
        grid.addRow(T("wipe_field_model"), QtWidgets.QLabel(f"<b>{html.escape(drive.model or T('unknown_model'))}</b>"))
        grid.addRow(T("wipe_field_drive"), QtWidgets.QLabel(drive.path))
        if drive.serial:
            grid.addRow(T("wipe_field_serial"), QtWidgets.QLabel(drive.serial))
        grid.addRow(T("wipe_field_size"), QtWidgets.QLabel(f"{format_size(drive.size)} ({drive.size} B)"))
        layout.addWidget(box)

        if drive.mount_points:
            layout.addWidget(self._wrap(T("wipe_volumes", " ".join(drive.mount_points)), theme.AMBER))
        if not scan.complete:
            layout.addWidget(self._wrap(T("wipe_partial"), theme.AMBER))

        layout.addWidget(self._wrap(T("wipe_dialog_type", f"<b>{self.expected}</b>")))
        self.entry = QtWidgets.QLineEdit()
        self.entry.setPlaceholderText(self.expected)
        self.entry.textChanged.connect(self._check)
        layout.addWidget(self.entry)

        buttons = QtWidgets.QHBoxLayout()
        buttons.addStretch()
        cancel = QtWidgets.QPushButton(T("cancel"))
        cancel.clicked.connect(self.reject)
        self.go = QtWidgets.QPushButton(T("wipe_dialog_go"))
        self.go.setObjectName("danger")
        self.go.setEnabled(False)
        self.go.clicked.connect(self.accept)
        buttons.addWidget(cancel)
        buttons.addWidget(self.go)
        layout.addLayout(buttons)
        cancel.setDefault(True)

    @staticmethod
    def _wrap(text, color=None):
        label = QtWidgets.QLabel(text)
        label.setWordWrap(True)
        if color:
            label.setStyleSheet(f"color: {color};")
        return label

    def _check(self, text):
        self.go.setEnabled(text.strip().lower() == self.expected.lower())

    @classmethod
    def ask(cls, parent, drive, scan):
        return cls(drive, scan, parent).exec() == QtWidgets.QDialog.DialogCode.Accepted


class MainWindow(QtWidgets.QMainWindow):
    def __init__(self):
        super().__init__()
        self.drives, self.problems = [], []
        self.drive = None
        self.log = None
        self.scan = None
        self.wiped = False
        self.worker = None
        self.log_path = ""
        self.log_custom = False
        self.setWindowIcon(QtGui.QIcon(resource("icon.png")))
        self.resize(1100, 780)
        self.setMinimumSize(900, 640)

        central = QtWidgets.QWidget()
        root = QtWidgets.QVBoxLayout(central)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)
        root.addWidget(self._build_header())
        self.stack = QtWidgets.QStackedWidget()
        self.stack.addWidget(self._build_select_page())
        self.stack.addWidget(self._build_run_page())
        root.addWidget(self.stack, 1)
        self.setCentralWidget(central)
        self.retranslate()
        self.refresh_drives()

    # --- construction ---

    def _build_header(self):
        header = QtWidgets.QFrame()
        header.setObjectName("header")
        layout = QtWidgets.QHBoxLayout(header)
        layout.setContentsMargins(22, 12, 18, 12)
        layout.setSpacing(12)
        logo = QtWidgets.QLabel()
        logo.setPixmap(QtGui.QIcon(resource("icon.png")).pixmap(40, 40))
        layout.addWidget(logo)
        names = QtWidgets.QVBoxLayout()
        names.setSpacing(0)
        title = QtWidgets.QLabel(__app_name__)
        title.setObjectName("appName")
        self.subtitle = QtWidgets.QLabel()
        self.subtitle.setProperty("muted", True)
        names.addWidget(title)
        names.addWidget(self.subtitle)
        layout.addLayout(names)
        layout.addStretch()
        version = QtWidgets.QLabel(f"v{__version__}")
        version.setProperty("muted", True)
        layout.addWidget(version)
        self.language = QtWidgets.QComboBox()
        for code, name in LANGUAGES:
            self.language.addItem(name, code)
        self.language.setCurrentIndex([c for c, _ in LANGUAGES].index(get_language()))
        self.language.currentIndexChanged.connect(self._language_changed)
        layout.addWidget(self.language)
        self.info = QtWidgets.QPushButton("i")
        self.info.setObjectName("round")
        self.info.clicked.connect(self.show_about)
        layout.addWidget(self.info)
        return header

    def _build_select_page(self):
        page = QtWidgets.QWidget()
        layout = QtWidgets.QVBoxLayout(page)
        layout.setContentsMargins(28, 22, 28, 22)
        layout.setSpacing(14)

        top = QtWidgets.QHBoxLayout()
        titles = QtWidgets.QVBoxLayout()
        self.select_title = QtWidgets.QLabel()
        self.select_title.setObjectName("h1")
        self.select_hint = QtWidgets.QLabel()
        self.select_hint.setProperty("muted", True)
        self.select_hint.setWordWrap(True)
        titles.addWidget(self.select_title)
        titles.addWidget(self.select_hint)
        top.addLayout(titles, 1)
        self.refresh_button = QtWidgets.QPushButton()
        self.refresh_button.clicked.connect(self.refresh_drives)
        top.addWidget(self.refresh_button, 0, QtCore.Qt.AlignmentFlag.AlignBottom)
        layout.addLayout(top)

        self.admin_banner = Banner()
        layout.addWidget(self.admin_banner)

        scroll = QtWidgets.QScrollArea()
        scroll.setWidgetResizable(True)
        holder = QtWidgets.QWidget()
        self.cards = QtWidgets.QVBoxLayout(holder)
        self.cards.setContentsMargins(0, 0, 6, 0)
        self.cards.setSpacing(10)
        scroll.setWidget(holder)
        layout.addWidget(scroll, 1)

        panel = QtWidgets.QFrame()
        panel.setObjectName("panel")
        grid = QtWidgets.QGridLayout(panel)
        grid.setContentsMargins(18, 14, 18, 14)
        grid.setHorizontalSpacing(12)
        grid.setVerticalSpacing(10)
        self.log_label = QtWidgets.QLabel()
        self.log_entry = QtWidgets.QLineEdit()
        self.log_entry.setReadOnly(True)
        self.log_change = QtWidgets.QPushButton()
        self.log_change.clicked.connect(self.choose_log)
        grid.addWidget(self.log_label, 0, 0)
        grid.addWidget(self.log_entry, 0, 1)
        grid.addWidget(self.log_change, 0, 2)

        self.mode_label = QtWidgets.QLabel()
        modes = QtWidgets.QHBoxLayout()
        modes.setSpacing(0)
        self.mode_group = QtWidgets.QButtonGroup(self)
        self.mode_buttons = []
        for i in range(2):
            button = QtWidgets.QPushButton()
            button.setObjectName("segment")
            button.setCheckable(True)
            self.mode_group.addButton(button, i)
            modes.addWidget(button)
            self.mode_buttons.append(button)
        self.mode_buttons[0].setChecked(True)
        self.mode_buttons[0].setStyleSheet("border-top-left-radius: 8px; border-bottom-left-radius: 8px;")
        self.mode_buttons[1].setStyleSheet("border-top-right-radius: 8px; border-bottom-right-radius: 8px;")
        self.mode_hint = QtWidgets.QLabel()
        self.mode_hint.setProperty("muted", True)
        modes.addSpacing(12)
        modes.addWidget(self.mode_hint, 1)
        self.mode_group.idToggled.connect(lambda *_: self._mode_hint())
        grid.addWidget(self.mode_label, 1, 0)
        grid.addLayout(modes, 1, 1, 1, 2)

        self.start_button = QtWidgets.QPushButton()
        self.start_button.setObjectName("primary")
        self.start_button.clicked.connect(self.start_scan)
        self.start_note = QtWidgets.QLabel()
        self.start_note.setProperty("muted", True)
        self.start_note.setAlignment(QtCore.Qt.AlignmentFlag.AlignCenter)
        start = QtWidgets.QVBoxLayout()
        start.addWidget(self.start_button)
        start.addWidget(self.start_note)
        grid.addLayout(start, 0, 3, 2, 1)
        grid.setColumnStretch(1, 1)
        layout.addWidget(panel)
        return page

    def _build_run_page(self):
        page = QtWidgets.QWidget()
        layout = QtWidgets.QVBoxLayout(page)
        layout.setContentsMargins(28, 18, 28, 20)
        layout.setSpacing(12)

        top = QtWidgets.QHBoxLayout()
        self.back_button = QtWidgets.QPushButton()
        self.back_button.clicked.connect(self.new_scan)
        top.addWidget(self.back_button)
        top.addSpacing(8)
        names = QtWidgets.QVBoxLayout()
        names.setSpacing(0)
        self.run_title = QtWidgets.QLabel()
        self.run_title.setObjectName("h2")
        self.run_details = QtWidgets.QLabel()
        self.run_details.setProperty("muted", True)
        names.addWidget(self.run_title)
        names.addWidget(self.run_details)
        top.addLayout(names, 1)
        self.phase_pill = pill("", "accent")
        top.addWidget(self.phase_pill)
        layout.addLayout(top)

        panel = QtWidgets.QFrame()
        panel.setObjectName("panel")
        inner = QtWidgets.QVBoxLayout(panel)
        inner.setContentsMargins(16, 14, 16, 12)
        inner.setSpacing(10)
        self.map = SectorMap()
        inner.addWidget(self.map, 1)
        self.legend = Legend()
        inner.addWidget(self.legend)
        layout.addWidget(panel, 1)

        self.bar = QtWidgets.QProgressBar()
        self.bar.setRange(0, 1000)
        self.bar.setTextVisible(False)
        layout.addWidget(self.bar)

        tiles = QtWidgets.QHBoxLayout()
        tiles.setSpacing(10)
        self.tiles = {}
        for key in ("tile_progress", "tile_speed", "tile_remaining", "tile_nonzero", "tile_unreadable"):
            tile = StatTile()
            tiles.addWidget(tile)
            self.tiles[key] = tile
        layout.addLayout(tiles)

        self.banner = Banner()
        layout.addWidget(self.banner)

        self.activity = QtWidgets.QPlainTextEdit()
        self.activity.setReadOnly(True)
        self.activity.setMaximumHeight(96)
        layout.addWidget(self.activity)

        actions = QtWidgets.QHBoxLayout()
        self.stop_button = QtWidgets.QPushButton()
        self.stop_button.clicked.connect(self.stop)
        actions.addWidget(self.stop_button)
        actions.addStretch()
        self.blocker = QtWidgets.QLabel()
        self.blocker.setProperty("muted", True)
        self.blocker.setWordWrap(True)
        actions.addWidget(self.blocker, 2)
        self.open_log_button = QtWidgets.QPushButton()
        self.open_log_button.clicked.connect(self.open_log)
        self.new_button = QtWidgets.QPushButton()
        self.new_button.clicked.connect(self.new_scan)
        self.wipe_button = QtWidgets.QPushButton()
        self.wipe_button.setObjectName("danger")
        self.wipe_button.clicked.connect(self.start_wipe)
        for button in (self.open_log_button, self.new_button, self.wipe_button):
            actions.addWidget(button)
        layout.addLayout(actions)
        return page

    # --- texts ---

    def retranslate(self):
        self.setWindowTitle(f"{__app_name__} {__version__}")
        self.subtitle.setText(T("app_subtitle"))
        self.info.setToolTip(T("about_title"))
        self.select_title.setText(T("select_title"))
        self.select_hint.setText(T("select_hint"))
        self.refresh_button.setText(T("refresh"))
        self.log_label.setText(T("log_label"))
        self.log_change.setText(T("change"))
        self.mode_label.setText(T("mode_label"))
        self.mode_buttons[0].setText(T("log_mode_detailed_name").capitalize())
        self.mode_buttons[1].setText(T("log_mode_summary_name").capitalize())
        self._mode_hint()
        self.start_button.setText(T("start_button"))
        self.start_note.setText(T("start_note"))
        self.back_button.setText(T("back"))
        self.stop_button.setText(T("stop"))
        self.open_log_button.setText(T("open_log"))
        self.new_button.setText(T("new_scan"))
        for key, tile in self.tiles.items():
            tile.caption.setText(T(key))
        self.legend.retranslate()
        self.admin_banner.clear()
        if not winapi.is_admin():
            self.admin_banner.add(f"{T('admin_warning')} {T('admin_suggestion')}", "warn")
        self._show_cards()
        if self.scan is not None:
            self._update_wipe_button()

    def _mode_hint(self):
        self.mode_hint.setText(T("mode_hint_detailed" if self.mode_buttons[0].isChecked() else "mode_hint_summary"))

    def _language_changed(self):
        set_language(self.language.currentData())
        if self.drive and not self.log_custom:
            self._default_log()
        self.retranslate()

    # --- drive selection ---

    def refresh_drives(self):
        QtWidgets.QApplication.setOverrideCursor(QtCore.Qt.CursorShape.WaitCursor)
        try:
            self.drives, self.problems = winapi.list_drives()
        finally:
            QtWidgets.QApplication.restoreOverrideCursor()
        if self.drive and not any(d.identity == self.drive.identity and d.index == self.drive.index
                                  for d in self.drives):
            self.drive = None
        self._show_cards()

    def _show_cards(self):
        while self.cards.count():
            widget = self.cards.takeAt(0).widget()
            if widget:
                widget.hide()
                widget.setParent(None)
                widget.deleteLater()
        self.card_widgets = []
        for drive in self.drives:
            card = DriveCard(drive)
            card.clicked.connect(self.select)
            card.set_selected(self.drive is not None and drive.index == self.drive.index)
            self.cards.addWidget(card)
            self.card_widgets.append(card)
        if not self.drives:
            empty = QtWidgets.QLabel(T("no_drives_found"))
            empty.setProperty("muted", True)
            self.cards.addWidget(empty)
        if self.problems:
            lines = [T("inaccessible_drives")] + [f"  {path}: {workflow.problem_reason(exc)}"
                                                  for path, exc in self.problems]
            note = QtWidgets.QLabel("\n".join(lines))
            note.setProperty("muted", True)
            self.cards.addWidget(note)
        self.cards.addStretch()
        self.start_button.setEnabled(self.drive is not None)
        self.log_change.setEnabled(self.drive is not None)
        if self.drive is None:
            self.log_entry.clear()

    def select(self, drive):
        self.drive = drive
        for card in self.card_widgets:
            card.set_selected(card.drive.index == drive.index)
        if not self.log_custom:
            self._default_log()
        self.start_button.setEnabled(True)
        self.log_change.setEnabled(True)

    def _default_log(self):
        self.log_path = os.path.join(workflow.default_folder(), workflow.default_log_name(self.drive))
        self.log_entry.setText(self.log_path)

    def choose_log(self):
        path, _ = QtWidgets.QFileDialog.getSaveFileName(
            self, T("log_label"), self.log_path, T("log_filter"),
            options=QtWidgets.QFileDialog.Option.DontConfirmOverwrite)
        if path:
            self.log_path = os.path.abspath(path)
            self.log_custom = True
            self.log_entry.setText(self.log_path)

    # --- scan and wipe ---

    def start_scan(self):
        drive = self.drive
        problem = workflow.log_path_problem(drive, self.log_path)
        if problem:
            QtWidgets.QMessageBox.warning(self, __app_name__, problem)
            return
        try:
            self.log = workflow.Log(self.log_path, drive.sector_size, self.mode_buttons[0].isChecked())
        except OSError as exc:
            QtWidgets.QMessageBox.critical(self, __app_name__, T("cannot_open_log", exc))
            return
        self.scan = None
        self.wiped = False
        self.run_title.setText(drive.model or T("unknown_model"))
        details = [drive.path, format_size(drive.size)] + ([T("serial", drive.serial)] if drive.serial else [])
        self.run_details.setText("  ·  ".join(details + [os.path.basename(self.log_path)]))
        self.map.reset(drive.size)
        self.activity.clear()
        self.stack.setCurrentIndex(1)
        self._run("scan")

    def start_wipe(self):
        blocker = workflow.wipe_blocker(self.drive)
        if blocker:
            self._update_wipe_button(blocker)
            return
        if not WipeDialog.ask(self, self.drive, self.scan):
            self.activity.appendPlainText(T("rewrite_cancelled"))
            return
        self._run("wipe")

    def _run(self, job):
        self.banner.clear()
        self.worker = Worker(job, self.drive, self.log, self.scan, self)
        self.worker.phase_started.connect(self._phase_started)
        self.worker.progress.connect(self._progress)
        self.worker.message.connect(self._message)
        self.worker.done.connect(self._done)
        self._set_running(True)
        self.worker.start()

    def _set_running(self, running):
        self.language.setEnabled(False)          # the log keeps one language
        self.back_button.setEnabled(not running)
        self.stop_button.setVisible(running)
        self.stop_button.setEnabled(running)
        for button in (self.open_log_button, self.new_button):
            button.setVisible(not running)
        self.wipe_button.setVisible(False)
        self.blocker.setVisible(False)
        if running:
            for tile in self.tiles.values():
                tile.set_value("–")

    def _phase_started(self, kind, total):
        self.map.new_phase()
        self.phase_total = max(1, total)
        self.samples = collections.deque([(time.monotonic(), 0)])
        self.phase_pill.setText(T(workflow.PHASE_TITLES[kind]).upper())
        self.bar.setValue(0)
        self.activity.appendPlainText(f"— {T(workflow.PHASE_TITLES[kind])} —")

    def _progress(self, kind, batch, stats):
        for offset, length, state in batch:
            self.map.mark(offset, length, state)
        self.map.update()
        done, total = stats["done"], self.phase_total
        self.bar.setValue(int(1000 * done / total))
        now = time.monotonic()
        self.samples.append((now, done))
        while len(self.samples) > 2 and now - self.samples[0][0] > 4:
            self.samples.popleft()
        (t0, d0), (t1, d1) = self.samples[0], self.samples[-1]
        speed = (d1 - d0) / (t1 - t0) if t1 > t0 else 0
        sector = self.drive.sector_size
        self.tiles["tile_progress"].set_value(f"{100 * done / total:.1f} %")
        if speed > 0:
            self.tiles["tile_speed"].set_value(f"{format_size(int(speed))}/s")
            self.tiles["tile_remaining"].set_value(duration((total - done) / speed))
        nonzero, unreadable = stats["nonzero"] // sector, stats["unreadable"] // sector
        self.tiles["tile_nonzero"].set_value(f"{nonzero:,}".replace(",", "."), theme.AMBER if nonzero else None)
        self.tiles["tile_unreadable"].set_value(f"{unreadable:,}".replace(",", "."), theme.RED if unreadable else None)

    def _message(self, text, level):
        self.activity.appendPlainText(text)
        if level:
            self.banner.add(text, level)

    def _done(self, job, result):
        if job == "scan":
            self.scan = result
        else:
            self.wiped = True             # a new wipe needs a new scan
        self.worker = None
        self.log.flush()
        self._set_running(False)
        self.phase_pill.setText(T("phase_done").upper())
        self.tiles["tile_remaining"].set_value("0:00:00")
        if job == "scan":
            self._update_wipe_button()

    def _update_wipe_button(self, blocker=None):
        if self.worker or self.scan is None or not workflow.needs_wipe(self.scan) or self.wiped:
            return
        blocker = blocker or workflow.wipe_blocker(self.drive)
        size = self.drive.sector_size
        count = self.scan.nonzero.sectors(size) + self.scan.unreadable.sectors(size)
        self.wipe_button.setText(T("wipe_button", f"{count:,}".replace(",", ".")))
        self.wipe_button.setVisible(True)
        self.wipe_button.setEnabled(blocker is None)
        self.blocker.setText(T(blocker) if blocker else "")
        self.blocker.setVisible(blocker is not None)

    def stop(self):
        if self.worker:
            self.worker.stop.set()
            self.stop_button.setEnabled(False)

    def open_log(self):
        if self.log:
            self.log.flush()
            QtGui.QDesktopServices.openUrl(QtCore.QUrl.fromLocalFile(self.log.path))

    def new_scan(self):
        if self.worker:
            return
        self._close_log()
        self.scan = None
        self.log_custom = False
        self.language.setEnabled(True)
        self.stack.setCurrentIndex(0)
        self.refresh_drives()
        if self.drive:
            self._default_log()

    def _close_log(self):
        if self.log:
            self.log.close()
            self.log = None

    def show_about(self):
        text = (f"<h3>{__app_name__} {__version__}</h3><p>{T('app_subtitle')}</p>"
                f"<p>{__author__}<br>{__copyright__}<br>{__license__}</p>"
                f"<p><a href='{__url__}' style='color:{theme.TEAL}'>{__url__}</a></p>")
        box = QtWidgets.QMessageBox(self)
        box.setWindowTitle(T("about_title"))
        box.setIconPixmap(QtGui.QIcon(resource("icon.png")).pixmap(64, 64))
        box.setTextFormat(QtCore.Qt.TextFormat.RichText)
        box.setText(text)
        box.exec()

    def closeEvent(self, event):
        if self.worker:
            answer = QtWidgets.QMessageBox.question(self, __app_name__, T("close_running"))
            if answer != QtWidgets.QMessageBox.StandardButton.Yes:
                event.ignore()
                return
            self.worker.stop.set()
            self.worker.wait()
        self._close_log()
        event.accept()
