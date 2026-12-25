"""Custom widgets: sector map, drive cards, statistic tiles, verdict banner."""
import html

from PyQt6 import QtCore, QtGui, QtWidgets

from zerover.gui import theme
from zerover.i18n import T
from zerover.workflow import format_size

PENDING, ZERO, DATA, UNREADABLE, WIPED, VERIFIED = range(6)
_PRIORITY = {PENDING: 0, ZERO: 1, WIPED: 1, VERIFIED: 1, DATA: 2, UNREADABLE: 3}
_COLORS = {PENDING: theme.CELL_PENDING, ZERO: theme.CELL_ZERO, DATA: theme.CELL_DATA,
           UNREADABLE: theme.CELL_UNREADABLE, WIPED: theme.CELL_WIPED, VERIFIED: theme.CELL_VERIFIED}
LEGEND = [(ZERO, "map_zero"), (DATA, "map_data"), (UNREADABLE, "map_unreadable"),
          (WIPED, "map_wiped"), (VERIFIED, "map_verified"), (PENDING, "map_pending")]


class SectorMap(QtWidgets.QWidget):
    """
    The whole drive as a grid of cells, coloured as it is read and written.
    Within a phase a cell shows the most serious state found in it; a new phase
    paints over what the previous ones left.
    """
    COLS, ROWS = 128, 32

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setMinimumHeight(190)
        self.setMouseTracking(True)
        self.setSizePolicy(QtWidgets.QSizePolicy.Policy.Expanding, QtWidgets.QSizePolicy.Policy.Expanding)
        self._colors = {k: QtGui.QColor(v) for k, v in _COLORS.items()}
        self.reset(1)

    @property
    def count(self):
        return self.COLS * self.ROWS

    def reset(self, total):
        self.total = max(1, total)
        self.cells = bytearray(self.count)
        self._stamp = bytearray(self.count)
        self._phase = 1
        self.cursor = -1
        self.update()

    def new_phase(self):
        self._phase = self._phase % 255 + 1
        self.cursor = -1

    def _span(self, offset, length):
        first = offset * self.count // self.total
        last = (offset + max(length, 1) - 1) * self.count // self.total
        return range(max(first, 0), min(last, self.count - 1) + 1)

    def mark(self, offset, length, state):
        cells, stamp, phase = self.cells, self._stamp, self._phase
        span = self._span(offset, length)
        for i in span:
            if stamp[i] != phase or _PRIORITY[state] >= _PRIORITY[cells[i]]:
                cells[i] = state
                stamp[i] = phase
        self.cursor = span[-1] if span else -1

    def counts(self):
        return {state: self.cells.count(state) for state in _COLORS}

    def _geometry(self):
        size = min(self.width() / self.COLS, self.height() / self.ROWS)
        left = (self.width() - size * self.COLS) / 2
        top = (self.height() - size * self.ROWS) / 2
        return size, left, top

    def paintEvent(self, _event):
        painter = QtGui.QPainter(self)
        size, left, top = self._geometry()
        gap = 1.0 if size >= 4 else 0.0
        side = size - gap
        cells, colors = self.cells, self._colors
        for i in range(self.count):
            row, col = divmod(i, self.COLS)
            painter.fillRect(QtCore.QRectF(left + col * size, top + row * size, side, side), colors[cells[i]])
        if self.cursor >= 0:
            row, col = divmod(self.cursor, self.COLS)
            pen = QtGui.QPen(QtGui.QColor("#ffffff"))
            pen.setWidthF(1.5)
            painter.setPen(pen)
            painter.drawRect(QtCore.QRectF(left + col * size - 1, top + row * size - 1, size + 1, size + 1))

    def mouseMoveEvent(self, event):
        size, left, top = self._geometry()
        col = int((event.position().x() - left) // size)
        row = int((event.position().y() - top) // size)
        if not (0 <= col < self.COLS and 0 <= row < self.ROWS):
            QtWidgets.QToolTip.hideText()
            return
        i = row * self.COLS + col
        start = -(-i * self.total // self.count)
        end = -(-(i + 1) * self.total // self.count) - 1
        name = dict(LEGEND)[self.cells[i]]
        QtWidgets.QToolTip.showText(event.globalPosition().toPoint(),
                                    T("map_tooltip", start, end, format_size(end - start + 1), T(name)), self)


class Legend(QtWidgets.QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        layout = QtWidgets.QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(16)
        self._labels = []
        for state, key in LEGEND:
            swatch = QtWidgets.QLabel()
            swatch.setFixedSize(11, 11)
            swatch.setStyleSheet(f"background: {_COLORS[state]}; border-radius: 2px;")
            label = QtWidgets.QLabel()
            label.setProperty("muted", True)
            pair = QtWidgets.QHBoxLayout()
            pair.setSpacing(6)
            pair.addWidget(swatch)
            pair.addWidget(label)
            layout.addLayout(pair)
            self._labels.append((label, key))
        layout.addStretch()
        self.retranslate()

    def retranslate(self):
        for label, key in self._labels:
            label.setText(T(key))


def pill(text, kind=""):
    label = QtWidgets.QLabel(text)
    label.setObjectName("pill")
    if kind:
        label.setProperty("kind", kind)
    return label


def drive_icon(bus, size=46):
    """A small rounded badge naming the interface of the drive."""
    short = {"File-backed virtual": "VHD", "Virtual": "VHD", "Storage Spaces": "POOL", "Fibre Channel": "FC",
             "IEEE 1394": "1394"}.get(bus, bus or "DISK")[:4]
    ratio = QtGui.QGuiApplication.instance().devicePixelRatio() if QtGui.QGuiApplication.instance() else 1
    pixmap = QtGui.QPixmap(int(size * ratio), int(size * ratio))
    pixmap.setDevicePixelRatio(ratio)
    pixmap.fill(QtCore.Qt.GlobalColor.transparent)
    painter = QtGui.QPainter(pixmap)
    painter.setRenderHint(QtGui.QPainter.RenderHint.Antialiasing)
    gradient = QtGui.QLinearGradient(0, 0, size, size)
    gradient.setColorAt(0, QtGui.QColor("#1f4a5c"))
    gradient.setColorAt(1, QtGui.QColor("#16303f"))
    painter.setBrush(gradient)
    painter.setPen(QtGui.QPen(QtGui.QColor(theme.TEAL_DARK), 1.2))
    painter.drawRoundedRect(QtCore.QRectF(1, 1, size - 2, size - 2), 10, 10)
    painter.setBrush(QtGui.QColor(theme.TEAL))
    painter.setPen(QtCore.Qt.PenStyle.NoPen)
    painter.drawEllipse(QtCore.QRectF(size - 12, size - 12, 5, 5))
    font = QtGui.QFont()
    font.setBold(True)
    font.setPixelSize(int(size * (0.30 if len(short) <= 3 else 0.25)))
    painter.setFont(font)
    painter.setPen(QtGui.QColor(theme.TEXT))
    painter.drawText(QtCore.QRectF(0, 0, size, size - 6), QtCore.Qt.AlignmentFlag.AlignCenter, short)
    painter.end()
    return pixmap


class DriveCard(QtWidgets.QFrame):
    clicked = QtCore.pyqtSignal(object)

    def __init__(self, drive, parent=None):
        super().__init__(parent)
        self.drive = drive
        self.setObjectName("card")
        self.setCursor(QtCore.Qt.CursorShape.PointingHandCursor)
        layout = QtWidgets.QHBoxLayout(self)
        layout.setContentsMargins(14, 12, 18, 12)
        layout.setSpacing(14)
        icon = QtWidgets.QLabel()
        icon.setPixmap(drive_icon(drive.bus))
        layout.addWidget(icon)

        text = QtWidgets.QVBoxLayout()
        text.setSpacing(4)
        top = QtWidgets.QHBoxLayout()
        top.setSpacing(8)
        title = QtWidgets.QLabel(drive.model or T("unknown_model"))
        title.setObjectName("h2")
        top.addWidget(title)
        if drive.system:
            top.addWidget(pill(T("tag_system"), "danger"))
        if not drive.writable:
            top.addWidget(pill(T("tag_read_only"), "muted"))
        for point in drive.mount_points:
            top.addWidget(pill(point, "accent"))
        top.addStretch()
        text.addLayout(top)
        details = [drive.path.replace("\\\\.\\", ""), f"{drive.size:,} B".replace(",", "."),
                   T("sector_bytes", drive.sector_size)]
        if drive.serial:
            details.insert(1, T("serial", drive.serial))
        if drive.bus:
            details.append(drive.bus)
        subtitle = QtWidgets.QLabel("  ·  ".join(details))
        subtitle.setProperty("muted", True)
        text.addWidget(subtitle)
        layout.addLayout(text, 1)

        size = QtWidgets.QLabel(format_size(drive.size))
        size.setObjectName("h1")
        layout.addWidget(size)

    def set_selected(self, selected):
        self.setProperty("selected", selected)
        theme.repolish(self)

    def mousePressEvent(self, event):
        if event.button() == QtCore.Qt.MouseButton.LeftButton:
            self.clicked.emit(self.drive)


class StatTile(QtWidgets.QFrame):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("tile")
        layout = QtWidgets.QVBoxLayout(self)
        layout.setContentsMargins(14, 10, 14, 10)
        layout.setSpacing(2)
        self.value = QtWidgets.QLabel("–")
        self.value.setObjectName("tileValue")
        self.caption = QtWidgets.QLabel()
        self.caption.setObjectName("tileLabel")
        layout.addWidget(self.value)
        layout.addWidget(self.caption)

    def set_value(self, text, color=None):
        self.value.setText(text)
        self.value.setStyleSheet(f"color: {color};" if color else "")


class Banner(QtWidgets.QFrame):
    """The verdict of the last operation."""
    SYMBOLS = {"ok": "✓", "data": "!", "warn": "!", "bad": "✕"}
    ORDER = ["ok", "data", "warn", "bad"]

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("banner")
        layout = QtWidgets.QHBoxLayout(self)
        layout.setContentsMargins(16, 12, 16, 12)
        layout.setSpacing(14)
        self.symbol = QtWidgets.QLabel()
        self.symbol.setFixedSize(38, 38)
        self.symbol.setAlignment(QtCore.Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(self.symbol, 0, QtCore.Qt.AlignmentFlag.AlignTop)
        self.text = QtWidgets.QLabel()
        self.text.setWordWrap(True)
        self.text.setTextInteractionFlags(QtCore.Qt.TextInteractionFlag.TextSelectableByMouse)
        layout.addWidget(self.text, 1)
        self.lines = []
        self.hide()

    def clear(self):
        self.lines = []
        self.hide()

    def add(self, text, level):
        self.lines.append((level, text))
        worst = max((lvl for lvl, _ in self.lines), key=self.ORDER.index)
        color = theme.LEVEL_COLORS[worst]
        self.setStyleSheet(f"QFrame#banner {{ border-left: 5px solid {color}; }}")
        self.symbol.setText(self.SYMBOLS[worst])
        self.symbol.setStyleSheet(f"background: {color}; color: {theme.BG}; border-radius: 19px;"
                                  "font-size: 16pt; font-weight: 800;")
        rows = [f"<div style='font-weight:600; font-size:11pt; color:{theme.LEVEL_COLORS[lvl]}'>"
                f"{html.escape(t)}</div>" for lvl, t in self.lines]
        self.text.setText("".join(rows))
        self.show()
