"""The main window's layout: a sidebar, the network overview (summary,
search and filters, device grid) and an inspector for the selected device.

It only arranges and restyles what MainWindow already owns (its actions,
models, table and history view), so every feature keeps working as before.
"""
from __future__ import annotations

import html
import socket
import time
from dataclasses import replace
from datetime import datetime

from PyQt6.QtCore import (
    QEasingCurve, QEvent, QObject, QPointF, QPropertyAnimation, QRectF, QSize, QSysInfo, Qt, QTimer, pyqtProperty,
    pyqtSignal,
)
from PyQt6.QtGui import (
    QAction, QColor, QCursor, QFont, QFontInfo, QFontMetrics, QGuiApplication, QKeySequence, QPainter, QPainterPath, QPalette,
    QPen,
)
from PyQt6.QtWidgets import (
    QAbstractButton, QApplication, QComboBox, QFrame, QGridLayout, QHBoxLayout, QInputDialog, QLabel, QLineEdit, QMainWindow, QMenu, QMessageBox, QPushButton,
    QScrollArea, QSizePolicy, QSpacerItem, QSplitter, QStyle, QStyledItemDelegate, QStyleOptionViewItem, QTabBar, QTabWidget,
    QToolButton, QToolTip, QVBoxLayout, QWidget,
)

from .. import __version__
from ..model.columns import COLUMNS, typed_name
from ..model.samples import nice_ceiling
from ..ping.port_scan import STATIC_PORTS, STATIC_UDP_PORTS
from ..settings import DisplayMode
from . import fonts, glyphs, threads

BLUE = "#087dff"
GREEN = "#16a34a"
#: The status dot while nothing is running.
IDLE_DOT = "#c9ccd1"
#: How often the status dot blinks while a task runs.
BLINK_MS = 1000
RED = "#e5383b"

#: The device grid's default columns, in order, with shorter headers and
#: starting widths. Hostname (width None) takes whatever room is left; in a
#: window too narrow for them all, the grid scrolls sideways.
GRID_COLUMNS = {
    "last_status": ("Status", 96),
    "ip_address": ("IP address", 128),
    "hostname": ("Hostname", None),
    "dns_name": ("DNS Name", 170),
    "mac_address": ("MAC address", 158),
    "vendor": ("Vendor", 180),
    "serial": ("Serial", 140),
    "model": ("Model", 150),
    "mtu": ("MTU", 56),
    "total_sent": ("Total", 64),
    "succeed_count": ("Succeed", 76),
    "failed_count": ("Failed", 64),
    "last_rtt": ("Latency", 76),
    "last_failed_on": ("Last Failed On", 150),
    "uptime": ("Uptime", 290),
    "cpu_usage": ("CPU", 64),
    "memory_usage": ("Memory", 80),
    "disk_usage": ("Disk", 64),
}
STRETCH_COLUMN = "hostname"
#: Columns the grid never shows nor offers in its Columns menu. "Host Name"
#: (what the user typed when adding the host) read as a duplicate of
#: "Hostname" (the name found by DNS/NetBIOS/mDNS) and of "IP address".
EXCLUDED_COLUMNS = {"host_name"}
#: Shorter titles for optional columns, in the grid and its Columns menu.
RENAMED_COLUMNS = {"succeed_count": "Succeed", "failed_count": "Failed"}
#: Hostname never gets narrower than this when it fills the spare width.
STRETCH_MIN_WIDTH = 180
#: History view columns: time, host, IP, status, latency, TTL.
HISTORY_TITLES = {0: "Time", 1: "Host", 2: "IP address", 3: "Status", 4: "Latency", 5: "TTL"}


def column_index(key: str) -> int:
    return next(i for i, c in enumerate(COLUMNS) if c.key == key)


def grid_title(column) -> str:
    """What the grid and its Columns menu call `column`."""
    if column.key in GRID_COLUMNS:
        return GRID_COLUMNS[column.key][0]
    return RENAMED_COLUMNS.get(column.key, column.title)


def service_name(port: int | str) -> str:
    """What usually listens on an open port as the grid lists it (443, or
    "161/udp"): the scanner's own label, else the OS services database,
    else ""."""
    number, _, proto = str(port).partition("/")
    proto = proto or "tcp"
    try:
        number = int(number)
    except ValueError:
        return ""
    known = (STATIC_UDP_PORTS if proto == "udp" else STATIC_PORTS).get(number)
    if known:
        return known
    try:
        return socket.getservbyport(number, proto).upper()
    except (OSError, OverflowError):
        return ""


def open_ports_html(ports) -> str:
    """Open ports one per line, each after its service name, in two aligned
    columns."""
    rows = "".join(
        f"<tr><td style='padding-right:14px'>{html.escape(service_name(p) or '—')}</td>"
        f"<td>{html.escape(str(p))}</td></tr>"
        for p in ports
    )
    return f"<table cellspacing='0' cellpadding='0'>{rows}</table>"


def label(text: str = "", name: str = "") -> QLabel:
    widget = QLabel(text)
    widget.setObjectName(name)
    widget.setTextFormat(Qt.TextFormat.PlainText)
    return widget


def theme_colors(dark: bool) -> dict[str, str]:
    if dark:
        return dict(bg="#121821", surface="#1a222e", sidebar="#161d27", ink="#e8edf5",
                    muted="#98a5b8", border="#2c3747", hover="#243042", select="#1f3b63",
                    selected_ink="#e8edf5", nav="#1f3b63", nav_ink="#9cc7ff", fill="#0d2a4d")
    return dict(bg="#f7f6f4", surface="#ffffff", sidebar="#f1f0ee", ink="#16191f",
                muted="#5f6673", border="#e3e5e9", hover="#eef0f3", select="#d6e7ff",
                selected_ink="#16191f", nav="#dfeaff", nav_ink="#0b5bd3", fill="#e3efff")


def status_badge(entry) -> tuple[str, str, str]:
    """(text, background, foreground) for a host's status pill."""
    if not entry.enabled:
        return "Disabled", "#eceef2", "#5f6673"
    if entry.last_status is None:
        return "Pending", "#fff1d1", "#8a5a00"
    if entry.last_status.succeeded:
        return "Online", "#dcf6e4", "#15803d"
    if entry.ping_blocked:
        return "Ping blocked", "#ffedd5", "#c2410c"
    return "Offline", "#fde2e2", "#c62828"


def draw_badge(painter: QPainter, rect: QRectF, text: str, bg: str, fg: str,
               dot_on: bool = True) -> None:
    """A status pill; its dot is faint while `dot_on` is False (a blink)."""
    painter.save()
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    font = QFont(painter.font())
    font.setWeight(QFont.Weight.DemiBold)
    painter.setFont(font)
    width = painter.fontMetrics().horizontalAdvance(text) + 28
    pill = QRectF(rect.left(), rect.center().y() - 9, width, 18)
    painter.setPen(Qt.PenStyle.NoPen)
    painter.setBrush(QColor(bg))
    painter.drawRoundedRect(pill, 9, 9)
    dot = QColor(fg)
    dot.setAlphaF(1.0 if dot_on else 0.2)
    painter.setBrush(dot)
    painter.drawEllipse(QPointF(pill.left() + 10, pill.center().y()), 3, 3)
    painter.setPen(QColor(fg))
    painter.drawText(pill.adjusted(18, 0, 0, 0), Qt.AlignmentFlag.AlignVCenter, text)
    painter.restore()


def computer_name() -> str:
    """This computer's name as people know it: "OFFICE-PC", not
    "office-pc.corp.example" or "MacBook-Pro.local"."""
    return QSysInfo.machineHostName().split(".")[0]


#: The grid header's Columns button, at its right end.
COLUMNS_BUTTON_WIDTH = 28

class ElidedLabel(QLabel):
    """A one-line label that ends in "…" when it doesn't fit, with the
    full text as its tooltip (a long Mac name in the narrow sidebar)."""

    def __init__(self, text: str = "") -> None:
        super().__init__(text)
        self.setToolTip(text)
        self.setMinimumWidth(1)
        self.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)

    def paintEvent(self, event):
        painter = QPainter(self)
        text = self.fontMetrics().elidedText(self.text(), Qt.TextElideMode.ElideRight, self.width())
        painter.setPen(self.palette().color(self.foregroundRole()))
        painter.drawText(self.rect(), int(self.alignment()), text)


class StatusDelegate(QStyledItemDelegate):
    """Online/Offline pills in the grid; the model keeps the exact status
    text (Timeout, Host unreachable, ...) for sorting, export and tooltips.
    An online host's dot blinks while it's being pinged (see Dashboard._blink)."""

    dot_on = True

    def paint(self, painter, option, index):
        opt = QStyleOptionViewItem(option)
        self.initStyleOption(opt, index)
        opt.text = ""
        opt.widget.style().drawControl(QStyle.ControlElement.CE_ItemViewItem, opt, painter, opt.widget)
        proxy = index.model()
        entry = proxy.sourceModel().entry_at(proxy.mapToSource(index).row())
        if entry is not None:
            draw_badge(painter, QRectF(option.rect).adjusted(12, 0, 0, 0), *status_badge(entry),
                       dot_on=self.dot_on or not entry.enabled or not entry.last_status
                       or not entry.last_status.succeeded)


class HistoryStatusDelegate(QStyledItemDelegate):
    def paint(self, painter, option, index):
        opt = QStyleOptionViewItem(option)
        self.initStyleOption(opt, index)
        text = opt.text
        opt.text = ""
        opt.widget.style().drawControl(QStyle.ControlElement.CE_ItemViewItem, opt, painter, opt.widget)
        ok = text == "Succeeded"
        draw_badge(painter, QRectF(option.rect).adjusted(12, 0, 0, 0), text,
                   "#dcf6e4" if ok else "#fde2e2", "#15803d" if ok else "#c62828")


class TextDelegate(QStyledItemDelegate):
    """Shows an em dash for an empty cell, adds a unit, and can use a
    monospaced font (addresses line up)."""

    def __init__(self, parent=None, suffix: str = "", mono: bool = False):
        super().__init__(parent)
        self.suffix = suffix
        self.mono = mono
        #: The mono font for each cell font seen (they're all the same
        #: unless the theme changes), so painting a cell doesn't build one.
        self._mono_fonts: dict[str, QFont] = {}

    def initStyleOption(self, option, index):
        super().initStyleOption(option, index)
        option.displayAlignment = Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter
        if option.text:
            option.text += self.suffix
        else:
            option.text = "—"
        if self.mono:
            key = option.font.key()
            font = self._mono_fonts.get(key)
            if font is None:
                size = QFont(option.font)
                size.setPixelSize(QFontInfo(option.font).pixelSize())
                font = self._mono_fonts[key] = fonts.mono(size)
            option.font = font


class CopyDelegate(TextDelegate):
    """A TextDelegate whose hovered cell shows a small copy box at its right
    end; clicking the box puts the cell's text on the clipboard."""

    #: The box's side and its gap from the cell's right edge, in px.
    BOX = 20
    MARGIN = 4

    def __init__(self, parent=None, mono: bool = False, empty: str = "—"):
        super().__init__(parent, mono=mono)
        self.empty = empty
        self._icons: dict[str, object] = {}

    def initStyleOption(self, option, index):
        super().initStyleOption(option, index)
        if option.text == "—":
            option.text = self.empty

    @staticmethod
    def cell_text(index) -> str:
        return str(index.data(Qt.ItemDataRole.DisplayRole) or "").strip()

    def box_rect(self, cell) -> QRectF:
        rect = QRectF(cell)
        return QRectF(rect.right() - self.MARGIN - self.BOX,
                      rect.center().y() - self.BOX / 2, self.BOX, self.BOX)

    def _hovered(self, option, index) -> bool:
        view = option.widget
        if view is None or not self.cell_text(index):
            return False
        pos = view.viewport().mapFromGlobal(QCursor.pos())
        return view.viewport().rect().contains(pos) and view.indexAt(pos) == index

    def paint(self, painter, option, index):
        super().paint(painter, option, index)
        if not self._hovered(option, index):
            return
        box = self.box_rect(option.rect)
        text = option.palette.color(QPalette.ColorRole.Text)
        painter.save()
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.setPen(QPen(QColor(text.red(), text.green(), text.blue(), 60), 1))
        painter.setBrush(option.palette.color(QPalette.ColorRole.Base))
        painter.drawRoundedRect(box.adjusted(0.5, 0.5, -0.5, -0.5), 5, 5)
        color = text.name()
        icon = self._icons.get(color)
        if icon is None:
            icon = self._icons[color] = glyphs.pixmap("copy", color, 12)
        painter.setOpacity(0.75)
        painter.drawPixmap(box.center() - QPointF(6, 6), icon)
        painter.restore()

    def editorEvent(self, event, model, option, index):
        if (event.type() in (QEvent.Type.MouseButtonPress, QEvent.Type.MouseButtonRelease,
                             QEvent.Type.MouseButtonDblClick)
                and event.button() == Qt.MouseButton.LeftButton
                and self.cell_text(index)
                and self.box_rect(option.rect).contains(event.position())):
            if event.type() == QEvent.Type.MouseButtonRelease:
                QGuiApplication.clipboard().setText(self.cell_text(index))
                QToolTip.showText(QCursor.pos(), "Copied", option.widget)
            return True  # the click is the box's, not a row selection
        return super().editorEvent(event, model, option, index)


class TimeDelegate(TextDelegate):
    """The history's time column: "12:24:16" for today's pings, the full
    date only for older ones, so the column stays narrow."""

    def initStyleOption(self, option, index):
        super().initStyleOption(option, index)
        today = datetime.now().strftime("%Y-%m-%d ")
        if option.text.startswith(today):
            option.text = option.text[len(today):]


class MenuButton(QToolButton):
    """A drop-down button with a small chevron in place of Qt's arrow."""

    chevron_color = "#5f6673"

    def paintEvent(self, event):
        super().paintEvent(event)
        if self.objectName() == "navButton":
            return
        painter = QPainter(self)
        chevron = glyphs.pixmap("chevron", self.chevron_color, 12)
        painter.drawPixmap(self.width() - 22, (self.height() - 12) // 2, chevron)
        painter.end()


class ThemeSwitch(QAbstractButton):
    """Light/dark switch: a pill with the sun on the left and the moon on
    the right; the knob slides to the one in use."""

    W, H = 58, 30

    def __init__(self, action: QAction) -> None:
        super().__init__()
        self.setCheckable(True)
        self.setChecked(action.isChecked())
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFixedSize(self.W, self.H)
        self.setToolTip("Switch light / dark mode")
        self._pos = 1.0 if self.isChecked() else 0.0
        self._anim = QPropertyAnimation(self, b"knob", self)
        self._anim.setDuration(180)
        self._anim.setEasingCurve(QEasingCurve.Type.InOutCubic)
        self.toggled.connect(self._slide)
        self.clicked.connect(action.setChecked)
        action.toggled.connect(self.setChecked)  # the menu item flips it too

    def _get_knob(self) -> float:
        return self._pos

    def _set_knob(self, value: float) -> None:
        self._pos = value
        self.update()

    knob = pyqtProperty(float, _get_knob, _set_knob)

    def _slide(self, checked: bool) -> None:
        self._anim.stop()
        self._anim.setStartValue(self._pos)
        self._anim.setEndValue(1.0 if checked else 0.0)
        self._anim.start()

    def sizeHint(self) -> QSize:
        return QSize(self.W, self.H)

    def paintEvent(self, event) -> None:
        c = theme_colors(self.isChecked())
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        track = QRectF(0.5, 0.5, self.width() - 1, self.height() - 1)
        radius = track.height() / 2
        painter.setPen(QPen(QColor(c["border"]), 1))
        painter.setBrush(QColor(c["hover"]))
        painter.drawRoundedRect(track, radius, radius)
        icon, pad = 14, 4
        knob_d = track.height() - 2 * 3
        left = track.left() + 3 + self._pos * (track.width() - 6 - knob_d)
        knob = QRectF(left, track.top() + 3, knob_d, knob_d)
        # The idle icons sit faintly in the track; the knob covers one.
        y = int(track.center().y() - icon / 2)
        painter.drawPixmap(int(track.left() + 3 + (knob_d - icon) / 2), y,
                           glyphs.pixmap("sun", c["muted"], icon))
        painter.drawPixmap(int(track.right() - 3 - knob_d + (knob_d - icon) / 2), y,
                           glyphs.pixmap("moon", c["muted"], icon))
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QColor(c["surface"] if self._pos < 0.5 else c["select"]))
        painter.drawEllipse(knob)
        name, color = ("sun", "#f59e0b") if self._pos < 0.5 else ("moon", "#9cc7ff")
        painter.drawPixmap(int(knob.center().x() - icon / 2), y, glyphs.pixmap(name, color, icon))
        if self.hasFocus():
            painter.setPen(QPen(QColor(BLUE), 1.5))
            painter.setBrush(Qt.BrushStyle.NoBrush)
            painter.drawRoundedRect(track, radius, radius)
        painter.end()


def y_steps(ceiling: float) -> int:
    """How many gridlines divide the latency axis into whole numbers
    (250 -> 5 steps of 50, not 4 of 62.5)."""
    for steps in (5, 4, 3, 2):
        if float(ceiling / steps).is_integer():
            return steps
    return 4


def x_intervals(width: float, label_width: float) -> int:
    """How many equal slices of the chart's time span fit their time labels
    side by side: 6 when wide, down to 2."""
    for intervals in (6, 4, 3, 2):
        if width / intervals >= label_width:
            return intervals
    return 1


#: The spans the latency chart can show, picked from its corner.
CHART_RANGES = (
    ("1 min", 60),
    ("5 min", 300),
    ("10 min", 600),
    ("30 min", 1800),
    ("60 min", 3600),
)


class RangeCombo(QComboBox):
    """A combo box styled as a small grey pill, with the up/down chevron that
    a style sheet takes away drawn back in at its right end."""

    def paintEvent(self, event):
        super().paintEvent(event)
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.setPen(QPen(self.palette().color(self.foregroundRole()), 1.4,
                            Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin))
        x, y = self.width() - 11.0, self.height() / 2
        painter.drawPolyline([QPointF(x - 3, y - 2), QPointF(x, y - 5), QPointF(x + 3, y - 2)])
        painter.drawPolyline([QPointF(x - 3, y + 2), QPointF(x, y + 5), QPointF(x + 3, y + 2)])


class LatencyChart(QWidget):
    """The selected device's latency over a chosen span (a minute at first)."""

    def __init__(self, window):
        super().__init__()
        self.window = window
        self.setMinimumSize(220, 120)
        self.range_combo = RangeCombo(self)
        self.range_combo.setToolTip("How far back the chart goes")
        # A small box hugging its text and arrow (styled in apply_theme).
        self.range_combo.setObjectName("chartRange")
        self.range_combo.setCursor(Qt.CursorShape.PointingHandCursor)
        for text, seconds in CHART_RANGES:
            self.range_combo.addItem(text, seconds)
        # The list is as narrow as the box; leave room for the tick and text.
        metrics = self.range_combo.fontMetrics()
        widest = max(metrics.horizontalAdvance(text) for text, _ in CHART_RANGES)
        self.range_combo.view().setMinimumWidth(widest + 48)
        self.range_combo.currentIndexChanged.connect(self.update)
        #: How many seconds before now the chart ends: 0 follows now; drag
        #: or swipe sideways to look back, double-click to come back.
        self.offset = 0.0
        self._drag: tuple[float, float] | None = None  # (mouse x, offset)
        self._key = None  # the host shown, to start a new one at now
        self.setCursor(Qt.CursorShape.OpenHandCursor)
        self.setToolTip("Drag or swipe sideways to scroll back; double-click for now")

    @property
    def window_seconds(self) -> int:
        return self.range_combo.currentData()

    def _plot(self) -> QRectF:
        return QRectF(44, 34, max(1, self.width() - 80), max(1, self.height() - 58))

    def _latest_end(self) -> float:
        return self.window._stopped_at or time.time()

    def _selected_key(self) -> int | None:
        selected = self.window._selected_entries()
        return selected[0].key if len(selected) == 1 else None

    def _max_offset(self, key: int | None) -> float:
        """How far back there's history to show for host `key`."""
        oldest = self.window._samples.oldest(key) if key is not None else None
        if oldest is None:
            return 0.0
        return max(0.0, self._latest_end() - oldest - self.window_seconds)

    def scroll_by(self, seconds: float) -> None:
        """Move the chart back (positive) or forward in time."""
        self.offset = min(self._max_offset(self._selected_key()), max(0.0, self.offset + seconds))
        self.update()

    def mousePressEvent(self, event):
        if event.button() == Qt.MouseButton.LeftButton:
            self._drag = (event.position().x(), self.offset)
            self.setCursor(Qt.CursorShape.ClosedHandCursor)

    def mouseMoveEvent(self, event):
        if self._drag is None:
            return
        x, offset = self._drag
        moved = (event.position().x() - x) / self._plot().width() * self.window_seconds
        self.offset = offset
        self.scroll_by(moved)  # dragging right shows earlier pings

    def mouseReleaseEvent(self, event):
        self._drag = None
        self.setCursor(Qt.CursorShape.OpenHandCursor)

    def mouseDoubleClickEvent(self, event):
        self.offset = 0.0
        self.update()

    def wheelEvent(self, event):
        delta = event.pixelDelta()
        dx = delta.x() if not delta.isNull() else event.angleDelta().x() / 8
        if not dx:
            event.ignore()
            return
        self.scroll_by(dx / self._plot().width() * self.window_seconds)

    def resizeEvent(self, event):
        super().resizeEvent(event)
        hint = self.range_combo.sizeHint()
        self.range_combo.setGeometry(self.width() - hint.width() - 8, 4, hint.width(), hint.height())

    def paintEvent(self, event):
        colors = theme_colors(self.window.settings.dark_background)
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        ink, muted, grid = QColor(colors["ink"]), QColor(colors["muted"]), QColor(colors["border"])
        title = QFont(self.font())
        title.setWeight(QFont.Weight.DemiBold)
        painter.setFont(title)
        painter.setPen(ink)
        painter.drawText(QRectF(12, 6, 200, 20), Qt.AlignmentFlag.AlignVCenter, "Latency (ms)")
        painter.setFont(self.font())
        span = self.window_seconds

        selected = self.window._selected_entries()
        key = selected[0].key if len(selected) == 1 else None
        if key != self._key:
            self._key, self.offset = key, 0.0
        self.offset = min(self.offset, self._max_offset(key))
        end = self._latest_end() - self.offset
        start = end - span
        samples = self.window._samples.samples(key, start, end) if key is not None else []
        plot = self._plot()
        ceiling = nice_ceiling(max((s.rtt_ms or 0 for s in samples), default=10) * 1.15)
        steps = y_steps(ceiling)
        for i in range(steps + 1):
            y = plot.bottom() - plot.height() * i / steps
            painter.setPen(QPen(grid, 1))
            painter.drawLine(QPointF(plot.left(), y), QPointF(plot.right(), y))
            painter.setPen(muted)
            painter.drawText(QRectF(0, y - 9, plot.left() - 10, 18),
                             Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter,
                             f"{ceiling * i / steps:g}")
        intervals = x_intervals(plot.width(), painter.fontMetrics().horizontalAdvance("00:00:00") + 16)
        for i in range(intervals + 1):
            x = plot.left() + plot.width() * i / intervals
            painter.setPen(QPen(grid, 1))
            painter.drawLine(QPointF(x, plot.top()), QPointF(x, plot.bottom()))
            painter.setPen(muted)
            stamp = datetime.fromtimestamp(start + span * i / intervals).strftime("%H:%M:%S")
            painter.drawText(QRectF(x - 40, plot.bottom() + 6, 80, 18), Qt.AlignmentFlag.AlignCenter, stamp)
        if not samples:
            painter.setPen(muted)
            painter.drawText(plot, Qt.AlignmentFlag.AlignCenter,
                             "Select one device to see its latency" if len(selected) != 1
                             else "Waiting for ping replies")
            return

        def point(sample):
            x = plot.left() + (sample.timestamp - start) / span * plot.width()
            return QPointF(x, plot.bottom() - min(sample.rtt_ms, ceiling) / ceiling * plot.height())

        runs, run = [], []
        for sample in samples:
            if sample.rtt_ms is None:
                if run:
                    runs.append(run)
                run = []
                x = plot.left() + (sample.timestamp - start) / span * plot.width()
                painter.setPen(QPen(QColor(RED), 2))
                painter.drawLine(QPointF(x, plot.bottom() - 8), QPointF(x, plot.bottom()))
            else:
                run.append(point(sample))
        if run:
            runs.append(run)
        fill = QColor(colors["fill"])
        fill.setAlpha(170)
        for points in runs:
            area = QPainterPath(QPointF(points[0].x(), plot.bottom()))
            line = QPainterPath(points[0])
            for p in points:
                area.lineTo(p)
            for p in points[1:]:
                line.lineTo(p)
            area.lineTo(QPointF(points[-1].x(), plot.bottom()))
            painter.fillPath(area, fill)
            painter.setPen(QPen(QColor(BLUE), 2))
            painter.drawPath(line)
            # Dots only while they're spread out enough to tell apart.
            if plot.width() / max(1, len(samples)) >= 6:
                painter.setBrush(QColor(BLUE))
                painter.setPen(Qt.PenStyle.NoPen)
                for p in points:
                    painter.drawEllipse(p, 2.6, 2.6)
            painter.setBrush(Qt.BrushStyle.NoBrush)


SIDEBAR_WIDTH = 180
#: The sidebar collapsed to its icons.
RAIL_WIDTH = 52


class SidebarGrip(QWidget):
    """A thin strip on the sidebar's right edge: drag it left to collapse
    the sidebar to its icons, right to open it again."""

    THRESHOLD = 40

    def __init__(self, action: QAction):
        super().__init__()
        self.action = action
        self._origin: float | None = None
        self.setObjectName("sidebarGrip")
        self.setFixedWidth(5)
        self.setCursor(Qt.CursorShape.SplitHCursor)
        self.setToolTip("Drag to collapse or expand the sidebar")

    def mousePressEvent(self, event):
        if event.button() == Qt.MouseButton.LeftButton:
            self._origin = event.globalPosition().x()

    def mouseMoveEvent(self, event):
        if self._origin is None:
            return
        delta = event.globalPosition().x() - self._origin
        expanded = self.action.isChecked()
        if (expanded and delta < -self.THRESHOLD) or (not expanded and delta > self.THRESHOLD):
            self.action.setChecked(not expanded)
            self._origin = event.globalPosition().x()

    def mouseReleaseEvent(self, event):
        self._origin = None


def follow_action(button: QToolButton, action: QAction) -> None:
    """Trigger `action` from `button` and mirror its enabled state and
    tooltip, keeping the button's own label and icon."""
    def sync():
        button.setEnabled(action.isEnabled())
        button.setToolTip(action.toolTip())

    button.clicked.connect(action.trigger)
    action.changed.connect(sync)
    sync()


class HostTabStrip(QWidget):
    """The row the host tabs sit in: draws the grid's top edge along its
    foot, which the open tab breaks to join the grid."""

    def __init__(self, colors) -> None:
        super().__init__()
        self._colors = colors

    def paintEvent(self, event) -> None:
        painter = QPainter(self)
        painter.fillRect(QRectF(0, self.height() - 1, self.width(), 1), QColor(self._colors()["border"]))
        painter.end()


class HostTabBar(QTabBar):
    """The overview's host tabs as folder tabs: a name and a count badge
    each; the open one white and joined to the grid below, with a blue
    edge along its top. Tabs can be dragged into a new order; All hosts
    stays first."""

    #: A drag has put the tabs in a new order.
    reordered = pyqtSignal()

    GAP = 4  # between tabs
    PAD = 12  # inside a tab, left and right
    CLOSE = 16  # the × button's square
    CLOSE_GAP = 4
    RADIUS = 7
    HEIGHT = 34

    def __init__(self, colors) -> None:
        super().__init__()
        self._colors = colors
        #: Tab index -> how many hosts it holds.
        self.counts: dict[int, int] = {}
        self.setMouseTracking(True)
        self.setAttribute(Qt.WidgetAttribute.WA_Hover)
        # The drag is done here, not by QTabBar's movable mode, which moves
        # tabs only in its own painting: this bar paints itself, so the
        # dragged tab follows the mouse and the others slide aside.
        #: (where the press was, index of the tab pressed); None when not pressed.
        self._press: tuple[float, int] | None = None
        #: Index of the tab being dragged, and how far it is from its place.
        self._dragging = -1
        self._drag_dx = 0.0
        self._moved = False
        #: Tab index -> how far it's drawn from its place while it slides home.
        self._slide: dict[int, float] = {}
        self._slide_timer = QTimer(self)
        self._slide_timer.setInterval(16)
        self._slide_timer.timeout.connect(self._step_slide)
        self.tabMoved.connect(self._tab_moved)

    def _tab_moved(self, start: int, end: int) -> None:
        """Keep each tab's count and slide with it when it moves."""
        for values in (self.counts, self._slide):
            order = [values.get(i, 0) for i in range(self.count())]
            order.insert(end, order.pop(start))
            values.clear()
            values.update((i, v) for i, v in enumerate(order) if v)
        self._moved = True

    def _step_slide(self) -> None:
        """Ease every sliding tab towards its place."""
        for index, dx in list(self._slide.items()):
            dx *= 0.7
            if abs(dx) < 0.5:
                del self._slide[index]
            else:
                self._slide[index] = dx
        if not self._slide:
            self._slide_timer.stop()
        self.update()

    def _start_slide(self, index: int, dx: float) -> None:
        self._slide[index] = self._slide.get(index, 0.0) + dx
        self._slide_timer.start()

    def _fonts(self, selected: bool) -> tuple[QFont, QFont]:
        name = QFont(self.font())
        name.setPixelSize(13)
        name.setWeight(QFont.Weight.DemiBold if selected else QFont.Weight.Medium)
        badge = QFont(self.font())
        badge.setPixelSize(11)
        badge.setWeight(QFont.Weight.DemiBold)
        return name, badge

    def _badge_width(self, index: int, font: QFont) -> int:
        return max(20, QFontMetrics(font).horizontalAdvance(str(self.counts.get(index, 0))) + 12)

    def tabSizeHint(self, index: int) -> QSize:
        name, badge = self._fonts(True)
        width = (QFontMetrics(name).horizontalAdvance(self.tabText(index)) + 6
                 + self._badge_width(index, badge))
        if self.closable(index):
            width += self.CLOSE_GAP + self.CLOSE
        return QSize(width + 2 * self.PAD + self.GAP, self.HEIGHT)

    def closable(self, index: int) -> bool:
        """Every tab but All hosts (the first) has a ×."""
        return index > 0

    def _tab_rect(self, index: int) -> QRectF:
        tab = QRectF(self.tabRect(index)).adjusted(0.5, 4.5, -self.GAP - 0.5, 0)
        tab.translate(self._drag_dx if index == self._dragging else self._slide.get(index, 0.0), 0)
        if index == self.currentIndex():
            tab.setTop(tab.top() - 2)
        return tab

    def close_rect(self, index: int) -> QRectF:
        tab = self._tab_rect(index)
        middle = tab.top() + (self.height() - 1 - tab.top()) / 2 + 1
        return QRectF(tab.right() - self.PAD + 4 - self.CLOSE, middle - self.CLOSE / 2,
                      self.CLOSE, self.CLOSE)

    def _close_at(self, pos) -> int:
        index = self.tabAt(pos)
        if index >= 0 and self.closable(index) and self.close_rect(index).adjusted(-2, -2, 2, 2).contains(QPointF(pos)):
            return index
        return -1

    def mousePressEvent(self, event) -> None:
        index = self._close_at(event.position().toPoint())
        if index >= 0 and event.button() == Qt.MouseButton.LeftButton:
            self.tabCloseRequested.emit(index)
            return
        index = self.tabAt(event.position().toPoint())
        # All hosts can't be picked up.
        if event.button() == Qt.MouseButton.LeftButton and index > 0:
            self._press = (event.position().x(), index)
        self._moved = False
        super().mousePressEvent(event)

    def _drag_to(self, x: float) -> None:
        """Draw the dragged tab under the mouse, and move it past each
        neighbour whose middle it crosses; that one slides into the gap."""
        index = self._dragging
        place = QRectF(self.tabRect(index))
        # Keep it between All hosts and the end of the row.
        low = self.tabRect(1).left() - place.left()
        high = self.tabRect(self.count() - 1).right() - place.right()
        self._drag_dx = min(max(x - self._press[0], low), high)
        left = place.left() + self._drag_dx
        while index + 1 < self.count() and left + place.width() > self.tabRect(index + 1).center().x():
            self._swap(index, index + 1)
            index += 1
            place = QRectF(self.tabRect(index))
            left = place.left() + self._drag_dx
        while index - 1 >= 1 and left < self.tabRect(index - 1).center().x():
            self._swap(index, index - 1)
            index -= 1
            place = QRectF(self.tabRect(index))
            left = place.left() + self._drag_dx
        self.update()

    def _swap(self, index: int, other: int) -> None:
        """Move the dragged tab from `index` to `other`, keeping it where it's
        drawn and sliding `other` across the dragged tab's width."""
        before = self.tabRect(index).left()
        width = self.tabRect(index).width()
        self.moveTab(index, other)
        shift = self.tabRect(other).left() - before
        self._press = (self._press[0] + shift, other)
        self._drag_dx -= shift
        self._dragging = other
        self._start_slide(index, width if other > index else -width)

    def minimumTabSizeHint(self, index: int) -> QSize:
        return self.tabSizeHint(index)

    def mouseMoveEvent(self, event) -> None:
        if self._press is not None and event.buttons() & Qt.MouseButton.LeftButton:
            x = event.position().x()
            if self._dragging < 0 and abs(x - self._press[0]) >= QApplication.startDragDistance():
                self._dragging = self._press[1]
                self.setCursor(Qt.CursorShape.ClosedHandCursor)
            if self._dragging >= 0:
                self._drag_to(x)
                return
        super().mouseMoveEvent(event)
        self.update()

    def mouseReleaseEvent(self, event) -> None:
        dropped = self._dragging
        if dropped >= 0:
            # Glide from where it was dropped into its place.
            self._start_slide(dropped, self._drag_dx)
            self.unsetCursor()
        else:
            super().mouseReleaseEvent(event)
        self._press, self._dragging, self._drag_dx = None, -1, 0.0
        if self._moved:
            # Saved before the tab opens: opening rebuilds the tabs from the
            # saved order.
            self._moved = False
            self.reordered.emit()
        if dropped >= 0:
            # Open it. Not QTabBar's own release: where the style selects on
            # release (macOS), it would open whichever tab now sits where
            # the press was.
            self.setCurrentIndex(dropped)

    def leaveEvent(self, event) -> None:
        super().leaveEvent(event)
        self.update()

    def _shape(self, rect: QRectF, bottom: float) -> QPainterPath:
        r = self.RADIUS
        path = QPainterPath()
        path.moveTo(rect.left(), bottom)
        path.lineTo(rect.left(), rect.top() + r)
        path.quadTo(rect.left(), rect.top(), rect.left() + r, rect.top())
        path.lineTo(rect.right() - r, rect.top())
        path.quadTo(rect.right(), rect.top(), rect.right(), rect.top() + r)
        path.lineTo(rect.right(), bottom)
        return path

    def paintEvent(self, event) -> None:
        c = self._colors()
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        hovered = self.tabAt(self.mapFromGlobal(QCursor.pos()))
        foot = self.height() - 1  # where the strip draws the grid's edge
        current = self.currentIndex()
        # The open tab last, over its neighbours' edges.
        for index in sorted(range(self.count()), key=lambda i: (i == self._dragging, i == current)):
            selected = index == current
            tab = self._tab_rect(index)
            fill = c["surface"] if selected else (c["hover"] if index == hovered else c["sidebar"])
            painter.setPen(QPen(QColor(c["border"]), 1))
            painter.setBrush(QColor(fill))
            painter.drawPath(self._shape(tab, foot + (1 if selected else 0)))
            if selected:
                painter.setPen(Qt.PenStyle.NoPen)
                painter.fillRect(QRectF(tab.left() + 0.5, foot - 0.5, tab.width() - 1, 2),
                                 QColor(c["surface"]))  # open onto the grid
                painter.setBrush(QColor(BLUE))
                painter.drawRoundedRect(QRectF(tab.left() + 2, tab.top(), tab.width() - 4, 2.5), 1.2, 1.2)
            name_font, badge_font = self._fonts(selected)
            text = self.tabText(index)
            text_width = QFontMetrics(name_font).horizontalAdvance(text)
            middle = tab.top() + (foot - tab.top()) / 2 + 1
            x = tab.left() + self.PAD
            painter.setFont(name_font)
            painter.setPen(QColor(c["ink"] if selected or index == hovered else c["muted"]))
            painter.drawText(QRectF(x, middle - 10, text_width + 2, 20),
                             Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft, text)
            badge = QRectF(x + text_width + 6, middle - 9, self._badge_width(index, badge_font), 18)
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(QColor(c["fill"] if selected else c["border"]))
            painter.drawRoundedRect(badge, 9, 9)
            painter.setFont(badge_font)
            painter.setPen(QColor(BLUE if selected else c["muted"]))
            painter.drawText(badge, Qt.AlignmentFlag.AlignCenter, str(self.counts.get(index, 0)))
            if self.closable(index) and (selected or index == hovered):
                self._paint_close(painter, index, c)
        painter.end()

    def _paint_close(self, painter: QPainter, index: int, c: dict[str, str]) -> None:
        box = self.close_rect(index)
        over = self._close_at(self.mapFromGlobal(QCursor.pos())) == index
        if over:
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(QColor(c["border"]))
            painter.drawRoundedRect(box, 4, 4)
        pen = QPen(QColor(c["ink"] if over else c["muted"]), 1.4)
        pen.setCapStyle(Qt.PenCapStyle.RoundCap)
        painter.setPen(pen)
        cross = box.adjusted(4.5, 4.5, -4.5, -4.5)
        painter.drawLine(cross.topLeft(), cross.bottomRight())
        painter.drawLine(cross.topRight(), cross.bottomLeft())


class Dashboard(QWidget):
    def __init__(self, window, interfaces=()):
        super().__init__()
        self.window = window
        self.interfaces = list(interfaces)
        self._icon_targets: list[tuple[object, str, bool]] = []
        root = QHBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)
        self.sidebar = self._build_sidebar()
        root.addWidget(self.sidebar)
        root.addWidget(SidebarGrip(window.action_show_sidebar))
        body = QWidget()
        body.setObjectName("body")
        layout = QVBoxLayout(body)
        layout.setContentsMargins(16, 12, 16, 8)
        layout.setSpacing(10)
        layout.addLayout(self._build_heading())
        layout.addWidget(self._build_summary())
        layout.addLayout(self._build_filters())
        self._setup_grid()
        self._build_inspector()
        # The table and the inspector share MainWindow's splitter, so the
        # Show Lower Pane setting still hides the whole lower half.
        splitter = window._splitter
        # The tabs sit on the grid, the open one joined to it.
        pane = QWidget()
        pane_layout = QVBoxLayout(pane)
        pane_layout.setContentsMargins(0, 0, 0, 0)
        pane_layout.setSpacing(0)
        splitter.replaceWidget(0, pane)
        pane_layout.addWidget(self._build_host_tabs())
        pane_layout.addWidget(window._table, 1)
        while splitter.count() > 1:
            splitter.widget(1).setParent(None)
        splitter.addWidget(self.inspector)
        splitter.setChildrenCollapsible(False)
        # The inspector folds to nothing, its divider left to drag it back.
        splitter.setCollapsible(1, True)
        splitter.setStretchFactor(0, 3)
        splitter.setStretchFactor(1, 2)
        splitter.setSizes([600, 380])
        self.inspector_collapsed = False
        self._inspector_height = 380
        splitter.splitterMoved.connect(self._on_splitter_moved)
        layout.addWidget(splitter, 1)
        root.addWidget(body, 1)

        #: The badge colours last applied, so its style sheet is only
        #: re-parsed when the status actually changes.
        self._badge_colors: tuple[str, str] | None = None
        self.timer = QTimer(self)
        self.timer.timeout.connect(self._tick)
        self.timer.start(1000)
        #: Blinks the status dot while pinging or any other task runs.
        self._blink_on = True
        self.blink_timer = QTimer(self)
        self.blink_timer.setInterval(BLINK_MS)
        self.blink_timer.timeout.connect(self._blink)
        for signal in (window._model.modelReset, window._model.rowsInserted,
                       window._model.rowsRemoved):
            signal.connect(self.refresh)
        # A selection change needs no hookup here: MainWindow's
        # _update_status_bar already refreshes this on every one.
        self.apply_icons()
        self.refresh()

    # -- construction ------------------------------------------------------

    def _icon(self, widget, name: str, accent: bool = False) -> None:
        self._icon_targets.append((widget, name, accent))

    def _tool_button(self, text: str, icon: str, name: str, action=None,
                     cls=QToolButton) -> QToolButton:
        button = cls()
        if action is not None:
            follow_action(button, action)
        button.setText(text)
        button.setObjectName(name)
        button.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextBesideIcon)
        self._icon(button, icon)
        return button

    def show_exported(self) -> None:
        """Say on the Export button, for a moment, that the file is saved."""
        self.export_button.setMinimumWidth(self.export_button.width())
        self.export_button.setText("Saved ✓")
        self._export_label_timer.start(3000)

    def _menu_button(self, text: str, icon: str, actions, name: str = "") -> QToolButton:
        button = self._tool_button(text, icon, name, cls=MenuButton)
        button.setPopupMode(QToolButton.ToolButtonPopupMode.InstantPopup)
        menu = QMenu(button)
        for action in actions:
            menu.addSeparator() if action is None else menu.addAction(action)
        button.setMenu(menu)
        return button

    def _build_sidebar(self) -> QWidget:
        w = self.window
        sidebar = QFrame()
        sidebar.setObjectName("sidebar")
        sidebar.setFixedWidth(SIDEBAR_WIDTH)
        nav = QVBoxLayout(sidebar)
        nav.setContentsMargins(10, 12, 10, 10)
        nav.setSpacing(2)

        brand = QHBoxLayout()
        brand.setSpacing(8)
        self.brand_logo = QLabel()
        self.brand_logo.setPixmap(glyphs.pixmap("brand", BLUE, 22))
        brand.addWidget(self.brand_logo)
        self.brand_label = label("NetInfoView", "brand")
        brand.addWidget(self.brand_label)
        self._brand_spacer = QSpacerItem(0, 0, QSizePolicy.Policy.Expanding)
        brand.addItem(self._brand_spacer)
        self._brand_row = brand
        self.sidebar_toggle = self._toggle_button(
            "sidebar", w.action_show_sidebar, "Collapse or expand the sidebar")
        brand.addWidget(self.sidebar_toggle)
        nav.addLayout(brand)
        nav.addSpacing(12)

        self.nav_overview = self._tool_button("Network overview", "overview", "navSelected")
        self._icon_targets[-1] = (self.nav_overview, "overview", True)
        self.nav_overview.clicked.connect(lambda: w._table.setFocus())
        nav.addWidget(self.nav_overview)
        # Devices opens Add Hosts straight away; removing, enabling, loading
        # and the rest are on the grid's right-click menu.
        self.nav_devices = self._tool_button("Devices", "devices", "navButton", w.action_add)
        nav.addWidget(self.nav_devices)
        nav.addWidget(self._tool_button("Ping monitor", "ping", "navButton", w.action_route_monitor))
        # Discovery opens the LLDP/CDP window straight away. Trace Path MTU is
        # on the grid's right-click menu; MTU is checked automatically.
        self.nav_discovery = self._tool_button("Discovery", "discovery", "navButton",
                                               w.action_lldp_cdp)
        nav.addWidget(self.nav_discovery)
        # Net Path maps the routes to the selected device.
        self.nav_net_path = self._tool_button("Net Path", "netpath", "navButton", w.action_net_path)
        nav.addWidget(self.nav_net_path)
        # Trace Path MTU: where the path MTU drops on the way to a device.
        self.nav_trace_mtu = self._tool_button("Trace Path MTU", "mtu", "navButton",
                                               w.action_trace_mtu)
        nav.addWidget(self.nav_trace_mtu)
        # Repeat Ping: Cisco-style ping … repeat to the selected device.
        self.nav_repeat_ping = self._tool_button("Repeat Ping", "repeatping", "navButton",
                                                 w.action_repeat_ping)
        nav.addWidget(self.nav_repeat_ping)
        # Port Scan checks the selected device's TCP ports.
        self.nav_port_scan = self._tool_button("Port Scan", "portscan", "navButton",
                                               w.action_port_scan)
        nav.addWidget(self.nav_port_scan)
        # Switch Panel draws the selected switch's ports from SNMP.
        self.nav_switch_panel = self._tool_button("Switch Panel", "switch", "navButton",
                                                  w.action_switch_ports)
        nav.addWidget(self.nav_switch_panel)
        # Speed Test measures the Internet connection, nPerf-style.
        self.nav_speed_test = self._tool_button("Speed Test", "speed", "navButton",
                                                w.action_speed_test)
        nav.addWidget(self.nav_speed_test)
        # Topology draws the switches and their links, found over LLDP / CDP.
        self.nav_topology = self._tool_button("Topology", "topology", "navButton",
                                              w.action_topology)
        nav.addWidget(self.nav_topology)
        # DNS Check grades a domain's DNS and e-mail records.
        self.nav_dns_check = self._tool_button("DNS Check", "dns", "navButton",
                                               w.action_dns_check)
        nav.addWidget(self.nav_dns_check)
        # Settings opens Options straight away; the view toggles (dark
        # background, font, lower pane, ...) stay on the grid's right-click menu.
        self.nav_settings = self._tool_button("Settings", "settings", "navButton", w.action_options)
        nav.addWidget(self.nav_settings)
        nav.addStretch()
        # Both kinds of update in one window: the app itself, and the MAC
        # vendor list it names devices with.
        updates = QAction("Check for updates", self)
        updates.triggered.connect(w.show_updates)
        self.nav_updates = self._tool_button("Check for updates", "update", "navButton", updates)
        nav.addWidget(self.nav_updates)

        line = QFrame()
        line.setObjectName("rule")
        line.setFixedHeight(1)
        nav.addSpacing(8)
        nav.addWidget(line)
        nav.addSpacing(8)
        footer = QGridLayout()
        footer.setContentsMargins(6, 0, 4, 0)
        footer.setHorizontalSpacing(10)
        footer.setVerticalSpacing(2)
        self.connection_dot = label("●", "dotOnline")
        self.connection_state = label("Go Live!", "strong")
        self.version_label = label(f"v{__version__}", "muted")
        self.version_label.setToolTip(f"NetInfoView {__version__}")
        self.computer_name = ElidedLabel(computer_name())
        self.connection_ip = label("", "muted")
        footer.addWidget(self.connection_dot, 0, 0)
        state_row = QHBoxLayout()
        state_row.setSpacing(6)
        state_row.addWidget(self.connection_state)
        state_row.addWidget(self.version_label)
        state_row.addStretch(1)
        footer.addLayout(state_row, 0, 1)
        footer.addWidget(self.computer_name, 1, 1)
        footer.addWidget(self.connection_ip, 2, 1)
        footer.setColumnStretch(1, 1)
        nav.addLayout(footer)
        self._footer = footer
        self._sidebar_layout = nav
        self._nav_buttons = [b for b in sidebar.findChildren(QToolButton)
                             if b.objectName() in ("navButton", "navSelected")]
        for button in self._nav_buttons:
            button.setProperty("navText", button.text())
        #: Hidden while the sidebar is collapsed to its icon rail.
        self._sidebar_texts = [self.brand_logo, self.brand_label, self.connection_state,
                               self.version_label, self.computer_name, self.connection_ip]
        self.sidebar_collapsed = False
        return sidebar

    def set_sidebar_collapsed(self, collapsed: bool) -> None:
        """Shrink the sidebar to a rail of its icons (tooltips name them),
        or open it back up."""
        if collapsed == self.sidebar_collapsed:
            return
        self.sidebar_collapsed = collapsed
        self.sidebar.setFixedWidth(RAIL_WIDTH if collapsed else SIDEBAR_WIDTH)
        self._sidebar_layout.setContentsMargins(*((8, 12, 8, 10) if collapsed else (10, 12, 10, 10)))
        for widget in self._sidebar_texts:
            widget.setVisible(not collapsed)
        style = (Qt.ToolButtonStyle.ToolButtonIconOnly if collapsed
                 else Qt.ToolButtonStyle.ToolButtonTextBesideIcon)
        self.sidebar.setProperty("rail", collapsed)
        # On the rail the toggle lines up with the icons below it.
        self._brand_spacer.changeSize(0, 0, QSizePolicy.Policy.Fixed if collapsed
                                      else QSizePolicy.Policy.Expanding)
        self._brand_row.invalidate()
        self.sidebar_toggle.style().unpolish(self.sidebar_toggle)
        self.sidebar_toggle.style().polish(self.sidebar_toggle)
        for button in self._nav_buttons:
            button.style().unpolish(button)
            button.style().polish(button)
            button.setToolButtonStyle(style)
            text = button.property("navText")
            if collapsed and not button.toolTip():
                button.setToolTip(text)
        # On the rail the dot sits centred under the icons, not at the
        # footer's left margin.
        self._footer.setContentsMargins(*((0, 0, 0, 0) if collapsed else (6, 0, 4, 0)))
        self._footer.setHorizontalSpacing(0 if collapsed else 10)
        self.connection_dot.setAlignment(
            Qt.AlignmentFlag.AlignCenter if collapsed
            else Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        self.connection_dot.setToolTip(
            f"{self.connection_state.text()} {self.connection_ip.text()}".strip() if collapsed else "")
        self.apply_icons()
        # As wide as an icon button (sized once the icons are set), so its
        # centre is the icons' centre.
        if collapsed:
            self.connection_dot.setFixedWidth(self.nav_settings.sizeHint().width())
        else:
            self.connection_dot.setMinimumWidth(0)
            self.connection_dot.setMaximumWidth(16777215)

    def _build_heading(self) -> QHBoxLayout:
        w = self.window
        heading = QHBoxLayout()
        titles = QVBoxLayout()
        titles.setSpacing(2)
        titles.addWidget(label("Network overview", "title"))
        self.subtitle = label("", "subtitle")
        titles.addWidget(self.subtitle)
        heading.addLayout(titles)
        heading.addStretch()
        self.start_button = self._tool_button("Start scan", "play", "primary", w.action_start)
        self.stop_button = self._tool_button("Stop scan", "stop", "danger", w.action_stop)
        for button in (self.start_button, self.stop_button):
            heading.addWidget(button)
        heading.addSpacing(6)
        # Export asks where to save a CSV file: no menu.
        self.export_button = self._tool_button("Export", "export", "exportButton")
        self.export_button.setToolTip("Save every host, with the columns shown, as a CSV file")
        self.export_button.clicked.connect(w.export_csv)
        self._export_label_timer = QTimer(self)
        self._export_label_timer.setSingleShot(True)
        self._export_label_timer.timeout.connect(lambda: self.export_button.setText("Export"))
        heading.addWidget(self.export_button)
        heading.addSpacing(6)
        self.theme_switch = ThemeSwitch(w.action_dark)
        heading.addWidget(self.theme_switch)
        return heading

    def _toggle_button(self, icon: str, action: QAction, tip: str) -> QToolButton:
        """An icon-only button that flips a checkable `action`; the
        shortcut is named in the tooltip."""
        button = QToolButton()
        button.setObjectName("iconToggle")
        keys = action.shortcut().toString(QKeySequence.SequenceFormat.NativeText)
        button.setToolTip(f"{tip} ({keys})" if keys else tip)
        button.clicked.connect(action.toggle)
        self._icon(button, icon)
        return button

    def _build_summary(self) -> QFrame:
        summary = QFrame()
        summary.setObjectName("card")
        row = QHBoxLayout(summary)
        row.setContentsMargins(6, 4, 16, 4)
        row.setSpacing(0)
        self.stats = []
        #: The devices / online / offline tiles double as the All / Online /
        #: Offline filter.
        self.stat_buttons = {}
        modes = (DisplayMode.ALL, DisplayMode.SUCCEEDED, DisplayMode.FAILED)
        for i, (name, mark) in enumerate((("devices", "devices"), ("online", GREEN),
                                           ("offline", RED), ("avg. latency", "activity"))):
            if i:
                rule = QFrame()
                rule.setObjectName("vrule")
                rule.setFixedWidth(1)
                row.addWidget(rule)
            if i < len(modes):
                tile = QPushButton()
                tile.setObjectName("statTile")
                tile.setCheckable(True)
                tile.setCursor(Qt.CursorShape.PointingHandCursor)
                tile.setToolTip(f"Show {'all devices' if i == 0 else name + ' devices only'}")
                tile.clicked.connect(lambda checked, m=modes[i]: self.window._set_display_mode(m))
                self.stat_buttons[modes[i]] = tile
                cell = QHBoxLayout(tile)
                cell.setContentsMargins(10, 4, 10, 4)
            else:
                tile = None
                cell = QHBoxLayout()
            cell.setSpacing(7)
            cell.addStretch()
            marker = QLabel()
            if mark.startswith("#"):
                marker.setText("●")
                marker.setStyleSheet(f"color: {mark}; font-size: 12px;")
            else:
                self._icon(marker, mark)
            cell.addWidget(marker)
            value = label("—", "stat")
            self.stats.append(value)
            cell.addWidget(value)
            cell.addWidget(label(name, "statCaption"))
            cell.addStretch()
            if tile is not None:
                row.addWidget(tile, 1)
            else:
                row.addLayout(cell, 1)
        return summary

    def _build_filters(self) -> QHBoxLayout:
        w = self.window
        filters = QHBoxLayout()
        filters.setSpacing(8)
        self.search = QLineEdit()
        self.search.setObjectName("search")
        self.search.setPlaceholderText("Search by hostname, IP, MAC or serial")
        self.search.setClearButtonEnabled(True)
        self.search.setMinimumWidth(140)
        self.search.textChanged.connect(self.search_changed)
        self._search_action = self.search.addAction(glyphs.icon("search", "#888"),
                                                    QLineEdit.ActionPosition.LeadingPosition)

        # Quick add: type hosts, press Return.
        self.quick_add = QLineEdit()
        self.quick_add.setObjectName("search")
        self.quick_add.setPlaceholderText("Add host… (IP, name, range, CIDR)")
        self.quick_add.setToolTip("Add hosts without the Add Hosts dialog. Separate several\n"
                                  "with spaces or commas, e.g. 8.8.8.8, 192.168.1.1-20, 10.0.0.0/28")
        self.quick_add.setMinimumWidth(200)
        self.quick_add.returnPressed.connect(self._quick_add)
        self.quick_add.textEdited.connect(lambda: self._quick_add_error(""))
        self._quick_add_action = self.quick_add.addAction(
            glyphs.icon("plus", "#888"), QLineEdit.ActionPosition.LeadingPosition)
        self._quick_add_action.triggered.connect(self._quick_add)
        # Quick add first and wider; search after it.
        filters.addWidget(self.quick_add, 3)
        filters.addWidget(self.search, 1)

        segment = QFrame()
        segment.setObjectName("segment")
        seg = QHBoxLayout(segment)
        seg.setContentsMargins(2, 2, 2, 2)
        seg.setSpacing(2)
        self.filter_buttons = {}
        for mode, text in ((DisplayMode.ALL, "All"), (DisplayMode.SUCCEEDED, "Online"),
                           (DisplayMode.FAILED, "Offline")):
            button = QPushButton(text)
            button.setObjectName("segmentButton")
            button.setCheckable(True)
            button.setMinimumWidth(54)
            button.clicked.connect(lambda checked, m=mode: w._set_display_mode(m))
            self.filter_buttons[mode] = button
            seg.addWidget(button)
        filters.addWidget(segment)

        # A small button at the right end of the grid's header, over it; a
        # right-click on the header gives the same menu.
        header = w._table.horizontalHeader()
        columns = self.columns_button = QToolButton(header)
        columns.setText("Columns")
        columns.setObjectName("columnsButton")
        columns.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonIconOnly)
        columns.setPopupMode(QToolButton.ToolButtonPopupMode.InstantPopup)
        columns.setCursor(Qt.CursorShape.PointingHandCursor)
        columns.setToolTip("Choose the grid's columns")
        columns.setMenu(QMenu(columns))
        self._icon(columns, "columns")
        header.installEventFilter(self)
        menu = columns.menu()
        for index, column in enumerate(COLUMNS):
            if column.key in EXCLUDED_COLUMNS:
                continue
            action = QAction(grid_title(column), menu, checkable=True)
            action.setChecked(column.key in GRID_COLUMNS)
            action.toggled.connect(lambda checked, i=index: self.set_column_visible(i, checked))
            menu.addAction(action)
        header.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        header.customContextMenuRequested.connect(
            lambda at: menu.popup(header.mapToGlobal(at)))
        return filters

    # -- host tabs -----------------------------------------------------------

    ALL_HOSTS = "All hosts"

    def _build_host_tabs(self) -> QWidget:
        """Folder tabs on top of the grid: All hosts, then one per named
        group. Double-click a tab to rename it; right-click for Rename and
        Delete."""
        colors = lambda: theme_colors(self.window.settings.dark_background)  # noqa: E731
        strip = self.host_tab_strip = HostTabStrip(colors)
        row = QHBoxLayout(strip)
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(6)
        bar = self.host_tab_bar = HostTabBar(colors)
        bar.setDrawBase(False)
        bar.setExpanding(False)
        bar.setUsesScrollButtons(True)
        bar.setElideMode(Qt.TextElideMode.ElideRight)
        bar.currentChanged.connect(self._host_tab_changed)
        bar.tabBarDoubleClicked.connect(self._rename_host_tab)
        bar.tabCloseRequested.connect(self._delete_host_tab)
        bar.reordered.connect(self._host_tabs_reordered)
        bar.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        bar.customContextMenuRequested.connect(self._host_tab_menu)
        add = self.add_tab_button = QToolButton()
        add.setObjectName("addTab")
        add.setAutoRaise(True)
        add.setToolTip("New tab")
        add.clicked.connect(self._new_host_tab)
        self._icon(add, "plus")
        row.addWidget(bar, 0, Qt.AlignmentFlag.AlignBottom)
        row.addWidget(add, 0, Qt.AlignmentFlag.AlignVCenter)
        row.addStretch(1)
        strip.setFixedHeight(HostTabBar.HEIGHT)
        self._filling_tabs = False
        self.refresh_tabs()
        return strip

    def refresh_tabs(self) -> None:
        """Rebuild the tabs from the window's tab names and open tab."""
        w = self.window
        bar = self.host_tab_bar
        names = [None] + w.host_tabs()
        counts: dict[str, int] = {}
        for entry in w._model.entries():
            counts[entry.group] = counts.get(entry.group, 0) + 1
        self._filling_tabs = True
        try:
            while bar.count() > len(names):
                bar.removeTab(bar.count() - 1)
            for index, name in enumerate(names):
                text = self.ALL_HOSTS if name is None else name
                count = w._model.rowCount() if name is None else counts.get(name, 0)
                if index >= bar.count():
                    bar.addTab(text)
                elif bar.tabText(index) != text:
                    bar.setTabText(index, text)
                bar.counts[index] = count

                bar.setTabData(index, name)
                bar.setTabToolTip(index, "Every host" if name is None else
                                  f"{name}: double-click to rename, right-click for more")
            current = names.index(w._proxy.group) if w._proxy.group in names else 0
            bar.setCurrentIndex(current)
            bar.updateGeometry()
            bar.update()
        finally:
            self._filling_tabs = False

    def _host_tabs_reordered(self) -> None:
        bar = self.host_tab_bar
        self.window.reorder_host_tabs([bar.tabData(i) for i in range(bar.count()) if bar.tabData(i) is not None])

    def _host_tab_changed(self, index: int) -> None:
        # A drag moving the open tab changes its index, not which tab is open.
        if not self._filling_tabs and index >= 0 and self.host_tab_bar.tabData(index) != self.window._proxy.group:
            self.window.show_host_tab(self.host_tab_bar.tabData(index))

    def _ask_tab_name(self, title: str, name: str = "") -> str | None:
        text, ok = QInputDialog.getText(self.window, title, "Tab name:", QLineEdit.EchoMode.Normal, name)
        return text if ok else None

    def _new_host_tab(self) -> str:
        """+: a tab with a default name, opened; double-click to rename it."""
        name = self.window.next_tab_name()
        self.window.add_host_tab(name)
        return name

    def _rename_host_tab(self, index: int) -> None:
        old = self.host_tab_bar.tabData(index) if index >= 0 else None
        if old is None:
            return
        name = self._ask_tab_name("Rename Tab", old)
        while name is not None:
            error = self.window.rename_host_tab(old, name)
            if not error:
                return
            QMessageBox.warning(self.window, "Rename Tab", error)
            name = self._ask_tab_name("Rename Tab", name)

    def _delete_host_tab(self, index: int) -> None:
        name = self.host_tab_bar.tabData(index)
        if name is None:
            return
        self.window.remove_host_tab(name)

    def _host_tab_menu(self, pos) -> None:
        index = self.host_tab_bar.tabAt(pos)
        menu = QMenu(self)
        if index > 0:
            menu.addAction("Rename…", lambda: self._rename_host_tab(index))
            menu.addAction("Delete Tab", lambda: self._delete_host_tab(index)).setToolTip(
                "Removes the tab and its hosts")
            menu.addSeparator()
        menu.addAction("New Tab", self._new_host_tab)
        menu.exec(self.host_tab_bar.mapToGlobal(pos))

    def _setup_grid(self) -> None:
        w = self.window
        table = w._table
        header = table.horizontalHeader()
        for position, key in enumerate(GRID_COLUMNS):
            index = column_index(key)
            header.moveSection(header.visualIndex(index), position)
        for index, column in enumerate(COLUMNS):
            table.setColumnHidden(index, column.key not in GRID_COLUMNS)
        w._proxy.header_titles = {i: grid_title(c) for i, c in enumerate(COLUMNS)
                                  if grid_title(c) != c.title}
        for key, (_, width) in GRID_COLUMNS.items():
            if width is not None:
                table.setColumnWidth(column_index(key), width)
        header.setStretchLastSection(False)
        # Hostname fills the spare width, but stays Interactive (a Stretch
        # column can't be dragged, and is squeezed to nothing once the
        # Columns menu adds more than fit). Once dragged, it's left alone.
        self._stretch_user_sized = False
        self._fitting = False
        header.sectionResized.connect(self._on_section_resized)
        table.viewport().installEventFilter(self)
        self.fit_stretch_column()
        header.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        self.status_delegate = StatusDelegate(table)
        table.setItemDelegateForColumn(column_index("last_status"), self.status_delegate)
        table.setItemDelegateForColumn(column_index("last_rtt"), TextDelegate(table, " ms"))
        for key in ("uptime", "cpu_usage", "memory_usage", "disk_usage"):
            table.setItemDelegateForColumn(column_index(key), TextDelegate(table))
        # Text cells show a copy box while hovered (CopyDelegate).
        table.setMouseTracking(True)
        table.viewport().setAttribute(Qt.WidgetAttribute.WA_Hover, True)
        table.setItemDelegateForColumn(column_index("hostname"), CopyDelegate(table))
        for key in ("dns_name", "vendor", "serial", "model"):
            table.setItemDelegateForColumn(column_index(key), CopyDelegate(table, empty=""))
        for key in ("ip_address", "mac_address"):
            table.setItemDelegateForColumn(column_index(key), CopyDelegate(table, mono=True))
        table.setFrameShape(QFrame.Shape.NoFrame)
        table.setObjectName("grid")

    def set_column_visible(self, index: int, visible: bool) -> None:
        self.window._table.setColumnHidden(index, not visible)
        self.fit_stretch_column()

    def shown_columns(self) -> list:
        """The grid's columns as it shows them, for Export: those shown, in
        their order on screen, with the grid's titles and texts."""
        header = self.window._table.horizontalHeader()
        shown = []
        for position in range(header.count()):
            index = header.logicalIndex(position)
            if header.isSectionHidden(index):
                continue
            column = replace(COLUMNS[index], title=grid_title(COLUMNS[index]))
            if column.key == "last_status":
                column = replace(column, text=lambda e: status_badge(e)[0])
            elif column.key == "ip_address":  # not pinged yet: as it was added
                column = replace(column, text=lambda e: e.ip_address or (
                    "" if typed_name(e.host) else e.host))
            elif column.key == "last_rtt":
                column = replace(column, text=lambda e, ms=column.display:
                                 f"{ms(e)} ms" if ms(e) else "")
            shown.append(column)
        return shown

    def fit_stretch_column(self) -> None:
        """Widen Hostname to fill whatever the other visible columns leave,
        unless the user has sized it by hand."""
        if self._stretch_user_sized:
            return
        table = self.window._table
        header = table.horizontalHeader()
        stretch = column_index(STRETCH_COLUMN)
        others = sum(header.sectionSize(i) for i in range(header.count())
                     if i != stretch and not header.isSectionHidden(i))
        # Clear of the Columns button at the header's end.
        width = max(STRETCH_MIN_WIDTH, table.viewport().width() - COLUMNS_BUTTON_WIDTH - others)
        self._fitting = True
        try:
            header.resizeSection(stretch, width)
        finally:
            self._fitting = False

    def _on_section_resized(self, index: int, old: int, new: int) -> None:
        if self._fitting:
            return
        if index == column_index(STRETCH_COLUMN):
            self._stretch_user_sized = True  # dragged by hand: keep it
        else:
            self.fit_stretch_column()

    def eventFilter(self, obj, event):
        if event.type() == QEvent.Type.Resize and obj is self.window._table.viewport():
            self.fit_stretch_column()
        if event.type() == QEvent.Type.Resize and obj is self.window._table.horizontalHeader():
            self.columns_button.setGeometry(obj.width() - COLUMNS_BUTTON_WIDTH, 0,
                                            COLUMNS_BUTTON_WIDTH, obj.height() - 1)
        return super().eventFilter(obj, event)

    def _build_inspector(self) -> None:
        w = self.window
        self.inspector = QWidget()
        self.inspector.setObjectName("inspector")
        layout = QVBoxLayout(self.inspector)
        layout.setContentsMargins(0, 8, 0, 0)
        layout.setSpacing(6)

        head = QHBoxLayout()
        head.setSpacing(0)
        #: Everything in the header but the fold button; hidden when folded.
        self.selection_head = QWidget()
        selection = QHBoxLayout(self.selection_head)
        selection.setContentsMargins(0, 0, 0, 0)
        selection.setSpacing(8)
        head.addWidget(self.selection_head)
        self.selection_icon = QLabel()
        self._icon(self.selection_icon, "devices")
        selection.addWidget(self.selection_icon)
        self.selection_title = label("Select a device to inspect", "selectionTitle")
        selection.addWidget(self.selection_title)
        self.selection_rule = QFrame()
        self.selection_rule.setObjectName("vrule")
        self.selection_rule.setFixedSize(1, 16)
        selection.addWidget(self.selection_rule)
        self.selection_ip = label("", "selectionIp")
        selection.addWidget(self.selection_ip)
        self.selection_badge = label("", "badge")
        selection.addWidget(self.selection_badge)
        head.addStretch()
        self.pane_toggle = self._toggle_button(
            "chevron", w.action_show_history, "Collapse or expand the device inspector")
        head.addWidget(self.pane_toggle)
        layout.addLayout(head)
        #: In the status bar while the inspector is folded away: opens it.
        self.pane_open_button = self._toggle_button(
            "chevronup", w.action_show_history, "Show the device inspector")
        self.pane_open_button.setObjectName("paneOpen")
        self.pane_open_button.setFixedSize(32, 18)  # 22 + the 10px margin
        self.pane_open_button.setVisible(False)
        # The grip would push the chevron past the window's right edge.
        w.statusBar().setSizeGripEnabled(False)
        w.statusBar().addPermanentWidget(self.pane_open_button)

        self.tabs = QTabWidget()
        self.tabs.tabBar().setDrawBase(False)
        self.overview = QWidget()
        grid = QGridLayout(self.overview)
        grid.setContentsMargins(12, 10, 12, 10)
        grid.setHorizontalSpacing(28)
        grid.setVerticalSpacing(10)
        self.overview_fields = {}
        names = ("Status", "Latency", "Packet loss", "Pings sent", "IP address", "Hostname",
                 "MAC address", "Vendor", "Device type", "MTU", "Open ports", "DNS name")
        for i, name in enumerate(names):
            r, c = divmod(i, 4)
            box = QVBoxLayout()
            box.setSpacing(2)
            box.addWidget(label(name, "fieldName"))
            value = label("—", "fieldValue")
            value.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            # Long values (a list of open ports, a vendor's full name) wrap
            # within their column instead of widening it.
            value.setWordWrap(True)
            value.setAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignTop)
            self.overview_fields[name] = value
            if name == "Open ports":
                value.setTextFormat(Qt.TextFormat.RichText)
            box.addWidget(value)
            box.addStretch()
            grid.addLayout(box, r, c)
        for c in range(4):
            grid.setColumnStretch(c, 1)  # four equal columns
        grid.setRowStretch(3, 1)
        # A host with many open ports (one per line) can outgrow the pane.
        scroll = QScrollArea()
        scroll.setObjectName("overviewScroll")
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        scroll.setWidget(self.overview)

        history = QSplitter(Qt.Orientation.Horizontal)
        history.setChildrenCollapsible(False)
        chart_card = QFrame()
        chart_card.setObjectName("card")
        chart_layout = QVBoxLayout(chart_card)
        chart_layout.setContentsMargins(0, 0, 0, 0)
        self.chart = LatencyChart(w)
        chart_layout.addWidget(self.chart)
        history.addWidget(chart_card)
        hv = w._history_view
        hv.setFrameShape(QFrame.Shape.NoFrame)
        hv.setObjectName("historyGrid")
        w._history_proxy.header_titles = dict(HISTORY_TITLES)
        hv.horizontalHeader().setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        hv.setItemDelegateForColumn(0, TimeDelegate(hv))
        hv.setItemDelegateForColumn(3, HistoryStatusDelegate(hv))
        hv.setItemDelegateForColumn(4, TextDelegate(hv, " ms"))
        hv.setItemDelegateForColumn(5, TextDelegate(hv))
        for index, width in ((0, 76), (1, 120), (2, 104), (3, 104), (4, 70), (5, 40)):
            hv.setColumnWidth(index, width)
        table_card = QFrame()
        table_card.setObjectName("card")
        table_layout = QVBoxLayout(table_card)
        table_layout.setContentsMargins(1, 1, 1, 1)
        table_layout.addWidget(hv)
        history.addWidget(table_card)
        history.setStretchFactor(0, 1)
        history.setStretchFactor(1, 1)
        history.setSizes([560, 440])
        # Two tabs: the ping history, and the device's details (the field
        # grid that used to be "Overview", replacing the old text dump).
        self.tabs.addTab(history, "Ping history")
        self.tabs.addTab(scroll, "Details")
        self.tabs.setCurrentIndex(0)
        layout.addWidget(self.tabs, 1)

    # -- behaviour ---------------------------------------------------------

    def set_inspector_collapsed(self, collapsed: bool) -> None:
        """Fold the inspector to nothing, leaving the table every pixel (the
        divider stays, to drag it back up, and the status bar's chevron
        opens it), or open it back to the height it had before."""
        if collapsed == self.inspector_collapsed:
            return
        splitter = self.window._splitter
        total = sum(splitter.sizes())
        height = splitter.sizes()[1]
        if collapsed and height > self._min_open_height():
            self._inspector_height = height
        self.inspector_collapsed = collapsed
        self.pane_open_button.setVisible(collapsed)
        # Collapsed, the table takes every pixel a window resize adds.
        splitter.setStretchFactor(1, 0 if collapsed else 2)
        if total > 0:
            height = 0 if collapsed else min(self._inspector_height, total * 2 // 3)
            splitter.setSizes([total - height, height])
        self.apply_icons()

    def _min_open_height(self) -> int:
        return self.inspector.minimumSizeHint().height() + 4

    def _on_splitter_moved(self, *_):
        """Dragging the divider down to the bottom folds the inspector, and
        dragging it up from there opens it; the height is kept to reopen at."""
        height = self.window._splitter.sizes()[1]
        action = self.window.action_show_history
        if height > self._min_open_height():
            self._inspector_height = height
        if self.inspector_collapsed and height > 0:
            action.setChecked(True)
        elif not self.inspector_collapsed and height == 0:
            action.setChecked(False)

    def apply_icons(self) -> None:
        colors = theme_colors(self.window.settings.dark_background)
        for widget, name, accent in self._icon_targets:
            color = colors["nav_ink"] if accent else colors["ink"]
            if widget.objectName() in ("primary", "danger"):
                color = "#ffffff"
            if isinstance(widget, QLabel):
                widget.setPixmap(glyphs.pixmap(name, color, 16))
                continue
            size, pad = {"navButton": (16, 8), "navSelected": (16, 8),
                         "iconToggle": (16, 0), "paneOpen": (14, 0)}.get(widget.objectName(), (14, 5))
            if widget.objectName().startswith("nav") and self.sidebar_collapsed:
                pad = 0
            widget.setIcon(glyphs.icon(name, color, size, pad))
            widget.setIconSize(QSize(size + pad, size))
            if isinstance(widget, MenuButton):
                widget.chevron_color = colors["ink"]
        self._search_action.setIcon(glyphs.icon("search", colors["muted"]))
        self._quick_add_action.setIcon(glyphs.icon("plus", colors["muted"]))
        # The table's right-click menu, in the sidebar's outline style.
        w = self.window
        for action, name in ((w.action_graph, "chart"), (w.action_repeat_ping, "repeatping"),
                             (w.action_trace_mtu, "mtu"), (w.action_net_path, "netpath"),
                             (w.action_dns_check_host, "dns"),
                             (w.action_route_monitor, "ping"), (w.action_ssh, "terminal"),
                             (w.action_telnet, "telnet"), (w.action_open_http, "globe"),
                             (w.action_open_https, "lock"), (w.action_rdp, "devices"),
                             (w.action_snmp_test, "server"), (w.action_switch_ports, "switch"),
                             (w.action_topology, "topology"),
                             (w.action_port_scan, "portscan"),
                             (w.action_remove, "trash"), (w.action_clear_all, "clearall"),
                             (w.action_dark, "moon"), (w.action_autosize, "autosize"),
                             (w.action_about, "info")):
            action.setIcon(glyphs.icon(name, colors["ink"], 16))

    def _quick_add(self) -> None:
        text = self.quick_add.text().strip()
        if not text:
            return
        added, error = self.window.quick_add_hosts(text)
        if error:
            self._quick_add_error(error, tip=False)  # red border; the alert says why
            QMessageBox.warning(self.window, "Add host", error)
            self.quick_add.setFocus()
            self.quick_add.selectAll()
        else:
            self.quick_add.clear()
            if not added:
                self._quick_add_error("Already in the list")

    def _quick_add_error(self, message: str, tip: bool = True) -> None:
        self.quick_add.setProperty("error", bool(message))
        if message and tip:
            QToolTip.showText(self.quick_add.mapToGlobal(self.quick_add.rect().bottomLeft()),
                              message, self.quick_add)
        self.quick_add.style().unpolish(self.quick_add)
        self.quick_add.style().polish(self.quick_add)

    def search_changed(self, text):
        self.window._proxy.set_search_text(text)
        self.window._update_status_bar()

    def _network_text(self) -> tuple[str, str]:
        if not self.interfaces:
            return "No network connection", ""
        iface = self.interfaces[0]
        return f"Local network · {iface.cidr}", iface.ip_address

    def busy(self) -> bool:
        """Pinging, or some other task (a scan, a test, an update) running."""
        w = self.window
        if w._engine is not None or threads.any_running():
            return True
        return any(t is not None and t.isRunning() for t in (
            w._mtu_thread, w._vendor_update_thread, w._update_check_thread,
            w._update_download_thread, w._device_info_thread))

    def _set_dot(self, name: str) -> None:
        if self.connection_dot.objectName() != name:
            self.connection_dot.setObjectName(name)
            self.connection_dot.style().polish(self.connection_dot)

    def _blink(self) -> None:
        if not self.busy():
            # The task ended between refreshes: settle on idle now.
            self.blink_timer.stop()
            self._set_dot("dotIdle")
            self._blink_grid(True)
            return
        self._blink_on = not self._blink_on
        self._set_dot("dotOnline" if self._blink_on else "dotBlinkOff")
        # Other tasks than pinging keep the sidebar's dot blinking, not these.
        self._blink_grid(self._blink_on or self.window._engine is None)

    def _blink_grid(self, on: bool) -> None:
        """The dots of the grid's online hosts, on or faint: only their
        column is drawn again."""
        if self.status_delegate.dot_on == on:
            return
        self.status_delegate.dot_on = on
        table, column = self.window._table, column_index("last_status")
        table.viewport().update(table.columnViewportPosition(column), 0,
                                table.columnWidth(column), table.viewport().height())

    def _tick(self) -> None:
        """The once-a-second refresh, skipped while nobody can see it (the
        window minimised or hidden); the first tick after it is back
        catches up."""
        if self.isVisible() and not self.window.isMinimized():
            self.refresh()

    def refresh(self, *_):
        w = self.window
        entries = w._model.entries()
        if w._proxy.group is not None:  # the summary counts the open tab
            entries = [e for e in entries if e.group == w._proxy.group]
        online = sum(e.is_up for e in entries)
        offline = sum(e.last_status is not None and not e.is_up for e in entries)
        rtts = [e.last_rtt_ms for e in entries
                if e.last_status is not None and e.last_status.succeeded and e.last_rtt_ms is not None]
        values = (str(len(entries)), str(online), str(offline),
                  f"{sum(rtts) / len(rtts):.0f} ms" if rtts else "—")
        for widget, value in zip(self.stats, values):
            widget.setText(value)
        self.refresh_tabs()  # the tabs' host counts
        self.stats[0].setToolTip(f"{len(entries) - online - offline} not pinged yet")

        subtitle, ip = self._network_text()
        self.subtitle.setText(subtitle)
        self.connection_state.setText("Go Live!" if ip else "Not connected")
        self.connection_ip.setText(ip)
        busy = bool(ip) and self.busy()
        if busy and not self.blink_timer.isActive():
            self._blink_on = True
            self.blink_timer.start()
        elif not busy:
            self.blink_timer.stop()
            self._blink_grid(True)
        self._set_dot("dotOffline" if not ip else
                      ("dotOnline" if self._blink_on else "dotBlinkOff") if busy else "dotIdle")

        running = w._engine is not None
        self.start_button.setVisible(not running)
        self.stop_button.setVisible(running)
        for buttons in (self.filter_buttons, self.stat_buttons):
            for mode, button in buttons.items():
                button.setChecked(w._proxy.display_mode is mode)

        selected = w._selected_entries()
        single = len(selected) == 1
        w._history_view.setColumnHidden(1, single)
        w._history_view.setColumnHidden(2, single)
        for widget in (self.selection_rule, self.selection_ip, self.selection_badge):
            widget.setVisible(single)
        if single:
            self._show_entry(selected[0])
        else:
            self.selection_title.setText(
                f"{len(selected)} devices selected" if selected else "Select a device to inspect")
            for value in self.overview_fields.values():
                value.setText("—")
        self.chart.update()
        w._last_scan_label.setText(self._last_scan_text(entries))

    @staticmethod
    def _last_scan_text(entries) -> str:
        times = [t for e in entries for t in (e.last_succeed_on, e.last_failed_on) if t]
        if not times:
            return "Not scanned yet"
        age = time.time() - max(times)
        if age < 10:
            return "Last scan just now"
        if age < 60:
            return f"Last scan {age:.0f} s ago"
        if age < 3600:
            return f"Last scan {age / 60:.0f} min ago"
        return "Last scan " + datetime.fromtimestamp(max(times)).strftime("%H:%M")

    def _show_entry(self, e) -> None:
        self.selection_title.setText(e.hostname or e.display_name)
        ip = e.ip_address or e.host
        self.selection_ip.setText(ip)
        # A host with no name is titled by its address: don't show it twice.
        same = ip == self.selection_title.text()
        self.selection_ip.setVisible(not same)
        self.selection_rule.setVisible(not same)
        text, bg, fg = status_badge(e)
        self.selection_badge.setText(f"●  {text}")
        if self._badge_colors != (bg, fg):
            self._badge_colors = (bg, fg)
            self.selection_badge.setStyleSheet(
                f"background: {bg}; color: {fg}; border-radius: 9px; padding: 2px 9px; font-weight: 600;")
        latency = "—" if e.last_rtt_ms is None else f"{e.last_rtt_ms:g} ms"
        exact = e.last_status.value if e.last_status else "Not pinged yet"
        fields = {
            "Status": exact, "Latency": latency, "Packet loss": f"{e.percent_failed:.1f}%",
            "Pings sent": str(e.total_sent), "IP address": e.ip_address or "—",
            "Hostname": e.hostname or "—", "MAC address": e.mac_address or "—",
            "Vendor": e.vendor or "—", "Device type": e.device_type_guess or "—",
            "MTU": str(e.mtu) if e.mtu else "—",
            "Open ports": open_ports_html(e.open_ports) if e.open_ports else "—", "DNS name": e.dns_name or "—",
        }
        for name, value in fields.items():
            self.overview_fields[name].setText(value)


def _check_file() -> str:
    """A white tick for a checked box in the dark theme (from a file, as Qt
    stylesheets want)."""
    import tempfile
    from pathlib import Path
    path = Path(tempfile.gettempdir()) / "netinfoview-tick-ffffff.svg"
    if not path.exists():
        path.write_bytes(b'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" '
                         b'stroke="#ffffff" stroke-width="3.2" stroke-linecap="round" '
                         b'stroke-linejoin="round"><path d="m5 12 5 5 9-10"/></svg>')
    return path.as_posix()


class WindowThemer(QObject):
    """Application-wide: marks each tool window and dialog the app opens
    (themed="true") as it is first shown, so apply_theme's rules paint its
    background and plain widgets in the app's theme."""

    def __init__(self, parent: QObject, is_dark) -> None:
        super().__init__(parent)
        #: () -> bool: whether the app is in the dark theme now.
        self._is_dark = is_dark

    def eventFilter(self, obj, event) -> bool:
        # An exception escaping an application-wide event filter makes PyQt
        # abort the whole app (it can't hand Qt a result), so none may.
        try:
            self._filter(obj, event)
        except Exception:
            pass
        return False

    def _filter(self, obj, event) -> None:
        kind = event.type()
        if kind not in (QEvent.Type.Show, QEvent.Type.Polish) or not isinstance(obj, QWidget):
            return
        # Each time a marked window shows, its combo boxes (some are added
        # after it was built) get the themed drop-down in the dark theme.
        if kind == QEvent.Type.Show:
            if obj.property("themed") and self._is_dark():
                theme_combo_popups(obj)
            return
        # On Polish, which comes before the window lays itself out and is
        # shown: its children are polished after it, already marked, so the
        # layout sizes them with the theme's padding (marking on Show left
        # the Options form overlapping).
        if (obj.isWindow() and not isinstance(obj, (QMainWindow, QMenu))
                and obj.property("themed") is None
                and obj.windowType() in (Qt.WindowType.Window, Qt.WindowType.Dialog)):
            obj.setProperty("themed", True)
            obj.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
            obj.style().unpolish(obj)
            obj.style().polish(obj)
            # Children a constructor already polished (e.g. by asking for a
            # size hint) take the marked rules now too.
            for child in obj.findChildren(QWidget):
                if child.testAttribute(Qt.WidgetAttribute.WA_WState_Polished):
                    child.style().unpolish(child)
                    child.style().polish(child)
            if self._is_dark():
                theme_combo_popups(obj)


def theme_combo_popups(window: QWidget) -> None:
    """macOS draws a combo box's list as a native menu (light, laid over the
    box, clipping long items). A plain list delegate makes it the styled
    drop-down list the dark theme colours."""
    for combo in window.findChildren(QComboBox):
        delegate = combo.itemDelegate()
        if delegate is not None and delegate.metaObject().className() == "QComboMenuDelegate":
            combo.setItemDelegate(QStyledItemDelegate(combo))
        # A list dropped below the box, not laid over it scrolled to the
        # current item (which clipped the first one); set on the box itself,
        # as the window-level rule doesn't reach the popup's style hint.
        if "combobox-popup" not in combo.styleSheet():
            combo.setStyleSheet(combo.styleSheet() + " QComboBox { combobox-popup: 0; }")
        # Wide enough for its longest item ("TCP + UDP" was clipped).
        view = combo.view()
        view.setMinimumWidth(view.sizeHintForColumn(0) + 32)


def _chevron_file(color: str) -> str:
    """A styled combo box's arrow has to come from a file: the chevron glyph,
    written to the temp folder once per colour."""
    import tempfile
    from pathlib import Path
    path = Path(tempfile.gettempdir()) / f"netinfoview-chevron-{color.lstrip('#')}.svg"
    if not path.exists():
        path.write_bytes(glyphs.svg("chevron", color, 2.2))
    return path.as_posix()


def sync_color_scheme(dark: bool) -> None:
    """Native widgets (text boxes, tables, drop-downs, title bars) follow the
    app's theme, not the system's: the light theme on a Mac or PC set to dark
    mode otherwise gets dark text boxes and lists under its dark ink."""
    scheme = Qt.ColorScheme.Dark if dark else Qt.ColorScheme.Light
    hints = QGuiApplication.styleHints()
    if hints.colorScheme() != scheme:
        hints.setColorScheme(scheme)


def apply_theme(window) -> None:
    sync_color_scheme(window.settings.dark_background)
    c = theme_colors(window.settings.dark_background)
    family = f"font-family: '{fonts.UI_FAMILY}';" if fonts.load() else ""
    # Plain Qt widgets in the tool windows and dialogs (LLDP/CDP, Port Scan,
    # Options, ...; marked themed="true" by WindowThemer) keep the system's
    # light look unless styled: in the dark theme give them its colours.
    # The light theme leaves them native.
    dark_widgets = f"""
        QWidget[themed="true"] QComboBox, QWidget[themed="true"] QLineEdit,
        QWidget[themed="true"] QAbstractSpinBox, QWidget[themed="true"] QPlainTextEdit,
        QWidget[themed="true"] QTextEdit {{ background: {c['surface']}; color: {c['ink']};
            border: 1px solid {c['border']}; border-radius: 6px; padding: 3px 6px;
            selection-background-color: {BLUE}; }}
        QWidget[themed="true"] QComboBox:disabled, QWidget[themed="true"] QLineEdit:disabled {{
            color: {c['muted']}; }}
        QWidget[themed="true"] QComboBox::drop-down {{ border: none; width: 20px; }}
        QWidget[themed="true"] QComboBox::down-arrow {{ image: url("{_chevron_file(c['muted'])}");
            width: 12px; height: 12px; }}
        QWidget[themed="true"] QComboBox QAbstractItemView {{ background: {c['surface']};
            color: {c['ink']}; selection-background-color: {c['select']};
            selection-color: {c['selected_ink']}; border: 1px solid {c['border']};
            border-radius: 6px; outline: 0; }}
        QWidget[themed="true"] QComboBox QAbstractItemView::item {{ padding: 3px 8px; }}
        QWidget[themed="true"] QComboBox QFrame {{ background: {c['surface']}; border: none; }}
        QComboBox#chartRange QAbstractItemView {{ background: {c['surface']}; color: {c['ink']};
            selection-background-color: {c['select']}; selection-color: {c['selected_ink']};
            border: 1px solid {c['border']}; outline: 0; }}
        QComboBox#chartRange QAbstractItemView::item {{ padding: 3px 8px; }}
        QComboBox#chartRange QFrame {{ background: {c['surface']}; border: none; }}
        QWidget[themed="true"] QGroupBox {{ border: 1px solid {c['border']}; border-radius: 8px;
            margin-top: 14px; padding: 8px; background: {c['surface']}; }}
        QWidget[themed="true"] QGroupBox::title {{ subcontrol-origin: margin; left: 10px;
            color: {c['muted']}; }}
        QWidget[themed="true"] QProgressBar {{ background: {c['border']}; border: none;
            border-radius: 4px; max-height: 8px; }}
        QWidget[themed="true"] QProgressBar::chunk {{ background: {BLUE}; border-radius: 4px; }}
        QWidget[themed="true"] QCheckBox::indicator {{ width: 14px; height: 14px;
            border: 1px solid {c['muted']}; border-radius: 3px; background: {c['surface']}; }}
        QWidget[themed="true"] QCheckBox::indicator:checked {{ background: {BLUE};
            border-color: {BLUE}; image: url("{_check_file()}"); }}
        QWidget[themed="true"] QAbstractScrollArea {{ background: {c['surface']}; }}
        QWidget[themed="true"] QAbstractItemView {{ background: {c['surface']}; color: {c['ink']};
            alternate-background-color: {c['bg']}; selection-background-color: {c['select']};
            selection-color: {c['selected_ink']}; }}
    """ if window.settings.dark_background else ""
    mono_family = f"font-family: '{fonts.mono().family()}';"
    window.setStyleSheet(f"""
        QMainWindow {{ background: {c['bg']}; }}
        QWidget[themed="true"] {{ background: {c['bg']}; }}
        QDialog[themed="true"] {{ background: {c['surface']}; }}
        QWidget {{ color: {c['ink']}; font-size: 12px; {family} }}
        QWidget[mono="true"] {{ {mono_family} }}
        QWidget#body, QWidget#inspector, QSplitter {{ background: {c['bg']}; }}
        QScrollArea#overviewScroll, QScrollArea#overviewScroll > QWidget > QWidget {{ background: {c['bg']}; }}
        QDialog, QMenu {{ background: {c['surface']}; }}
        QMenu {{ border: 1px solid {c['border']}; padding: 4px; }}
        QMenu::item {{ padding: 5px 18px 5px 18px; border-radius: 4px; }}
        QMenu::icon {{ padding-left: 8px; }}
        QMenu::item:selected {{ background: {c['select']}; color: {c['selected_ink']}; }}
        QMenu::separator {{ height: 1px; background: {c['border']}; margin: 4px 8px; }}
        QComboBox#chartRange {{ background: {c['hover']}; border: none; border-radius: 5px; padding: 2px 4px 2px 8px; }}
        QComboBox#chartRange::drop-down {{ width: 16px; border: none; }}
        QLabel {{ background: transparent; }}
        QFrame#sidebar {{ background: {c['sidebar']}; border-right: 1px solid {c['border']}; }}
        QFrame#rule, QFrame#vrule {{ background: {c['border']}; }}
        QLabel#brand {{ font-size: 15px; font-weight: 700; }}
        QLabel#title {{ font-size: 19px; font-weight: 700; }}
        QLabel#subtitle {{ color: {c['muted']}; font-size: 12px; }}
        QLabel#muted, QLabel#fieldName {{ color: {c['muted']}; }}
        QLabel#strong {{ font-weight: 600; }}
        QLabel#fieldValue {{ font-size: 12px; }}
        QLabel#dotOnline {{ color: {GREEN}; font-size: 11px; }}
        QLabel#dotOffline {{ color: {RED}; font-size: 11px; }}
        QLabel#dotIdle {{ color: {IDLE_DOT}; font-size: 11px; }}
        QLabel#dotBlinkOff {{ color: transparent; font-size: 11px; }}
        QPushButton#statTile {{ border: none; background: transparent; border-radius: 6px;
            margin: 0 4px; }}
        QPushButton#statTile:hover {{ background: {c['hover']}; }}
        QPushButton#statTile:checked {{ background: {c['nav']}; }}
        QLabel#stat {{ font-size: 16px; font-weight: 700; }}
        QLabel#statCaption {{ color: {c['muted']}; font-size: 12px; }}
        QLabel#selectionTitle {{ font-size: 14px; font-weight: 700; }}
        QLabel#selectionIp {{ color: {c['muted']}; font-size: 12px; }}
        QFrame#card {{ background: {c['surface']}; border: 1px solid {c['border']}; border-radius: 8px; }}
        QToolButton, QPushButton {{ background: {c['surface']}; border: 1px solid {c['border']};
            border-radius: 6px; padding: 5px 9px; }}
        QToolButton#large {{ padding: 5px 26px 5px 9px; font-size: 12px; }}
        QToolButton#exportButton {{ font-size: 12px; }}
        QToolButton:hover, QPushButton:hover {{ background: {c['hover']}; }}
        QToolButton::menu-indicator {{ image: none; width: 0; }}
        QToolButton:disabled, QPushButton:disabled {{ color: {c['muted']}; }}
        QToolButton#primary, QToolButton#danger {{ background: {BLUE}; color: white; border: none;
            font-size: 12px; font-weight: 600; padding: 6px 14px; }}
        QToolButton#primary:hover {{ background: #006ee6; }}
        QToolButton#primary:disabled {{ background: {c['border']}; color: {c['muted']}; }}
        QToolButton#danger {{ background: {RED}; }}
        QToolButton#iconToggle {{ padding: 4px; border: none; background: transparent; border-radius: 6px; }}
        QToolButton#iconToggle:hover {{ background: {c['hover']}; }}
        QToolButton#navButton, QToolButton#navSelected {{ border: none; background: transparent;
            text-align: left; padding: 6px 8px; font-size: 12px; min-width: 140px; }}
        QToolButton#navButton:hover {{ background: {c['hover']}; border-radius: 6px; }}
        QToolButton#navSelected {{ background: {c['nav']}; color: {c['nav_ink']}; font-weight: 600;
            border-radius: 6px; }}
        QFrame#sidebar[rail="true"] QToolButton#navButton,
        QFrame#sidebar[rail="true"] QToolButton#navSelected {{ min-width: 0; padding: 6px; }}
        QFrame#sidebar[rail="true"] QToolButton#iconToggle {{ padding: 6px 8px 6px 4px; }}
        QFrame#segment {{ background: {c['surface']}; border: 1px solid {c['border']}; border-radius: 7px; }}
        QPushButton#segmentButton {{ border: none; background: transparent; font-size: 12px;
            padding: 3px 10px; border-radius: 5px; }}
        QPushButton#segmentButton:hover {{ background: {c['hover']}; }}
        QPushButton#segmentButton:checked {{ background: {BLUE}; color: white; }}
        QLineEdit#search {{ background: {c['surface']}; border: 1px solid {c['border']}; border-radius: 6px;
            padding: 5px 6px 5px 2px; font-size: 12px; color: {c['ink']};
            selection-background-color: {BLUE}; }}
        QLineEdit#search:focus {{ border-color: {BLUE}; }}
        QLineEdit#search[error="true"] {{ border-color: {RED}; }}
        QTableView {{ background: {c['surface']}; color: {c['ink']}; border: 1px solid {c['border']};
            border-radius: 8px; selection-background-color: {c['select']};
            selection-color: {c['selected_ink']}; outline: 0; font-size: 12px; }}
        QTableView#hostGrid {{ border-top: none; border-top-left-radius: 0;
            border-top-right-radius: 0; }}
        QTableView#historyGrid {{ border: none; font-size: 12px; }}
        QTableView::item {{ padding: 0 8px; border-bottom: 1px solid {c['border']}; }}
        QTableView::item:selected {{ background: {c['select']}; color: {c['selected_ink']}; }}
        QHeaderView::section {{ background: {c['surface']}; color: {c['ink']}; border: none;
            border-bottom: 1px solid {c['border']}; border-right: 1px solid {c['border']};
            padding: 4px 8px; }}
        QToolButton#columnsButton {{ background: {c['surface']}; border: none;
            border-left: 1px solid {c['border']}; padding: 0; }}
        QToolButton#columnsButton:hover {{ background: {c['bg']}; }}
        QToolButton#columnsButton::menu-indicator {{ image: none; width: 0; }}
        QTableCornerButton::section {{ background: {c['surface']}; border: none; }}
        QTabWidget::pane {{ border: none; background: {c['bg']}; padding-top: 6px; }}
        QTabWidget::tab-bar {{ left: 0; }}
        QTabBar {{ background: transparent; }}
        QTabBar::tab {{ padding: 3px 12px; margin-right: 6px; border: none; border-radius: 5px;
            background: transparent; color: {c['ink']}; font-size: 12px; }}
        QTabBar::tab:hover {{ background: {c['hover']}; }}
        QTabBar::tab:selected {{ background: {BLUE}; color: white; }}
        QToolButton#addTab {{ background: transparent; border: none; border-radius: 6px;
            padding: 3px; margin-bottom: 2px; }}
        QToolButton#addTab:hover {{ background: {c['hover']}; }}
        QSplitter::handle {{ background: {c['bg']}; }}
        QSplitter::handle:vertical {{ height: 6px; }}
        QSplitter::handle:vertical:hover {{ background: {c['border']}; }}
        QSplitter::handle:horizontal {{ width: 10px; }}
        QStatusBar {{ padding-left: 12px; background: {c['bg']}; color: {c['muted']}; border-top: 1px solid {c['border']}; }}
        QStatusBar QLabel {{ color: {c['muted']}; padding-right: 12px; }}
        QStatusBar QToolButton#paneOpen {{ padding: 0; margin-right: 10px; border: none;
            background: transparent; border-radius: 4px; }}
        QStatusBar QToolButton#paneOpen:hover {{ background: {c['hover']}; }}
        QScrollBar:vertical {{ width: 8px; background: transparent; }}
        QScrollBar::handle:vertical {{ background: {c['border']}; border-radius: 4px; min-height: 30px; }}
        QScrollBar::add-line, QScrollBar::sub-line {{ height: 0; }}
    """ + dark_widgets)
    for table in (window._table, window._history_view):
        table.setShowGrid(False)
        table.verticalHeader().setDefaultSectionSize(24)
        table.horizontalHeader().setMinimumHeight(26)
    if hasattr(window, "_dashboard"):
        window._dashboard.apply_icons()
    if window.settings.dark_background:
        theme_combo_popups(window)  # the chart's time range
