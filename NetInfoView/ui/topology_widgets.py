"""The Topology window's own small widgets: a toggle, the limit's menu,
the status pill and a device's list of neighbours."""

from __future__ import annotations

from PyQt6.QtCore import QPointF, QRectF, QSize, Qt, pyqtSignal
from PyQt6.QtGui import QColor, QFont, QFontMetricsF, QPainter, QPen
from PyQt6.QtWidgets import QCheckBox, QComboBox, QFrame, QHBoxLayout, QLabel, QVBoxLayout, QWidget

from . import fonts, glyphs


class Toggle(QCheckBox):
    """A checkbox drawn as a switch."""

    TRACK = QSize(34, 20)

    def __init__(self, text: str) -> None:
        super().__init__(text)
        self.colors = {"accent": "#2563eb", "track": "#cbd5e1", "ink": "#0f172a"}
        self.setCursor(Qt.CursorShape.PointingHandCursor)

    def sizeHint(self) -> QSize:
        return QSize(self.TRACK.width() + 10 + self.fontMetrics().horizontalAdvance(self.text()) + 2,
                     max(self.TRACK.height(), self.fontMetrics().height()) + 4)

    def minimumSizeHint(self) -> QSize:
        return self.sizeHint()

    def hitButton(self, pos) -> bool:
        return self.rect().contains(pos)

    def paintEvent(self, event) -> None:
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        w, h = self.TRACK.width(), self.TRACK.height()
        track = QRectF(1, (self.height() - h) / 2, w, h)
        on = self.isChecked()
        painter.setPen(QPen(QColor(self.colors["ink"]), 1.5) if self.hasFocus() else Qt.PenStyle.NoPen)
        painter.setBrush(QColor(self.colors["accent" if on else "track"]))
        painter.drawRoundedRect(track, h / 2, h / 2)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QColor("#ffffff"))
        painter.drawEllipse(QPointF(track.right() - h / 2 if on else track.left() + h / 2,
                                    track.center().y()), h / 2 - 3, h / 2 - 3)
        painter.setPen(QColor(self.colors["ink"]))
        painter.setFont(self.font())
        painter.drawText(self.rect().adjusted(w + 10, 0, 0, 0),
                         int(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter), self.text())


class LimitBox(QComboBox):
    """How many switches to read at most."""

    def __init__(self, value: int) -> None:
        super().__init__()
        self.arrow = "#64748b"
        for n in (10, 25, 50, 100, 200, 500):
            self.addItem(f"Up to {n} switches", n)
        self.setValue(value)

    def value(self) -> int:
        return self.currentData()

    def setValue(self, value: int) -> None:
        """Any number: one that isn't listed is, from then on."""
        at = self.findData(value)
        if at < 0:
            at = sum(self.itemData(i) < value for i in range(self.count()))
            self.insertItem(at, f"Up to {value} switch{'es' if value != 1 else ''}", value)
        self.setCurrentIndex(at)

    def paintEvent(self, event) -> None:
        super().paintEvent(event)
        painter = QPainter(self)
        painter.drawPixmap(self.width() - 26, (self.height() - 16) // 2,
                           glyphs.pixmap("chevron", self.arrow, 16))


class Pill(QLabel):
    """A coloured dot and a line of text, cut short (the rest is in its
    tooltip) rather than widening the window."""

    COLORS = {"ok": ("#15803d", "#10b981"), "busy": ("#1d4ed8", "#2563eb"),
              "warn": ("#b45309", "#f59e0b"), "error": ("#b91c1c", "#dc2626"),
              "idle": ("#64748b", "#94a3b8")}

    def __init__(self, text: str) -> None:
        super().__init__(text)
        self.dark = False
        self.tone = "idle"
        self.setFixedHeight(30)

    def say(self, text: str, tone: str, tip: str = "") -> None:
        self.tone = tone
        self.setText(text)
        self.setToolTip(f"{text}\n\n{tip}" if tip else text)
        self.update()

    def sizeHint(self) -> QSize:
        return QSize(self.fontMetrics().horizontalAdvance(self.text()) + 42, 30)

    def minimumSizeHint(self) -> QSize:
        return QSize(80, 30)

    def paintEvent(self, event) -> None:
        ink, dot = (QColor(x) for x in self.COLORS[self.tone])
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        ground = QColor(dot)
        ground.setAlpha(40 if self.dark else 20)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(ground)
        painter.drawRoundedRect(QRectF(self.rect()), 8, 8)
        painter.setBrush(dot)
        painter.drawEllipse(QPointF(16, self.height() / 2), 3.5, 3.5)
        painter.setPen(dot.lighter(125) if self.dark else ink)
        painter.setFont(self.font())
        room = self.rect().adjusted(28, 0, -10, 0)
        painter.drawText(room, int(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter),
                         self.fontMetrics().elidedText(self.text(), Qt.TextElideMode.ElideRight,
                                                       room.width()))


class _Row(QWidget):
    clicked = pyqtSignal()

    def __init__(self, name: str, port: str, tip: str, last: bool) -> None:
        super().__init__()
        self._name, self._port, self._last = name, port, last
        self.colors = {"ink": "#0f172a", "muted": "#64748b", "border": "#e2e8f0", "hover": "#f1f5f9"}
        self.setFixedHeight(34)
        self.setToolTip(tip)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setAttribute(Qt.WidgetAttribute.WA_Hover)

    def mouseReleaseEvent(self, event) -> None:
        if event.button() == Qt.MouseButton.LeftButton and self.rect().contains(event.position().toPoint()):
            self.clicked.emit()

    def paintEvent(self, event) -> None:
        c, painter = self.colors, QPainter(self)
        if self.underMouse():
            painter.fillRect(self.rect().adjusted(1, 1, -1, -1), QColor(c["hover"]))
        if not self._last:
            painter.setPen(QColor(c["border"]))
            painter.drawLine(0, self.height() - 1, self.width(), self.height() - 1)
        room = self.rect().adjusted(12, 0, -12, 0)
        middle = Qt.AlignmentFlag.AlignVCenter
        port_font = fonts.mono(QFont(self.font()))
        port_font.setPixelSize(11)
        port_w = QFontMetricsF(port_font).horizontalAdvance(self._port)
        painter.setFont(port_font)
        painter.setPen(QColor(c["muted"]))
        painter.drawText(room, int(Qt.AlignmentFlag.AlignRight | middle), self._port)
        font = QFont(self.font())
        font.setWeight(QFont.Weight.Medium)
        painter.setFont(font)
        painter.setPen(QColor(c["ink"]))
        name = QFontMetricsF(font).elidedText(self._name, Qt.TextElideMode.ElideRight,
                                              room.width() - port_w - 10)
        painter.drawText(room, int(Qt.AlignmentFlag.AlignLeft | middle), name)


class NeighborList(QFrame):
    """What a device is linked to, a row per link; a click goes there."""

    picked = pyqtSignal(str)  # node id

    def __init__(self) -> None:
        super().__init__()
        self.setObjectName("neighbors")
        self.colors: dict[str, str] = {}
        #: (node id, its name, this end's port, the other end's).
        self.links: list[tuple[str, str, str, str]] = []
        self._rows: list[_Row] = []
        self._layout = QVBoxLayout(self)
        self._layout.setContentsMargins(0, 0, 0, 0)
        self._layout.setSpacing(0)

    def set_links(self, links: list[tuple[str, str, str, str]]) -> None:
        self.links = links
        for row in self._rows:
            self._layout.removeWidget(row)
            row.hide()
            row.deleteLater()
        self._rows = []
        for i, (node_id, name, mine, theirs) in enumerate(links):
            row = _Row(name, mine or "?", f"{mine or '?'} ↔ {name} {theirs}".strip(), i == len(links) - 1)
            row.colors.update({k: v for k, v in self.colors.items() if k in row.colors})
            row.clicked.connect(lambda n=node_id: self.picked.emit(n))
            self._layout.addWidget(row)
            self._rows.append(row)

    def set_colors(self, colors: dict[str, str]) -> None:
        self.colors = colors
        for row in self._rows:
            row.colors.update({k: v for k, v in colors.items() if k in row.colors})
            row.update()


def field(label: str, widget: QWidget) -> QVBoxLayout:
    """A form field with its name over it."""
    name = QLabel(label)
    name.setObjectName("fieldLabel")
    name.setBuddy(widget)
    column = QVBoxLayout()
    column.setSpacing(6)
    column.addWidget(name)
    column.addWidget(widget)
    return column


def boxed(*widgets: QWidget, name: str = "box") -> QFrame:
    """Several controls in one frame."""
    frame = QFrame()
    frame.setObjectName(name)
    layout = QHBoxLayout(frame)
    layout.setContentsMargins(3, 3, 3, 3)
    layout.setSpacing(2)
    for widget in widgets:
        layout.addWidget(widget)
    return frame
