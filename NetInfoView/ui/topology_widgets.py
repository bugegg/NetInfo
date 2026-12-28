"""The Topology window's own small widgets: a toggle, the limit's menu,
the status pill and a device's list of neighbours."""

from __future__ import annotations

from PyQt6.QtCore import QEvent, QPointF, QRectF, QSize, Qt, pyqtSignal
from PyQt6.QtGui import QColor, QFont, QFontMetricsF, QPainter, QPen
from PyQt6.QtWidgets import (QBoxLayout, QCheckBox, QComboBox, QFrame, QHBoxLayout, QLabel,
                             QVBoxLayout, QWidget)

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


class Toolbar(QFrame):
    """The diagram's buttons, `left` and `right`: on two rows when there
    isn't room for one, rather than keep the diagram wide."""

    def __init__(self, left: QWidget, right: QWidget) -> None:
        super().__init__()
        self.setObjectName("toolbar")
        self._halves = left, right
        self._layout = QBoxLayout(QBoxLayout.Direction.LeftToRight, self)
        self._layout.setContentsMargins(12, 10, 12, 10)
        self._layout.setSpacing(8)
        self._layout.addWidget(left, 0, Qt.AlignmentFlag.AlignLeft)
        self._layout.addWidget(right, 0, Qt.AlignmentFlag.AlignRight)

    @property
    def wrapped(self) -> bool:
        return self._layout.direction() == QBoxLayout.Direction.TopToBottom

    def minimumSizeHint(self) -> QSize:
        margins = self._layout.contentsMargins()
        widest = max(half.minimumSizeHint().width() for half in self._halves)
        return QSize(widest + margins.left() + margins.right(), super().minimumSizeHint().height())

    def event(self, event) -> bool:
        done = super().event(event)
        if event.type() in (QEvent.Type.Resize, QEvent.Type.LayoutRequest):
            self._fit()
        return done

    def _fit(self) -> None:
        margins = self._layout.contentsMargins()
        one_row = (sum(half.sizeHint().width() for half in self._halves) + self._layout.spacing()
                   + margins.left() + margins.right())
        wrap = one_row > self.width()
        if wrap != self.wrapped:
            self._layout.setDirection(QBoxLayout.Direction.TopToBottom if wrap
                                      else QBoxLayout.Direction.LeftToRight)
            self.updateGeometry()


class _Row(QWidget):
    """The links to one neighbour: this device's name (if `own` is
    given), a line with both ports for each link, and the neighbour's name;
    the names only once."""
    clicked = pyqtSignal()

    def __init__(self, name: str, ports: list[tuple[str, str]], own: str, tip: str) -> None:
        super().__init__()
        #: Each link's port here, and the neighbour's.
        self._name, self.ports, self.own = name, ports, own
        #: The longest own port, and port and name of the neighbours, in the
        #: list, so the arrows and the names line up.
        self.widest = "", "", name
        self.colors = {"ink": "#0f172a", "muted": "#64748b", "border": "#e2e8f0", "hover": "#f1f5f9"}
        self.setFixedHeight(28 if len(ports) == 1 else 20 * len(ports) + 8)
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
        room = QRectF(self.rect()).adjusted(10, 0, -10, 0)
        port_font = fonts.mono(QFont(self.font()))
        port_font.setPixelSize(10)
        metrics = QFontMetricsF(port_font)
        font = QFont(self.font())
        font.setPixelSize(12)
        font.setWeight(QFont.Weight.Medium)
        names = QFontMetricsF(font)
        # Five columns, each as wide as its longest text: the ports whole if
        # they aren't too long, the names sharing the rest. What's left over
        # goes evenly on both sides of the ports.
        least = 8
        most = room.width() * 0.22
        mine_w, port_w = (min(most, metrics.horizontalAdvance(port) + 1) for port in self.widest[:2])
        arrow_w = metrics.horizontalAdvance(" ↔ ")
        rest = room.width() - mine_w - arrow_w - port_w - 2 * least
        own_w, name_w = (names.horizontalAdvance(name) + 2 for name in (self.own, self.widest[2]))
        if own_w + name_w > rest:
            own_w = min(own_w, max(rest / 2, rest - name_w))
            name_w = rest - own_w
        gap = least + max(0.0, rest - own_w - name_w) / 2
        if not self.own:  # the ports first, and the name in all that's left
            own_w, gap = -14.0, 14.0
            name_w = room.width() - mine_w - arrow_w - port_w - gap
        ink, muted = QColor(c["ink"]), QColor(c["muted"])
        left, right, center = (Qt.AlignmentFlag.AlignLeft, Qt.AlignmentFlag.AlignRight,
                               Qt.AlignmentFlag.AlignHCenter)
        end, middle = Qt.TextElideMode.ElideRight, Qt.TextElideMode.ElideMiddle
        line = (self.height() - 8) / len(self.ports)

        def write(text: str, x: float, width: float, text_font: QFont, color: QColor,
                  align: Qt.AlignmentFlag, elide: Qt.TextElideMode, row: int | None = None) -> None:
            """In the middle of the height, or of the ports' `row`."""
            y, height = (0, self.height()) if row is None else (4 + row * line, line)
            painter.setFont(text_font)
            painter.setPen(color)
            painter.drawText(QRectF(x, y, width, height), int(align | Qt.AlignmentFlag.AlignVCenter),
                             QFontMetricsF(text_font).elidedText(text, elide, width))
        mine_x = room.left() + own_w + gap
        if self.own:
            write(self.own, room.left(), own_w, font, ink, left, end)
        for row, (mine, theirs) in enumerate(self.ports):
            write(mine, mine_x, mine_w, port_font, ink, right, middle, row)
            write("↔", mine_x + mine_w, arrow_w, port_font, muted, center, end, row)
            write(theirs, mine_x + mine_w + arrow_w, port_w, port_font, muted, left, middle, row)
        write(self._name, mine_x + mine_w + arrow_w + port_w + gap, name_w, font, ink, left, end)


class NeighborList(QWidget):
    """What a device is linked to, in sets with a title and a frame
    for each neighbour; a click goes there."""

    picked = pyqtSignal(str)  # node id

    def __init__(self, show_own: bool = True) -> None:
        super().__init__()
        #: Whether the rows start with the name of the device they're of;
        #: the tooltips always do.
        self._show_own = show_own
        self.colors: dict[str, str] = {}
        #: (node id, its name, this end's port, the other end's).
        self.links: list[tuple[str, str, str, str]] = []
        self._rows: list[_Row] = []
        self._parts: list[QWidget] = []  # the sets' titles and frames
        self._layout = QVBoxLayout(self)
        self._layout.setContentsMargins(0, 0, 0, 0)
        self._layout.setSpacing(5)

    def set_links(self, sets: list[tuple[str, list[tuple[str, str, str, str]]]], own: str = "") -> None:
        """Each set's title and links; `own` is the name of the device
        they're the links of."""
        self.links = [link for _, links in sets for link in links]
        for part in self._parts:
            self._layout.removeWidget(part)
            part.hide()
            part.deleteLater()
        self._parts, self._rows = [], []
        for title, links in sets:
            label = QLabel(title)
            label.setObjectName("setTitle")
            if self._parts:
                label.setContentsMargins(0, 7, 0, 0)
            self._add(label)
            for node_id in dict.fromkeys(link[0] for link in links):
                self._add(self._card([link for link in links if link[0] == node_id], own))
        names = QFontMetricsF(self.font())
        ports = [pair for row in self._rows for pair in row.ports]
        widest = (max((mine for mine, _ in ports), key=len, default=""),
                  max((theirs for _, theirs in ports), key=len, default=""),
                  max((row._name for row in self._rows), key=names.horizontalAdvance, default=""))
        for row in self._rows:
            row.widest = widest

    def _add(self, part: QWidget) -> None:
        self._layout.addWidget(part)
        self._parts.append(part)

    def _card(self, links: list[tuple[str, str, str, str]], own: str) -> QFrame:
        """One neighbour's frame, with every link to it."""
        card = QFrame()
        card.setObjectName("neighbors")
        rows = QVBoxLayout(card)
        rows.setContentsMargins(0, 0, 0, 0)
        rows.setSpacing(0)
        node_id, name = links[0][:2]
        ports = [(mine or "?", theirs or "?") for _, _, mine, theirs in links]
        row = _Row(name, ports, own if self._show_own else "", "\n".join(f"{own} {mine} ↔ {theirs} {name}".strip()
                                               for mine, theirs in ports))
        row.colors.update({k: v for k, v in self.colors.items() if k in row.colors})
        row.clicked.connect(lambda: self.picked.emit(node_id))
        rows.addWidget(row)
        self._rows.append(row)
        return card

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
