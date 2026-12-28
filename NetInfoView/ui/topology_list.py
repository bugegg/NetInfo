"""The list beside the topology diagram: every device found, by kind, with
a box to search it. What's picked in it is shown in the diagram. A whole IP
or MAC address typed there can also be looked for on the switches' ports."""

from __future__ import annotations

import re
from collections.abc import Callable

from PyQt6.QtCore import QRectF, QSize, Qt, pyqtSignal
from PyQt6.QtGui import QAction, QColor, QFont, QFontMetricsF, QPainter
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QSizePolicy,
    QStyle,
    QStyledItemDelegate,
    QToolButton,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
)

from . import fonts, glyphs
from .switch_panel_window import KINDS
from .topology_view import KIND_COLORS, OTHER_COLOR, Node, Topology
from ..ping.client_finder import parse_client

NODE_ID = Qt.ItemDataRole.UserRole
#: A heading's count; a device's address.
ASIDE = Qt.ItemDataRole.UserRole + 1
TINT = Qt.ItemDataRole.UserRole + 2

#: The headings that aren't the kind's name and an s.
PLURALS = {"switch": "Switches", "hub": "Hubs", "nas": "Storage", "pc": "PCs", "ups": "UPS / PDU",
           "iot": "IoT / Building", "": "Other"}


def _natural(text: str) -> list:
    """SW-2 before SW-10."""
    return [(0, int(part), "") if part.isdigit() else (1, 0, part)
            for part in re.split(r"(\d+)", text.lower()) if part]


class _Delegate(QStyledItemDelegate):
    """A heading with its count, or a device: its kind's colour, name, IP."""

    def __init__(self, owner: DeviceList) -> None:
        super().__init__(owner)
        self._owner = owner

    def sizeHint(self, option, index) -> QSize:
        return QSize(100, 29)

    def paint(self, painter, option, index) -> None:
        c = self._owner.colors
        painter.save()
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        rect = QRectF(option.rect)
        room = rect.adjusted(14, 0, -14, 0)
        left = int(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        right = int(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        name, aside, tint = index.data(), index.data(ASIDE) or "", index.data(TINT)
        font = QFont(option.font)
        if tint is None:  # a heading
            font.setPixelSize(11)
            font.setWeight(QFont.Weight.DemiBold)
            font.setLetterSpacing(QFont.SpacingType.AbsoluteSpacing, 0.4)
            painter.setFont(font)
            painter.setPen(QColor(c["muted"]))
            room.setTop(room.top() + 4)
            painter.drawText(room, left, name.upper())
            painter.drawText(room, right, aside)
            painter.restore()
            return
        selected = bool(option.state & QStyle.StateFlag.State_Selected)
        if selected or option.state & QStyle.StateFlag.State_MouseOver:
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(QColor(c["select" if selected else "hover"]))
            painter.drawRoundedRect(rect.adjusted(6, 0, -6, 0), 6, 6)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QColor(tint))
        painter.drawRoundedRect(QRectF(room.left(), rect.center().y() - 4, 8, 8), 2, 2)
        mono = fonts.mono(QFont(option.font))
        mono.setPixelSize(11)
        painter.setFont(mono)
        painter.setPen(QColor(c["muted"]))
        painter.drawText(room, right, aside or "–")
        font.setPixelSize(13)
        if selected:
            font.setWeight(QFont.Weight.DemiBold)
        painter.setFont(font)
        painter.setPen(QColor(c["ink"]))
        room.setLeft(room.left() + 18)
        room.setRight(room.right() - QFontMetricsF(mono).horizontalAdvance(aside or "–") - 8)
        painter.drawText(room, left, QFontMetricsF(font).elidedText(
            name, Qt.TextElideMode.ElideRight, room.width()))
        painter.restore()


class DeviceList(QFrame):
    """Picked with a click or the arrow keys: `picked`; double-clicked:
    `activated`. Both give the Node. A click on a heading folds it."""

    picked = pyqtSignal(object)
    activated = pyqtSignal(object)
    #: (IP, MAC), one of them "": a client to find the switch port of.
    find_client = pyqtSignal(str, str)

    def __init__(self, describe: Callable[[Node], str]) -> None:
        super().__init__()
        self.setObjectName("card")
        self.setMinimumWidth(200)
        self._describe = describe
        self._nodes: dict[str, Node] = {}
        self._items: dict[str, QTreeWidgetItem] = {}
        self._folded: set[str] = set()  # kinds closed by hand
        self.colors = {"ink": "#0f172a", "muted": "#64748b", "select": "#eff4ff", "hover": "#f1f5f9"}
        title = QLabel("Devices")
        title.setObjectName("cardTitle")
        self.count = QLabel()
        self.count.setObjectName("muted")
        self.search = QLineEdit()
        self.search.setObjectName("search")
        self.search.setPlaceholderText("Search name, IP, MAC or model")
        self.search.setToolTip("Type a client's whole IP or MAC address and press Enter\n"
                               "to find the switch port it's on")
        self.search.setClearButtonEnabled(True)
        self.search.textChanged.connect(self._filter)
        self.search.returnPressed.connect(self._entered)
        self._search_icon = QAction(self.search)
        self.search.addAction(self._search_icon, QLineEdit.ActionPosition.LeadingPosition)
        self.find_button = QToolButton()
        self.find_button.setObjectName("findButton")
        self.find_button.setText("Find its switch port")
        self.find_button.setToolTip("Look this address up in the MAC tables of the switches read")
        self.find_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.find_button.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        self.find_button.clicked.connect(self._find_client)
        self.find_button.hide()
        tree = self.tree = QTreeWidget()
        tree.setObjectName("deviceTree")
        tree.setHeaderHidden(True)
        tree.setIndentation(0)
        tree.setRootIsDecorated(False)
        tree.setMouseTracking(True)
        tree.setItemDelegate(_Delegate(self))
        tree.setFrameShape(QFrame.Shape.NoFrame)
        tree.setExpandsOnDoubleClick(False)
        tree.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        tree.setVerticalScrollMode(QAbstractItemView.ScrollMode.ScrollPerPixel)
        tree.currentItemChanged.connect(lambda item, _: self._emit(self.picked, item))
        tree.itemClicked.connect(self._clicked)
        tree.itemDoubleClicked.connect(lambda item, _: self._emit(self.activated, item))
        head = QHBoxLayout()
        head.addWidget(title, 1)
        head.addWidget(self.count)
        top = QVBoxLayout()
        top.setContentsMargins(14, 13, 14, 10)
        top.setSpacing(10)
        top.addLayout(head)
        top.addWidget(self.search)
        top.addWidget(self.find_button)
        line = QFrame()
        line.setObjectName("divider")
        line.setFixedHeight(1)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(1, 1, 1, 8)
        layout.setSpacing(0)
        layout.addLayout(top)
        layout.addWidget(line)
        layout.addSpacing(4)
        layout.addWidget(tree, 1)

    def _emit(self, signal, item: QTreeWidgetItem | None) -> None:
        node = self._nodes.get(item.data(0, NODE_ID)) if item is not None else None
        if node is not None:
            signal.emit(node)

    def _clicked(self, item: QTreeWidgetItem) -> None:
        key = item.data(0, NODE_ID)
        if item.parent() is None and not self.search.text().strip():
            self._folded ^= {key}
            item.setExpanded(key not in self._folded)
        self._emit(self.picked, item)

    def set_colors(self, colors: dict[str, str]) -> None:
        self.colors = colors
        self._search_icon.setIcon(glyphs.icon("search", colors["muted"], 16))
        self.tree.viewport().update()

    def set_topology(self, topology: Topology) -> None:
        self._nodes = dict(topology.nodes)
        current, at = self.current(), self.tree.verticalScrollBar().value()
        self.tree.blockSignals(True)
        self.tree.clear()
        self._items.clear()
        by_kind: dict[str, list[Node]] = {}
        for node in self._nodes.values():
            by_kind.setdefault(node.kind if node.kind in KINDS else "", []).append(node)
        # The switches first: they're what the diagram is of.
        for kind in ["switch", *(k for k in KINDS if k != "switch"), ""]:
            if kind not in by_kind:
                continue
            top = QTreeWidgetItem(self.tree, [PLURALS.get(kind) or f"{KINDS[kind][1]}s"])
            top.setData(0, NODE_ID, f"kind:{kind}")
            top.setToolTip(0, "Click to fold or unfold")
            top.setFlags(Qt.ItemFlag.ItemIsEnabled)
            for node in sorted(by_kind[kind], key=lambda n: (_natural(n.name), n.ip)):
                item = self._items[node.id] = QTreeWidgetItem(top, [node.name])
                item.setData(0, NODE_ID, node.id)
                item.setData(0, ASIDE, node.ip)
                item.setData(0, TINT, KIND_COLORS.get(kind, OTHER_COLOR))
                item.setToolTip(0, self._describe(node))
        self._filter()
        self.tree.blockSignals(False)
        self.select(current)
        self.tree.verticalScrollBar().setValue(at)

    def _filter(self) -> None:
        """Only what has every word typed in its name, address or model."""
        words = self.search.text().lower().split()
        self.find_button.setVisible(bool(self._nodes) and parse_client(self.search.text()) is not None)
        found = 0
        for i in range(self.tree.topLevelItemCount()):
            top, shown = self.tree.topLevelItem(i), 0
            for j in range(top.childCount()):
                item = top.child(j)
                node = self._nodes[item.data(0, NODE_ID)]
                text = f"{node.name} {node.ip} {node.chassis} {node.platform}".lower()
                item.setHidden(not all(word in text for word in words))
                shown += not item.isHidden()
            top.setData(0, ASIDE, str(shown))
            top.setHidden(not shown)
            top.setExpanded(bool(words) or top.data(0, NODE_ID) not in self._folded)
            found += shown
        total = len(self._nodes)
        self.count.setText(f"{found} of {total}" if words else str(total) if total else "")

    def _find_client(self) -> None:
        client = parse_client(self.search.text())
        if client is not None and self._nodes:
            self.find_client.emit(*client)

    def _entered(self) -> None:
        """Enter in the search box: the first one found; for a whole address
        that isn't one of the devices', the client that has it."""
        client = parse_client(self.search.text())
        if client is None:
            self._pick_first()
            return
        node = next((n for i, n in self._nodes.items() if client[0] and n.ip == client[0]
                     and i in self._items), None)
        if node is None:
            self._find_client()
        else:
            self.select(node.id)
            self.picked.emit(node)

    def _pick_first(self) -> None:
        """The first one found."""
        for item in self._items.values():  # filled in the order listed
            if not item.isHidden():
                self.select(item.data(0, NODE_ID))
                self._emit(self.picked, item)
                return

    def current(self) -> str | None:
        item = self.tree.currentItem()
        return item.data(0, NODE_ID) if item is not None else None

    def select(self, node_id: str | None) -> None:
        """Mark what's picked in the diagram (None: nothing), quietly."""
        item = self._items.get(node_id) if node_id else None
        self.tree.blockSignals(True)
        self.tree.setCurrentItem(item)
        if item is None:
            self.tree.clearSelection()
        elif not item.isHidden() and item.parent().isExpanded():
            self.tree.scrollToItem(item)
        self.tree.blockSignals(False)
        self.tree.viewport().update()
