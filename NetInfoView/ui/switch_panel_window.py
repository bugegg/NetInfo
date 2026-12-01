"""Switch Panel window: a switch's front panel drawn from SNMP
(ping/switch_ports.py), each port coloured by its state and marked with the
kind of device behind it; clicking one shows its details (interface,
status, speed, VLAN, the devices behind it and the LLDP/CDP neighbour), and
the switch's whole MAC address table can be searched below. Read-only."""

from __future__ import annotations

import ipaddress
import math
import re
from collections import deque
from collections.abc import Callable

from PyQt6.QtCore import (
    QEvent, QModelIndex, QPointF, QRectF, QSize, QSortFilterProxyModel, Qt, QThread, QTimer, pyqtSignal,
)
import time
from PyQt6.QtGui import QAction, QColor, QFont, QPainter, QPainterPath, QPen, QStandardItem, QStandardItemModel
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLayout,
    QLineEdit,
    QScrollArea,
    QSizePolicy,
    QTableView,
    QToolButton,
    QToolTip,
    QVBoxLayout,
    QWidget,
)

from . import fonts, glyphs
from .dashboard import BLUE, theme_colors
from ..ping import snmp, switch_ports
from ..ping.switch_ports import (
    CONNECTED, DISABLED, ERROR, NOT_CONNECTED, STATE_LABELS, UPLINK, PortInfo, SwitchInfo,
)
from .threads import retire, track

#: Box colour per state (the panel is always dark, like the hardware).
STATE_COLORS = {
    CONNECTED: "#1f9d48",
    UPLINK: "#1673ff",
    ERROR: "#e5484d",
    NOT_CONNECTED: "#5a6372",
    DISABLED: "#0b1220",
}
PANEL_COLOR = "#16203a"
#: More MACs than this on a port are counted, not listed by name.
LIST_MACS = 12
#: MACs listed in the port detail; the rest are in the MAC table.
DETAIL_MACS = 3
#: The ports refresh on their own once read: a quick poll of link state
#: and traffic counters every POLL_SECONDS (~0.6 s even on a 4510 chassis),
#: and the MAC table, VLANs and neighbours every FULL_REFRESH_SECONDS, since
#: a switch ages its MACs out after 300 s anyway.
POLL_SECONDS = 5
FULL_REFRESH_SECONDS = 60

#: The live traffic graph: the selected port's counters every GRAPH_SECONDS
#: (one small GET), GRAPH_POINTS of them on screen (5 minutes).
GRAPH_SECONDS = 2
GRAPH_POINTS = 150
#: Counters unchanged this long mean a really idle port (0), not a switch
#: that hasn't refreshed them yet.
GRAPH_STALE_SECONDS = 10
#: A port stays red this long after its error counters last went up.
ERROR_HOLD_SECONDS = 300
#: The graphs' colours: one series each, so the title names it (no legend).
IN_COLOR, OUT_COLOR = "#2a78ff", "#8a5cf6"

#: Entries per row of the legend under the panel.
LEGEND_COLUMNS = 8
#: Fields per row of the port detail grid.
DETAIL_COLUMNS = 5

#: (mac) -> "ACC-PC-1 · 10.0.1.40" for a device the grid knows, else "".
DeviceLookup = Callable[[str], str]

#: What's plugged into a port, as far as its name, neighbour and vendor
#: tell: kind -> (glyph, legend label), in the legend's order.
KINDS = {
    "firewall": ("firewall", "Firewall"),
    "router": ("router", "Router"),
    "switch": ("switch", "Switch"),
    "wlc": ("wlc", "Wireless controller"),
    "ap": ("accesspoint", "Access point"),
    "server": ("server", "Server"),
    "nas": ("nas", "NAS / Storage"),
    "pc": ("laptop", "PC / Laptop"),
    "printer": ("printer", "Printer"),
    "camera": ("camera", "Camera"),
    "phone": ("phone", "IP phone"),
    "display": ("devices", "Display"),
    "timeclock": ("clock", "Time clock"),
    "ups": ("ups", "UPS / PDU"),
    "iot": ("iot", "IoT / Building"),
    "lag": ("link", "Port-channel"),
    "uplink": ("globe", "Uplink"),
}


def _words(*words: str) -> re.Pattern:
    """Any of `words` standing on its own in a name: "FW" in "FW-HQ-01" or
    "core-fw2", not in "fw_version" or "Software"."""
    return re.compile(r"(^|[^a-z_])(" + "|".join(words) + r")([^a-z_]|\d|$)", re.I)


#: (kind, name pattern, vendors, most MACs on the port for a vendor match),
#: most specific first: a "Wireless-WLC" is a controller before it's Wi-Fi,
#: and "DOA-SERVER-SW4510" a switch before it's a server.
_RULES: list[tuple[str, re.Pattern, tuple[str, ...], int]] = [
    ("firewall", re.compile(_words("fw", "fgt", "asa", r"pa-\d+", "ngfw", "utm").pattern
                            + r"|firewall|fortigate|palo.?alto|sophos|sonicwall|checkpoint"
                            r"|check.point|watchguard|pfsense|opnsense", re.I),
     ("fortinet", "palo alto", "check point", "sophos", "sonicwall", "watchguard",
      "barracuda", "netgate"), 4),
    ("wlc", re.compile(_words("wlc", "vsz", "smartzone").pattern
                       + r"|wireless.?(lan.?)?controller", re.I), (), 0),
    # Before server/AP: "DOA-SERVER-SW4510" is the server farm's switch.
    ("switch", _words("sw", r"sw\d+", "switch", "core", "dist", "distribute", "stack"), (), 0),
    ("ap", re.compile(_words("ap", "wap", "uap").pattern
                      + r"|access.?point|wireless|wi-?fi", re.I),
     ("ubiquiti", "aruba", "ruckus", "cambium", "meraki", "engenius", "mist systems"), 3),
    ("printer", re.compile(_words("prn").pattern + r"|print|mfp|copier", re.I),
     ("brother", "canon", "epson", "ricoh", "kyocera", "xerox", "lexmark", "konica",
      "sharp", "zebra", "toshiba tec", "oki electric"), 3),
    ("camera", re.compile(r"cam|cctv|nvr|dvr|vigi", re.I),
     ("hikvision", "dahua", "axis communications", "uniview", "hanwha", "vivotek"), 3),
    ("phone", re.compile(_words("tel", "sip").pattern + r"|phone|voip", re.I),
     ("yealink", "polycom", "grandstream", "avaya", "fanvil", "snom", "mitel"), 3),
    ("ups", _words("ups", "pdu", "apc", "eaton", "ats"),
     ("american power conversion", "eaton", "schneider", "vertiv", "liebert"), 3),
    ("timeclock", re.compile(_words("zk", "hip").pattern
                             + r"|finger|scanner|attendance|time.?clock|face.?scan", re.I),
     ("zkteco", "suprema", "anviz"), 3),
    ("display", re.compile(_words("tv", "lcd", "led").pattern
                           + r"|display|signage|projector|screen|smart.?board", re.I),
     ("brightsign",), 3),
    ("iot", re.compile(_words("bms", "hvac", "plc", "iot", "knx", "bacnet", "scada",
                              "door", "lift").pattern
                       + r"|access.?control|elevator|sensor|meter|lighting|building", re.I),
     ("honeywell", "johnson controls", "espressif", "tuya", "shelly", "siemens"), 3),
    ("nas", re.compile(_words("nas", "san").pattern
                       + r"|storage|synology|qnap|netapp|nimble|isilon|unity", re.I),
     ("synology", "qnap", "netapp", "nimble", "pure storage"), 4),
    ("server", re.compile(_words("srv", "svr", "esx", "esxi", "dc", r"dc\d+", "ilo", "idrac",
                                 "xen", "sql", "nic").pattern
                          + r"|server|backup|vmware|vcenter|hyper-?v|proxmox|nutanix"
                          r"|adapter|netxtreme|ethernet controller", re.I),
     ("vmware", "nutanix"), 8),
    ("router", re.compile(_words("rtr", "router", "gw", "gateway", "isp", "wan", "mpls",
                                 "internet", "ce").pattern, re.I),
     ("mikrotik", "routerboard", "draytek", "peplink"), 4),
]
#: A PC or laptop: one MAC from a maker of them, on a plain access port.
_PC_VENDORS = ("dell", "hewlett", "hp inc", "lenovo", "apple", "intel", "asustek", "micro-star",
               "gigabyte", "acer", "microsoft", "liteon", "azurewave", "samsung")


def device_kind(port: PortInfo, vendor_of: Callable[[str], str]) -> str:
    """What's on a live port: a key of KINDS, or "" when nothing tells."""
    if port.state not in (CONNECTED, UPLINK):
        return ""
    text = f"{port.alias} {port.neighbor}"
    vendors = " ".join(vendor_of(mac) for mac in port.macs[:4]).lower()
    for kind, pattern, kind_vendors, most_macs in _RULES:
        if pattern.search(text):
            return kind
        if kind_vendors and len(port.macs) <= most_macs and any(v in vendors for v in kind_vendors):
            return kind
    if port.state == CONNECTED and len(port.macs) == 1 and any(v in vendors for v in _PC_VENDORS):
        return "pc"
    if port.lag:
        return "lag"
    return "uplink" if port.state == UPLINK else ""


#: The MAC table's columns.
MAC_COLUMNS = ("Port", "VLAN", "MAC address", "Device", "Vendor", "Port description")
_HEX = set("0123456789abcdef")


def _mac_digits(text: str) -> str:
    return "".join(ch for ch in text.lower() if ch not in ":-. ")


class MacFilter(QSortFilterProxyModel):
    """Keeps the MAC rows any of whose cells contains the search text; a
    MAC matches however it's written (3c52.820a, 3C-52-82, 3c:52:82)."""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self._text = ""
        self._digits = ""
        self.setSortCaseSensitivity(Qt.CaseSensitivity.CaseInsensitive)

    def set_text(self, text: str) -> None:
        self._text = text.strip().lower()
        digits = _mac_digits(self._text)
        self._digits = digits if digits and set(digits) <= _HEX else ""
        self.invalidateFilter()

    def filterAcceptsRow(self, row: int, parent: QModelIndex) -> bool:
        if not self._text:
            return True
        model = self.sourceModel()
        for column in range(model.columnCount()):
            text = str(model.index(row, column, parent).data() or "").lower()
            if self._text in text:
                return True
            if column == 2 and self._digits and self._digits in _mac_digits(text):
                return True
        return False

    def lessThan(self, left: QModelIndex, right: QModelIndex) -> bool:
        # Ports and VLANs sort as numbers (Gi0/2 before Gi0/10).
        a, b = left.data(Qt.ItemDataRole.UserRole), right.data(Qt.ItemDataRole.UserRole)
        if a is not None and b is not None:
            return a < b
        return super().lessThan(left, right)


class SwitchPanelThread(QThread):
    done = pyqtSignal(object)  # SwitchInfo

    def __init__(self, ip: str, communities: list[str]) -> None:
        super().__init__()
        self._ip = ip
        self._communities = communities

    def run(self) -> None:
        self.done.emit(switch_ports.fetch(self._ip, self._communities))


#: A modular chassis, whose members are line-card slots, not stacked switches:
#: Catalyst 4500/6500/6800, 9400/9600.
_CHASSIS = re.compile(r"C4[05]\d\dR|C6[5-8]\d\d|C9[46]\d\dR?|C9[46]0[0-9]", re.I)


def member_word(model: str) -> str:
    return "Slot" if _CHASSIS.search(model or "") else "Switch"


class CounterPollThread(QThread):
    done = pyqtSignal(int, object)  # ifIndex, (octets in, octets out) or None

    def __init__(self, ip: str, community: str, version: int, if_index: int) -> None:
        super().__init__()
        self._args = (ip, community, version, if_index)

    def run(self) -> None:
        self.done.emit(self._args[3], switch_ports.poll_counters(*self._args))


def axis_rate(bps: float) -> str:
    """An axis label: "500 kbps", "1.5 Mbps", "0" (no needless ".0")."""
    if not bps:
        return "0"
    return switch_ports.format_rate(bps).replace(".0 ", " ")


def axis_ago(seconds: float) -> str:
    return f"{seconds / 60:g} min" if seconds >= 60 else f"{seconds:g} s"


def nice_ceiling(value: float) -> float:
    """The axis top for `value`: 1, 2, 2.5 or 5 times a power of ten, at
    least 1 kbps, so the peak fills most of the height."""
    value = max(value, 1000.0)
    power = 10 ** int(math.floor(math.log10(value)))
    for step in (1, 2, 2.5, 5, 10):
        if value <= step * power:
            return step * power
    return 10 * power


class TrafficChart(QWidget):
    """One direction's traffic over the last few minutes: an area under a
    2 px line, on a y axis that scales itself to the peak shown (1/2/5
    steps), the current rate and the peak in the title row, and a crosshair
    with the value under the mouse."""

    def __init__(self, title: str, color: str, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.title = title
        self.color = color
        #: (seconds ago is worked out from now, bits/s) oldest first.
        self.points: list[tuple[float, float]] = []
        self.colors = theme_colors(False)
        #: Shown in place of the rates until there are some.
        self.placeholder = "collecting…"
        self._hover: QPointF | None = None
        self.setMouseTracking(True)
        self.setMinimumHeight(190)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)

    def sizeHint(self) -> QSize:
        return QSize(400, 190)

    def set_points(self, points: list[tuple[float, float]]) -> None:
        self.points = points
        self.update()

    def leaveEvent(self, event) -> None:
        self._hover = None
        self.update()

    def mouseMoveEvent(self, event) -> None:
        self._hover = event.position()
        self.update()

    def _plot(self, left: float = 64) -> QRectF:
        return QRectF(left, 40, max(10.0, self.width() - left - 12),
                      max(10.0, self.height() - 40 - 26))

    def paintEvent(self, event) -> None:
        c = self.colors
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        font = QFont(self.font())
        font.setPixelSize(13)
        font.setWeight(QFont.Weight.DemiBold)
        painter.setFont(font)
        painter.setPen(QColor(c["ink"]))
        swatch = QRectF(0, 8, 10, 10)
        painter.fillRect(swatch, QColor(self.color))
        painter.drawText(QRectF(16, 0, 200, 26), Qt.AlignmentFlag.AlignVCenter, self.title)
        now = self.points[-1][1] if self.points else None
        peak = max((bps for _, bps in self.points), default=None)
        small = QFont(self.font())
        small.setPixelSize(12)
        painter.setFont(small)
        painter.setPen(QColor(c["muted"]))
        summary = (f"now {switch_ports.format_rate(now)}  ·  peak {switch_ports.format_rate(peak)}"
                   if now is not None else self.placeholder)
        painter.drawText(QRectF(0, 0, self.width() - 12, 26),
                         Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignRight, summary)

        top = nice_ceiling(peak or 0)
        ticks = [axis_rate(top * step / 4) for step in range(5)]
        plot = self._plot(max(painter.fontMetrics().horizontalAdvance(t) for t in ticks) + 12)
        # Recessive grid: four lines, labelled at the left.
        for step in range(5):
            y = plot.bottom() - plot.height() * step / 4
            painter.setPen(QPen(QColor(c["border"]), 1))
            painter.drawLine(QPointF(plot.left(), y), QPointF(plot.right(), y))
            painter.setPen(QColor(c["muted"]))
            painter.drawText(QRectF(0, y - 8, plot.left() - 8, 16),
                             Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignRight,
                             ticks[step])
        # The time axis grows with the history: 1 minute, up to 5.
        history = self.points[-1][0] - self.points[0][0] if len(self.points) > 1 else 0
        span = min(GRAPH_POINTS * GRAPH_SECONDS, max(60, math.ceil(history / 60) * 60))
        for seconds, text in ((span, f"{span // 60} min ago"), (span / 2, axis_ago(span / 2)),
                              (0, "now")):
            x = plot.right() - plot.width() * seconds / span
            align = (Qt.AlignmentFlag.AlignLeft if seconds == span else Qt.AlignmentFlag.AlignRight
                     if seconds == 0 else Qt.AlignmentFlag.AlignHCenter)
            box = QRectF(x - (0 if seconds == span else 120 if seconds == 0 else 60),
                         plot.bottom() + 6, 120, 16)
            painter.drawText(box, align | Qt.AlignmentFlag.AlignTop, text)
        if len(self.points) < 2:
            return

        latest = self.points[-1][0]

        def at(when: float, bps: float) -> QPointF:
            ago = latest - when
            return QPointF(plot.right() - plot.width() * ago / span,
                           plot.bottom() - plot.height() * min(bps / top, 1.0))

        shown = [(when, bps) for when, bps in self.points if latest - when <= span]
        line = QPainterPath(at(*shown[0]))
        for point in shown[1:]:
            line.lineTo(at(*point))
        area = QPainterPath(line)
        area.lineTo(at(shown[-1][0], 0))
        area.lineTo(at(shown[0][0], 0))
        area.closeSubpath()
        fill = QColor(self.color)
        fill.setAlpha(46)
        painter.fillPath(area, fill)
        painter.setPen(QPen(QColor(self.color), 2))
        painter.drawPath(line)

        if self._hover is not None and plot.contains(self._hover):
            nearest = min(shown, key=lambda point: abs(at(*point).x() - self._hover.x()))
            spot = at(*nearest)
            painter.setPen(QPen(QColor(c["muted"]), 1, Qt.PenStyle.DashLine))
            painter.drawLine(QPointF(spot.x(), plot.top()), QPointF(spot.x(), plot.bottom()))
            painter.setPen(QPen(QColor(c["surface"]), 2))
            painter.setBrush(QColor(self.color))
            painter.drawEllipse(spot, 4.5, 4.5)
            ago = int(latest - nearest[0])
            text = (f"{switch_ports.format_rate(nearest[1])}  ·  "
                    + ("now" if ago < GRAPH_SECONDS else f"{ago} s ago"))
            width = painter.fontMetrics().horizontalAdvance(text) + 16
            box = QRectF(min(spot.x() + 10, plot.right() - width), plot.top(), width, 22)
            painter.setPen(QPen(QColor(c["border"]), 1))
            painter.setBrush(QColor(c["surface"]))
            painter.drawRoundedRect(box, 5, 5)
            painter.setPen(QColor(c["ink"]))
            painter.drawText(box, Qt.AlignmentFlag.AlignCenter, text)


class StatusPollThread(QThread):
    done = pyqtSignal(object)  # {ifIndex: switch_ports.PortStatus}

    def __init__(self, ip: str, community: str, version: int) -> None:
        super().__init__()
        self._args = (ip, community, version)

    def run(self) -> None:
        self.done.emit(switch_ports.poll_status(*self._args))


class PanelView(QWidget):
    """The front panel: per stack member, the main ports in two rows (odd
    on top, like the hardware) and the module/uplink ports in a block to
    the right. Each port shows its number and the kind of device on it.
    Click a port to select it."""

    selected = pyqtSignal(object)  # PortInfo

    BOX_W, BOX_H, GAP, PAD = 46, 50, 7, 18
    LABEL_W = 64

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setMouseTracking(True)
        self._rects: list[tuple[QRectF, PortInfo]] = []
        self._labels: list[tuple[QRectF, str]] = []
        self._rules: list[tuple[QPointF, QPointF]] = []
        self._panels: list[QRectF] = []
        self._size = QSize(0, 0)
        self.kinds: dict[int, str] = {}
        self._info: SwitchInfo | None = None
        self._available = 0
        self.box_w, self.box_h, self.gap, self.pad = self.BOX_W, self.BOX_H, self.GAP, self.PAD
        self.current: PortInfo | None = None
        self.describe: Callable[[PortInfo], str] = lambda port: port.name
        self.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)

    def set_ports(self, info: SwitchInfo, kinds: dict[int, str] | None = None) -> None:
        self.kinds = kinds or {}
        self._info = info
        self._layout_to_fit()

    def set_available_width(self, width: int) -> None:
        """Shrink the ports to fit `width` (the card's), down to a minimum."""
        if width != self._available:
            self._available = width
            if self._info is not None:
                self._layout_to_fit()

    def _layout_to_fit(self) -> None:
        self.box_w, self.box_h, self.gap, self.pad = self.BOX_W, self.BOX_H, self.GAP, self.PAD
        if len(self._info.members) > 1:  # a stack: shorter boxes, less padding
            self.box_h, self.pad = 42.0, 12.0
        self._layout(self._info)
        # Shrink until it fits: labels and the module block's gaps don't
        # shrink with the boxes, so one pass can fall a little short.
        scale = 1.0
        for _ in range(4):
            if not self._available or self._size.width() <= self._available:
                break
            scale = max(0.5, scale * self._available / self._size.width() - 0.01)
            self.box_w = max(24.0, self.BOX_W * scale)
            self.gap = max(3.0, self.GAP * scale)
            self.pad = max(10.0, self.PAD * scale)
            self.box_h = min(self.box_h, max(40.0, self.BOX_H * max(scale, 0.8)))
            self._layout(self._info)

    def _layout(self, info: SwitchInfo) -> None:
        self._rects, self._labels, self._rules, self._panels = [], [], [], []
        step = self.box_w + self.gap
        y = 0.0
        width = 0.0
        stack = len(info.members) > 1
        for member in info.members:
            ports = [p for p in info.ports if p.member == member]
            main = [p for p in ports if not p.uplink_group]
            uplinks = [p for p in ports if p.uplink_group]
            top = y
            y += self.pad
            x0 = self.pad + (self.LABEL_W if stack else 0)
            two_rows = len(main) > 12
            rows_height = (self.box_h + self.gap) * (2 if two_rows else 1) - self.gap
            if stack:
                self._labels.append((QRectF(self.pad, y, self.LABEL_W, rows_height),
                                     f"{member_word(info.model)} {member}"))
            # Odd ports on the top row, even below, a wider gap after every 12.
            x = x0
            for column in range((len(main) + 1) // 2 if two_rows else len(main)):
                if column and column % 6 == 0 and two_rows:
                    x += self.gap * 2
                pair = main[column * 2:column * 2 + 2] if two_rows else [main[column]]
                for row, port in enumerate(pair):
                    self._rects.append((QRectF(x, y + row * (self.box_h + self.gap),
                                               self.box_w, self.box_h), port))
                x += step
            if uplinks:
                x += self.gap * 2
                self._rules.append((QPointF(x, y - 4), QPointF(x, y + rows_height + 4)))
                x += self.gap * 3
                rows = 2 if two_rows and len(uplinks) > 1 else 1
                for column in range((len(uplinks) + rows - 1) // rows):
                    for row, port in enumerate(uplinks[column * rows:column * rows + rows]):
                        self._rects.append((QRectF(x, y + row * (self.box_h + self.gap),
                                                   self.box_w, self.box_h), port))
                    x += step
            width = max(width, x - self.gap + self.pad)
            y += rows_height + self.pad
            self._panels.append(QRectF(0, top, 0, y - top))
            y += 12
        for panel in self._panels:
            panel.setWidth(width)
        self._size = QSize(int(width) + 1, int(max(0.0, y - 12)) + 1)
        if self.current is not None:
            self.current = next((p for _, p in self._rects if p.if_index == self.current.if_index),
                                None)
        self.resize(self._size)  # a QScrollArea's non-resizable widget sizes itself
        self.updateGeometry()
        self.update()

    def sizeHint(self) -> QSize:
        return self._size

    def minimumSizeHint(self) -> QSize:
        return self._size

    def port_at(self, pos: QPointF) -> PortInfo | None:
        return next((port for rect, port in self._rects if rect.contains(pos)), None)

    def select(self, port: PortInfo | None) -> None:
        self.current = port
        self.update()
        if port is not None:
            self.selected.emit(port)

    def mousePressEvent(self, event) -> None:
        port = self.port_at(event.position())
        if port is not None and event.button() == Qt.MouseButton.LeftButton:
            self.select(port)

    def mouseMoveEvent(self, event) -> None:
        port = self.port_at(event.position())
        self.setCursor(Qt.CursorShape.PointingHandCursor if port else Qt.CursorShape.ArrowCursor)
        if port is None:
            QToolTip.hideText()
        else:
            QToolTip.showText(event.globalPosition().toPoint(), self.describe(port), self)

    def paintEvent(self, event) -> None:
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QColor(PANEL_COLOR))
        for panel in self._panels:
            painter.drawRoundedRect(panel, 12, 12)
        painter.setPen(QPen(QColor("#3a4763"), 1.5))
        for start, end in self._rules:
            painter.drawLine(start, end)
        label_font = QFont(self.font())
        label_font.setPixelSize(12)
        label_font.setWeight(QFont.Weight.DemiBold)
        painter.setFont(label_font)
        painter.setPen(QColor("#c9d2e3"))
        for rect, text in self._labels:
            painter.drawText(rect, Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft, text)
        number_font = QFont(fonts.mono(QFont(self.font())))  # the cache's own copy stays as is
        number_font.setPixelSize(14 if self.box_w >= 40 else 12 if self.box_w >= 32 else 11)
        number_font.setBold(True)
        painter.setFont(number_font)
        for rect, port in self._rects:
            state = port.state
            painter.setPen(QPen(QColor("#2a3550"), 1) if state == DISABLED else Qt.PenStyle.NoPen)
            painter.setBrush(QColor(STATE_COLORS[state]))
            painter.drawRoundedRect(rect, 6, 6)
            if self.current is not None and port.if_index == self.current.if_index:
                painter.setBrush(Qt.BrushStyle.NoBrush)
                painter.setPen(QPen(QColor("#ffffff"), 2.5))
                painter.drawRoundedRect(rect.adjusted(1.5, 1.5, -1.5, -1.5), 6, 6)
            kind = self.kinds.get(port.if_index, "")
            painter.setPen(QColor("#ffffff") if state != NOT_CONNECTED else QColor("#e6e9ee"))
            if kind:
                painter.drawText(QRectF(rect.left(), rect.top() + 4, rect.width(), 18),
                                 Qt.AlignmentFlag.AlignCenter, str(port.number))
                side = 18 if self.box_w >= 36 else 14
                icon = glyphs.pixmap(KINDS[kind][0], "#ffffff", side)
                painter.drawPixmap(QPointF(rect.center().x() - side / 2,
                                           rect.bottom() - side - 5), icon)
            else:
                painter.drawText(QRectF(rect.left(), rect.top() + 4, rect.width(), 18),
                                 Qt.AlignmentFlag.AlignCenter, str(port.number))


class StatCard(QFrame):
    """One of the four counts over the panel: colour, state, number."""

    def __init__(self, state: str) -> None:
        super().__init__()
        self.setObjectName("card")
        swatch = QLabel()
        swatch.setFixedSize(18, 18)
        swatch.setStyleSheet(f"background: {STATE_COLORS[state]}; border-radius: 4px;"
                             + (" border: 1px solid #3a4763;" if state == DISABLED else ""))
        self.count = QLabel("0")
        self.count.setObjectName("statCount")
        layout = QHBoxLayout(self)
        layout.setContentsMargins(16, 10, 16, 10)
        layout.setSpacing(12)
        layout.addWidget(swatch)
        layout.addWidget(QLabel(STATE_LABELS[state]))
        layout.addStretch(1)
        layout.addWidget(self.count)


class SwitchPanelWindow(QWidget):
    """A non-modal window: a switch's address and SNMP community, then its
    front panel, the details of the port clicked and its MAC table."""

    def __init__(self, ip: str = "", communities: list[str] | None = None,
                 parent: QWidget | None = None, device_lookup: DeviceLookup | None = None,
                 vendor_lookup: Callable[[str], str] | None = None, settings=None) -> None:
        super().__init__(parent, Qt.WindowType.Window)
        self.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
        self.setWindowTitle(f"Switch Panel — {ip}" if ip else "Switch Panel")
        # Its own background: as a child of the main window it would
        # otherwise show the system's behind the dark theme.
        self.setObjectName("switchWindow")
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        self.resize(1320, 900)
        self._settings = settings
        self._communities = communities or ["public"]
        self._device_lookup = device_lookup or (lambda mac: "")
        self._vendor_lookup = vendor_lookup or (lambda mac: "")
        self._thread: SwitchPanelThread | None = None
        self._poll_thread: StatusPollThread | None = None
        self.info: SwitchInfo | None = None
        #: What the port detail shows, to leave it be when that's unchanged.
        self._shown: tuple | None = None
        self._rows: list[tuple[str, str]] | None = None
        #: ifIndex -> (when, octets in, octets out) at the last poll, and the
        #: rates (bits/s in, out) worked out from the two latest.
        self._counters: dict[int, tuple[float, int | None, int | None]] = {}
        self.rates: dict[int, tuple[float | None, float | None]] = {}
        self._last_full = 0.0
        #: ifIndex -> (errors in, errors out) at the last poll, and until when
        #: a port whose errors went up stays red, with how many it gained.
        self._error_counts: dict[int, tuple[int | None, int | None]] = {}
        self._error_until: dict[int, float] = {}
        self.error_gain: dict[int, int] = {}
        self._poll_timer = QTimer(self)
        self._poll_timer.timeout.connect(self._poll)
        #: The live graph: which port, its last reading, and the rates since.
        self._graph_port: int | None = None
        self._graph_last: tuple[float, int, int] | None = None
        self.graph_in: deque[tuple[float, float]] = deque(maxlen=GRAPH_POINTS + 1)
        self.graph_out: deque[tuple[float, float]] = deque(maxlen=GRAPH_POINTS + 1)
        self._graph_thread: CounterPollThread | None = None
        self._graph_timer = QTimer(self)
        self._graph_timer.setInterval(GRAPH_SECONDS * 1000)
        self._graph_timer.timeout.connect(self._sample_graph)

        # -- header ----------------------------------------------------------
        self.logo = QLabel()
        brand = QLabel("Switch Panel")
        brand.setObjectName("switchBrand")
        divider = QFrame()
        divider.setObjectName("vrule")
        divider.setFixedSize(1, 34)
        tagline = QLabel("Network device overview")
        tagline.setObjectName("muted")
        titles = QVBoxLayout()
        titles.setSpacing(0)
        titles.addWidget(brand)
        titles.addWidget(tagline)
        header = QHBoxLayout()
        header.setSpacing(14)
        header.addWidget(self.logo)
        header.addWidget(divider)
        header.addLayout(titles)
        header.addStretch(1)

        # -- switch + community + Run scan ------------------------------------
        self.host = QLineEdit(ip)
        self.host.setObjectName("field")
        self.host.setPlaceholderText("Switch IP address")
        self.host.returnPressed.connect(self.start)
        self.community = QLineEdit(", ".join(self._communities))
        self.community.setObjectName("field")
        self.community.setPlaceholderText("public, s3cret")
        self.community.setEchoMode(QLineEdit.EchoMode.Password)
        self.community.setToolTip(
            "SNMP read communities (v2c/v1), comma-separated; each is tried at once\n"
            "and the first that answers is used")
        self.community.returnPressed.connect(self.start)
        self.reveal = QAction(self.community)
        self.reveal.setToolTip("Show or hide the community")
        self.reveal.triggered.connect(self._toggle_reveal)
        self.community.addAction(self.reveal, QLineEdit.ActionPosition.TrailingPosition)
        self.button = QToolButton()
        self.button.setText("Run scan")
        self.button.setObjectName("runButton")
        self.button.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextBesideIcon)
        self.button.setIconSize(QSize(14, 14))
        self.button.setMinimumWidth(130)
        self.button.clicked.connect(self.start)
        form = QFrame()
        form.setObjectName("card")
        form_layout = QHBoxLayout(form)
        form_layout.setContentsMargins(18, 12, 12, 12)
        form_layout.setSpacing(12)
        form_layout.addWidget(QLabel("Switch:"))
        form_layout.addWidget(self.host, 2)
        form_layout.addSpacing(20)
        form_layout.addWidget(QLabel("SNMP community:"))
        form_layout.addWidget(self.community, 3)
        form_layout.addSpacing(8)
        form_layout.addWidget(self.button)

        # -- counts ------------------------------------------------------------
        self.stats = {state: StatCard(state) for state in STATE_LABELS}
        stats = QHBoxLayout()
        stats.setSpacing(12)
        for card in self.stats.values():
            stats.addWidget(card, 1)

        # -- front panel card --------------------------------------------------
        self.title = QLabel("No switch read yet")
        self.title.setObjectName("panelTitle")
        self.title.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.subtitle = QLabel("Type a switch's IP address and press Run scan.")
        self.subtitle.setObjectName("muted")
        fonts.use_mono(self.subtitle)
        self.panel = PanelView()
        self.panel.describe = self._tooltip
        self.panel.selected.connect(self._show_port)
        scroll = QScrollArea()
        scroll.setObjectName("panelScroll")
        scroll.setWidget(self.panel)
        scroll.setWidgetResizable(False)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignTop)
        scroll.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAsNeeded)
        self._scroll = scroll
        scroll.installEventFilter(self)  # refit the ports when its width changes
        scroll.viewport().setAutoFillBackground(False)
        self.panel.setAutoFillBackground(False)
        self.legend = QWidget()
        # The port states on one row, the device kinds shown below them,
        # LEGEND_COLUMNS to a row.
        self._legend = QGridLayout(self.legend)
        self._legend.setContentsMargins(0, 2, 0, 0)
        self._legend.setHorizontalSpacing(22)
        self._legend.setVerticalSpacing(6)
        self._legend.setColumnStretch(LEGEND_COLUMNS, 1)
        panel_card = QFrame()
        panel_card.setObjectName("card")
        panel_layout = QVBoxLayout(panel_card)
        panel_layout.setContentsMargins(18, 14, 18, 14)
        panel_layout.setSpacing(6)
        titles_box = QVBoxLayout()
        titles_box.setSpacing(2)
        titles_box.addWidget(self.title)
        titles_box.addWidget(self.subtitle)
        panel_head = QHBoxLayout()
        panel_head.addLayout(titles_box, 1)
        panel_layout.addLayout(panel_head)
        panel_layout.addSpacing(6)
        panel_layout.addWidget(scroll)
        panel_layout.addWidget(self.legend)

        # -- port detail card --------------------------------------------------
        self.port_title = QLabel("Port detail")
        self.port_title.setObjectName("panelTitle")
        self.port_pill = QLabel()
        self.port_pill.setObjectName("pill")
        self.port_pill.setVisible(False)
        # A full-width strip between the panel and the MAC table: the title
        # and state on top, then the fields in a grid, label over value.
        head = QHBoxLayout()
        head.setSpacing(12)
        head.addWidget(self.port_title)
        head.addWidget(self.port_pill, 0, Qt.AlignmentFlag.AlignVCenter)
        head.addStretch(1)
        self.details = QGridLayout()
        self.details.setHorizontalSpacing(28)
        self.details.setVerticalSpacing(12)
        for column in range(DETAIL_COLUMNS):
            self.details.setColumnStretch(column, 1)
        # -- live traffic graph card: the selected port, In and Out apart ---------
        self.graph_title = QLabel("Live traffic")
        self.graph_title.setObjectName("panelTitle")
        graph_note = QLabel(f"Every {GRAPH_SECONDS} s · up to {GRAPH_POINTS * GRAPH_SECONDS // 60} min"
                            " · each scale fits its own peak")
        graph_note.setObjectName("muted")
        graph_head = QHBoxLayout()
        graph_head.addWidget(self.graph_title)
        graph_head.addStretch(1)
        graph_head.addWidget(graph_note)
        self.chart_in = TrafficChart("In", IN_COLOR)
        self.chart_out = TrafficChart("Out", OUT_COLOR)
        charts = QHBoxLayout()
        charts.setSpacing(28)
        charts.addWidget(self.chart_in, 1)
        charts.addWidget(self.chart_out, 1)
        self.graph_card = QFrame()
        self.graph_card.setObjectName("card")
        graph_layout = QVBoxLayout(self.graph_card)
        graph_layout.setContentsMargins(18, 14, 18, 14)
        graph_layout.setSpacing(8)
        graph_layout.addLayout(graph_head)
        graph_layout.addLayout(charts)
        self.graph_card.setVisible(False)

        detail_card = QFrame()
        detail_card.setObjectName("card")
        detail_layout = QVBoxLayout(detail_card)
        detail_layout.setContentsMargins(18, 14, 18, 16)
        detail_layout.setSpacing(10)
        detail_layout.addLayout(head)
        detail_layout.addLayout(self.details)

        # -- MAC address table card ---------------------------------------------
        mac_title = QLabel("MAC Address Table")
        mac_title.setObjectName("panelTitle")
        self.mac_search = QLineEdit()
        self.mac_search.setObjectName("field")
        self.mac_search.setPlaceholderText("Search MAC, port, VLAN, device or vendor")
        self.mac_search.setClearButtonEnabled(True)
        self.mac_search.setMinimumWidth(320)
        self._search_icon = QAction(self.mac_search)
        self.mac_search.addAction(self._search_icon, QLineEdit.ActionPosition.LeadingPosition)
        self.mac_search.textChanged.connect(self._filter_macs)
        self.mac_count = QLabel("0")
        self.mac_count.setObjectName("countBadge")
        self.mac_count.setAlignment(Qt.AlignmentFlag.AlignCenter)
        mac_top = QHBoxLayout()
        mac_top.addWidget(mac_title)
        mac_top.addStretch(1)
        mac_top.addWidget(self.mac_search)
        mac_top.addWidget(self.mac_count)
        self.mac_model = QStandardItemModel(0, len(MAC_COLUMNS), self)
        self.mac_model.setHorizontalHeaderLabels(MAC_COLUMNS)
        self.mac_proxy = MacFilter(self)
        self.mac_proxy.setSourceModel(self.mac_model)
        self.mac_view = QTableView()
        self.mac_view.setObjectName("macTable")
        self.mac_view.setModel(self.mac_proxy)
        self.mac_view.setSortingEnabled(True)
        self.mac_view.sortByColumn(0, Qt.SortOrder.AscendingOrder)
        self.mac_view.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.mac_view.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.mac_view.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.mac_view.setShowGrid(False)
        self.mac_view.verticalHeader().setVisible(False)
        self.mac_view.verticalHeader().setDefaultSectionSize(28)
        header_view = self.mac_view.horizontalHeader()
        header_view.setStretchLastSection(True)
        header_view.setHighlightSections(False)
        header_view.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        for column, width in enumerate((100, 56, 160, 150, 190)):
            header_view.resizeSection(column, width)
        header_view.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        self.mac_view.clicked.connect(self._mac_clicked)
        self.status = QLabel("")
        self.status.setObjectName("muted")
        self.status.setWordWrap(True)
        mac_card = QFrame()
        mac_card.setObjectName("card")
        mac_layout = QVBoxLayout(mac_card)
        mac_layout.setContentsMargins(18, 14, 18, 12)
        mac_layout.setSpacing(10)
        mac_layout.addLayout(mac_top)
        mac_layout.addWidget(self.mac_view, 1)
        mac_layout.addWidget(self.status)

        # Everything scrolls as one page when the window is too short (a
        # stack's panel is tall), rather than squeezing the cards together.
        content = QWidget()
        content.setObjectName("switchContent")
        page = self._page = QScrollArea()
        page.setObjectName("pageScroll")
        page.setWidget(content)
        page.setWidgetResizable(True)
        page.setFrameShape(QFrame.Shape.NoFrame)
        page.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.addWidget(page)
        mac_card.setMinimumHeight(320)
        layout = QVBoxLayout(content)
        # Never shorter than its cards: the page scrolls instead.
        layout.setSizeConstraint(QLayout.SizeConstraint.SetMinimumSize)
        layout.setContentsMargins(20, 16, 20, 16)
        layout.setSpacing(12)
        layout.addLayout(header)
        layout.addWidget(form)
        layout.addLayout(stats)
        # Each card gets the whole width: the panel (48 ports and the module
        # ports fit), the clicked port's detail, then the MAC table.
        layout.addWidget(panel_card)
        layout.addWidget(self.graph_card)
        layout.addWidget(detail_card)
        layout.addWidget(mac_card, 1)
        self.apply_theme()
        self._clear_details("Click a port to see its details.")
        self._fill_legend(set())

    # --- theme ---

    def _dark(self) -> bool:
        return bool(getattr(self._settings, "dark_background", False))

    def apply_theme(self) -> None:
        """Colours for the light or dark theme; called again by the main
        window when the theme is switched while it is open."""
        c = self._colors = theme_colors(self._dark())
        self.logo.setPixmap(glyphs.pixmap("switch", BLUE, 34))
        self.button.setIcon(glyphs.icon("run", "#ffffff", 13))
        self._search_icon.setIcon(glyphs.icon("search", c["muted"], 14))
        self._toggle_reveal(reveal=self.community.echoMode() == QLineEdit.EchoMode.Normal)
        self.setStyleSheet(f"""
            QWidget#switchWindow {{ background: {c['bg']}; }}
            QWidget {{ font-size: 13px; color: {c['ink']}; }}
            QLabel#muted {{ color: {c['muted']}; }}
            QFrame#card {{ background: {c['surface']}; border: 1px solid {c['border']};
                border-radius: 12px; }}
            QFrame#card QLabel {{ background: transparent; border: none; }}
            QFrame#card QLabel#muted {{ color: {c['muted']}; }}
            QLabel#switchBrand {{ font-size: 22px; font-weight: 700; }}
            QLabel#panelTitle {{ font-size: 18px; font-weight: 700; }}
            QLabel#statCount {{ font-size: 20px; font-weight: 700; }}
            QFrame#card QLabel#countBadge {{ background: {c['fill']}; color: {c['nav_ink']}; border-radius: 6px;
                padding: 4px 12px; font-weight: 700; min-width: 28px; }}
            QLineEdit#field {{ padding: 6px 10px; border: 1px solid {c['border']};
                border-radius: 7px; background: {c['surface']}; color: {c['ink']}; font-size: 14px; }}
            QLineEdit#field:focus {{ border: 1px solid {BLUE}; }}
            QToolButton#runButton {{ background: {BLUE}; color: white; border: none;
                border-radius: 7px; font-size: 14px; font-weight: 600; padding: 8px 18px; }}
            QToolButton#runButton:hover {{ background: #006ee6; }}
            QToolButton#runButton:disabled {{ background: {c['border']}; color: {c['muted']}; }}
            QScrollArea#pageScroll, QWidget#switchContent,
            QScrollArea#panelScroll,
            QScrollArea#panelScroll > QWidget {{
                background: transparent; border: none; }}
            QTableView#macTable {{ background: {c['surface']}; color: {c['ink']}; border: none;
                selection-background-color: {c['select']}; selection-color: {c['selected_ink']}; }}
            QTableView#macTable::item {{ border-bottom: 1px solid {c['border']}; padding: 0 8px; }}
            QTableView#macTable QHeaderView::section {{ background: {c['bg']}; color: {c['ink']};
                border: none; border-bottom: 1px solid {c['border']}; padding: 6px 8px;
                font-weight: 700; }}
        """)
        for chart in (getattr(self, "chart_in", None), getattr(self, "chart_out", None)):
            if chart is not None:
                chart.colors = c
                chart.update()
        if self.info is not None:
            self._fill_legend(set(self.panel.kinds.values()))
            if self.panel.current is not None:
                self._show_port(self.panel.current)

    def _toggle_reveal(self, checked: bool = False, reveal: bool | None = None) -> None:
        if reveal is None:
            reveal = self.community.echoMode() == QLineEdit.EchoMode.Password
        self.community.setEchoMode(QLineEdit.EchoMode.Normal if reveal
                                   else QLineEdit.EchoMode.Password)
        colors = getattr(self, "_colors", theme_colors(False))
        self.reveal.setIcon(glyphs.icon("eyeoff" if reveal else "eye", colors["muted"], 16))

    def _fill_legend(self, kinds: set[str]) -> None:
        while self._legend.count():
            item = self._legend.takeAt(0)
            if item.widget():
                item.widget().hide()
                item.widget().deleteLater()
        ink = self._colors["ink"]

        def entry(pixmap, text: str, row: int, column: int) -> None:
            icon = QLabel()
            icon.setPixmap(pixmap)
            holder = QWidget()
            holder_layout = QHBoxLayout(holder)
            holder_layout.setContentsMargins(0, 0, 0, 0)
            holder_layout.setSpacing(6)
            holder_layout.addWidget(icon)
            holder_layout.addWidget(QLabel(text))
            holder_layout.addStretch(1)
            self._legend.addWidget(holder, row, column)

        for column, (state, label) in enumerate(STATE_LABELS.items()):
            entry(glyphs.pixmap("dot", STATE_COLORS[state], 14), label, 0, column)
        shown = [(glyph, label) for kind, (glyph, label) in KINDS.items() if kind in kinds]
        for n, (glyph, label) in enumerate(shown):
            entry(glyphs.pixmap(glyph, ink, 16), label, 1 + n // LEGEND_COLUMNS,
                  n % LEGEND_COLUMNS)

    # --- the community each switch answers to ---

    def _remembered(self) -> dict[str, str]:
        text = getattr(self._settings, "switch_communities", "") or ""
        pairs = (line.split(" ", 1) for line in text.splitlines() if " " in line)
        return {ip: community for ip, community in pairs if community}

    def _remember(self, ip: str, community: str) -> None:
        """Save the community `ip` answered to, and list it first in the field."""
        names = snmp.parse_communities(self.community.text())
        if community in names and names[0] != community:
            names.remove(community)
            self.community.setText(", ".join([community] + names))
        if self._settings is None or not hasattr(self._settings, "switch_communities"):
            return
        remembered = self._remembered()
        if remembered.get(ip) == community:
            return
        remembered[ip] = community
        self._settings.switch_communities = "\n".join(f"{a} {c}" for a, c in remembered.items())
        save = getattr(self._settings, "save", None)
        if callable(save):
            save()

    def _communities_for(self, ip: str, typed: list[str]) -> list[str]:
        """The typed communities, the one `ip` answered to last time first
        (even if it's no longer typed: it worked)."""
        known = self._remembered().get(ip)
        if not known:
            return typed
        return [known] + [name for name in typed if name != known]

    # --- loading ---

    def start(self) -> None:
        if self._thread is not None:
            return
        ip = self.host.text().strip()
        try:
            if ipaddress.ip_address(ip).version != 4:
                raise ValueError
        except ValueError:
            self.status.setText(f"✗ \"{ip}\" is not an IPv4 address.")
            return
        communities = snmp.parse_communities(self.community.text())
        if not communities:
            self.status.setText("✗ Type an SNMP community.")
            return
        self._communities = communities
        if self.info is not None and self.info.ip != ip:  # another switch: start afresh
            self._counters.clear()
            self.rates.clear()
            self._error_counts.clear()
            self._error_until.clear()
            self.error_gain.clear()
            self._reset_graph()
        self.setWindowTitle(f"Switch Panel — {ip}")
        self.status.setText(f"Reading the ports of {ip} over SNMP…")
        self.button.setEnabled(False)
        self._thread = track(SwitchPanelThread(ip, self._communities_for(ip, communities)))
        self._thread.done.connect(self.show_info)
        self._thread.start()

    def _keep_scroll(self) -> Callable[[], None]:
        """Note where the page and the MAC table are scrolled; the returned
        function puts them back (a refresh must not jump to the top)."""
        bars = [self._page.verticalScrollBar(), self.mac_view.verticalScrollBar()]
        values = [bar.value() for bar in bars]

        def restore() -> None:
            try:
                for bar, value in zip(bars, values):
                    bar.setValue(value)
            except RuntimeError:  # the window closed meanwhile
                pass
        return restore

    def show_info(self, info: SwitchInfo) -> None:
        restore = self._keep_scroll()
        try:
            self._show_info(info)
        finally:
            restore()
            QTimer.singleShot(0, restore)  # again once the layout has settled

    def _show_info(self, info: SwitchInfo) -> None:
        self._thread = None
        self.button.setEnabled(True)
        if info.error and not info.ports:
            self.status.setText(f"✗ {info.ip}: {info.error}.")
            return
        self.info = info
        if info.community:
            self._remember(info.ip, info.community)
        self._mark_errors(time.monotonic())
        self.title.setText(" · ".join(part for part in (info.name, info.model) if part)
                           or info.ip)
        self.subtitle.setText(" · ".join(
            [info.ip, "Front panel"] + ([f"Serial {info.serial}"] if info.serial else [])))
        counts = {state: 0 for state in STATE_LABELS}
        for port in info.ports:
            counts[port.state] += 1
        for state, card in self.stats.items():
            card.count.setText(str(counts[state]))
        kinds = {port.if_index: kind for port in info.ports
                 if (kind := device_kind(port, self._vendor_lookup))}
        self.panel.set_available_width(self._scroll.width())
        self.panel.set_ports(info, kinds)
        self._fill_legend(set(kinds.values()))
        self._fit_scroll()
        version = "v2c" if info.version == switch_ports.VERSION_2C else "v1"
        self.status.setText(
            f"{len(info.ports)} ports / SNMP{version} / {len(info.mac_table)} MACs learned")
        self._fill_macs(info)
        if self.panel.current is not None:
            self._show_port(self.panel.current)
        else:
            self._clear_details("Click a port to see its details.")
        self._last_full = time.monotonic()
        self.graph_card.setVisible(True)  # stays from now on: no jump when a port is picked
        self._restart_live()

    # --- live refresh ---

    def _restart_live(self) -> None:
        if self.info is not None:
            self._poll_timer.start(POLL_SECONDS * 1000)

    def _poll(self) -> None:
        """One quick poll, or the full re-read once a minute; never two at once."""
        if self.info is None or self._thread is not None or self._poll_thread is not None:
            return
        if time.monotonic() - self._last_full >= FULL_REFRESH_SECONDS:
            self.start()
            return
        self._poll_thread = track(StatusPollThread(self.info.ip, self.info.community,
                                                   self.info.version))
        self._poll_thread.done.connect(self.apply_status)
        self._poll_thread.start()

    def apply_status(self, statuses: dict) -> None:
        restore = self._keep_scroll()
        try:
            self._apply_status(statuses)
        finally:
            restore()
            QTimer.singleShot(0, restore)

    def _apply_status(self, statuses: dict) -> None:
        """Fold a quick poll into the panel: link changes recolour their
        ports, and the counters give each port's traffic rate."""
        self._poll_thread = None
        if self.info is None:
            return
        if not statuses:
            return
        now = time.monotonic()
        changed = False
        for port in self.info.ports:
            status = statuses.get(port.if_index)
            if status is None:
                continue
            if (port.admin_up, port.oper_up) != (status.admin_up, status.oper_up):
                port.admin_up, port.oper_up = status.admin_up, status.oper_up
                port.changed_ago = 0.0
                changed = True
            before = self._counters.get(port.if_index)
            if before is not None:
                seconds = now - before[0]
                rate_in = switch_ports.traffic_rate(before[1], status.in_octets, seconds)
                rate_out = switch_ports.traffic_rate(before[2], status.out_octets, seconds)
                self.rates[port.if_index] = (rate_in, rate_out)
            self._counters[port.if_index] = (now, status.in_octets, status.out_octets)
            errors_before = self._error_counts.get(port.if_index)
            errors_now = (status.in_errors, status.out_errors)
            if errors_before is not None:
                gained = sum(after - before for before, after in zip(errors_before, errors_now)
                             if before is not None and after is not None and after > before)
                if gained:
                    self._error_until[port.if_index] = now + ERROR_HOLD_SECONDS
                    self.error_gain[port.if_index] = self.error_gain.get(port.if_index, 0) + gained
            self._error_counts[port.if_index] = errors_now
            if status.in_errors is not None:
                port.in_errors = status.in_errors
            if status.out_errors is not None:
                port.out_errors = status.out_errors
        if self._mark_errors(now):
            changed = True
        if changed:
            counts = {state: 0 for state in STATE_LABELS}
            for port in self.info.ports:
                counts[port.state] += 1
            for state, card in self.stats.items():
                card.count.setText(str(counts[state]))
            self.panel.kinds = {port.if_index: kind for port in self.info.ports
                                if (kind := device_kind(port, self._vendor_lookup))}
        self.panel.update()
        if self.panel.current is not None:
            self._show_port(self.panel.current)

    def _mark_errors(self, now: float) -> bool:
        """Red for the ports whose errors went up in the last
        ERROR_HOLD_SECONDS; True when any port turned red or back."""
        changed = False
        for port in self.info.ports if self.info else []:
            rising = self._error_until.get(port.if_index, 0) > now
            if not rising:
                self.error_gain.pop(port.if_index, None)
            if rising != port.errors_rising:
                port.errors_rising = rising
                changed = True
        return changed

    def _fit_scroll(self) -> None:
        """The panel's full height, plus room for the side scroll bar when
        it's wider than its card; the page scrolls for a tall stack."""
        size = self.panel.sizeHint()
        bar = self._scroll.horizontalScrollBar().sizeHint().height()
        wide = size.width() > self._scroll.viewport().width() + 2
        self._scroll.setFixedHeight(min(size.height() + (bar if wide else 0) + 2, 1200))

    def eventFilter(self, obj, event) -> bool:
        # The panel's card changes width with the window, and also when the
        # page's own scroll bar comes or goes: refit the ports either way.
        if obj is self._scroll and event.type() == QEvent.Type.Resize and self.info is not None:
            self.panel.set_available_width(self._scroll.width())
            self._fit_scroll()
        return False

    # --- MAC table ---

    def _fill_macs(self, info: SwitchInfo) -> None:
        self.mac_view.setSortingEnabled(False)
        self.mac_model.removeRows(0, self.mac_model.rowCount())
        aliases = {port.if_index: port.alias for port in info.ports}
        order = {port.if_index: n for n, port in enumerate(info.ports)}
        mono = fonts.mono(QFont(self.mac_view.font()))
        for entry in info.mac_table:
            cells = [entry.port, "" if entry.vlan is None else str(entry.vlan), entry.mac,
                     self._device_lookup(entry.mac) or "—", self._vendor_lookup(entry.mac) or "—",
                     aliases.get(entry.if_index, "")]
            items = [QStandardItem(text) for text in cells]
            items[0].setData((order.get(entry.if_index, len(order)), entry.if_index),
                             Qt.ItemDataRole.UserRole)
            items[1].setData(entry.vlan if entry.vlan is not None else -1, Qt.ItemDataRole.UserRole)
            items[0].setData(entry.if_index, Qt.ItemDataRole.UserRole + 1)
            for item in items[:3]:
                item.setFont(mono)
            self.mac_model.appendRow(items)
        self.mac_view.setSortingEnabled(True)
        self._filter_macs(self.mac_search.text())

    def _filter_macs(self, text: str) -> None:
        self.mac_proxy.set_text(text)
        shown, total = self.mac_proxy.rowCount(), self.mac_model.rowCount()
        self.mac_count.setText(str(total) if shown == total else f"{shown} / {total}")
        self.mac_count.setToolTip(f"{shown} of {total} MACs shown")

    def _mac_clicked(self, index: QModelIndex) -> None:
        """Show the port the clicked MAC was learned on."""
        if_index = self.mac_proxy.index(index.row(), 0).data(Qt.ItemDataRole.UserRole + 1)
        port = next((p for p in self.info.ports if p.if_index == if_index), None) if self.info else None
        if port is not None:
            self.panel.select(port)

    # --- details ---

    def _tooltip(self, port: PortInfo) -> str:
        lines = [f"{port.name} — {STATE_LABELS[port.state]}"]
        if port.err_disabled:
            lines.append(f"err-disabled: {port.err_disabled}")
        if port.if_index in self.error_gain:
            lines.append(f"+{self.error_gain[port.if_index]:,} errors lately")
        if port.alias:
            lines.append(port.alias)
        if port.neighbor:
            lines.append(f"Neighbor: {port.neighbor}"
                         + (f" · {port.neighbor_ip}" if port.neighbor_ip else ""))
        elif len(port.macs) == 1:
            device = self._device_lookup(port.macs[0])
            lines.append(device or port.macs[0])
        elif port.macs:
            lines.append(f"{len(port.macs)} MACs")
        return "\n".join(lines)

    def detail_rows(self) -> dict[str, str]:
        """{label: value} of the port detail shown (for tests)."""
        rows = {}
        for index in range(self.details.count()):
            cell = self.details.itemAt(index).widget()
            labels = cell.findChildren(QLabel) if cell is not None else []
            if len(labels) >= 2:
                rows[labels[0].text()] = labels[1].text()
        return rows

    def _clear_details(self, message: str) -> None:
        while self.details.count():
            item = self.details.takeAt(0)
            if item.widget():
                item.widget().hide()
                item.widget().deleteLater()
        self._shown = None
        self.port_title.setText("Port detail")
        self.port_pill.setVisible(False)
        if message:
            note = QLabel(message)
            note.setObjectName("muted")
            self.details.addWidget(note, 0, 0, 1, DETAIL_COLUMNS)

    def _add_row(self, label: str, value: str) -> None:
        """A field for the detail being worked out (see _show_port)."""
        self._rows.append((label, value))

    def _place_row(self, label: str, value: str) -> QLabel:
        """One field in the next cell of the grid: label over value."""
        index = self.details.count()
        cell = QWidget()
        layout = QVBoxLayout(cell)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(2)
        name = QLabel(label)
        name.setObjectName("muted")
        field = QLabel(value)
        fonts.use_mono(field)
        field.setMinimumWidth(1)  # a long value is cut at the cell's edge, not widening it
        field.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        layout.addWidget(name)
        layout.addWidget(field)
        layout.addStretch(1)
        self.details.addWidget(cell, index // DETAIL_COLUMNS, index % DETAIL_COLUMNS,
                               Qt.AlignmentFlag.AlignTop)
        return field

    def _show_port(self, port: PortInfo) -> None:
        """Show `port`'s detail. Called again on every poll: when nothing
        it shows has changed, the grid is left alone (rebuilding it would
        shrink the page for a moment and scroll it back up)."""
        if port.if_index != self._graph_port:
            self._follow_in_graph(port)
        state = port.state
        self._rows = []
        self._add_row("Port", port.name)
        if port.trunk:
            self._add_row("VLAN", "trunk" + (f" (native {port.vlan})" if port.vlan else ""))
        elif port.vlan:
            self._add_row("VLAN", str(port.vlan))
        self._add_row("Port description", port.alias or "—")
        link = "up" if port.oper_up else "down"
        if not port.admin_up:
            link = "admin down (shutdown)"
        speed = " ".join(part for part in (switch_ports.format_speed(port.speed_mbps),
                                           f"{port.duplex} duplex" if port.duplex else "") if part)
        self._add_row("Link", f"{link} · {speed}" if speed else link)
        if port.lag:
            self._add_row("Port-channel", port.lag)
        if port.neighbor:
            # Name, then its port on a line of its own: they rarely fit on one.
            self._add_row("Neighbor", port.neighbor.replace(" (", "\n(", 1))
        if port.neighbor_ip:
            self._add_row("Neighbor IP", port.neighbor_ip)
        known = [name for name in (self._device_lookup(mac) for mac in port.macs[:LIST_MACS])
                 if name]
        self._add_row("Device", "\n".join(known) if known else "—")
        vendors = list(dict.fromkeys(v for v in (self._vendor_lookup(mac)
                                                 for mac in port.macs[:LIST_MACS]) if v))[:3]
        self._add_row("Vendor", "\n".join(vendors) if vendors else "—")
        if port.macs:
            # A few here; the MAC table below has them all.
            lines = port.macs[:DETAIL_MACS]
            if len(port.macs) > DETAIL_MACS:
                lines.append(f"+{len(port.macs) - DETAIL_MACS} more in the MAC table")
            self._add_row("MAC" if len(port.macs) == 1 else f"MACs ({len(port.macs)})",
                          "\n".join(lines))
        elif port.oper_up:
            self._add_row("MAC", "none learned")
        if port.changed_ago is not None:
            self._add_row("Last change", f"{switch_ports.format_ago(port.changed_ago)} "
                                         f"link {'up' if port.oper_up else 'down'}")
        if port.err_disabled:
            self._add_row("Error", f"err-disabled · {port.err_disabled}")
        if port.if_index in self.error_gain:
            self._add_row("Error", f"+{self.error_gain[port.if_index]:,} errors in the last "
                                   f"{ERROR_HOLD_SECONDS // 60} min")
        if port.in_errors or port.out_errors:
            self._add_row("Errors (total)", f"in {port.in_errors:,} · out {port.out_errors:,}")
        rate_in, rate_out = self.rates.get(port.if_index, (None, None))
        if port.oper_up and (rate_in is not None or rate_out is not None):
            self._add_row("Traffic", f"in {switch_ports.format_rate(rate_in) or '—'}"
                                     f" · out {switch_ports.format_rate(rate_out) or '—'}")
        shown = (port.if_index, port.name, state, tuple(self._rows))
        if shown == self._shown:
            return
        rows, self._rows = self._rows, None
        if (self._shown is not None and self._shown[:3] == shown[:3]
                and [label for label, _ in self._shown[3]] == [label for label, _ in rows]):
            # The same fields (a new traffic rate, say): change the text only.
            for index, (_, value) in enumerate(rows):
                cell = self.details.itemAt(index).widget()
                cell.findChildren(QLabel)[1].setText(value)
            self._shown = shown
            return
        self._clear_details("")
        self._shown = shown
        self.port_title.setText(f"Port detail — {port.name}")
        self.port_pill.setText(STATE_LABELS[state])
        self.port_pill.setStyleSheet(
            f"background: {STATE_COLORS[state]}; color: #ffffff; border-radius: 8px;"
            " padding: 4px 14px; font-weight: 700;")
        self.port_pill.setVisible(True)
        for label, value in rows:
            self._place_row(label, value)

    # --- live traffic graph ---

    def _reset_graph(self) -> None:
        """No port graphed (another switch read): empty charts, a hint."""
        self._graph_timer.stop()
        self._graph_port = None
        self._graph_last = None
        self.graph_in.clear()
        self.graph_out.clear()
        self.graph_title.setText("Live traffic")
        for chart in (self.chart_in, self.chart_out):
            chart.placeholder = "click a port to graph its traffic"
        self._draw_graph()

    def _follow_in_graph(self, port: PortInfo) -> None:
        """Graph this port from now on: a fresh history, sampled at once."""
        self._graph_port = port.if_index
        self._graph_last = None
        self.graph_in.clear()
        self.graph_out.clear()
        self.graph_title.setText(f"Live traffic — {port.name}")
        self.graph_card.setVisible(True)
        for chart in (self.chart_in, self.chart_out):
            chart.placeholder = "collecting…"
        self._draw_graph()
        if self.info is not None:
            self._graph_timer.start()
            self._sample_graph()

    def _sample_graph(self) -> None:
        if self.info is None or self._graph_port is None or self._graph_thread is not None:
            return
        self._graph_thread = track(CounterPollThread(
            self.info.ip, self.info.community, self.info.version, self._graph_port))
        self._graph_thread.done.connect(self.add_graph_sample)
        self._graph_thread.start()

    def add_graph_sample(self, if_index: int, counters) -> None:
        """One reading of the graphed port: the rate since the last one."""
        self._graph_thread = None
        if if_index != self._graph_port or counters is None:
            return
        now = time.monotonic()
        if (self._graph_last is not None and counters == self._graph_last[1:]
                and now - self._graph_last[0] < GRAPH_STALE_SECONDS):
            # Unchanged: most switches refresh their counters every few
            # seconds, so wait for the next change and average over it,
            # rather than drawing a false 0 between two bursts.
            return
        if self._graph_last is not None:
            seconds = now - self._graph_last[0]
            rate_in = switch_ports.traffic_rate(self._graph_last[1], counters[0], seconds)
            rate_out = switch_ports.traffic_rate(self._graph_last[2], counters[1], seconds)
            if rate_in is not None:
                self.graph_in.append((now, rate_in))
            if rate_out is not None:
                self.graph_out.append((now, rate_out))
            self._draw_graph()
        self._graph_last = (now, counters[0], counters[1])

    def _draw_graph(self) -> None:
        self.chart_in.set_points(list(self.graph_in))
        self.chart_out.set_points(list(self.graph_out))

    def closeEvent(self, event) -> None:
        self._poll_timer.stop()
        self._graph_timer.stop()
        for name in ("_thread", "_poll_thread", "_graph_thread"):
            thread = getattr(self, name)
            if thread is not None:
                thread.done.disconnect()
                retire(thread)
                setattr(self, name, None)
        super().closeEvent(event)
