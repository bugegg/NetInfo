"""Switch Panel window: the front panels of one or more switches drawn from
SNMP (ping/switch_ports.py), each port coloured by its state and marked with
the kind of device behind it; clicking one shows its details (interface,
status, speed, VLAN, the devices behind it and the LLDP/CDP neighbour) and
its configuration as far as SNMP tells, and every switch's MAC address table
can be searched below, all together. Read-only."""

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
from PyQt6.QtGui import QAction, QBrush, QColor, QFont, QPainter, QPainterPath, QPen, QStandardItem, QStandardItemModel
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFormLayout,
    QPlainTextEdit,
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
    CONNECTED, DISABLED, ERROR, NOT_CONNECTED, STATE_LABELS, STORM, UPLINK, PortInfo, SwitchInfo,
)
from .threads import retire, track

#: Box colour per state (the panel is always dark, like the hardware).
STATE_COLORS = {
    CONNECTED: "#1f9d48",
    UPLINK: "#1673ff",
    ERROR: "#e5484d",
    STORM: "#f5a524",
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
#: A port stays marked as in a broadcast storm this long after the last
#: poll that saw one, so a storm that comes and goes doesn't flicker.
STORM_HOLD_SECONDS = 60
#: The graphs' colours: one series each, so the title names it (no legend).
IN_COLOR, OUT_COLOR = "#2a78ff", "#8a5cf6"

#: Outline of the ports bound to the selected one: a Port-channel's
#: members, or a member's Port-channel and its other members.
RELATED_COLOR = "#ffb020"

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
    "hub": ("hub", "Hub / unmanaged switch"),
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
                      + r"|access.?point|wireless|wi-?fi"
                      # Named after a Cisco model: "1A1-9120AXI", "1A1-2802I".
                      r"|(?<![a-z\d])(c?91\d\dax[a-z]*|(1[58]|[23][678]|48)\d\d[ie])(?![a-z\d])",
                      re.I),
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


#: A port described as a link to somewhere ("Link To A10_1", "Uplink-Core").
_LINK_ALIAS = re.compile(r"\blink\b|uplink|\bto[\s_-]", re.I)


def is_hub(port: PortInfo) -> bool:
    """A hub or unmanaged switch behind an access port: a few devices
    (2 to UPLINK_MACS MACs) with no LLDP/CDP neighbour and no trunk. An IP
    phone with a PC behind it (2 MACs on a voice-VLAN port) isn't one, nor
    a 10G+ port or one described as a link: those go to other network gear."""
    if port.state != CONNECTED or port.neighbor or port.trunk or port.lag:
        return False
    if port.speed_mbps >= 10_000 or _LINK_ALIAS.search(port.alias):
        return False
    if len(port.macs) == 2 and port.voice_vlan:
        return False
    return 2 <= len(port.macs) <= switch_ports.UPLINK_MACS


#: A neighbour's kind from the platform / description it gives (LLDP's
#: sysDescr, CDP's platform), when its name doesn't say.
_PLATFORM_KINDS: list[tuple[str, re.Pattern]] = [
    ("phone", re.compile(r"phone|\bcp-\d|\bsep[0-9a-f]{12}\b", re.I)),
    ("ap", re.compile(r"\bair-|aironet|access.?point|cisco ap software|\bcw?91\d\d|\bmr\d{2}\b|\bap\d+g\d",
                      re.I)),
    ("firewall", re.compile(r"\basa\b|firepower|fortigate|fortios|pan-os|palo.?alto", re.I)),
    ("router", re.compile(r"\bisr\d|\basr\d|\bc8[0-9]{3}|routeros|router", re.I)),
    ("switch", re.compile(r"\bws-c|\bc9[2-6]00|catalyst|nexus|\bn[3579]k|switch|procurve"
                          # IOS's own description names the software, not the
                          # model: "C2960X Software (C2960X-UNIVERSALK9-M)".
                          # (C2900, C3800, C3900 are routers.)
                          r"|\bc(?:29[4-7]|35[56]|365|375|385|45\d|49\d|65\d|68\d)\d"
                          r"|\bc1[023]00\b|\bcat\d|\bs72033|\bie[-\d]\d{3}"
                          r"|\bjl\d{3}|\bicx\d|\bex\d{4}|comware|\bs5\d{3}|\bce\d{4}", re.I)),
    ("server", re.compile(r"linux|windows|vmware|esxi|ubuntu|debian|red hat", re.I)),
]


def neighbor_kind(name: str, platform: str = "") -> str:
    """What an LLDP / CDP neighbour is, from its name, else its platform:
    a key of KINDS, or "" when neither tells."""
    kind = next((kind for kind, pattern, _, _ in _RULES if pattern.search(name)), "")
    if kind:
        return kind
    return next((kind for kind, pattern in _PLATFORM_KINDS if pattern.search(platform)), "")


def device_kind(port: PortInfo, vendor_of: Callable[[str], str]) -> str:
    """What's on a live port: a key of KINDS, or "" when nothing tells."""
    if port.state not in (CONNECTED, UPLINK):
        return ""
    text = f"{port.alias} {port.neighbor}"
    vendors = " ".join(vendor_of(mac) for mac in port.macs[:4]).lower()
    if port.is_lag:  # a Port-channel: its description may tell, its MACs don't
        return next((kind for kind, pattern, _, _ in _RULES if pattern.search(text)), "lag")
    for kind, pattern, kind_vendors, most_macs in _RULES:
        if pattern.search(text):
            return kind
        if kind_vendors and len(port.macs) <= most_macs and any(v in vendors for v in kind_vendors):
            return kind
    if port.state == CONNECTED and len(port.macs) == 1 and any(v in vendors for v in _PC_VENDORS):
        return "pc"
    if is_hub(port):
        return "hub"
    if port.lag:
        return "lag"
    return "uplink" if port.state == UPLINK else ""


#: The MAC table's columns.
MAC_COLUMNS = ("Switch", "Port", "VLAN", "MAC address", "Device", "Vendor", "Port description")
SWITCH_COLUMN, PORT_COLUMN, MAC_COLUMN = 0, 1, 3
BANDWIDTH_COLUMNS = ("Switch", "Port", "Port description", "Speed", "In", "Out", "Utilization")
BROADCAST_COLUMNS = ("Switch", "Port", "Port description", "Broadcasts in", "Status")
#: Utilization at or over this shows amber, a link close to full.
BUSY_PERCENT = 70
NEIGHBOR_COLUMNS = ("Switch", "Local port", "Neighbor", "Neighbor port", "IP address",
                    "Platform", "Protocol")
_HEX = set("0123456789abcdef")


def _mac_digits(text: str) -> str:
    return "".join(ch for ch in text.lower() if ch not in ":-. ")


class NeighborFilter(QSortFilterProxyModel):
    """The neighbour rows any of whose cells contains the search text,
    sorted by the key each cell keeps (ports and addresses as numbers)."""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setFilterKeyColumn(-1)
        self.setFilterCaseSensitivity(Qt.CaseSensitivity.CaseInsensitive)

    def lessThan(self, left: QModelIndex, right: QModelIndex) -> bool:
        a, b = left.data(Qt.ItemDataRole.UserRole), right.data(Qt.ItemDataRole.UserRole)
        try:
            return a < b
        except TypeError:
            return str(a) < str(b)


class MacFilter(QSortFilterProxyModel):
    """Keeps the MAC rows of the selected port, if one is set, any of whose
    cells contains the search text; a MAC matches however it's written
    (3c52.820a, 3C-52-82, 3c:52:82)."""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self._text = ""
        self._digits = ""
        #: (switch ip, ifIndex) whose MACs alone are shown; None for all.
        self.port: tuple[str, int] | None = None
        self.setSortCaseSensitivity(Qt.CaseSensitivity.CaseInsensitive)

    def set_port(self, port: tuple[str, int] | None) -> None:
        self.port = port
        self.invalidateFilter()

    def set_text(self, text: str) -> None:
        self._text = text.strip().lower()
        digits = _mac_digits(self._text)
        self._digits = digits if digits and set(digits) <= _HEX else ""
        self.invalidateFilter()

    def filterAcceptsRow(self, row: int, parent: QModelIndex) -> bool:
        model = self.sourceModel()
        if self.port is not None:
            here = (model.index(row, SWITCH_COLUMN, parent).data(Qt.ItemDataRole.UserRole + 1),
                    model.index(row, PORT_COLUMN, parent).data(Qt.ItemDataRole.UserRole + 1))
            if here != self.port:
                return False
        if not self._text:
            return True
        for column in range(model.columnCount()):
            text = str(model.index(row, column, parent).data() or "").lower()
            if self._text in text:
                return True
            if column == MAC_COLUMN and self._digits and self._digits in _mac_digits(text):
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

    def __init__(self, ip: str, communities: list[str], macs: bool = True) -> None:
        super().__init__()
        self._ip = ip
        self._communities = communities
        self._macs = macs
        self._stopped = False

    def stop(self) -> None:
        """Call the read off: it ends at its next request, without `done`."""
        self._stopped = True

    def run(self) -> None:
        try:
            info = switch_ports.fetch(self._ip, self._communities, macs=self._macs,
                                      cancelled=lambda: self._stopped)
        except switch_ports.Cancelled:
            return
        except Exception as error:  # noqa: BLE001 - escaping run() aborts the app
            # e.g. the network changed mid-read: "Can't assign requested address".
            info = switch_ports.SwitchInfo(ip=self._ip, error=f"Couldn't read the switch: {error}")
        self.done.emit(info)


#: A modular chassis, whose members are line-card slots, not stacked switches:
#: Catalyst 4500/6500/6800, 9400/9600.
_CHASSIS = re.compile(r"C4[05]\d\dR|C6[5-8]\d\d|C9[46]\d\dR?|C9[46]0[0-9]", re.I)


def member_word(model: str) -> str:
    return "Slot" if _CHASSIS.search(model or "") else "Switch"


class CounterPollThread(QThread):
    done = pyqtSignal(str, int, object)  # ip, ifIndex, (octets in, octets out) or None

    def __init__(self, ip: str, community: str, version: int, if_index: int) -> None:
        super().__init__()
        self._args = (ip, community, version, if_index)

    def run(self) -> None:
        self.done.emit(self._args[0], self._args[3], switch_ports.poll_counters(*self._args))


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
    done = pyqtSignal(str, object)  # ip, {ifIndex: switch_ports.PortStatus}

    def __init__(self, ip: str, community: str, version: int) -> None:
        super().__init__()
        self._args = (ip, community, version)

    def run(self) -> None:
        self.done.emit(self._args[0], switch_ports.poll_status(*self._args))


class PanelView(QWidget):
    """The front panel: per stack member, the main ports in two rows (odd
    on top, like the hardware) and the module/uplink ports in a block to
    the right. Each port shows its number and the kind of device on it.
    Click a port to select it."""

    selected = pyqtSignal(object)  # PortInfo
    #: The selected port clicked again.
    reclicked = pyqtSignal(object)  # PortInfo

    BOX_W, BOX_H, GAP, PAD = 46, 50, 7, 18
    LABEL_W = 64

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setMouseTracking(True)
        self._rects: list[tuple[QRectF, PortInfo]] = []
        self._labels: list[tuple[QRectF, str]] = []
        self._rules: list[tuple[QPointF, QPointF]] = []
        self._panels: list[QRectF] = []
        #: A grouped panel's title ("Switch 2"), and where a line between
        #: two of its cards goes.
        self._titles: list[tuple[QRectF, str]] = []
        self._dividers: list[float] = []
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
        if len(self._info.units) > 1:  # a stack / chassis: shorter boxes, less padding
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
        self._titles, self._dividers = [], []
        step = self.box_w + self.gap
        y = 0.0
        width = 0.0
        units = info.units
        stack = len(units) > 1
        # Line cards of two switches (StackWise Virtual): one panel per
        # switch, titled, with a row per card, like the chassis itself.
        grouped = len(info.members) > 1 and any(card for _, card in units)
        top: float | None = None
        previous: str | None = None
        for member, card in units:
            if not grouped or member != previous:
                if top is not None:
                    y += self.pad
                    self._panels.append(QRectF(0, top, 0, y - top))
                    y += 12
                top = y
                y += self.pad
                if grouped:
                    self._titles.append((QRectF(self.pad, y, 400, 18), f"Switch {member}"))
                    y += 18 + self.gap
            else:
                y += self.gap * 1.5
                self._dividers.append(y)
                y += self.gap * 1.5
            previous = member
            ports = [p for p in info.ports if (p.member, p.card) == (member, card)]
            main = [p for p in ports if not p.uplink_group]
            uplinks = [p for p in ports if p.uplink_group]
            x0 = self.pad + (self.LABEL_W if stack else 0)
            two_rows = len(main) > 12
            rows_height = (self.box_h + self.gap) * (2 if two_rows else 1) - self.gap
            if stack:
                label = f"Slot {card}" if card else f"{member_word(info.model)} {member}"
                self._labels.append((QRectF(self.pad, y, self.LABEL_W, rows_height), label))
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
            y += rows_height
        if top is not None:
            y += self.pad
            self._panels.append(QRectF(0, top, 0, y - top))
            y += 12
        if info.lags:
            # The Port-channels, in a block of their own under the ports.
            top = y
            y += self.pad
            x0 = self.pad + self.LABEL_W
            per_row = max(6, int((width - x0 - self.pad + self.gap) // step)) if width else 12
            rows = (len(info.lags) + per_row - 1) // per_row
            rows_height = (self.box_h + self.gap) * rows - self.gap
            self._labels.append((QRectF(self.pad, y, self.LABEL_W, rows_height), "Port-\nchannel"))
            for n, lag in enumerate(info.lags):
                row, column = divmod(n, per_row)
                self._rects.append((QRectF(x0 + column * step, y + row * (self.box_h + self.gap),
                                           self.box_w, self.box_h), lag))
            used = min(len(info.lags), per_row)
            width = max(width, x0 + used * step - self.gap + self.pad)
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

    def related(self) -> set[int]:
        """The ifIndexes bound to the selected port: a Port-channel's
        members, or a member's Port-channel and its other members."""
        current = self.current
        if current is None:
            return set()
        lag = current.if_index if current.is_lag else current.lag_index
        if not lag:
            return set()
        bound = {port.if_index for _, port in self._rects if port.lag_index == lag} | {lag}
        return bound - {current.if_index}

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
            if self.current is not None and port.if_index == self.current.if_index:
                self.reclicked.emit(port)
            else:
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
        title_font = QFont(label_font)
        title_font.setPixelSize(13)
        title_font.setWeight(QFont.Weight.Bold)
        painter.setFont(title_font)
        painter.setPen(QColor("#ffffff"))
        for rect, text in self._titles:
            painter.drawText(rect, Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft, text)
        painter.setPen(QPen(QColor("#2a3550"), 1))
        width = self._panels[0].width() if self._panels else 0
        for y in self._dividers:
            painter.drawLine(QPointF(self.pad, y), QPointF(width - self.pad, y))
        number_font = QFont(fonts.mono(QFont(self.font())))  # the cache's own copy stays as is
        number_font.setPixelSize(14 if self.box_w >= 40 else 12 if self.box_w >= 32 else 11)
        number_font.setBold(True)
        lag_font = QFont(number_font)
        lag_font.setPixelSize(max(9, number_font.pixelSize() - 3))
        painter.setFont(number_font)
        related = self.related()
        for rect, port in self._rects:
            state = port.state
            painter.setPen(QPen(QColor("#2a3550"), 1) if state == DISABLED else Qt.PenStyle.NoPen)
            painter.setBrush(QColor(STATE_COLORS[state]))
            painter.drawRoundedRect(rect, 6, 6)
            if self.current is not None and port.if_index == self.current.if_index:
                painter.setBrush(Qt.BrushStyle.NoBrush)
                painter.setPen(QPen(QColor("#ffffff"), 2.5))
                painter.drawRoundedRect(rect.adjusted(1.5, 1.5, -1.5, -1.5), 6, 6)
            elif port.if_index in related:
                painter.setBrush(Qt.BrushStyle.NoBrush)
                painter.setPen(QPen(QColor(RELATED_COLOR), 2.5, Qt.PenStyle.DashLine))
                painter.drawRoundedRect(rect.adjusted(1.5, 1.5, -1.5, -1.5), 6, 6)
            label = f"Po{port.number}" if port.is_lag else str(port.number)
            painter.setFont(lag_font if len(label) > 3 else number_font)
            kind = self.kinds.get(port.if_index, "")
            painter.setPen(QColor("#ffffff") if state != NOT_CONNECTED else QColor("#e6e9ee"))
            if kind:
                painter.drawText(QRectF(rect.left(), rect.top() + 4, rect.width(), 18),
                                 Qt.AlignmentFlag.AlignCenter, label)
                side = 18 if self.box_w >= 36 else 14
                icon = glyphs.pixmap(KINDS[kind][0], "#ffffff", side)
                painter.drawPixmap(QPointF(rect.center().x() - side / 2,
                                           rect.bottom() - side - 5), icon)
            else:
                painter.drawText(QRectF(rect.left(), rect.top() + 4, rect.width(), 18),
                                 Qt.AlignmentFlag.AlignCenter, label)


class StatCard(QFrame):
    """One of the counts over the panel: colour, state, number."""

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


def parse_hosts(text: str) -> list[str]:
    """The addresses typed in the Switches field, in order, each once:
    "10.0.0.1, 10.0.0.2 10.0.0.3" (commas, semicolons or spaces)."""
    return list(dict.fromkeys(part for part in re.split(r"[,;\s]+", text) if part))


class SwitchSection(QWidget):
    """One switch in the panel card: its name, address and serial over its
    front panel, and everything the live refresh keeps for it."""

    remove_requested = pyqtSignal(str)  # ip
    config_requested = pyqtSignal(str)  # ip
    edit_requested = pyqtSignal(str)  # ip

    def __init__(self, ip: str, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.ip = ip
        self.info: SwitchInfo | None = None
        #: Why the last read failed; "" when it didn't.
        self.error = ""
        self.thread: SwitchPanelThread | None = None
        self.poll_thread: StatusPollThread | None = None
        self.last_full = 0.0
        #: ifIndex -> (when, octets in, octets out) at the last poll, and the
        #: rates (bits/s in, out) worked out from the two latest.
        self.counters: dict[int, tuple[float, int | None, int | None]] = {}
        self.rates: dict[int, tuple[float | None, float | None]] = {}
        #: ifIndex -> (errors in, errors out) at the last poll, and until when
        #: a port whose errors went up stays red, with how many it gained.
        self.error_counts: dict[int, tuple[int | None, int | None]] = {}
        self.error_until: dict[int, float] = {}
        self.error_gain: dict[int, int] = {}
        #: ifIndex -> (when, broadcasts in) at the last poll, the broadcast
        #: rate (packets/s) from the two latest, and until when a port that
        #: saw a storm stays marked.
        self.broadcast_counts: dict[int, tuple[float, int | None]] = {}
        self.broadcast_pps: dict[int, float] = {}
        self.storm_until: dict[int, float] = {}

        self.title = QLabel(ip)
        self.title.setObjectName("panelTitle")
        self.title.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.subtitle = QLabel(f"{ip} · reading over SNMP…")
        self.subtitle.setObjectName("muted")
        fonts.use_mono(self.subtitle)
        self.remove = QToolButton()
        self.remove.setObjectName("removeButton")
        self.remove.setToolTip("Remove this switch from the panel")
        self.remove.setCursor(Qt.CursorShape.PointingHandCursor)
        self.remove.clicked.connect(lambda: self.remove_requested.emit(self.ip))
        self.full_config = QToolButton()
        self.full_config.setObjectName("ghostButton")
        self.full_config.setText("Show full config")
        self.full_config.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextBesideIcon)
        self.full_config.setIconSize(QSize(14, 14))
        self.full_config.setToolTip("Every port's configuration, as far as SNMP tells")
        self.full_config.setCursor(Qt.CursorShape.PointingHandCursor)
        self.full_config.setEnabled(False)  # until the switch is read
        self.full_config.clicked.connect(lambda: self.config_requested.emit(self.ip))
        self.edit = QToolButton()
        self.edit.setObjectName("ghostButton")
        self.edit.setText("Edit SNMP")
        self.edit.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextBesideIcon)
        self.edit.setIconSize(QSize(14, 14))
        self.edit.setToolTip("Change this switch's IP address or SNMP community, and read it again")
        self.edit.setCursor(Qt.CursorShape.PointingHandCursor)
        self.edit.clicked.connect(lambda: self.edit_requested.emit(self.ip))
        self.panel = PanelView()
        self.scroll = QScrollArea()
        self.scroll.setObjectName("panelScroll")
        self.scroll.setWidget(self.panel)
        self.scroll.setWidgetResizable(False)
        self.scroll.setFrameShape(QFrame.Shape.NoFrame)
        self.scroll.setAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignTop)
        self.scroll.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAsNeeded)
        self.scroll.viewport().setAutoFillBackground(False)
        self.scroll.setFixedHeight(0)
        self.panel.setAutoFillBackground(False)
        titles = QVBoxLayout()
        titles.setSpacing(2)
        titles.addWidget(self.title)
        titles.addWidget(self.subtitle)
        head = QHBoxLayout()
        head.addLayout(titles, 1)
        head.addWidget(self.edit, 0, Qt.AlignmentFlag.AlignVCenter)
        head.addSpacing(6)
        head.addWidget(self.full_config, 0, Qt.AlignmentFlag.AlignVCenter)
        head.addSpacing(6)
        head.addWidget(self.remove, 0, Qt.AlignmentFlag.AlignVCenter)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(8)
        layout.addLayout(head)
        layout.addWidget(self.scroll)

    @property
    def name(self) -> str:
        """The switch's name, else its address."""
        return (self.info.name if self.info else "") or self.ip

    def fit_scroll(self) -> None:
        """The panel's full height, plus room for the side scroll bar when
        it's wider than its card; the page scrolls for a tall stack."""
        size = self.panel.sizeHint()
        bar = self.scroll.horizontalScrollBar().sizeHint().height()
        wide = size.width() > self.scroll.viewport().width() + 2
        self.scroll.setFixedHeight(min(size.height() + (bar if wide else 0) + 2, 1200))


class ConfigDialog(QDialog):
    """A switch's full config (switch_ports.switch_config), to read, copy
    or save as a text file."""

    def __init__(self, title: str, text: str, file_name: str, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
        self.setWindowTitle(f"Full config — {title}")
        self.resize(760, 820)
        self._file_name = file_name
        self.text = QPlainTextEdit(text)
        self.text.setReadOnly(True)
        self.text.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        fonts.use_mono(self.text)
        self.copy_button = QToolButton()
        self.copy_button.setText("Copy")
        self.copy_button.clicked.connect(self.copy)
        # Back to "Copy" after a moment; the dialog's own timer, so closing
        # it first doesn't leave one behind to touch a deleted button.
        self._copied = QTimer(self)
        self._copied.setSingleShot(True)
        self._copied.timeout.connect(lambda: self.copy_button.setText("Copy"))
        save = QToolButton()
        save.setText("Save…")
        save.clicked.connect(self.save)
        close = QToolButton()
        close.setText("Close")
        close.clicked.connect(self.close)
        buttons = QHBoxLayout()
        note = QLabel("Rebuilt from SNMP, not the switch's running-config.")
        note.setObjectName("muted")
        buttons.addWidget(note, 1)
        for button in (self.copy_button, save, close):
            button.setMinimumWidth(80)
            buttons.addWidget(button)
        layout = QVBoxLayout(self)
        layout.addWidget(self.text, 1)
        layout.addLayout(buttons)

    def copy(self) -> None:
        QApplication.clipboard().setText(self.text.toPlainText())
        self.copy_button.setText("Copied")
        self._copied.start(1500)

    def save(self) -> None:
        path, _ = QFileDialog.getSaveFileName(self, "Save config", self._file_name,
                                              "Text files (*.txt);;All files (*)")
        if path:
            with open(path, "w", encoding="utf-8") as file:
                file.write(self.text.toPlainText() + "\n")


class SwitchPanelWindow(QWidget):
    """A non-modal window: the switches' addresses and SNMP community, then
    each one's front panel, the details of the port clicked and all their
    MAC tables in one."""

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
        #: The switches shown, by address, in the order typed.
        self.sections: dict[str, SwitchSection] = {}
        #: The switch whose port is selected (else the first).
        self._active: SwitchSection | None = None
        #: What the port detail shows, to leave it be when that's unchanged.
        self._shown: tuple | None = None
        self._rows: list[tuple[str, str]] | None = None
        self._poll_timer = QTimer(self)
        self._poll_timer.timeout.connect(self._poll)
        #: The live graph: which switch and port, its last reading, the rates since.
        self._graph_ip: str | None = None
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

        # -- switches + community + Run scan -----------------------------------
        self.host = QLineEdit(ip)
        self.host.setObjectName("field")
        self.host.setPlaceholderText("Add a switch IP and press Enter")
        self.host.setToolTip("Each switch typed is added under the ones already shown\n"
                             "(several at once: separated by commas or spaces);\n"
                             "Run scan with the field empty reads them all again")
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
        form_layout.addWidget(QLabel("Switches:"))
        form_layout.addWidget(self.host, 3)
        form_layout.addSpacing(20)
        form_layout.addWidget(QLabel("SNMP community:"))
        form_layout.addWidget(self.community, 2)
        form_layout.addSpacing(8)
        form_layout.addWidget(self.button)

        # -- counts (all switches together) ------------------------------------
        self.stats = {state: StatCard(state) for state in STATE_LABELS}
        stats = QHBoxLayout()
        stats.setSpacing(12)
        for card in self.stats.values():
            stats.addWidget(card, 1)

        # -- front panels card: one section per switch ---------------------------
        self.empty_title = QLabel("No switch read yet")
        self.empty_title.setObjectName("panelTitle")
        self.empty_subtitle = QLabel("Type one or more switch IP addresses and press Run scan.")
        self.empty_subtitle.setObjectName("muted")
        fonts.use_mono(self.empty_subtitle)
        self._sections_box = QVBoxLayout()
        self._sections_box.setContentsMargins(0, 0, 0, 0)
        self._sections_box.setSpacing(22)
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
        panel_layout.addWidget(self.empty_title)
        panel_layout.addWidget(self.empty_subtitle)
        panel_layout.addLayout(self._sections_box)
        panel_layout.addSpacing(6)
        panel_layout.addWidget(self.legend)

        # -- port detail card --------------------------------------------------
        self.port_title = QLabel("Port detail")
        self.port_title.setObjectName("panelTitle")
        self.port_pill = QLabel()
        self.port_pill.setObjectName("pill")
        self.port_pill.setVisible(False)
        self.config_button = QToolButton()
        self.config_button.setObjectName("ghostButton")
        self.config_button.setText("Show config")
        self.config_button.setCheckable(True)
        self.config_button.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextBesideIcon)
        self.config_button.setIconSize(QSize(14, 14))
        self.config_button.setToolTip("The port's configuration, as far as SNMP tells")
        self.config_button.setVisible(False)
        self.config_button.toggled.connect(self._toggle_config)
        # A full-width strip between the panel and the MAC table: the title
        # and state on top, then the fields in a grid, label over value.
        head = QHBoxLayout()
        head.setSpacing(12)
        head.addWidget(self.port_title)
        head.addWidget(self.port_pill, 0, Qt.AlignmentFlag.AlignVCenter)
        head.addStretch(1)
        head.addWidget(self.config_button, 0, Qt.AlignmentFlag.AlignVCenter)
        self.details = QGridLayout()
        self.details.setHorizontalSpacing(28)
        self.details.setVerticalSpacing(12)
        for column in range(DETAIL_COLUMNS):
            self.details.setColumnStretch(column, 1)
        # The port's config, under the fields, shown by Show config.
        self.config_text = QLabel()
        self.config_text.setObjectName("configText")
        fonts.use_mono(self.config_text)
        self.config_text.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.config_text.setAlignment(Qt.AlignmentFlag.AlignTop | Qt.AlignmentFlag.AlignLeft)
        config_note = QLabel("Rebuilt from what SNMP tells (IF-MIB, VLAN and trunk tables), "
                             "not the switch's running-config.")
        config_note.setObjectName("muted")
        config_note.setWordWrap(True)
        self.config_box = QWidget()
        config_layout = QVBoxLayout(self.config_box)
        config_layout.setContentsMargins(0, 4, 0, 0)
        config_layout.setSpacing(6)
        config_layout.addWidget(self.config_text)
        config_layout.addWidget(config_note)
        self.config_box.setVisible(False)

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
        detail_layout.addWidget(self.config_box)

        # -- MAC address table card (every switch's) -----------------------------
        mac_title = QLabel("MAC Address Table")
        mac_title.setObjectName("panelTitle")
        self.mac_search = QLineEdit()
        self.mac_search.setObjectName("field")
        self.mac_search.setPlaceholderText("Search MAC, switch, port, VLAN, device or vendor")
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
        # The clicked port's MACs only, until this chip is clicked.
        self.port_chip = QToolButton()
        self.port_chip.setObjectName("portChip")
        self.port_chip.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextBesideIcon)
        self.port_chip.setLayoutDirection(Qt.LayoutDirection.RightToLeft)  # the × after the text
        self.port_chip.setIconSize(QSize(12, 12))
        self.port_chip.setToolTip("Showing this port's MACs only: click to show every port's")
        self.port_chip.setCursor(Qt.CursorShape.PointingHandCursor)
        self.port_chip.clicked.connect(self.show_all_macs)
        self.port_chip.setVisible(False)
        mac_top.addWidget(self.port_chip)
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
        self.mac_view.sortByColumn(SWITCH_COLUMN, Qt.SortOrder.AscendingOrder)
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
        for column, width in enumerate((150, 100, 56, 160, 150, 190)):
            header_view.resizeSection(column, width)
        header_view.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        self.mac_view.setColumnHidden(SWITCH_COLUMN, True)  # until there are two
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

        neighbor_card = self._build_neighbor_card()
        bandwidth_card = self._build_port_table(
            "bandwidth", "Speed / Bandwidth", "Search port or description", BANDWIDTH_COLUMNS,
            (150, 120, 260, 100, 130, 130, 110), sort_column=6)
        broadcast_card = self._build_port_table(
            "broadcast", "Broadcast Storm", "Search port or description", BROADCAST_COLUMNS,
            (150, 120, 300, 160, 120), sort_column=3)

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
        # Each card gets the whole width: the panels (48 ports and the module
        # ports fit), the clicked port's detail, then the MAC table.
        layout.addWidget(panel_card)
        layout.addWidget(self.graph_card)
        layout.addWidget(detail_card)
        layout.addWidget(mac_card, 1)
        layout.addWidget(neighbor_card)
        layout.addWidget(bandwidth_card)
        layout.addWidget(broadcast_card)
        self.apply_theme()
        self._clear_details("Click a port to see its details.")
        self._fill_legend(set())

    # --- the switch the port detail is about ---

    @property
    def active(self) -> SwitchSection | None:
        return self._active

    @property
    def info(self) -> SwitchInfo | None:
        """The selected port's switch (else the first one read)."""
        return self._active.info if self._active else None

    @property
    def panel(self) -> PanelView | None:
        return self._active.panel if self._active else None

    @property
    def title(self) -> QLabel:
        return self._active.title if self._active else self.empty_title

    @property
    def subtitle(self) -> QLabel:
        return self._active.subtitle if self._active else self.empty_subtitle

    @property
    def rates(self) -> dict[int, tuple[float | None, float | None]]:
        return self._active.rates if self._active else {}

    @property
    def error_gain(self) -> dict[int, int]:
        return self._active.error_gain if self._active else {}

    @property
    def _last_full(self) -> float:
        return self._active.last_full if self._active else 0.0

    @_last_full.setter
    def _last_full(self, value: float) -> None:
        if self._active:
            self._active.last_full = value

    def _multi(self) -> bool:
        return len(self.sections) > 1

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
        self._neighbor_search_icon.setIcon(glyphs.icon("search", c["muted"], 14))
        for table in self._port_tables.values():
            table["icon"].setIcon(glyphs.icon("search", c["muted"], 14))
        self.port_chip.setIcon(glyphs.icon("close", "#ffffff", 12))
        self.config_button.setIcon(glyphs.icon("terminal", c["ink"], 14))
        for section in self.sections.values():
            section.remove.setIcon(glyphs.icon("close", c["muted"], 14))
            section.full_config.setIcon(glyphs.icon("terminal", c["ink"], 14))
            section.edit.setIcon(glyphs.icon("settings", c["ink"], 14))
        self._toggle_reveal(reveal=self.community.echoMode() == QLineEdit.EchoMode.Normal)
        self.setStyleSheet(f"""
            QWidget#switchWindow {{ background: {c['bg']}; }}
            QWidget {{ font-size: 13px; color: {c['ink']}; }}
            QLabel#muted {{ color: {c['muted']}; }}
            QFrame#card {{ background: {c['surface']}; border: 1px solid {c['border']};
                border-radius: 12px; }}
            QFrame#card QLabel {{ background: transparent; border: none; }}
            QFrame#card QLabel#muted {{ color: {c['muted']}; }}
            QFrame#card QLabel#configText {{ background: {c['bg']}; border: 1px solid {c['border']};
                border-radius: 8px; padding: 10px 14px; }}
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
            QToolButton#ghostButton {{ background: transparent; border: 1px solid {c['border']};
                border-radius: 7px; padding: 5px 12px; font-weight: 600; }}
            QToolButton#ghostButton:hover {{ background: {c['fill']}; }}
            QToolButton#ghostButton:checked {{ background: {c['fill']}; border-color: {BLUE}; }}
            QToolButton#portChip {{ background: {BLUE}; color: #ffffff; border: none;
                border-radius: 13px; padding: 4px 12px; font-weight: 600; }}
            QToolButton#portChip:hover {{ background: #006ee6; }}
            QToolButton#removeButton {{ background: transparent; border: none; border-radius: 6px;
                padding: 4px; }}
            QToolButton#removeButton:hover {{ background: {c['fill']}; }}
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
        if self.sections:
            self._fill_legend(self._all_kinds())
            if self.panel is not None and self.panel.current is not None:
                self._show_port(self.panel.current)

    def _toggle_reveal(self, checked: bool = False, reveal: bool | None = None) -> None:
        if reveal is None:
            reveal = self.community.echoMode() == QLineEdit.EchoMode.Password
        self.community.setEchoMode(QLineEdit.EchoMode.Normal if reveal
                                   else QLineEdit.EchoMode.Password)
        colors = getattr(self, "_colors", theme_colors(False))
        self.reveal.setIcon(glyphs.icon("eyeoff" if reveal else "eye", colors["muted"], 16))

    def _all_kinds(self) -> set[str]:
        return {kind for section in self.sections.values() for kind in section.panel.kinds.values()}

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
        known = getattr(self, "_edited", {}).get(ip) or self._remembered().get(ip)
        if not known:
            return typed
        return [known] + [name for name in typed if name != known]

    # --- the switches shown ---

    def _add_section(self, ip: str) -> SwitchSection:
        section = SwitchSection(ip)
        section.remove.setIcon(glyphs.icon("close", self._colors["muted"], 14))
        section.panel.describe = self._tooltip
        section.panel.selected.connect(lambda port, s=section: self._select(s, port))
        section.panel.reclicked.connect(lambda port, s=section: self._toggle_port_filter(s, port))
        section.remove_requested.connect(self.remove_switch)
        section.config_requested.connect(self.show_full_config)
        section.edit_requested.connect(self.edit_switch)
        section.full_config.setIcon(glyphs.icon("terminal", self._colors["ink"], 14))
        section.edit.setIcon(glyphs.icon("settings", self._colors["ink"], 14))
        section.scroll.installEventFilter(self)  # refit the ports when its width changes
        self.sections[ip] = section
        self._sections_box.addWidget(section)
        if self._active is None:
            self._active = section
        self._after_sections_changed()
        return section

    def remove_switch(self, ip: str) -> None:
        """Take `ip` off the panel and out of the Switches field."""
        section = self.sections.pop(ip, None)
        if section is None:
            return
        self._stop_threads(section)
        section.scroll.removeEventFilter(self)
        self._sections_box.removeWidget(section)
        section.hide()
        section.deleteLater()
        if self._graph_ip == ip:
            self._reset_graph()
        if self._active is section:
            self._active = next(iter(self.sections.values()), None)
            self._clear_details("Click a port to see its details.")
        if self.mac_proxy.port is not None and self.mac_proxy.port[0] == ip:
            self.show_all_macs()
        self._after_sections_changed()
        self._fill_macs()
        self._update_counts()
        self._fill_legend(self._all_kinds())
        self._update_status()
        if not self.sections:
            self._poll_timer.stop()

    def _after_sections_changed(self) -> None:
        empty = not self.sections
        self.empty_title.setVisible(empty)
        self.empty_subtitle.setVisible(empty)
        self.mac_view.setColumnHidden(SWITCH_COLUMN, not self._multi())
        self.neighbor_view.setColumnHidden(SWITCH_COLUMN, not self._multi())
        for table in self._port_tables.values():
            table["view"].setColumnHidden(SWITCH_COLUMN, not self._multi())
        if len(self.sections) == 1:
            self.setWindowTitle(f"Switch Panel — {next(iter(self.sections))}")
        elif self.sections:
            self.setWindowTitle(f"Switch Panel — {len(self.sections)} switches")
        else:
            self.setWindowTitle("Switch Panel")

    def _stop_threads(self, section: SwitchSection) -> None:
        for name in ("thread", "poll_thread"):
            thread = getattr(section, name)
            if thread is not None:
                thread.done.disconnect()
                retire(thread)
                setattr(section, name, None)

    def show_full_config(self, ip: str) -> ConfigDialog | None:
        """The whole switch's config in a window of its own."""
        section = self.sections.get(ip)
        if section is None or section.info is None:
            return None
        name = section.name
        safe = re.sub(r"[^A-Za-z0-9._-]+", "_", name.split(".")[0] if name != ip else ip)
        dialog = ConfigDialog(name, switch_ports.switch_config(section.info),
                              f"{safe}-config.txt", self)
        dialog.show()
        return dialog

    def _ask_switch_snmp(self, ip: str, community: str) -> tuple[str, str] | None:
        """The IP address and community typed in the Edit SNMP dialog, or
        None when it's cancelled."""
        dialog = QDialog(self)
        dialog.setWindowTitle(f"Edit SNMP — {ip}")
        address = QLineEdit(ip)
        secret = QLineEdit(community)
        secret.setEchoMode(QLineEdit.EchoMode.Password)
        secret.setPlaceholderText("public")
        reveal = QToolButton()
        reveal.setCheckable(True)
        reveal.setIcon(glyphs.icon("eye", self._colors["muted"], 14))
        reveal.setToolTip("Show the community")
        reveal.toggled.connect(lambda shown: secret.setEchoMode(
            QLineEdit.EchoMode.Normal if shown else QLineEdit.EchoMode.Password))
        secret_row = QHBoxLayout()
        secret_row.addWidget(secret, 1)
        secret_row.addWidget(reveal)
        error = QLabel("")
        error.setStyleSheet(f"color: {STATE_COLORS[ERROR]};")
        form = QFormLayout()
        form.addRow("Switch IP:", address)
        form.addRow("SNMP community:", secret_row)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok
                                   | QDialogButtonBox.StandardButton.Cancel)
        buttons.button(QDialogButtonBox.StandardButton.Ok).setText("Save && read")

        def accept() -> None:
            problem = self._snmp_problem(ip, address.text().strip(), secret.text().strip())
            if problem:
                error.setText(problem)
            else:
                dialog.accept()

        buttons.accepted.connect(accept)
        buttons.rejected.connect(dialog.reject)
        layout = QVBoxLayout(dialog)
        layout.addLayout(form)
        layout.addWidget(error)
        layout.addWidget(buttons)
        dialog.resize(420, dialog.sizeHint().height())
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return None
        return address.text().strip(), secret.text().strip()

    def _snmp_problem(self, old_ip: str, ip: str, community: str) -> str:
        """Why the Edit SNMP values can't be used; "" when they can."""
        try:
            if ipaddress.ip_address(ip).version != 4:
                raise ValueError
        except ValueError:
            return f"\"{ip}\" is not an IPv4 address."
        if ip != old_ip and ip in self.sections:
            return f"{ip} is already on the panel."
        if not community:
            return "Type an SNMP community."
        return ""

    def edit_switch(self, ip: str, new_ip: str | None = None, community: str | None = None) -> bool:
        """Edit SNMP: give switch `ip` a new address and/or community, then
        read it again with them. Asks in a dialog unless both are given;
        False when cancelled or not valid."""
        if ip not in self.sections:
            return False
        if new_ip is None or community is None:
            current = self._communities_for(ip, snmp.parse_communities(self.community.text()))
            answer = self._ask_switch_snmp(ip, current[0] if current else "")
            if answer is None:
                return False
            new_ip, community = answer
        if self._snmp_problem(ip, new_ip, community):
            return False
        if not getattr(self, "_communities", None):
            self._communities = snmp.parse_communities(self.community.text())
        # Tried first for this switch from now on (the typed ones after it),
        # and saved for next time.
        if not hasattr(self, "_edited"):
            self._edited: dict[str, str] = {}
        self._edited[new_ip] = community
        self._remember(new_ip, community)
        if new_ip != ip:
            self.remove_switch(ip)
            section = self._add_section(new_ip)
        else:
            section = self.sections[ip]
            self._stop_threads(section)
            section.subtitle.setText(f"{ip} · reading over SNMP…")
        self._read(section)
        self._update_status()
        return True

    # --- loading ---

    def start(self) -> None:
        """Add the switches typed under the ones shown and read them (one
        already shown is read again); with nothing typed, read them all again."""
        hosts = parse_hosts(self.host.text())
        if not hosts and not self.sections:
            self.status.setText("✗ Type a switch's IP address.")
            return
        for ip in hosts:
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
        self.host.clear()  # ready for the next one
        added = None
        for ip in hosts or list(self.sections):
            section = self.sections.get(ip)
            if section is None:
                section = added = self._add_section(ip)
            self._read(section)
        self._update_status()
        if added is not None:  # show the new panel, at the bottom
            QTimer.singleShot(0, lambda: self._reveal(added))

    def _reveal(self, section: SwitchSection) -> None:
        try:
            if section.ip in self.sections:
                self._page.ensureWidgetVisible(section, 0, 40)
        except RuntimeError:  # the window closed meanwhile
            pass

    def _read(self, section: SwitchSection) -> None:
        """Read (again) all of one switch's ports, MACs and neighbours."""
        if section.thread is not None:
            return
        thread = track(SwitchPanelThread(section.ip,
                                         self._communities_for(section.ip, self._communities)))
        thread.done.connect(self._read_done)
        section.thread = thread
        thread.start()
        self._update_busy()

    def _read_done(self, info: SwitchInfo) -> None:
        if info.ip in self.sections:  # not removed meanwhile
            self.show_info(info)

    def _update_busy(self) -> None:
        self.button.setEnabled(not any(s.thread is not None for s in self.sections.values()))

    def _update_status(self) -> None:
        lines = []
        for section in self.sections.values():
            prefix = f"{section.name}: " if self._multi() else ""
            if section.error:
                lines.append(f"✗ {section.ip}: {section.error}.")
            elif section.info is not None:
                info = section.info
                version = "v2c" if info.version == switch_ports.VERSION_2C else "v1"
                lines.append(f"{prefix}{len(info.ports)} ports / SNMP{version} / "
                             f"{len(info.mac_table)} MACs learned")
            elif section.thread is not None:
                lines.append(f"Reading the ports of {section.ip} over SNMP…")
        self.status.setText("\n".join(lines))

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
        section = self.sections.get(info.ip) or self._add_section(info.ip)
        section.thread = None
        self._update_busy()
        if info.error and not info.ports:
            section.error = info.error
            if section.info is None:
                section.subtitle.setText(f"{info.ip} · ✗ {info.error}")
            self._update_status()
            return
        section.error = ""
        section.info = info
        section.full_config.setEnabled(True)
        if info.community:
            self._remember(info.ip, info.community)
        self._mark_errors(section, time.monotonic())
        section.title.setText(" · ".join(part for part in (info.name, info.model) if part)
                              or info.ip)
        section.subtitle.setText(" · ".join(
            [info.ip, "Front panel"] + ([f"Serial {info.serial}"] if info.serial else [])))
        kinds = {port.if_index: kind for port in info.ports + info.lags
                 if (kind := device_kind(port, self._vendor_lookup))}
        section.panel.set_available_width(section.scroll.width())
        section.panel.set_ports(info, kinds)
        section.fit_scroll()
        self._update_counts()
        self._fill_legend(self._all_kinds())
        self._update_status()
        self._fill_macs()
        if section is self._active:
            if section.panel.current is not None:
                self._show_port(section.panel.current)
            else:
                self._clear_details("Click a port to see its details.")
        section.last_full = time.monotonic()
        self.graph_card.setVisible(True)  # stays from now on: no jump when a port is picked
        self._restart_live()

    def _update_counts(self) -> None:
        """The cards over the panels: every switch's ports together."""
        counts = {state: 0 for state in STATE_LABELS}
        for section in self.sections.values():
            for port in section.info.ports if section.info else []:
                counts[port.state] += 1
        for state, card in self.stats.items():
            card.count.setText(str(counts[state]))

    # --- live refresh ---

    def _restart_live(self) -> None:
        if any(s.info is not None for s in self.sections.values()) and not self._poll_timer.isActive():
            self._poll_timer.start(POLL_SECONDS * 1000)

    def _poll(self) -> None:
        """Per switch, one quick poll, or the full re-read once a minute;
        never two at once for the same switch."""
        for section in list(self.sections.values()):
            if section.info is None or section.thread is not None or section.poll_thread is not None:
                continue
            if time.monotonic() - section.last_full >= FULL_REFRESH_SECONDS:
                self._read(section)
                continue
            thread = track(StatusPollThread(section.ip, section.info.community, section.info.version))
            thread.done.connect(self.apply_status)
            section.poll_thread = thread
            thread.start()

    def apply_status(self, *args) -> None:
        """apply_status(ip, statuses), or apply_status(statuses) for the
        active switch."""
        ip, statuses = args if len(args) == 2 else (None, args[0])
        section = self.sections.get(ip) if ip is not None else self._active
        if section is None:
            return
        restore = self._keep_scroll()
        try:
            self._apply_status(section, statuses)
        finally:
            restore()
            QTimer.singleShot(0, restore)

    def _apply_status(self, section: SwitchSection, statuses: dict) -> None:
        """Fold a quick poll into the panel: link changes recolour their
        ports, and the counters give each port's traffic rate."""
        section.poll_thread = None
        if section.info is None or not statuses:
            return
        now = time.monotonic()
        changed = False
        for port in section.info.ports + section.info.lags:
            status = statuses.get(port.if_index)
            if status is None:
                continue
            if (port.admin_up, port.oper_up) != (status.admin_up, status.oper_up):
                port.admin_up, port.oper_up = status.admin_up, status.oper_up
                port.changed_ago = 0.0
                changed = True
            before = section.counters.get(port.if_index)
            if before is not None:
                seconds = now - before[0]
                rate_in = switch_ports.traffic_rate(before[1], status.in_octets, seconds)
                rate_out = switch_ports.traffic_rate(before[2], status.out_octets, seconds)
                section.rates[port.if_index] = (rate_in, rate_out)
            section.counters[port.if_index] = (now, status.in_octets, status.out_octets)
            errors_before = section.error_counts.get(port.if_index)
            errors_now = (status.in_errors, status.out_errors)
            if errors_before is not None:
                gained = sum(after - before for before, after in zip(errors_before, errors_now)
                             if before is not None and after is not None and after > before)
                if gained:
                    section.error_until[port.if_index] = now + ERROR_HOLD_SECONDS
                    section.error_gain[port.if_index] = section.error_gain.get(port.if_index, 0) + gained
            section.error_counts[port.if_index] = errors_now
            broadcast_before = section.broadcast_counts.get(port.if_index)
            if broadcast_before is not None:
                pps = switch_ports.packet_rate(broadcast_before[1], status.in_broadcast,
                                               now - broadcast_before[0])
                if pps is None:
                    section.broadcast_pps.pop(port.if_index, None)
                else:
                    section.broadcast_pps[port.if_index] = pps
                    if pps >= switch_ports.BROADCAST_STORM_PPS:
                        section.storm_until[port.if_index] = now + STORM_HOLD_SECONDS
            section.broadcast_counts[port.if_index] = (now, status.in_broadcast)
            if status.in_errors is not None:
                port.in_errors = status.in_errors
            if status.out_errors is not None:
                port.out_errors = status.out_errors
        if self._mark_errors(section, now):
            changed = True
        if changed:
            self._update_counts()
            section.panel.kinds = {port.if_index: kind for port in section.info.ports + section.info.lags
                                   if (kind := device_kind(port, self._vendor_lookup))}
        section.panel.update()
        self._fill_port_tables()
        if section is self._active and section.panel.current is not None:
            self._show_port(section.panel.current)

    def _mark_errors(self, section: SwitchSection, now: float) -> bool:
        """Red for the ports whose errors went up in the last
        ERROR_HOLD_SECONDS, amber for those in a broadcast storm lately;
        True when any port changed colour."""
        changed = False
        for port in section.info.ports + section.info.lags if section.info else []:
            rising = section.error_until.get(port.if_index, 0) > now
            if not rising:
                section.error_gain.pop(port.if_index, None)
            if rising != port.errors_rising:
                port.errors_rising = rising
                changed = True
            storm = section.storm_until.get(port.if_index, 0) > now
            if storm != port.broadcast_storm:
                port.broadcast_storm = storm
                changed = True
        return changed

    def eventFilter(self, obj, event) -> bool:
        # A panel's card changes width with the window, and also when the
        # page's own scroll bar comes or goes: refit the ports either way.
        if event.type() == QEvent.Type.Resize:
            for section in self.sections.values():
                if obj is section.scroll and section.info is not None:
                    section.panel.set_available_width(section.scroll.width())
                    section.fit_scroll()
        return False

    # --- MAC table ---

    def _fill_macs(self) -> None:
        self.mac_view.setSortingEnabled(False)
        self.mac_model.removeRows(0, self.mac_model.rowCount())
        mono = fonts.mono(QFont(self.mac_view.font()))
        for switch_order, section in enumerate(self.sections.values()):
            info = section.info
            if info is None:
                continue
            aliases = {port.if_index: port.alias for port in info.ports + info.lags}
            order = {port.if_index: n for n, port in enumerate(info.ports + info.lags)}
            for entry in info.mac_table:
                port_order = (order.get(entry.if_index, len(order)), entry.if_index)
                cells = [section.name, entry.port, "" if entry.vlan is None else str(entry.vlan),
                         entry.mac, self._device_lookup(entry.mac) or "—",
                         self._vendor_lookup(entry.mac) or "—", aliases.get(entry.if_index, "")]
                items = [QStandardItem(text) for text in cells]
                items[SWITCH_COLUMN].setData((switch_order, *port_order), Qt.ItemDataRole.UserRole)
                items[SWITCH_COLUMN].setData(section.ip, Qt.ItemDataRole.UserRole + 1)
                items[PORT_COLUMN].setData((*port_order, switch_order), Qt.ItemDataRole.UserRole)
                items[PORT_COLUMN].setData(entry.if_index, Qt.ItemDataRole.UserRole + 1)
                items[2].setData(entry.vlan if entry.vlan is not None else -1, Qt.ItemDataRole.UserRole)
                for item in items[1:4]:
                    item.setFont(mono)
                self.mac_model.appendRow(items)
        self.mac_view.setSortingEnabled(True)
        self._filter_macs(self.mac_search.text())
        self._fill_neighbors()
        self._fill_port_tables()

    def _filter_macs(self, text: str | None = None) -> None:
        if text is not None:
            self.mac_proxy.set_text(text)
        shown, total = self.mac_proxy.rowCount(), self.mac_model.rowCount()
        self.mac_count.setText(str(total) if shown == total else f"{shown} / {total}")
        self.mac_count.setToolTip(f"{shown} of {total} MACs shown")

    def _filter_port(self, section: SwitchSection, port: PortInfo) -> None:
        """The MAC table shows `port`'s MACs only."""
        name = f"{section.name} {port.name}" if self._multi() else port.name
        self.port_chip.setText(f"Port {name}")
        self.port_chip.setVisible(True)
        self.mac_proxy.set_port((section.ip, port.if_index))
        self._filter_macs()

    def _toggle_port_filter(self, section: SwitchSection, port: PortInfo) -> None:
        """The selected port clicked again: every MAC, or its own again."""
        if self.mac_proxy.port == (section.ip, port.if_index):
            self.show_all_macs()
        else:
            self._filter_port(section, port)

    def show_all_macs(self) -> None:
        """Every port's MACs again (the chip's ×)."""
        self.port_chip.setVisible(False)
        self.mac_proxy.set_port(None)
        self._filter_macs()

    # --- LLDP / CDP neighbours ---

    def _build_neighbor_card(self) -> QFrame:
        """Every switch's LLDP / CDP neighbours, one row each."""
        title = QLabel("LLDP / CDP Neighbors")
        title.setObjectName("panelTitle")
        self.neighbor_search = QLineEdit()
        self.neighbor_search.setObjectName("field")
        self.neighbor_search.setPlaceholderText("Search neighbor, port, IP or platform")
        self.neighbor_search.setClearButtonEnabled(True)
        self.neighbor_search.setMinimumWidth(320)
        self._neighbor_search_icon = QAction(self.neighbor_search)
        self.neighbor_search.addAction(self._neighbor_search_icon,
                                       QLineEdit.ActionPosition.LeadingPosition)
        self.neighbor_search.textChanged.connect(self._filter_neighbors)
        self.neighbor_count = QLabel("0")
        self.neighbor_count.setObjectName("countBadge")
        self.neighbor_count.setAlignment(Qt.AlignmentFlag.AlignCenter)
        top = QHBoxLayout()
        top.addWidget(title)
        top.addStretch(1)
        top.addWidget(self.neighbor_search)
        top.addWidget(self.neighbor_count)
        self.neighbor_model = QStandardItemModel(0, len(NEIGHBOR_COLUMNS), self)
        self.neighbor_model.setHorizontalHeaderLabels(NEIGHBOR_COLUMNS)
        self.neighbor_proxy = NeighborFilter(self)
        self.neighbor_proxy.setSourceModel(self.neighbor_model)
        view = self.neighbor_view = QTableView()
        view.setObjectName("macTable")  # the MAC table's look
        view.setModel(self.neighbor_proxy)
        view.setSortingEnabled(True)
        view.sortByColumn(SWITCH_COLUMN, Qt.SortOrder.AscendingOrder)
        view.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        view.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        view.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        view.setShowGrid(False)
        view.setWordWrap(False)  # "Ten-GigabitEthernet2/0/25" on one line
        view.setTextElideMode(Qt.TextElideMode.ElideMiddle)
        view.verticalHeader().setVisible(False)
        view.verticalHeader().setDefaultSectionSize(28)
        header = view.horizontalHeader()
        header.setStretchLastSection(True)
        header.setHighlightSections(False)
        header.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        for column, width in enumerate((150, 200, 220, 220, 130, 320, 90)):
            header.resizeSection(column, width)
        header.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        view.setColumnHidden(SWITCH_COLUMN, True)  # until there are two
        view.clicked.connect(self._neighbor_clicked)
        self.neighbor_status = QLabel("")
        self.neighbor_status.setObjectName("muted")
        card = QFrame()
        card.setObjectName("card")
        card_layout = QVBoxLayout(card)
        card_layout.setContentsMargins(18, 14, 18, 12)
        card_layout.setSpacing(10)
        card_layout.addLayout(top)
        card_layout.addWidget(view, 1)
        card_layout.addWidget(self.neighbor_status)
        card.setMinimumHeight(260)
        return card

    def _build_port_table(self, key: str, title_text: str, placeholder: str,
                          columns: tuple[str, ...], widths: tuple[int, ...],
                          sort_column: int) -> QFrame:
        """A card with a searchable table of one row per port; a click on a
        row selects that port on the panel."""
        if not hasattr(self, "_port_tables"):
            self._port_tables: dict[str, dict] = {}
        title = QLabel(title_text)
        title.setObjectName("panelTitle")
        search = QLineEdit()
        search.setObjectName("field")
        search.setPlaceholderText(placeholder)
        search.setClearButtonEnabled(True)
        search.setMinimumWidth(320)
        icon = QAction(search)
        search.addAction(icon, QLineEdit.ActionPosition.LeadingPosition)
        count = QLabel("0")
        count.setObjectName("countBadge")
        count.setAlignment(Qt.AlignmentFlag.AlignCenter)
        top = QHBoxLayout()
        top.addWidget(title)
        top.addStretch(1)
        top.addWidget(search)
        top.addWidget(count)
        model = QStandardItemModel(0, len(columns), self)
        model.setHorizontalHeaderLabels(columns)
        proxy = NeighborFilter(self)  # search any cell, sort on each cell's key
        proxy.setSourceModel(model)
        view = QTableView()
        view.setObjectName("macTable")
        view.setModel(proxy)
        view.setSortingEnabled(True)
        view.sortByColumn(sort_column, Qt.SortOrder.DescendingOrder)
        view.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        view.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        view.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        view.setShowGrid(False)
        view.setWordWrap(False)
        view.setTextElideMode(Qt.TextElideMode.ElideMiddle)
        view.verticalHeader().setVisible(False)
        view.verticalHeader().setDefaultSectionSize(28)
        header = view.horizontalHeader()
        header.setStretchLastSection(True)
        header.setHighlightSections(False)
        header.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        for column, width in enumerate(widths):
            header.resizeSection(column, width)
        header.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        view.setColumnHidden(SWITCH_COLUMN, True)  # until there are two
        status = QLabel("")
        status.setObjectName("muted")
        table = {"model": model, "proxy": proxy, "view": view, "search": search, "count": count,
                 "icon": icon, "status": status}
        self._port_tables[key] = table
        search.textChanged.connect(lambda text: self._filter_port_table(key, text))
        view.clicked.connect(lambda index: self._port_row_clicked(proxy, index))
        card = QFrame()
        card.setObjectName("card")
        card_layout = QVBoxLayout(card)
        card_layout.setContentsMargins(18, 14, 18, 12)
        card_layout.setSpacing(10)
        card_layout.addLayout(top)
        card_layout.addWidget(view, 1)
        card_layout.addWidget(status)
        # A set height: its rows change every poll, and the page under a
        # scrolled reader mustn't grow or shrink with them.
        card.setFixedHeight(300)
        return card

    def _bandwidth_rows(self, section: SwitchSection) -> list[tuple[PortInfo, list[tuple[str, object]], str]]:
        """Each linked port's speed and traffic: (port, [(text, sort key)], colour)."""
        rows = []
        for port in section.info.ports + section.info.lags:
            if not port.oper_up:
                continue
            rate_in, rate_out = section.rates.get(port.if_index, (None, None))
            capacity = port.speed_mbps * 1_000_000
            busiest = max((r for r in (rate_in, rate_out) if r is not None), default=None)
            percent = busiest / capacity * 100 if busiest is not None and capacity else None
            color = ""
            if percent is not None and percent >= BUSY_PERCENT:
                color = STATE_COLORS[STORM]
            rows.append((port, [
                (switch_ports.format_speed(port.speed_mbps) or "—", port.speed_mbps),
                (switch_ports.format_rate(rate_in) or "—", -1 if rate_in is None else rate_in),
                (switch_ports.format_rate(rate_out) or "—", -1 if rate_out is None else rate_out),
                ("—" if percent is None else f"{percent:.1f} %", -1 if percent is None else percent),
            ], color))
        return rows

    def _broadcast_rows(self, section: SwitchSection) -> list[tuple[PortInfo, list[tuple[str, object]], str]]:
        """Each linked port's broadcast rate: (port, [(text, sort key)], colour)."""
        rows = []
        for port in section.info.ports + section.info.lags:
            if not port.oper_up and not port.broadcast_storm:
                continue
            pps = section.broadcast_pps.get(port.if_index)
            storm = port.broadcast_storm
            rows.append((port, [
                ("—" if pps is None else f"{pps:,.0f} /s", -1 if pps is None else pps),
                ("Storm" if storm else "Normal" if pps is not None else "—", (storm, pps or 0)),
            ], STATE_COLORS[STORM] if storm else ""))
        return rows

    def _fill_port_tables(self) -> None:
        if not hasattr(self, "_port_tables"):
            return
        self._fill_port_table("bandwidth", self._bandwidth_rows)
        self._fill_port_table("broadcast", self._broadcast_rows)

    def _fill_port_table(self, key: str, rows_of) -> None:
        """Refill table `key`, in place when the ports are the same ones (a
        new reading every poll), so its scroll and selection stay put."""
        table = self._port_tables[key]
        model, view = table["model"], table["view"]
        mono = fonts.mono(QFont(view.font()))
        wanted = []
        for switch_order, section in enumerate(self.sections.values()):
            info = section.info
            if info is None:
                continue
            order = {port.if_index: n for n, port in enumerate(info.ports + info.lags)}
            for port, cells, color in rows_of(section):
                port_order = (order.get(port.if_index, len(order)), port.if_index)
                wanted.append((section, switch_order, port_order, port, cells, color))
        keys = [(section.ip, port.if_index) for section, _, _, port, _, _ in wanted]
        current = [(model.item(row, SWITCH_COLUMN).data(Qt.ItemDataRole.UserRole + 1),
                    model.item(row, PORT_COLUMN).data(Qt.ItemDataRole.UserRole + 1))
                   for row in range(model.rowCount())]
        rebuild = sorted(keys) != sorted(current)
        if rebuild:
            view.setSortingEnabled(False)
            model.removeRows(0, model.rowCount())
        rows = {k: n for n, k in enumerate(current)}
        for (section, switch_order, port_order, port, cells, color), k in zip(wanted, keys):
            texts = [(section.name, (switch_order, *port_order)),
                     (port.name, (*port_order, switch_order)),
                     (port.alias or "—", (port.alias or "").lower()), *cells]
            if rebuild:
                items = [QStandardItem() for _ in texts]
            else:
                items = [model.item(rows[k], column) for column in range(len(texts))]
            for column, (item, (text, sort_key)) in enumerate(zip(items, texts)):
                if item.text() != text:
                    item.setText(text)
                item.setData(sort_key, Qt.ItemDataRole.UserRole)
                if column >= 3:
                    item.setForeground(QBrush(QColor(color)) if color else QBrush())
            items[SWITCH_COLUMN].setData(section.ip, Qt.ItemDataRole.UserRole + 1)
            items[PORT_COLUMN].setData(port.if_index, Qt.ItemDataRole.UserRole + 1)
            if rebuild:
                items[PORT_COLUMN].setFont(mono)
                model.appendRow(items)
        if rebuild:
            view.setSortingEnabled(True)
        else:
            table["proxy"].invalidate()
        self._filter_port_table(key, None)

    def _filter_port_table(self, key: str, text: str | None) -> None:
        table = self._port_tables[key]
        if text is not None:
            table["proxy"].setFilterFixedString(text.strip())
        shown, total = table["proxy"].rowCount(), table["model"].rowCount()
        table["count"].setText(str(total) if shown == total else f"{shown} / {total}")
        table["count"].setToolTip(f"{shown} of {total} ports shown")
        if key == "broadcast":
            storms = sum(1 for row in range(table["model"].rowCount())
                         if table["model"].item(row, 4).text() == "Storm")
            measured = any(table["model"].item(row, 3).text() != "—"
                           for row in range(table["model"].rowCount()))
            table["status"].setText(
                f"{storms} port(s) in a broadcast storm (≥ {switch_ports.BROADCAST_STORM_PPS:,} broadcasts/s)"
                if storms else
                "No broadcast storm" if measured else
                "Measuring: broadcast rates show after two polls")
        else:
            percents = [table["model"].item(row, 6).data(Qt.ItemDataRole.UserRole)
                        for row in range(table["model"].rowCount())]
            busy = sum(1 for percent in percents if percent >= BUSY_PERCENT)
            table["status"].setText(
                f"{total} linked port(s) · {busy} at {BUSY_PERCENT} % or more of their speed"
                if any(percent >= 0 for percent in percents) else
                "Measuring: traffic rates show after two polls")

    def _port_row_clicked(self, proxy, index: QModelIndex) -> None:
        """Show the port of the clicked row."""
        ip = proxy.index(index.row(), SWITCH_COLUMN).data(Qt.ItemDataRole.UserRole + 1)
        if_index = proxy.index(index.row(), PORT_COLUMN).data(Qt.ItemDataRole.UserRole + 1)
        section = self.sections.get(ip)
        info = section.info if section else None
        port = next((p for p in info.ports + info.lags if p.if_index == if_index), None) if info else None
        if port is not None:
            section.panel.select(port)

    def _fill_neighbors(self) -> None:
        self.neighbor_view.setSortingEnabled(False)
        self.neighbor_model.removeRows(0, self.neighbor_model.rowCount())
        mono = fonts.mono(QFont(self.neighbor_view.font()))
        for switch_order, section in enumerate(self.sections.values()):
            info = section.info
            if info is None:
                continue
            order = {port.if_index: n for n, port in enumerate(info.ports + info.lags)}
            for neighbor in info.neighbors:
                port_order = (order.get(neighbor.if_index, len(order)), neighbor.if_index)
                cells = [section.name, neighbor.port, neighbor.name, neighbor.remote_port or "—",
                         neighbor.ip or "—", neighbor.platform or "—", neighbor.protocol]
                items = [QStandardItem(text) for text in cells]
                for item, text in zip(items, cells):
                    item.setData(text.lower(), Qt.ItemDataRole.UserRole)
                    item.setToolTip(text if len(text) > 30 else "")
                items[SWITCH_COLUMN].setData((switch_order, *port_order), Qt.ItemDataRole.UserRole)
                items[SWITCH_COLUMN].setData(section.ip, Qt.ItemDataRole.UserRole + 1)
                items[1].setData((*port_order, switch_order), Qt.ItemDataRole.UserRole)
                items[1].setData(neighbor.if_index, Qt.ItemDataRole.UserRole + 1)
                # Addresses sort as numbers, rows without one last.
                items[4].setData(tuple(int(p) for p in neighbor.ip.split(".")) if neighbor.ip
                                 else (256,), Qt.ItemDataRole.UserRole)
                for column in (1, 3, 4):
                    items[column].setFont(mono)
                self.neighbor_model.appendRow(items)
        self.neighbor_view.setSortingEnabled(True)
        self._filter_neighbors(self.neighbor_search.text())

    def _filter_neighbors(self, text: str | None = None) -> None:
        if text is not None:
            self.neighbor_proxy.setFilterFixedString(text.strip())
        shown, total = self.neighbor_proxy.rowCount(), self.neighbor_model.rowCount()
        self.neighbor_count.setText(str(total) if shown == total else f"{shown} / {total}")
        self.neighbor_count.setToolTip(f"{shown} of {total} neighbors shown")
        answered = [s for s in self.sections.values() if s.info is not None and not s.info.error]
        self.neighbor_status.setText(
            "" if total or not answered else
            "No LLDP or CDP neighbors heard: LLDP may be off, or the switch doesn't share it over SNMP")

    def _neighbor_clicked(self, index: QModelIndex) -> None:
        """Show the port the clicked neighbour is heard on."""
        ip = self.neighbor_proxy.index(index.row(), SWITCH_COLUMN).data(Qt.ItemDataRole.UserRole + 1)
        if_index = self.neighbor_proxy.index(index.row(), 1).data(Qt.ItemDataRole.UserRole + 1)
        section = self.sections.get(ip)
        info = section.info if section else None
        port = next((p for p in info.ports + info.lags if p.if_index == if_index), None) if info else None
        if port is not None:
            section.panel.select(port)

    def _mac_clicked(self, index: QModelIndex) -> None:
        """Show the port the clicked MAC was learned on."""
        ip = self.mac_proxy.index(index.row(), SWITCH_COLUMN).data(Qt.ItemDataRole.UserRole + 1)
        if_index = self.mac_proxy.index(index.row(), PORT_COLUMN).data(Qt.ItemDataRole.UserRole + 1)
        section = self.sections.get(ip)
        info = section.info if section else None
        port = next((p for p in info.ports + info.lags if p.if_index == if_index), None) if info else None
        if port is not None:
            section.panel.select(port)

    # --- details ---

    def _select(self, section: SwitchSection, port: PortInfo) -> None:
        """A port clicked on one of the panels: only one is selected at a time."""
        for other in self.sections.values():
            if other is not section and other.panel.current is not None:
                other.panel.current = None
                other.panel.update()
        self._active = section
        self._filter_port(section, port)
        self._show_port(port)

    def _tooltip(self, port: PortInfo) -> str:
        section = next((s for s in self.sections.values()
                        if s.info and (port in s.info.ports or port in s.info.lags)),
                       self._active)
        error_gain = section.error_gain if section else {}
        lines = [f"{port.name} — {STATE_LABELS[port.state]}"]
        if port.err_disabled:
            lines.append(f"err-disabled: {port.err_disabled}")
        if port.if_index in error_gain:
            lines.append(f"+{error_gain[port.if_index]:,} errors lately")
        if port.broadcast_storm and section is not None:
            pps = section.broadcast_pps.get(port.if_index)
            lines.append("Broadcast storm" + (f": {pps:,.0f} broadcasts/s" if pps is not None else ""))
        if port.alias:
            lines.append(port.alias)
        if port.is_lag:
            lines.append(f"Members: {', '.join(port.members) or 'none on the panel'}")
        elif port.lag:
            lines.append(f"Member of {port.lag}")
        if port.neighbor:
            lines.append(f"Neighbor: {port.neighbor}"
                         + (f" · {port.neighbor_ip}" if port.neighbor_ip else ""))
        elif len(port.macs) == 1:
            device = self._device_lookup(port.macs[0])
            lines.append(device or port.macs[0])
        elif port.macs:
            lines.append(f"{len(port.macs)} MACs")
        if section is not None and section.panel.kinds.get(port.if_index) == "hub":
            lines.append("Several devices: a hub or unmanaged switch")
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
            self.config_button.setVisible(False)
            self.config_box.setVisible(False)
            note = QLabel(message)
            note.setObjectName("muted")
            self.details.addWidget(note, 0, 0, 1, DETAIL_COLUMNS)

    def _toggle_config(self, shown: bool) -> None:
        self.config_button.setText("Hide config" if shown else "Show config")
        self.config_box.setVisible(shown and not self.config_button.isHidden())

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

    def _member_lines(self, lag: PortInfo) -> list[str]:
        """"Gi1/0/1 · up 1 Gbps" for each member of `lag`."""
        info = self.info
        ports = {p.name: p for p in info.ports} if info else {}
        lines = []
        for name in lag.members:
            port = ports.get(name)
            if port is None:
                lines.append(name)
                continue
            state = ("shutdown" if not port.admin_up else "up" if port.oper_up else "down")
            speed = switch_ports.format_speed(port.speed_mbps)
            lines.append(f"{name} · {state}" + (f" {speed}" if speed else ""))
        return lines

    def _port_label(self, port: PortInfo) -> str:
        """"Gi1/0/2", or "HQ-SW1 Gi1/0/2" when more than one switch is shown."""
        return f"{self._active.name} {port.name}" if self._multi() and self._active else port.name

    def _show_port(self, port: PortInfo) -> None:
        """Show `port`'s detail. Called again on every poll: when nothing
        it shows has changed, the grid is left alone (rebuilding it would
        shrink the page for a moment and scroll it back up)."""
        ip = self._active.ip if self._active else None
        if (ip, port.if_index) != (self._graph_ip, self._graph_port):
            self._follow_in_graph(port)
        config = switch_ports.port_config(port)
        if self.config_text.text() != config:
            self.config_text.setText(config)
        self.config_button.setVisible(True)
        self.config_box.setVisible(self.config_button.isChecked())
        state = port.state
        self._rows = []
        if self._multi():
            self._add_row("Switch", self._active.name)
        self._add_row("Port", port.name)
        if port.trunk:
            native = port.native_vlan or port.vlan
            self._add_row("VLAN", "trunk" + (f" (native {native})" if native else ""))
        elif port.vlan:
            self._add_row("VLAN", str(port.vlan)
                          + (f" · voice {port.voice_vlan}" if port.voice_vlan else ""))
        self._add_row("Port description", port.alias or "—")
        link = "up" if port.oper_up else "down"
        if not port.admin_up:
            link = "admin down (shutdown)"
        speed = " ".join(part for part in (switch_ports.format_speed(port.speed_mbps),
                                           f"{port.duplex} duplex" if port.duplex else "") if part)
        self._add_row("Link", f"{link} · {speed}" if speed else link)
        if port.is_lag:
            self._add_row(f"Members ({len(port.members)})",
                          "\n".join(self._member_lines(port)) or "none on the panel")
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
        if self.panel.kinds.get(port.if_index) == "hub":
            self._add_row("Behind it", f"hub / unmanaged switch\n({len(port.macs)} devices)")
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
        pps = self._active.broadcast_pps.get(port.if_index) if self._active else None
        if port.oper_up and pps is not None:
            self._add_row("Broadcast", f"{pps:,.0f} packets/s in"
                                       + (" · storm" if pps >= switch_ports.BROADCAST_STORM_PPS else ""))
        elif port.broadcast_storm:
            self._add_row("Broadcast", f"storm in the last {STORM_HOLD_SECONDS} s")
        rate_in, rate_out = self.rates.get(port.if_index, (None, None))
        if port.oper_up and (rate_in is not None or rate_out is not None):
            self._add_row("Traffic", f"in {switch_ports.format_rate(rate_in) or '—'}"
                                     f" · out {switch_ports.format_rate(rate_out) or '—'}")
        shown = (ip, port.if_index, port.name, state, tuple(self._rows))
        if shown == self._shown:
            return
        rows, self._rows = self._rows, None
        if (self._shown is not None and self._shown[:4] == shown[:4]
                and [label for label, _ in self._shown[4]] == [label for label, _ in rows]):
            # The same fields (a new traffic rate, say): change the text only.
            for index, (_, value) in enumerate(rows):
                cell = self.details.itemAt(index).widget()
                cell.findChildren(QLabel)[1].setText(value)
            self._shown = shown
            return
        self._clear_details("")
        self._shown = shown
        self.port_title.setText(f"Port detail — {self._port_label(port)}")
        self.port_pill.setText(STATE_LABELS[state])
        self.port_pill.setStyleSheet(
            f"background: {STATE_COLORS[state]}; color: #ffffff; border-radius: 8px;"
            " padding: 4px 14px; font-weight: 700;")
        self.port_pill.setVisible(True)
        for label, value in rows:
            self._place_row(label, value)

    # --- live traffic graph ---

    def _reset_graph(self) -> None:
        """No port graphed (its switch taken off): empty charts, a hint."""
        self._graph_timer.stop()
        self._graph_ip = None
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
        self._graph_ip = self._active.ip if self._active else None
        self._graph_port = port.if_index
        self._graph_last = None
        self.graph_in.clear()
        self.graph_out.clear()
        self.graph_title.setText(f"Live traffic — {self._port_label(port)}")
        self.graph_card.setVisible(True)
        for chart in (self.chart_in, self.chart_out):
            chart.placeholder = "collecting…"
        self._draw_graph()
        if self.info is not None:
            self._graph_timer.start()
            self._sample_graph()

    def _sample_graph(self) -> None:
        section = self.sections.get(self._graph_ip) if self._graph_ip else None
        if section is None or section.info is None or self._graph_port is None \
                or self._graph_thread is not None:
            return
        self._graph_thread = track(CounterPollThread(
            section.ip, section.info.community, section.info.version, self._graph_port))
        self._graph_thread.done.connect(self._graph_done)
        self._graph_thread.start()

    def _graph_done(self, ip: str, if_index: int, counters) -> None:
        self._graph_thread = None
        if ip == self._graph_ip:
            self.add_graph_sample(if_index, counters)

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
        for section in self.sections.values():
            self._stop_threads(section)
        if self._graph_thread is not None:
            self._graph_thread.done.disconnect()
            retire(self._graph_thread)
            self._graph_thread = None
        super().closeEvent(event)
