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
from dataclasses import astuple

from PyQt6.QtCore import (
    QEvent, QModelIndex, QPoint, QPointF, QRectF, QSize, QSizeF, QSortFilterProxyModel, Qt,
    QThread, QTimer, pyqtSignal,
)
import time
from PyQt6.QtGui import (
    QAction, QBrush, QColor, QFont, QFontMetricsF, QKeySequence, QPainter, QPainterPath, QPen,
    QShortcut, QStandardItem, QStandardItemModel,
)
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QButtonGroup,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLayout,
    QLineEdit,
    QScrollArea,
    QSizePolicy,
    QSpacerItem,
    QStackedWidget,
    QTableView,
    QToolButton,
    QToolTip,
    QVBoxLayout,
    QWidget,
)

from . import fonts, glyphs
from .panel_theme import logo_tile, palette
from .switch_panel_widgets import (
    ChipField, CommunityField, FloatingCard, PortChip, Tab, TagDelegate, WrapText, square,
)
from .topology_widgets import Pill, field
from ..ping import snmp, snmp_arp, switch_ports
from ..ping.switch_ports import (
    CONNECTED, DISABLED, ERROR, NOT_CONNECTED, STATE_LABELS, STORM, UPLINK, PortInfo, SwitchInfo,
)
from .threads import retire, track

#: Box colour per state (the panel is always dark, like the hardware).
STATE_COLORS = {
    CONNECTED: "#12b76a",
    UPLINK: "#2563eb",
    ERROR: "#ef4444",
    STORM: "#f59e0b",
    NOT_CONNECTED: "#334155",
    DISABLED: "#0f172a",
}
PANEL_COLOR = "#0f172a"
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
#: Each point is the average since about this long before it: a switch refreshes
#: its counters in steps, which would show as peaks and zeros in steady traffic.
GRAPH_AVERAGE_SECONDS = 10
#: A port stays red this long after its error counters last went up.
ERROR_HOLD_SECONDS = 300
#: A port stays marked as in a broadcast storm this long after the last
#: poll that saw one, so a storm that comes and goes doesn't flicker.
STORM_HOLD_SECONDS = 60
#: The graph's lines.
IN_COLOR, OUT_COLOR = "#2563eb", "#8b5cf6"

#: Outline of the ports bound to the selected one: a Port-channel's
#: members, or a member's Port-channel and its other members.
RELATED_COLOR = "#ffb020"

#: Device icons per row of the legend under the panel.
LEGEND_COLUMNS = 5
#: How wide the port detail is, how far from the ports beside it, and at
#: least from the edge of a window narrower than its page.
DETAIL_WIDTH, DETAIL_GAP, DETAIL_MARGIN = 320, 16, 8
#: Between the port detail's cards.
CARD_GAP = 10
#: The room around a switch's ports in its section.
SECTION_PAD = 20
#: The ports' zoom: from, to, and a step of its buttons.
ZOOM_MIN, ZOOM_MAX, ZOOM_STEP = 0.5, 3.0, 1.25
#: The detail's fields that aren't words: addresses and port names.
MONO_FIELDS = ("Remote port", "IP address", "MAC", "Port-channel", "Members")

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
    ("ap", re.compile(r"\bair-|aironet|access.?point|cisco ap software|\bcw?91\d\d|\bmr\d{2}\b|\bap\d+g\d"
                      r"|\brg-[er]?ap",  # Ruijie / Reyee: RG-RAP2200(E), RG-AP820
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
MAC_COLUMNS = ("Switch", "Port", "VLAN", "IP address", "MAC address", "Device", "Vendor",
               "Port description")
SWITCH_COLUMN, PORT_COLUMN, IP_COLUMN, MAC_COLUMN = 0, 1, 3, 4
#: The core's ARP table is read again this often (seconds), and a MAC with
#: more addresses than this (a router) shows the first ones and a count.
ARP_SECONDS, MOST_IPS = 60, 2
BANDWIDTH_COLUMNS = ("Switch", "Port", "Port description", "Speed", "In", "Out", "Utilization")
BROADCAST_COLUMNS = ("Switch", "Port", "Port description", "Broadcasts in", "Status")
#: The tabs' names, and what they're cut to in a page narrower than this: the
#: search and the port's chip need room beside them.
TAB_NAMES = (("LLDP / CDP neighbors", "Neighbors"), ("MAC address table", "MAC table"),
             ("Speed / bandwidth", "Bandwidth"), ("Broadcast storm", "Broadcast"),
             ("Inventory", "Inventory"), ("Traffic errors", "Errors"))
NARROW_TABS = 1400
ERROR_COLUMNS = ("Switch", "Port", "Port description", "Errors in", "Errors out",
                 f"New in {ERROR_HOLD_SECONDS // 60} min", "Status")
INVENTORY_COLUMNS = ("Switch", "Part", "Type", "Model", "Serial number", "Description")
#: The parts are read again this often: they're seldom swapped, and a chassis
#: lists thousands; sooner after a read that failed.
INVENTORY_SECONDS, INVENTORY_RETRY_SECONDS = 600, 60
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
            if column == IP_COLUMN and self._text in (
                    model.index(row, column, parent).data(Qt.ItemDataRole.UserRole + 1) or ""):
                return True  # one of those its cell has no room for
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
    TASK = "Reading switch"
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


class ArpThread(QThread):
    """Reads the ARP tables of `routers`, [(address, communities)]: `done`
    is {MAC: its IPs in order}."""

    TASK = "Router ARP lookup"
    done = pyqtSignal(object)

    def __init__(self, routers: list[tuple[str, list[str]]]) -> None:
        super().__init__()
        self._routers = routers
        self._stopped = False

    def stop(self) -> None:
        """Call it off: it ends after the router and community it's on."""
        self._stopped = True

    def run(self) -> None:
        found: dict[str, set[str]] = {}
        try:
            for router, communities in self._routers:
                entries: dict[str, str] = {}
                for community in communities:
                    if self._stopped:
                        return
                    entries = snmp_arp.table(router, community)
                    if entries:
                        break
                for ip, mac in entries.items():
                    found.setdefault(mac, set()).add(ip)
        except Exception:  # noqa: BLE001 - escaping run() aborts the app
            pass  # what was read is still good
        self.done.emit({mac: sorted(ips, key=_ip_key) for mac, ips in found.items()})


def _ip_key(ip: str) -> tuple[int, ...]:
    return tuple(map(int, ip.split(".")))


#: A modular chassis, whose members are line-card slots, not stacked switches:
#: Catalyst 4500/6500/6800, 9400/9600.
_CHASSIS = re.compile(r"C4[05]\d\dR|C6[5-8]\d\d|C9[46]\d\dR?|C9[46]0[0-9]", re.I)


def member_word(model: str) -> str:
    return "Slot" if _CHASSIS.search(model or "") else "Switch"


class CounterPollThread(QThread):
    TASK = "Port traffic"
    done = pyqtSignal(str, int, object)  # ip, ifIndex, (octets in, octets out) or None

    def __init__(self, ip: str, community: str, version: int, if_index: int) -> None:
        super().__init__()
        self._args = (ip, community, version, if_index)

    def run(self) -> None:
        self.done.emit(self._args[0], self._args[3], switch_ports.poll_counters(*self._args))


def short_count(count: int) -> str:
    """ "950", "12.3K", "4.5M": fits a small tile."""
    for unit, size in (("T", 1e12), ("G", 1e9), ("M", 1e6), ("K", 1e3)):
        if count >= size:
            return f"{math.floor(count / size * 10) / 10:g}{unit}"
    return str(count)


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
    """A port's traffic over the last few minutes, In and Out as two 2 px
    lines on one y axis that scales itself to the higher peak shown (1/2/5
    steps); under the mouse, a crosshair with both values. The legend under
    it names the lines, by their colours."""

    SERIES = (("In", IN_COLOR), ("Out", OUT_COLOR))
    HEIGHT = 160

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        #: Per series: (when, bits/s), oldest first.
        self.points: list[list[tuple[float, float]]] = [[], []]
        self.colors = palette(False)
        self._hover: QPointF | None = None
        self.setMouseTracking(True)
        self.setFixedHeight(self.HEIGHT)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)

    def sizeHint(self) -> QSize:
        return QSize(DETAIL_WIDTH - 32, self.HEIGHT)

    def set_points(self, *points: list[tuple[float, float]]) -> None:
        """In's, then Out's."""
        self.points = list(points)
        self.update()

    def leaveEvent(self, event) -> None:
        self._hover = None
        self.update()

    def mouseMoveEvent(self, event) -> None:
        self._hover = event.position()
        self.update()

    def _plot(self, left: float) -> QRectF:
        return QRectF(left, 10, max(10.0, self.width() - left - 2), self.height() - 10 - 24)

    def paintEvent(self, event) -> None:
        c = self.colors
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        small = QFont(self.font())
        small.setPixelSize(12)
        painter.setFont(small)
        every = [point for points in self.points for point in points]
        top = nice_ceiling(max((bps for _, bps in every), default=0))
        ticks = [axis_rate(top * step / 4) for step in (0, 2, 4)]
        plot = self._plot(max(painter.fontMetrics().horizontalAdvance(t) for t in ticks) + 12)
        # Recessive grid: the base, half and the top, labelled at the left.
        for step in range(3):
            y = plot.bottom() - plot.height() * step / 2
            painter.setPen(QPen(QColor(c["field"]), 1) if not step else
                           QPen(QColor(c["border"]), 1, Qt.PenStyle.DashLine))
            painter.drawLine(QPointF(plot.left(), y), QPointF(plot.right(), y))
            painter.setPen(QColor(c["muted"]))
            painter.drawText(QRectF(0, y - 8, plot.left() - 8, 16),
                             Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignRight,
                             ticks[step])
        # The time axis grows with the history: 1 minute, up to 5.
        latest = max((when for when, _ in every), default=0.0)
        history = latest - min((when for when, _ in every), default=0.0)
        span = min(GRAPH_POINTS * GRAPH_SECONDS, max(60, math.ceil(history / 60) * 60))
        for seconds, text in ((span, f"{span // 60} min ago"), (span / 2, axis_ago(span / 2)),
                              (0, "now")):
            x = plot.right() - plot.width() * seconds / span
            align = (Qt.AlignmentFlag.AlignLeft if seconds == span else Qt.AlignmentFlag.AlignRight
                     if seconds == 0 else Qt.AlignmentFlag.AlignHCenter)
            box = QRectF(x - (0 if seconds == span else 120 if seconds == 0 else 60),
                         plot.bottom() + 6, 120, 16)
            painter.drawText(box, align | Qt.AlignmentFlag.AlignTop, text)
        if max(map(len, self.points)) < 2:  # a line takes two
            painter.drawText(plot, Qt.AlignmentFlag.AlignCenter, "Collecting…")

        def at(when: float, bps: float) -> QPointF:
            return QPointF(plot.right() - plot.width() * (latest - when) / span,
                           plot.bottom() - plot.height() * min(bps / top, 1.0))

        shown = [(title, color, [point for point in points if latest - point[0] <= span])
                 for (title, color), points in zip(self.SERIES, self.points) if len(points) > 1]
        lines = []
        for _, color, points in shown:
            line = QPainterPath(at(*points[0]))
            for point in points[1:]:
                line.lineTo(at(*point))
            lines.append((color, line))
            area = QPainterPath(line)
            area.lineTo(at(points[-1][0], 0))
            area.lineTo(at(points[0][0], 0))
            area.closeSubpath()
            fill = QColor(color)
            fill.setAlpha(26)  # faint: one lies over the other
            painter.fillPath(area, fill)
        painter.setBrush(Qt.BrushStyle.NoBrush)
        for color, line in lines:  # over both areas
            painter.setPen(QPen(QColor(color), 2))
            painter.drawPath(line)

        if shown and self._hover is not None and plot.contains(self._hover):
            def nearest(points):
                return min(points, key=lambda point: abs(at(*point).x() - self._hover.x()))
            picked = [(title, color, nearest(points)) for title, color, points in shown]
            when = picked[0][2][0]
            x = at(when, 0).x()
            painter.setPen(QPen(QColor(c["muted"]), 1, Qt.PenStyle.DashLine))
            painter.drawLine(QPointF(x, plot.top()), QPointF(x, plot.bottom()))
            for _, color, point in picked:
                painter.setPen(QPen(QColor(c["surface"]), 2))
                painter.setBrush(QColor(color))
                painter.drawEllipse(at(*point), 4.5, 4.5)
            ago = int(latest - when)
            texts = [("now" if ago < GRAPH_SECONDS else f"{ago} s ago", None)]
            texts += [(f"{title} {switch_ports.format_rate(point[1])}", color)
                      for title, color, point in picked]
            width = max(painter.fontMetrics().horizontalAdvance(text) for text, _ in texts) + 30
            # Beside the line, on the side with room for it.
            left = x + 10 if x + 10 + width <= plot.right() else x - 10 - width
            box = QRectF(max(0.0, left), plot.top(), width, 18 * len(texts) + 8)
            painter.setPen(QPen(QColor(c["border"]), 1))
            painter.setBrush(QColor(c["surface"]))
            painter.drawRoundedRect(box, 5, 5)
            for row, (text, color) in enumerate(texts):
                y = box.top() + 4 + 18 * row
                if color:
                    painter.setPen(Qt.PenStyle.NoPen)
                    painter.setBrush(QColor(color))
                    painter.drawRoundedRect(QRectF(box.left() + 8, y + 7.5, 8, 3), 1.5, 1.5)
                painter.setPen(QColor(c["ink"] if color else c["muted"]))
                painter.drawText(QRectF(box.left() + (22 if color else 8), y, width, 18),
                                 Qt.AlignmentFlag.AlignVCenter, text)


def line_mark(color: str) -> QFrame:
    """A dash in the colour of a line of the graph."""
    mark = QFrame()
    mark.setFixedSize(10, 3)
    mark.setStyleSheet(f"background: {color}; border: none; border-radius: 1px;")
    return mark


class StatusPollThread(QThread):
    TASK = "Port status"
    done = pyqtSignal(str, object)  # ip, {ifIndex: switch_ports.PortStatus}

    def __init__(self, ip: str, community: str, version: int) -> None:
        super().__init__()
        self._args = (ip, community, version)

    def run(self) -> None:
        self.done.emit(self._args[0], switch_ports.poll_status(*self._args))


class InventoryThread(QThread):
    TASK = "Switch inventory"
    done = pyqtSignal(str, object)  # ip, [switch_ports.Part], or None without an answer

    def __init__(self, ip: str, community: str, version: int) -> None:
        super().__init__()
        self._args = (ip, community, version)

    def run(self) -> None:
        self.done.emit(self._args[0], switch_ports.read_inventory(*self._args))


class PanelView(QWidget):
    """The front panel: per stack member, the main ports in two rows (odd
    on top, like the hardware) and the module/uplink ports in a block to
    the right. Each port shows its number and the kind of device on
    it, in its state's colour. Click a port to select it."""

    selected = pyqtSignal(object)  # PortInfo
    #: The selected port clicked again.
    reclicked = pyqtSignal(object)  # PortInfo
    #: A click beside the ports.
    missed = pyqtSignal()
    #: ⌘ / Ctrl + scroll, or a pinch: by how much, and where.
    zoom_requested = pyqtSignal(float, QPointF)

    #: A port's box, a square, before it's fitted to the card; the smallest
    #: that still holds a number, and the largest: the panel stays compact
    #: however wide the window.
    MIN_W, MAX_W = 20, 34
    #: Zoomed out, no smaller than this; under MIN_W there's no icon.
    TINY_W = 14
    BOX_W, GAP, PAD = 30, 3, 12
    #: A member's name beside its ports; the room between two groups of 12
    #: ports; between two panels.
    LABEL_W, GROUP, BETWEEN = 74, 12, 8

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setMouseTracking(True)
        self._rects: list[tuple[QRectF, PortInfo]] = []
        self._labels: list[tuple[QRectF, str]] = []
        self._panels: list[QRectF] = []
        #: A grouped panel's title ("Switch 2"), and where a line between
        #: two of its cards goes.
        self._titles: list[tuple[QRectF, str]] = []
        self._dividers: list[float] = []
        self._size = QSize(0, 0)
        self.kinds: dict[int, str] = {}
        self._info: SwitchInfo | None = None
        self._available = self._reserve = 0
        #: On top of the size that fits the card.
        self.zoom = 1.0
        self.box_w, self.gap, self.pad = self.BOX_W, self.GAP, self.PAD
        self.current: PortInfo | None = None
        self.describe: Callable[[PortInfo], str] = lambda port: port.name
        self.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)

    def set_ports(self, info: SwitchInfo, kinds: dict[int, str] | None = None) -> None:
        self.kinds = kinds or {}
        self._info = info
        self._layout_to_fit()

    def set_available_width(self, width: int, reserve: int = 0) -> None:
        """Fit the boxes in `width` (the card's), as large as they go from
        MIN_W to MAX_W; `reserve` of it is left out of their sizing."""
        if (width, reserve) != (self._available, self._reserve):
            self._available, self._reserve = width, reserve
            if self._info is not None:
                self._layout_to_fit()

    def set_zoom(self, zoom: float) -> None:
        if zoom != self.zoom:
            self.zoom = zoom
            if self._info is not None:
                self._layout_to_fit()

    def _layout_to_fit(self) -> None:
        scale, filled = 1.0, False
        if self._available:
            room = self._available - self._reserve
            low, high = self.MIN_W / self.BOX_W, self.MAX_W / self.BOX_W
            narrow, wide = self._layout(low).width(), self._layout(high).width()
            if wide <= max(room, narrow):  # no ports: nothing to scale
                scale = high
                filled = wide > self._available - self.BOX_W  # only a sliver short
            else:  # the width grows in a straight line with the boxes
                scale = low + (high - low) * max(0.0, room - narrow) / (wide - narrow)
                filled = True
        if self.zoom != 1:
            scale, filled = max(self.TINY_W / self.BOX_W, scale * self.zoom), False
        size = self._layout(scale)
        # The dark blocks end where the ports do, or at the card's edge when
        # the boxes had to shrink to fit it.
        width = max(size.width(), self._available) if filled else size.width()
        for panel in self._panels:
            panel.setWidth(width)
        self._size = QSize(math.ceil(width - 0.01), int(size.height()) + 1)
        if self.current is not None:
            self.current = next((p for _, p in self._rects if p.if_index == self.current.if_index),
                                None)
        self.resize(self._size)  # a QScrollArea's non-resizable widget sizes itself
        self.updateGeometry()
        self.update()

    def _layout(self, scale: float) -> QSizeF:
        """Place everything with the boxes at `scale`; the room it takes."""
        info = self._info
        self.box_w, self.gap = self.BOX_W * scale, self.GAP * scale
        self._rects, self._labels, self._panels = [], [], []
        self._titles, self._dividers = [], []
        step = self.box_w + self.gap
        y = 0.0
        width = 0.0
        units = info.units
        stack = len(units) > 1
        # Several blocks, one under another: each starts after a label, so
        # that their columns line up.
        labelled = stack or bool(info.lags)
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
                    y += self.BETWEEN
                top = y
                y += self.pad
                if grouped:
                    self._titles.append((QRectF(self.pad, y, 400, 18), f"Switch {member}"))
                    y += 18 + self.gap
            else:
                y += 5
                self._dividers.append(y)
                y += 5
            previous = member
            ports = [p for p in info.ports if (p.member, p.card) == (member, card)]
            main = [p for p in ports if not p.uplink_group]
            uplinks = [p for p in ports if p.uplink_group]
            x0 = self.pad + (self.LABEL_W if labelled else 0)
            two_rows = len(main) > 12
            rows_height = (self.box_w + self.gap) * (2 if two_rows else 1) - self.gap
            if labelled:
                label = (f"Slot {card}" if card else
                         f"{member_word(info.model)} {member}" if stack else "Ports")
                self._labels.append((QRectF(self.pad, y, self.LABEL_W, rows_height), label))
            # Odd ports on the top row, even below, a wider gap after every 12;
            # a single row has it too where there are blocks to line up with.
            x = x0
            for column in range((len(main) + 1) // 2 if two_rows else len(main)):
                if column and column % 6 == 0 and (two_rows or labelled):
                    x += self.GROUP
                pair = main[column * 2:column * 2 + 2] if two_rows else [main[column]]
                for row, port in enumerate(pair):
                    self._rects.append((QRectF(x, y + row * (self.box_w + self.gap),
                                               self.box_w, self.box_w), port))
                x += step
            if uplinks:
                x += self.GROUP
                rows = 2 if two_rows and len(uplinks) > 1 else 1
                for column in range((len(uplinks) + rows - 1) // rows):
                    for row, port in enumerate(uplinks[column * rows:column * rows + rows]):
                        self._rects.append((QRectF(x, y + row * (self.box_w + self.gap),
                                                   self.box_w, self.box_w), port))
                    x += step
            width = max(width, x - self.gap + self.pad)
            y += rows_height
        if top is not None:
            y += self.pad
            self._panels.append(QRectF(0, top, 0, y - top))
            y += self.BETWEEN
        if info.lags:
            # The Port-channels, in a block of their own under the ports.
            top = y
            y += self.pad
            x0 = self.pad + self.LABEL_W
            # The same boxes as the ports, in the same columns: a wider gap
            # after every 6.
            room = max(width - self.pad, x0 + 6 * step)
            spots = [x0]
            while len(spots) < len(info.lags):
                x = spots[-1] + step + (0 if len(spots) % 6 else self.GROUP)
                if x + self.box_w > room + 0.5:
                    break
                spots.append(x)
            rows = (len(info.lags) + len(spots) - 1) // len(spots)
            rows_height = (self.box_w + self.gap) * rows - self.gap
            self._labels.append((QRectF(self.pad, y, self.LABEL_W, rows_height), "Port-\nchannel"))
            for n, lag in enumerate(info.lags):
                row, column = divmod(n, len(spots))
                self._rects.append((QRectF(spots[column], y + row * (self.box_w + self.gap),
                                           self.box_w, self.box_w), lag))
            width = max(width, spots[-1] + self.box_w + self.pad)
            y += rows_height + self.pad
            self._panels.append(QRectF(0, top, 0, y - top))
            y += self.BETWEEN
        return QSizeF(width, max(0.0, y - self.BETWEEN))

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

    def rect_of(self, port: PortInfo) -> QRectF | None:
        """Where `port`'s box is."""
        return next((rect for rect, p in self._rects if p.if_index == port.if_index), None)

    def select(self, port: PortInfo | None) -> None:
        self.current = port
        self.update()
        if port is not None:
            self.selected.emit(port)

    def mousePressEvent(self, event) -> None:
        if event.button() != Qt.MouseButton.LeftButton:
            return
        port = self.port_at(event.position())
        if port is None:
            self.missed.emit()
        else:
            if self.current is not None and port.if_index == self.current.if_index:
                self.reclicked.emit(port)
            else:
                self.select(port)

    def wheelEvent(self, event) -> None:
        """⌘ / Ctrl + scroll zooms; else the page or the panel scrolls."""
        steps = event.angleDelta().y() / 120
        if not event.modifiers() & Qt.KeyboardModifier.ControlModifier:
            event.ignore()
            return
        if steps:
            self.zoom_requested.emit(1.15 ** steps, event.position())
        event.accept()

    def event(self, event) -> bool:
        if (event.type() == QEvent.Type.NativeGesture
                and event.gestureType() == Qt.NativeGestureType.ZoomNativeGesture):
            self.zoom_requested.emit(1.0 + event.value(), event.position())
            return True
        return super().event(event)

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
            painter.drawRoundedRect(panel, 10, 10)
        label_font = QFont(self.font())
        label_font.setPixelSize(11)
        label_font.setWeight(QFont.Weight.DemiBold)
        painter.setFont(label_font)
        painter.setPen(QColor("#e2e8f0"))
        for rect, text in self._labels:
            painter.drawText(rect, Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft, text)
        title_font = QFont(label_font)
        title_font.setPixelSize(12)
        title_font.setWeight(QFont.Weight.Bold)
        painter.setFont(title_font)
        painter.setPen(QColor("#ffffff"))
        for rect, text in self._titles:
            painter.drawText(rect, Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft, text)
        painter.setPen(QPen(QColor("#2a3550"), 1))
        width = self._panels[0].width() if self._panels else 0
        for y in self._dividers:
            painter.drawLine(QPointF(self.pad, y), QPointF(width - self.pad, y))
        # Numbers and icons go by the size of the boxes.
        digit = max(9, round(self.box_w * 0.32))
        icon = max(9, round(self.box_w * 0.45))
        # The two of them, and the room between, in the middle of the box.
        between = self.box_w * 0.06
        above = (self.box_w - digit * 1.1 - between - icon) / 2
        number_font = QFont(fonts.mono(QFont(self.font())))  # the cache's own copy stays as is
        number_font.setPixelSize(digit)
        number_font.setBold(True)
        small_font = QFont(number_font)
        related = self.related()
        # The Port-channels' names all in one size, the longest's; their bare
        # numbers where "Po1000" wouldn't fit (the row says what they are).
        digits = max((len(str(port.number)) for _, port in self._rects if port.is_lag), default=0)
        prefix = "Po" if 8 * 0.6 * (digits + 2) <= self.box_w - 2 else ""
        for rect, port in self._rects:
            state = port.state
            ink = QColor("#cbd5e1" if state in (NOT_CONNECTED, DISABLED) else "#ffffff")
            fill = QColor(STATE_COLORS[state])
            selected = self.current is not None and port.if_index == self.current.if_index
            if selected:
                # Its colours swapped, not a ring: the box stays the size of
                # the others, and "Po20" leaves a ring no room inside it.
                ink, fill = fill.darker(140), QColor("#ffffff")
            painter.setPen(QPen(QColor("#64748b"), 1) if state == DISABLED and not selected
                           else Qt.PenStyle.NoPen)
            painter.setBrush(fill)
            painter.drawRoundedRect(rect, 4, 4)
            label = f"{prefix}{port.number}" if port.is_lag else str(port.number)
            # "Po20" or "1042" a little smaller where the box is too narrow.
            length = len(prefix) + digits if port.is_lag else len(label)
            small_font.setPixelSize(max(8, min(number_font.pixelSize(),
                                               int((self.box_w - 5) / (0.6 * length)))))
            painter.setFont(small_font)
            # Still too long: cut with an ellipsis, not to another number.
            label = QFontMetricsF(small_font).elidedText(label, Qt.TextElideMode.ElideLeft, self.box_w)
            painter.setPen(ink)
            kind = self.kinds.get(port.if_index, "")
            if not kind or self.box_w < self.MIN_W - 0.5:
                painter.drawText(rect, Qt.AlignmentFlag.AlignCenter, label)
                continue
            painter.drawText(QRectF(rect.left(), rect.top() + above, rect.width(), digit * 1.1),
                             Qt.AlignmentFlag.AlignCenter, label)
            painter.drawPixmap(QPointF(rect.center().x() - icon / 2, rect.bottom() - above - icon),
                               glyphs.pixmap(KINDS[kind][0], ink.name() if selected else "#ffffff", icon))
        painter.setBrush(Qt.BrushStyle.NoBrush)
        for rect, port in self._rects:  # the outlines
            if port.if_index in related:
                painter.setPen(QPen(QColor(RELATED_COLOR), 2, Qt.PenStyle.DashLine))
                painter.drawRoundedRect(rect.adjusted(1, 1, -1, -1), 4, 4)


class StatCard(QFrame):
    """One of the counts over the panel: colour, state, number."""

    def __init__(self, state: str) -> None:
        super().__init__()
        self.setObjectName("card")
        swatch = QLabel()
        swatch.setPixmap(square(STATE_COLORS[state], 11, hollow=state == DISABLED))
        self.count = QLabel()
        self.count.setObjectName("statCount")
        self.set_count(0)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(10, 10, 10, 10)  # six in a row, in a 1000 px window
        layout.setSpacing(8)
        layout.addWidget(swatch)
        layout.addWidget(QLabel(STATE_LABELS[state]))
        layout.addStretch(1)
        layout.addWidget(self.count)

    def set_count(self, count: int) -> None:
        """None of them: the number is faint."""
        self.count.setText(str(count))
        if self.count.property("none") != (not count):
            self.count.setProperty("none", not count)
            self.count.style().unpolish(self.count)
            self.count.style().polish(self.count)


def parse_hosts(text: str) -> list[str]:
    """The addresses typed in the Switches field, in order, each once:
    "10.0.0.1, 10.0.0.2 10.0.0.3" (commas, semicolons or spaces)."""
    return list(dict.fromkeys(part for part in re.split(r"[,;\s]+", text) if part))


class SwitchSection(QWidget):
    """One switch in the panel card: its name, address and serial over its
    front panel, and everything the live refresh keeps for it."""

    remove_requested = pyqtSignal(str)  # ip

    def __init__(self, ip: str, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.ip = ip
        self.info: SwitchInfo | None = None
        #: Why the last read failed; "" when it didn't.
        self.error = ""
        #: Being read because the user ran a scan, not by the minute's re-read.
        self.scanning = False
        self.thread: SwitchPanelThread | None = None
        self.poll_thread: StatusPollThread | None = None
        self.last_full = 0.0
        #: The hardware's parts (None: not read yet), and when to read them next.
        self.inventory: list[switch_ports.Part] | None = None
        self.inventory_due = 0.0
        self.inventory_thread: InventoryThread | None = None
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
        self.model = QLabel()
        self.model.setObjectName("modelTag")
        self.stack = QLabel()
        self.stack.setObjectName("stackTag")
        self.model.hide()
        self.stack.hide()
        self.subtitle = QLabel(f"{ip} · reading over SNMP…")
        self.subtitle.setObjectName("muted")
        fonts.use_mono(self.subtitle)
        self.remove = QToolButton()
        self.remove.setObjectName("removeButton")
        self.remove.setToolTip("Remove this switch from the panel")
        self.remove.setCursor(Qt.CursorShape.PointingHandCursor)
        self.remove.clicked.connect(lambda: self.remove_requested.emit(self.ip))
        self.panel = PanelView()
        self.scroll = QScrollArea()
        self.scroll.setObjectName("panelScroll")
        self.scroll.setWidget(self.panel)
        self.scroll.setWidgetResizable(False)
        self.scroll.setFrameShape(QFrame.Shape.NoFrame)
        self.scroll.setAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignTop)
        self.scroll.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)  # the page's does
        self.scroll.viewport().setAutoFillBackground(False)
        self.scroll.setFixedHeight(0)
        self.panel.setAutoFillBackground(False)
        names = QHBoxLayout()
        names.setSpacing(10)
        names.addWidget(self.title)
        names.addWidget(self.model)
        names.addWidget(self.stack)
        names.addStretch(1)
        titles = QVBoxLayout()
        titles.setSpacing(4)
        titles.addLayout(names)
        titles.addWidget(self.subtitle)
        head = QHBoxLayout()
        head.setContentsMargins(20, 16, 20, 14)
        head.setSpacing(8)
        head.addLayout(titles, 1)
        head.addWidget(self.remove, 0, Qt.AlignmentFlag.AlignVCenter)
        line = QFrame()
        line.setObjectName("divider")
        line.setFixedHeight(1)
        body = QHBoxLayout()
        body.setContentsMargins(SECTION_PAD, SECTION_PAD, SECTION_PAD, SECTION_PAD)
        body.setSpacing(0)
        body.addWidget(self.scroll, 1, Qt.AlignmentFlag.AlignTop)
        #: Where the port detail goes, beside the ports, while it's here.
        self._side = QSpacerItem(0, 0, QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)
        body.addItem(self._side)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        layout.addLayout(head)
        layout.addWidget(line)
        layout.addLayout(body)

    def show_model(self, info: SwitchInfo) -> None:
        self.title.setText(info.name or info.model or info.ip)
        self.model.setText(info.model)
        self.model.setVisible(bool(info.name and info.model))
        members = len(info.members)
        # A chassis, not a stack; two of them paired (their ports name the
        # line card too) are a stack again.
        slots = member_word(info.model) == "Slot" and not any(card for _, card in info.units)
        self.stack.setText(f"{members} slots" if slots else f"Stack · {members} members")
        self.stack.setVisible(members > 1)
        self.subtitle.setText(" · ".join([info.ip] + ([f"Serial {info.serial}"] if info.serial else [])))

    @property
    def name(self) -> str:
        """The switch's name, else its address."""
        return (self.info.name if self.info else "") or self.ip

    def make_room(self, width: int, height: int) -> None:
        """Keep `width` free beside the ports, and at least `height`."""
        if self._side.sizeHint() != QSize(width, height):
            self._side.changeSize(width, height, QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)
            self.layout().invalidate()
            self.layout().activate()

    def fit(self, reserve: int) -> None:
        """The ports as wide as the card, and the panel's full height, plus
        room for the side scroll bar when they're wider than what shows of
        it. Sized for the whole card, the port detail open or not: the ports
        stay as they are under the mouse, and scroll sideways. By the scroll
        area's own width: its viewport's is still the old one while it's
        being resized."""
        self.panel.set_available_width(self.width() - 2 * SECTION_PAD, reserve)
        width = self.scroll.width()
        size = self.panel.sizeHint()
        bar = self.scroll.horizontalScrollBar().sizeHint().height()
        self.scroll.setFixedHeight(size.height() + (bar if size.width() > width else 0) + 2)


class SwitchPanelWindow(QWidget):
    """A non-modal window: the switches' addresses and SNMP community, then
    each one's front panel, the details of the port clicked and all their
    MAC tables in one."""

    #: The communities typed, once used: for Settings.
    community_typed = pyqtSignal(str)

    def __init__(self, ip: str = "", communities: list[str] | None = None,
                 parent: QWidget | None = None, device_lookup: DeviceLookup | None = None,
                 vendor_lookup: Callable[[str], str] | None = None, settings=None,
                 arp_sources: Callable[[list[str]], list[str]] | None = None) -> None:
        """`arp_sources` gives, for the switches shown, whose ARP tables have
        the IPs of the MACs behind them: the core's."""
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
        self._arp_sources = arp_sources
        self._arp: dict[str, list[str]] = {}
        self._arp_thread: ArpThread | None = None
        self._arp_at = -math.inf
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
        #: The readings of the last GRAPH_AVERAGE_SECONDS, and the one before.
        self._graph_readings: deque[tuple] = deque()
        self.graph_in: deque[tuple[float, float]] = deque(maxlen=GRAPH_POINTS + 1)
        self.graph_out: deque[tuple[float, float]] = deque(maxlen=GRAPH_POINTS + 1)
        self._graph_thread: CounterPollThread | None = None
        self._graph_timer = QTimer(self)
        self._graph_timer.setInterval(GRAPH_SECONDS * 1000)
        self._graph_timer.timeout.connect(self._sample_graph)

        # -- header ----------------------------------------------------------
        self.logo = QLabel()
        brand = QLabel("Switch Panel")
        brand.setObjectName("brand")
        tagline = QLabel("Ports, neighbors and traffic for each switch, over SNMP")
        tagline.setObjectName("muted")
        titles = QVBoxLayout()
        titles.setSpacing(0)
        titles.addWidget(brand)
        titles.addWidget(tagline)
        #: A read under way, or what went wrong: shown only then.
        self.notice = Pill("")
        self.notice.hide()
        header = QHBoxLayout()
        header.setSpacing(12)
        header.addWidget(self.logo)
        header.addLayout(titles)
        header.addStretch(1)
        header.addWidget(self.notice, 0, Qt.AlignmentFlag.AlignVCenter)

        # -- switches + community + Run scan -----------------------------------
        self.hosts = ChipField(ip)
        self.hosts.removed.connect(self.remove_switch)
        self.host = self.hosts.edit
        self.host.setPlaceholderText("Add a switch IP and press Enter")
        self.host.setToolTip("Each switch typed is added under the ones already shown\n"
                             "(several at once: separated by commas or spaces);\n"
                             "Run scan with the field empty reads them all again")
        self.host.returnPressed.connect(self.start)
        self.community = CommunityField(self._communities)
        #: Typed in since the last scan: the next one starts with it.
        self._community_changed = False
        self.community.edited.connect(lambda: setattr(self, "_community_changed", True))
        self.community.edit.setToolTip(
            "SNMP read communities (v2c/v1): a comma or Enter adds the one typed.\n"
            "Each is tried at once and the first that answers is used")
        self.community.edit.returnPressed.connect(self.start)
        self.button = QToolButton()
        self.button.setText("Run scan")
        self.button.setObjectName("runButton")
        self.button.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextBesideIcon)
        self.button.setIconSize(QSize(19, 14))
        self.button.setMinimumWidth(112)
        self.button.setFixedHeight(38)
        self.button.clicked.connect(self.start)
        form = QFrame()
        form.setObjectName("card")
        form_layout = QHBoxLayout(form)
        form_layout.setContentsMargins(16, 14, 16, 16)
        form_layout.setSpacing(16)
        self.hosts.setFixedHeight(38)
        self.community.setFixedHeight(38)
        form_layout.addLayout(field("Switches", self.hosts), 5)
        form_layout.addLayout(field("SNMP community", self.community), 3)
        form_layout.addWidget(self.button, 0, Qt.AlignmentFlag.AlignBottom)

        # -- counts (all switches together) ------------------------------------
        self.stats = {state: StatCard(state) for state in STATE_LABELS}
        stats = QHBoxLayout()
        stats.setSpacing(10)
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
        self._sections_box.setSpacing(0)
        self.legend = QWidget()
        legends = QVBoxLayout(self.legend)
        legends.setContentsMargins(20, 0, 20, 20)
        legends.setSpacing(8)
        legend = QHBoxLayout()
        legends.addLayout(legend)
        #: The devices' icons, those on the panels now.
        self._kind_legend = QGridLayout()
        self._kind_legend.setHorizontalSpacing(16)
        self._kind_legend.setVerticalSpacing(6)
        self._kind_legend.setColumnStretch(LEGEND_COLUMNS, 1)
        self._legend_shown: tuple | None = None
        legends.addLayout(self._kind_legend)
        legend.setSpacing(6)
        for state, label in STATE_LABELS.items():
            mark, text = QLabel(), QLabel(label)
            mark.setPixmap(square(STATE_COLORS[state], 9, hollow=state == DISABLED))
            text.setObjectName("legendText")
            legend.addWidget(mark)
            legend.addWidget(text)
            legend.addSpacing(10)
        legend.addStretch(1)
        self.panel_card = QFrame()
        self.panel_card.setObjectName("card")
        self._empty = QWidget()
        empty_layout = QVBoxLayout(self._empty)
        empty_layout.setContentsMargins(20, 18, 20, 18)
        empty_layout.setSpacing(6)
        empty_layout.addWidget(self.empty_title)
        empty_layout.addWidget(self.empty_subtitle)
        panel_layout = QVBoxLayout(self.panel_card)
        panel_layout.setContentsMargins(1, 1, 1, 1)
        panel_layout.setSpacing(0)
        panel_layout.addWidget(self._empty)
        panel_layout.addLayout(self._sections_box)
        # Under all the panels, whichever has the port picked: going from one
        # to another would move the page under the mouse.
        panel_layout.addWidget(self.legend)
        #: What the port detail takes under the legend beside it.
        self._under_legend = QSpacerItem(0, 0, QSizePolicy.Policy.Minimum, QSizePolicy.Policy.Fixed)
        panel_layout.addItem(self._under_legend)
        self.legend.hide()  # until there's a panel

        # -- port detail card --------------------------------------------------
        self.port_title = QLabel()
        self.port_title.setObjectName("portTitle")
        self.port_title.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.port_pill = QLabel()
        self.port_pill.setObjectName("pill")
        self.detail_close = QToolButton()
        self.detail_close.setObjectName("removeButton")
        self.detail_close.setToolTip("Close (Esc)")
        self.detail_close.setCursor(Qt.CursorShape.PointingHandCursor)
        self.detail_close.clicked.connect(self.close_detail)
        # The state and close button on top, the port's name with the whole
        # width under them, a field to a row, then the traffic.
        section_label = QLabel("PORT DETAIL")
        section_label.setObjectName("section")
        state_row = QHBoxLayout()
        state_row.setSpacing(6)
        state_row.addWidget(section_label)
        state_row.addStretch(1)
        for widget in (self.port_pill, self.detail_close):
            state_row.addWidget(widget, 0, Qt.AlignmentFlag.AlignVCenter)
        head = QVBoxLayout()
        head.setSpacing(3)
        head.addLayout(state_row)
        head.addWidget(self.port_title)
        self.details = QGridLayout()
        self.details.setContentsMargins(0, 0, 0, 0)
        self.details.setVerticalSpacing(8)
        #: The port's traffic now: "In", "Out", "Util." -> its label.
        self.traffic: dict[str, QLabel] = {}
        self.traffic_box = QWidget()
        tiles = QHBoxLayout(self.traffic_box)
        tiles.setContentsMargins(0, 0, 0, 0)
        tiles.setSpacing(8)
        lines = dict(TrafficChart.SERIES)
        for name in ("In", "Out", "Util."):
            tile = QFrame()
            tile.setObjectName("tile")
            tile_layout = QVBoxLayout(tile)
            tile_layout.setContentsMargins(10, 7, 6, 7)
            tile_layout.setSpacing(1)
            caption = QLabel(name)
            caption.setObjectName("tileName")
            caption_row = QHBoxLayout()
            caption_row.setSpacing(5)
            if name in lines:  # its line in the graph
                caption_row.addWidget(line_mark(lines[name]), 0, Qt.AlignmentFlag.AlignVCenter)
            caption_row.addWidget(caption, 1)
            value = self.traffic[name] = QLabel("—")
            value.setObjectName("tileValue")
            tile_layout.addLayout(caption_row)
            tile_layout.addWidget(value)
            tiles.addWidget(tile, 1)
        #: And its counts under them: "MACs", "Broadcast", "Errors", "Speed".
        self.counts: dict[str, QLabel] = {}
        self.counts_box = QWidget()
        tiles = QHBoxLayout(self.counts_box)
        tiles.setContentsMargins(0, 0, 0, 0)
        tiles.setSpacing(6)
        for name in ("MACs", "Broadcast", "Errors", "Speed"):
            tile = QFrame()
            tile.setObjectName("tile")
            tile_layout = QVBoxLayout(tile)
            tile_layout.setContentsMargins(7, 7, 3, 7)
            tile_layout.setSpacing(1)
            caption = QLabel(name)
            caption.setObjectName("tileName")
            value = self.counts[name] = QLabel("—")
            value.setObjectName("tileCount")
            tile_layout.addWidget(caption)
            tile_layout.addWidget(value)
            tiles.addWidget(tile, 1)
        # The port's config.
        self.config_text = WrapText()
        self.config_text.setObjectName("configText")
        fonts.use_mono(self.config_text)
        config_title = QLabel("CONFIG")
        config_title.setObjectName("section")
        config_note = QLabel("rebuilt from SNMP")
        config_note.setObjectName("tileName")
        config_note.setToolTip("From what SNMP tells (IF-MIB, VLAN and trunk tables), "
                               "not the switch's running-config")
        config_head = QHBoxLayout()
        config_head.addWidget(config_title)
        config_head.addStretch(1)
        config_head.addWidget(config_note)
        #: The cards that fold, hidden until opened: (button, what it hides, its name).
        self.folds: list[tuple[QToolButton, QWidget, str]] = []
        config_head.addWidget(self._fold_button(self.config_text, "config"))
        self.config_box = QWidget()
        config_layout = QVBoxLayout(self.config_box)
        config_layout.setContentsMargins(0, 0, 0, 0)
        config_layout.setSpacing(8)
        config_layout.addLayout(config_head)
        config_layout.addWidget(self.config_text)

        # The port's traffic live, under its fields.
        graph_title = QLabel("LIVE TRAFFIC")
        graph_title.setObjectName("section")
        graph_note = QLabel(f"{GRAPH_AVERAGE_SECONDS} s average · last {GRAPH_POINTS * GRAPH_SECONDS // 60} min")
        graph_note.setObjectName("tileName")
        graph_head = QHBoxLayout()
        graph_head.setSpacing(5)
        graph_head.addWidget(graph_title)
        graph_head.addStretch(1)
        graph_head.addWidget(graph_note)
        self.chart = TrafficChart()
        graph_body = QWidget()
        graph_head.addWidget(self._fold_button(graph_body, "live traffic"))
        legend = QHBoxLayout()  # which line is which
        legend.setSpacing(5)
        for name, color in TrafficChart.SERIES:
            key = QLabel(name)
            key.setObjectName("tileName")
            legend.addWidget(line_mark(color), 0, Qt.AlignmentFlag.AlignVCenter)
            legend.addWidget(key)
            legend.addSpacing(8)
        legend.addStretch(1)
        body_layout = QVBoxLayout(graph_body)
        body_layout.setContentsMargins(0, 0, 0, 0)
        body_layout.setSpacing(6)
        body_layout.addWidget(self.chart)
        body_layout.addLayout(legend)
        self.graph_box = QWidget()
        graph_layout = QVBoxLayout(self.graph_box)
        graph_layout.setContentsMargins(0, 0, 0, 0)
        graph_layout.setSpacing(4)
        graph_layout.addLayout(graph_head)
        graph_layout.addWidget(graph_body)

        # -- MAC address table card (every switch's) -----------------------------
        self.mac_search = QLineEdit()
        self.mac_search.setObjectName("search")
        self.mac_search.setPlaceholderText("Search IP, MAC, switch, port, VLAN, device or vendor")
        self.mac_search.setClearButtonEnabled(True)
        self._search_icon = QAction(self.mac_search)
        self.mac_search.addAction(self._search_icon, QLineEdit.ActionPosition.LeadingPosition)
        self.mac_search.textChanged.connect(self._filter_macs)
        # The clicked port's MACs only, until this chip is clicked.
        self.port_chip = PortChip()
        self.port_chip.setObjectName("portChip")
        self.port_chip.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextBesideIcon)
        self.port_chip.setLayoutDirection(Qt.LayoutDirection.RightToLeft)  # the × after the text
        self.port_chip.setIconSize(QSize(12, 12))
        self.port_chip.setCursor(Qt.CursorShape.PointingHandCursor)
        self.port_chip.clicked.connect(self.show_all_macs)
        self.port_chip.setVisible(False)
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
        self.mac_view.verticalHeader().setDefaultSectionSize(36)
        header_view = self.mac_view.horizontalHeader()
        header_view.setStretchLastSection(True)
        header_view.setHighlightSections(False)
        header_view.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        for column, width in enumerate((170, 130, 80, 150, 200, 200, 190)):
            header_view.resizeSection(column, width)
        header_view.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        self.mac_view.setColumnHidden(SWITCH_COLUMN, True)  # until there are two
        self.mac_view.clicked.connect(self._mac_clicked)
        self.status = QLabel("")
        self.status.setObjectName("muted")

        self._build_neighbors()
        self._build_port_table(
            "bandwidth", "Search port or description", BANDWIDTH_COLUMNS,
            (150, 150, 260, 100, 130, 130, 110), sort_column=6)
        self._build_port_table(
            "broadcast", "Search port or description", BROADCAST_COLUMNS,
            (150, 150, 300, 160, 120), sort_column=3)
        self._build_port_table(
            "inventory", "Search part, model or serial", INVENTORY_COLUMNS,
            (170, 250, 140, 200, 170, 300), sort_column=SWITCH_COLUMN)
        self._port_tables["inventory"]["view"].sortByColumn(SWITCH_COLUMN, Qt.SortOrder.AscendingOrder)
        self._inventory_shown: list | None = None
        self._build_port_table(
            "errors", "Search port or description", ERROR_COLUMNS,
            (150, 150, 260, 150, 150, 150, 120), sort_column=6)
        self._tables_card = self._build_tabs()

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
        layout = QVBoxLayout(content)
        # Never shorter than its cards: the page scrolls instead.
        layout.setSizeConstraint(QLayout.SizeConstraint.SetMinimumSize)
        layout.setContentsMargins(20, 16, 20, 20)
        layout.setSpacing(14)
        layout.addLayout(header)
        layout.addWidget(form)
        layout.addLayout(stats)
        layout.addWidget(self.panel_card)
        layout.addWidget(self._tables_card, 1)

        # -- port detail: at the right of the ports of the switch picked -----------
        # Laid by _place_detail, not a layout: it goes from one switch to another.
        self.detail_box = FloatingCard(content)
        stack = QVBoxLayout(self.detail_box)
        stack.setContentsMargins(0, 0, 0, 0)
        stack.setSpacing(CARD_GAP)
        # Three cards, the last two folded to their headings at first: the fields, the config, the traffic.
        self.detail_cards: list[QFrame] = []
        for parts in ((head, self.details, self.traffic_box, self.counts_box), (self.config_box,), (self.graph_box,)):
            card = QFrame()
            card.setObjectName("detailCard")
            card_layout = QVBoxLayout(card)
            card_layout.setContentsMargins(16, 12, 16, 16)
            card_layout.setSpacing(12)
            for part in parts:
                if isinstance(part, QLayout):
                    card_layout.addLayout(part)
                else:
                    card_layout.addWidget(part)
            stack.addWidget(card)
            self.detail_cards.append(card)
        self.detail_box.reshaped.connect(self._place_detail)
        #: The ports' zoom, every switch's.
        self._zoom = 1.0
        #: What stays in place on the screen while a port is picked from it.
        self._hold: QWidget | None = None
        # The page laid out anew (the window resized, a switch added): the
        # detail goes along with its switch, once everything is in place.
        self._settled = QTimer(self)
        self._settled.setSingleShot(True)
        self._settled.setInterval(0)
        self._settled.timeout.connect(self._place_detail)
        content.installEventFilter(self)
        for keys, act in ((("Ctrl++", "Ctrl+="), lambda: self.zoom_by(ZOOM_STEP)),
                          (("Ctrl+-",), lambda: self.zoom_by(1 / ZOOM_STEP)),
                          (("Ctrl+0",), lambda: self.set_zoom(1.0))):
            shortcut = QShortcut(self)
            shortcut.setKeys([QKeySequence(key) for key in keys])
            shortcut.activated.connect(act)
        self.apply_theme()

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
        dark = self._dark()
        c = self._colors = palette(dark)
        self.logo.setPixmap(logo_tile("swap", c, self.devicePixelRatioF()))
        self.button.setIcon(glyphs.icon("play", "#ffffff", 10, 8))
        for icon in (self._search_icon, self._neighbor_search_icon,
                     *(table["icon"] for table in self._port_tables.values())):
            icon.setIcon(glyphs.icon("search", c["muted"], 16))
        self.port_chip.setIcon(glyphs.icon("close", "#ffffff", 12))
        for section in self.sections.values():
            section.remove.setIcon(glyphs.icon("close", c["muted"], 14))
        self.detail_close.setIcon(glyphs.icon("close", c["muted"], 14))
        self._show_folds()
        self.notice.dark = dark
        self.hosts.set_colors(c)
        self._protocol_tag.colors = c
        for tab in self.tabs:
            tab.accent = c["accent"]
        self.community.set_colors(c)
        good = "#34d399" if dark else "#15803d"
        self.setStyleSheet(f"""
            QWidget#switchWindow {{ background: {c['bg']}; }}
            QWidget {{ font-size: 13px; color: {c['ink']}; }}
            QLabel {{ background: transparent; border: none; }}
            QLabel#muted {{ color: {c['muted']}; }}
            QLabel#brand {{ font-size: 18px; font-weight: 700; }}
            QLabel#fieldLabel, QLabel#legendText {{ font-size: 12px; font-weight: 500; }}
            QLabel#panelTitle {{ font-size: 17px; font-weight: 600; }}
            QLabel#cardTitle {{ font-size: 14px; font-weight: 600; }}
            QLabel#section {{ font-size: 11px; font-weight: 600; color: {c['muted']}; }}
            QLabel#portTitle {{ font-family: 'JetBrains Mono', Menlo, monospace; font-size: 15px;
                font-weight: 500; }}
            QTextEdit {{ background: transparent; border: none; padding: 0; }}
            QTextEdit#monoValue {{ font-family: 'JetBrains Mono', Menlo, monospace; font-size: 12px; }}
            QLabel#modelTag, QLabel#stackTag {{ background: {c['hover']}; border-radius: 6px;
                padding: 3px 8px; font-size: 12px; font-weight: 500; }}
            QLabel#stackTag {{ background: rgba(18, 183, 106, 26); color: {good}; }}
            QLabel#statCount {{ font-size: 18px; font-weight: 700; }}
            QLabel#statCount[none="true"] {{ color: {c['line']}; }}
            QLabel#countBadge {{ background: {c['hover']}; border-radius: 8px; padding: 2px 7px;
                font-size: 11px; font-weight: 600; }}
            QLabel#tabName {{ font-weight: 500; color: {c['muted']}; }}
            QLabel#tabName[on="true"] {{ font-weight: 600; color: {c['ink']}; }}
            QLabel#tileName {{ font-size: 11px; color: {c['muted']}; }}
            QLabel#tileCount {{ font-size: 12px; font-weight: 600; }}
            QLabel#tileValue {{ font-size: 13px; font-weight: 600; }}
            QTextEdit#configText {{ background: {c['canvas']}; border: 1px solid {c['border']};
                border-radius: 8px; padding: 8px 10px; font-size: 11px; }}
            QFrame#card {{ background: {c['surface']}; border: 1px solid {c['border']};
                border-radius: 12px; }}
            QFrame#detailCard {{ background: {c['surface']}; border: 1px solid {c['border']};
                border-radius: 10px; }}
            QFrame#tile {{ background: {c['canvas']}; border: none; border-radius: 7px; }}
            QFrame#divider {{ background: {c['border']}; border: none; }}
            QLineEdit#search, QFrame#chipField {{ padding: 0 10px;
                border: 1px solid {c['field']}; border-radius: 8px; background: {c['surface']};
                color: {c['ink']}; font-size: 13px; }}
            QFrame#chipField {{ padding: 0; }}
            QLineEdit#search {{ padding: 0 6px; background: {c['canvas']};
                border-color: {c['border']}; }}
            QLineEdit#chipEdit {{ background: transparent; border: none; padding: 0; }}
            QLineEdit#search:focus {{ border: 1px solid {c['accent']}; }}
            QToolButton#hostChip {{ background: {c['fill']}; color: {c['accent']}; border: none;
                border-radius: 6px; padding: 4px 8px; font-size: 12px; font-weight: 600;
                font-family: 'JetBrains Mono', Menlo, monospace; }}
            QToolButton#hostChip:hover {{ background: {c['select']}; }}
            QToolButton#runButton {{ background: {c['accent']}; color: white; border: none;
                border-radius: 8px; font-weight: 600; padding: 0 14px; }}
            QToolButton#runButton:hover {{ background: #1d4ed8; }}
            QToolButton#runButton:disabled {{ background: {c['border']}; color: {c['muted']}; }}
            QToolButton#portChip {{ background: {c['accent']}; color: #ffffff; border: none;
                border-radius: 6px; padding: 5px 10px; font-size: 12px; font-weight: 600; }}
            QToolButton#portChip:hover {{ background: #1d4ed8; }}
            QToolButton#removeButton {{ background: transparent; border: none; border-radius: 6px;
                padding: 6px; }}
            QToolButton#removeButton:hover {{ background: {c['hover']}; }}
            QScrollArea#pageScroll, QWidget#switchContent,
            QScrollArea#panelScroll,
            QScrollArea#panelScroll > QWidget {{
                background: transparent; border: none; }}
            QTableView#macTable {{ background: {c['surface']}; color: {c['ink']}; border: none;
                selection-background-color: {c['select']}; selection-color: {c['selected_ink']};
                outline: none; }}
            QTableView#macTable::item {{ border-bottom: 1px solid {c['border']}; padding: 0 17px; }}
            QTableView#macTable::item:selected {{ background: {c['select']}; color: {c['selected_ink']}; }}
            QTableView#macTable QHeaderView {{ background: {c['canvas']}; border: none; }}
            QTableView#macTable QHeaderView::section {{ background: {c['canvas']}; color: {c['muted']};
                border: none; border-bottom: 1px solid {c['border']}; padding: 9px 20px;
                font-size: 12px; font-weight: 500; }}
            QScrollBar {{ background: transparent; border: none; }}
            QScrollBar:vertical {{ width: 10px; }}
            QScrollBar:horizontal {{ height: 10px; }}
            QScrollBar::handle {{ background: {c['field']}; border-radius: 3px; margin: 2px; }}
            QScrollBar::handle:vertical {{ min-height: 30px; }}
            QScrollBar::handle:horizontal {{ min-width: 30px; }}
            QScrollBar::add-line, QScrollBar::sub-line {{ width: 0; height: 0; }}
            QScrollBar::add-page, QScrollBar::sub-page {{ background: transparent; }}
        """)
        self._fill_kind_legend()
        self.chart.colors = c
        self.chart.update()
        if self.sections:
            if self.panel is not None and self.panel.current is not None:
                self._shown = None  # the state's colours are the theme's
                self._show_port(self.panel.current)

    # --- the port detail's card ---

    def _open_detail(self) -> None:
        """The detail beside the ports, its port scrolled out from under it."""
        self.detail_box.show()
        self._place_detail()
        self._show_current()

    def _show_current(self) -> None:
        """Scroll the panel sideways to the picked port, if it's off it."""
        section = self._active
        port = section.panel.current if section is not None else None
        rect = section.panel.rect_of(port) if port is not None else None
        if rect is not None:
            centre = rect.center().toPoint()
            margin = math.ceil(rect.width() / 2) + 4
            section.scroll.ensureVisible(centre.x(), centre.y(), margin, 0)

    def close_detail(self) -> None:
        """Put the card away; its port stays picked."""
        focused = QApplication.focusWidget()
        if focused is not None and self.detail_box.isAncestorOf(focused):
            # Left to Qt, the focus goes to some field and the page scrolls to it.
            self._page.setFocus()
        self.detail_box.hide()
        self._make_room(None, 0, 0, 0)

    def _forget_port(self) -> None:
        """No port picked: its details gone, not only out of sight."""
        self.close_detail()
        self._clear_details()

    def _drop_port_of(self, ip: str) -> None:
        """The graph and the MAC table off a port of `ip` that's gone."""
        if self._graph_ip == ip:
            self._reset_graph()
        if self.mac_proxy.port is not None and self.mac_proxy.port[0] == ip:
            self.show_all_macs()

    def _fold_button(self, body: QWidget, name: str) -> QToolButton:
        """The button of a card's heading that shows or hides `body`."""
        button = QToolButton()
        button.setObjectName("removeButton")
        button.setIconSize(QSize(14, 14))
        button.setCursor(Qt.CursorShape.PointingHandCursor)
        button.clicked.connect(lambda: self._fold(body, not body.isHidden()))
        self.folds.append((button, body, name))
        body.setVisible(False)
        return button

    def _fold(self, body: QWidget, hidden: bool) -> None:
        """It stays so for the next ports picked."""
        body.setVisible(not hidden)
        self._show_folds()
        self._place_detail()

    def _show_folds(self) -> None:
        for button, body, name in self.folds:
            hidden = body.isHidden()
            button.setIcon(glyphs.icon("chevron" if hidden else "chevronup", self._colors["muted"], 14))
            button.setToolTip(f"{'Show' if hidden else 'Hide'} {name}")
            button.setAccessibleName(button.toolTip())

    def _place_detail(self) -> None:
        """The detail at the right end of its switch's section, its top in
        line with the ports', and the room it takes kept free: beside the
        ports, and under the legend, or under the ports if the legend would
        run into it or another switch comes next."""
        section = self._active
        if self.detail_box.isHidden() or section is None:
            return
        content = self._page.widget()
        height = self.detail_box.fitting_height(DETAIL_WIDTH)
        end = section.mapTo(content, QPoint(section.width() - SECTION_PAD, 0)).x()
        # Within what shows of the page too: it never scrolls sideways, and
        # a window narrower than its content would cut the detail.
        x = min(end, self._page.viewport().width() - DETAIL_MARGIN) - DETAIL_WIDTH
        legend = self.legend.sizeHint()
        left = self.legend.mapTo(content, QPoint(0, 0)).x()
        last = section is list(self.sections.values())[-1]
        beside = last and left + legend.width() - SECTION_PAD + DETAIL_GAP <= x
        self._make_room(section, end - x + DETAIL_GAP, 0 if beside else height,
                        height - section.scroll.minimumHeight() - legend.height() if beside else 0)
        if beside:  # the side scroll bar came or went: the ports' height with it
            self._make_room(section, end - x + DETAIL_GAP, 0,
                            height - section.scroll.minimumHeight() - legend.height())
        self.detail_box.setGeometry(x, section.scroll.mapTo(content, QPoint(0, 0)).y(),
                                    DETAIL_WIDTH, height)

    def _make_room(self, section: SwitchSection | None, width: int, height: int, under: int) -> None:
        """Keep `width` × `height` free beside `section`'s ports (no other's),
        and `under` the legend."""
        for other in self.sections.values():
            other.make_room(*((width, height) if other is section else (0, 0)))
        under = max(0, under)
        if self._under_legend.sizeHint().height() != under:
            self._under_legend.changeSize(0, under, QSizePolicy.Policy.Minimum, QSizePolicy.Policy.Fixed)
            self.panel_card.layout().invalidate()
        self._lay_out()

    def _lay_out(self) -> None:
        """Put everything in its place now, not at the next event."""
        for section in self.sections.values():
            section.layout().activate()
        self.panel_card.layout().activate()
        self._page.widget().layout().activate()
        QApplication.sendEvent(self._page, QEvent(QEvent.Type.LayoutRequest))  # its scroll bar

    def _top_of(self, widget: QWidget) -> int:
        """Where `widget` starts on the screen."""
        return widget.mapTo(self._page.viewport(), QPoint(0, 0)).y()

    # --- the ports' zoom ---

    def zoom_by(self, factor: float, section: SwitchSection | None = None,
                at: QPointF | None = None) -> None:
        self.set_zoom(self._zoom * factor, section, at)

    def set_zoom(self, zoom: float, section: SwitchSection | None = None,
                 at: QPointF | None = None) -> None:
        """Every switch's ports larger or smaller; what's `at` a point of
        `section`'s panel stays there, under the mouse."""
        zoom = max(ZOOM_MIN, min(ZOOM_MAX, zoom))
        if abs(zoom - 1) < 0.02:
            zoom = 1.0
        if zoom == self._zoom:
            return
        self._zoom = zoom
        if section is not None:
            before = section.panel.size()
            screen = section.panel.mapTo(self._page.viewport(), at.toPoint())
        for other in self.sections.values():
            other.panel.set_zoom(zoom)
            if other.info is not None:
                other.fit(self._bar_room())
        self._lay_out()
        self._place_detail()
        if section is None:
            self._show_current()
            return
        after = section.panel.size()
        spot = QPoint(round(at.x() * after.width() / max(1, before.width())),
                      round(at.y() * after.height() / max(1, before.height())))
        moved = section.panel.mapTo(self._page.viewport(), spot) - screen
        for bar, by in ((section.scroll.horizontalScrollBar(), moved.x()),
                        (self._page.verticalScrollBar(), moved.y())):
            bar.setValue(bar.value() + by)

    def _hover_text(self, port: PortInfo) -> str:
        """The port's tooltip, unless its card, saying more, is open there."""
        current = self.panel.current if self.panel else None
        return "" if port is current and not self.detail_box.isHidden() else self._tooltip(port)

    # --- the community each switch answers to ---

    def _remembered(self) -> dict[str, str]:
        text = getattr(self._settings, "switch_communities", "") or ""
        pairs = (line.split(" ", 1) for line in text.splitlines() if " " in line)
        return {ip: community for ip, community in pairs if community}

    def _remember(self, ip: str, community: str) -> None:
        """Save the community `ip` answered to, and list it first in the field."""
        names = self.community.names
        if community in names and names[0] != community:
            self.community.set_names([community] + [name for name in names if name != community])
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

    def _communities_for(self, ip: str, typed: list[str], changed: bool = False) -> list[str]:
        """The typed communities, the one `ip` answered to last time first
        (even if it's no longer typed: it worked), or last when they've just
        been `changed`: the new ones are to be used from now on."""
        known = self._remembered().get(ip)
        if not known:
            return typed
        if changed:
            return typed if known in typed else typed + [known]
        return [known] + [name for name in typed if name != known]

    # --- the switches shown ---

    def _add_section(self, ip: str) -> SwitchSection:
        section = SwitchSection(ip)
        section.remove.setIcon(glyphs.icon("close", self._colors["muted"], 14))
        section.panel.describe = self._hover_text
        section.panel.selected.connect(lambda port, s=section: self._select(s, port))
        section.panel.reclicked.connect(lambda port, s=section: self._reclick(s, port))
        section.panel.missed.connect(self.close_detail)
        section.panel.zoom_requested.connect(lambda by, at, s=section: self.zoom_by(by, s, at))
        section.panel.set_zoom(self._zoom)
        section.remove_requested.connect(self.remove_switch)
        section.scroll.installEventFilter(self)  # refit the ports when its width changes
        section.scroll.viewport().installEventFilter(self)  # clicks beside the panel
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
        if self._active is section:
            self._active = next(iter(self.sections.values()), None)
            self._forget_port()
        section.scroll.removeEventFilter(self)
        section.scroll.viewport().removeEventFilter(self)
        self._sections_box.removeWidget(section)
        section.hide()
        section.deleteLater()
        self._drop_port_of(ip)
        self._after_sections_changed()
        self._fill_macs()
        self._update_counts()
        self._update_status()
        if not self.sections:
            self._poll_timer.stop()

    def _after_sections_changed(self) -> None:
        empty = not self.sections
        self._empty.setVisible(empty)
        self.empty_title.setVisible(empty)
        self.legend.setVisible(not empty)
        self.hosts.set_chips(list(self.sections))
        for section in self.sections.values():  # one alone goes by its chip
            section.remove.setVisible(self._multi())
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
        for name in ("thread", "poll_thread", "inventory_thread"):
            thread = getattr(section, name)
            if thread is not None:
                thread.done.disconnect()
                retire(thread)
                setattr(section, name, None)

    # --- loading ---

    def start(self) -> None:
        """Add the switches typed under the ones shown and read them (one
        already shown is read again); with nothing typed, read them all again.
        With the community changed, with the new one."""
        hosts = parse_hosts(self.host.text())
        if not hosts and not self.sections:
            self._complain("✗ Type a switch's IP address.")
            return
        for ip in hosts:
            try:
                if ipaddress.ip_address(ip).version != 4:
                    raise ValueError
            except ValueError:
                self._complain(f"✗ \"{ip}\" is not an IPv4 address.")
                return
        self.community.commit()
        communities = self.community.names
        if not communities:
            self._complain("✗ Type an SNMP community.")
            return
        self._communities = list(communities)
        self.host.clear()  # ready for the next one
        changed, self._community_changed = self._community_changed, False
        if changed:
            self.community_typed.emit(", ".join(communities))
        added = None
        for ip in hosts or list(self.sections):
            section = self.sections.get(ip)
            if section is None:
                section = added = self._add_section(ip)
            section.inventory_due = 0.0
            section.error = ""  # the last scan's
            section.scanning = True
            if changed:  # not with the old one, under way or not
                self._stop_threads(section)
            if section.info is None:
                section.subtitle.setText(f"{ip} · reading over SNMP…")
            self._read(section, changed)
        if changed:
            self._arp_at = -math.inf
        self._read_arp()
        self._update_status()
        if added is not None:  # show the new panel, at the bottom
            QTimer.singleShot(0, lambda: self._reveal(added))

    def _reveal(self, section: SwitchSection) -> None:
        try:
            if section.ip in self.sections:
                self._page.ensureWidgetVisible(section, 0, 40)
        except RuntimeError:  # the window closed meanwhile
            pass

    def _read(self, section: SwitchSection, changed: bool = False) -> None:
        """Read (again) all of one switch's ports, MACs and neighbours."""
        if section.thread is not None:
            return
        thread = track(SwitchPanelThread(section.ip,
                                         self._communities_for(section.ip, self._communities, changed)))
        thread.done.connect(self._read_done)
        section.thread = thread
        thread.start()
        self._update_busy()

    def _read_done(self, info: SwitchInfo) -> None:
        if info.ip in self.sections:  # not removed meanwhile
            self.show_info(info)

    def _update_busy(self) -> None:
        self.button.setEnabled(not any(s.thread is not None for s in self.sections.values()))

    def _complain(self, text: str) -> None:
        self.status.setText(text)
        self.notice.say(text, "error")
        self.notice.show()

    def _update_status(self) -> None:
        lines, notes = [], []
        for section in self.sections.values():
            prefix = f"{section.name}: " if self._multi() else ""
            if section.error:
                lines.append(f"✗ {section.ip}: {section.error}.")
                notes.append((lines[-1], "error"))
            elif section.info is not None:
                info = section.info
                version = "v2c" if info.version == switch_ports.VERSION_2C else "v1"
                lines.append(f"{prefix}{len(info.ports)} ports · SNMP{version} · "
                             f"{len(info.mac_table)} MACs learned")
            elif section.thread is not None:
                lines.append(f"Reading the ports of {section.ip} over SNMP…")
            if section.thread is not None and not section.error and (section.scanning or section.info is None):
                notes.append((f"Reading the ports of {section.ip} over SNMP…", "busy"))
        self.status.setText(lines[0] if len(lines) == 1 else f"{len(lines)} switches" if lines else "")
        self.status.setToolTip("\n".join(lines))
        if notes:
            notes.sort(key=lambda note: note[1] != "error")
            self.notice.say(notes[0][0], notes[0][1], "\n".join(text for text, _ in notes[1:]))
        self.notice.setVisible(bool(notes))

    def _keep_scroll(self) -> Callable[[], None]:
        """Note where the page and the MAC table are scrolled; the returned
        function puts them back (a refresh must not jump to the top)."""
        # The views, not their bars: those are Qt's own, and PyQt isn't told
        # when they're deleted.
        views = [self._page, self.mac_view]
        values = [view.verticalScrollBar().value() for view in views]

        def restore() -> None:
            try:
                for view, value in zip(views, values):
                    view.verticalScrollBar().setValue(value)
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
        section.scanning = False
        self._update_busy()
        if info.error and not info.ports:
            section.error = info.error
            if section.info is None:
                section.subtitle.setText(f"{info.ip} · ✗ {info.error}")
            self._update_status()
            return
        section.error = ""
        section.info = info
        if info.community:
            self._remember(info.ip, info.community)
        self._mark_errors(section, time.monotonic())
        section.show_model(info)
        kinds = {port.if_index: kind for port in info.ports + info.lags
                 if (kind := device_kind(port, self._vendor_lookup))}
        section.panel.set_ports(info, kinds)
        section.fit(self._bar_room())
        self._update_counts()
        self._update_status()
        self._fill_macs()
        if section is self._active:
            if section.panel.current is not None:
                self._show_port(section.panel.current)
            else:
                self._forget_port()
                self._drop_port_of(info.ip)
        section.last_full = time.monotonic()
        self._read_arp()
        self._restart_live()

    def _update_counts(self) -> None:
        """The cards over the panels: every switch's ports together."""
        counts = {state: 0 for state in STATE_LABELS}
        for section in self.sections.values():
            for port in section.info.ports if section.info else []:
                counts[port.state] += 1
        for state, card in self.stats.items():
            card.set_count(counts[state])
        self._fill_kind_legend()

    def _fill_kind_legend(self) -> None:
        """Name the device icons on the panels; left alone when they're the
        same ones in the same colour."""
        kinds = {kind for section in self.sections.values() for kind in section.panel.kinds.values()}
        shown = (self._colors["ink"], *(kind for kind in KINDS if kind in kinds))
        if shown == self._legend_shown:
            return
        self._legend_shown = shown
        while self._kind_legend.count():
            widget = self._kind_legend.takeAt(0).widget()
            widget.hide()
            widget.deleteLater()
        for n, kind in enumerate(shown[1:]):
            glyph, label = KINDS[kind]
            icon, text, entry = QLabel(), QLabel(label), QWidget()
            icon.setPixmap(glyphs.pixmap(glyph, shown[0], 16))
            text.setObjectName("legendText")
            row = QHBoxLayout(entry)
            row.setContentsMargins(0, 0, 0, 0)
            row.setSpacing(6)
            row.addWidget(icon)
            row.addWidget(text)
            self._kind_legend.addWidget(entry, *divmod(n, LEGEND_COLUMNS),
                                        Qt.AlignmentFlag.AlignLeft)

    # --- live refresh ---

    def _restart_live(self) -> None:
        if any(s.info is not None for s in self.sections.values()) and not self._poll_timer.isActive():
            self._poll_timer.start(POLL_SECONDS * 1000)
        self._read_inventories()

    def _read_inventories(self) -> None:
        """Read the parts of the switches whose turn it is."""
        for section in self.sections.values():
            if (section.info is None or section.inventory_thread is not None
                    or time.monotonic() < section.inventory_due):
                continue
            thread = track(InventoryThread(section.ip, section.info.community, section.info.version))
            thread.done.connect(self._inventory_done)
            section.inventory_thread = thread
            thread.start()

    def _inventory_done(self, ip: str, parts: list | None) -> None:
        section = self.sections.get(ip)
        if section is None:
            return
        section.inventory_thread = None
        section.inventory_due = time.monotonic() + (
            INVENTORY_RETRY_SECONDS if parts is None else INVENTORY_SECONDS)
        if parts is not None or section.inventory is None:
            section.inventory = parts or []
        self._fill_inventory()

    def _poll(self) -> None:
        """Per switch, one quick poll, or the full re-read once a minute;
        never two at once for the same switch."""
        self._read_inventories()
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
            section.panel.kinds = {port.if_index: kind for port in section.info.ports + section.info.lags
                                   if (kind := device_kind(port, self._vendor_lookup))}
            self._update_counts()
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
                    section.fit(self._bar_room())
        if event.type() == QEvent.Type.MouseButtonPress and any(
                obj is section.scroll.viewport() for section in self.sections.values()):
            self.close_detail()  # beside a panel narrower than its card
        if obj is self._page.widget() and event.type() == QEvent.Type.Resize:
            narrow = self._page.viewport().width() < NARROW_TABS
            for tab, names in zip(self.tabs, TAB_NAMES):
                tab.name.setText(names[narrow])
        if obj is self._page.widget() and event.type() in (QEvent.Type.Resize, QEvent.Type.LayoutRequest):
            self._settled.start()
        return False

    def _bar_room(self) -> int:
        """The width the page's scroll bar would take if it came now. The
        boxes are sized without it, shown or not: taller ones could bring the
        bar, which narrows them, which takes it away again, without end."""
        bar = self._page.verticalScrollBar().sizeHint().width()
        return max(0, min(bar, self._page.widget().width() - (self._page.width() - bar)))

    # --- MAC table ---

    def _read_arp(self) -> None:
        """Read the core's ARP table, unless that was done just now."""
        if (self._arp_sources is None or self._arp_thread is not None
                or time.monotonic() - self._arp_at < ARP_SECONDS):
            return
        self._arp_at = time.monotonic()
        routers = [(ip, self._communities_for(ip, self._communities))
                   for ip in self._arp_sources(list(self.sections))]
        if not routers:
            return
        self._arp_thread = track(ArpThread(routers))
        self._arp_thread.done.connect(self._arp_read)
        self._arp_thread.start()

    def _arp_read(self, arp: dict[str, list[str]]) -> None:
        thread, self._arp_thread = self._arp_thread, None
        if thread is not None:
            retire(thread)
        if not arp or arp == self._arp:
            return  # no answer this time: what was read before still stands
        self._arp = arp
        restore = self._keep_scroll()
        self._fill_macs()
        restore()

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
                ips = self._arp.get(entry.mac, [])
                more = f" +{len(ips) - MOST_IPS}" if len(ips) > MOST_IPS else ""
                cells = [section.name, entry.port, "" if entry.vlan is None else str(entry.vlan),
                         ", ".join(ips[:MOST_IPS]) + more or "—", entry.mac, self._device_lookup(entry.mac) or "—",
                         self._vendor_lookup(entry.mac) or "—", aliases.get(entry.if_index, "")]
                items = [QStandardItem(text) for text in cells]
                items[SWITCH_COLUMN].setData((switch_order, *port_order), Qt.ItemDataRole.UserRole)
                items[SWITCH_COLUMN].setData(section.ip, Qt.ItemDataRole.UserRole + 1)
                items[PORT_COLUMN].setData((*port_order, switch_order), Qt.ItemDataRole.UserRole)
                items[PORT_COLUMN].setData(entry.if_index, Qt.ItemDataRole.UserRole + 1)
                items[2].setData(entry.vlan if entry.vlan is not None else -1, Qt.ItemDataRole.UserRole)
                items[IP_COLUMN].setData(_ip_key(ips[0]) if ips else (256,), Qt.ItemDataRole.UserRole)
                items[IP_COLUMN].setData(" ".join(ips), Qt.ItemDataRole.UserRole + 1)
                items[IP_COLUMN].setToolTip("\n".join(ips[:40]) if len(ips) > 1 else "")
                for item in items[1:5]:
                    item.setFont(mono)
                self.mac_model.appendRow(items)
        self.mac_view.setSortingEnabled(True)
        self._filter_macs(self.mac_search.text())
        self._fill_neighbors()
        self._fill_port_tables()
        self._fill_inventory()

    def _filter_macs(self, text: str | None = None) -> None:
        if text is not None:
            self.mac_proxy.set_text(text)
        shown, total = self.mac_proxy.rowCount(), self.mac_model.rowCount()
        self.mac_count.setText(str(total) if shown == total else f"{shown} / {total}")
        self.mac_count.setToolTip(f"{shown} of {total} MACs shown")
        self._update_shown()

    def _filter_port(self, section: SwitchSection, port: PortInfo) -> None:
        """The MAC table shows `port`'s MACs only."""
        name = f"{section.name} {port.name}" if self._multi() else port.name
        self.port_chip.setText(f"Port {name}")
        self.port_chip.setToolTip(f"Showing the MACs of {name} only: click to show every port's")
        self.mac_proxy.set_port((section.ip, port.if_index))
        self._show_chip()
        self._filter_macs()

    def _reclick(self, section: SwitchSection, port: PortInfo) -> None:
        """The selected port clicked again: its card away, and every MAC in
        the table; once more, both back."""
        if self.detail_box.isHidden():
            self._open_detail()
            self._filter_port(section, port)
        else:
            self.close_detail()
            self.show_all_macs()

    def show_all_macs(self) -> None:
        """Every port's MACs again (the chip's ×)."""
        self.mac_proxy.set_port(None)
        self._show_chip()
        self._filter_macs()

    # --- LLDP / CDP neighbours ---

    def _build_neighbors(self) -> None:
        """Every switch's LLDP / CDP neighbours, one row each."""
        self.neighbor_search = QLineEdit()
        self.neighbor_search.setObjectName("search")
        self.neighbor_search.setPlaceholderText("Search neighbor, port, IP or platform")
        self.neighbor_search.setClearButtonEnabled(True)
        self._neighbor_search_icon = QAction(self.neighbor_search)
        self.neighbor_search.addAction(self._neighbor_search_icon,
                                       QLineEdit.ActionPosition.LeadingPosition)
        self.neighbor_search.textChanged.connect(self._filter_neighbors)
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
        view.verticalHeader().setDefaultSectionSize(36)
        header = view.horizontalHeader()
        header.setStretchLastSection(True)
        header.setHighlightSections(False)
        header.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        for column, width in enumerate((170, 150, 230, 180, 170, 320, 90)):
            header.resizeSection(column, width)
        header.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        view.setColumnHidden(SWITCH_COLUMN, True)  # until there are two
        view.clicked.connect(self._neighbor_clicked)
        self._protocol_tag = TagDelegate(view)
        view.setItemDelegateForColumn(len(NEIGHBOR_COLUMNS) - 1, self._protocol_tag)
        #: Why there are none, when there are none.
        self.neighbor_status = QLabel("", self)
        self.neighbor_status.hide()

    def _build_tabs(self) -> QFrame:
        """The six tables in one card: a tab each with how many rows it
        has, the search of the one shown, and a line under it."""
        ports = self._port_tables
        self._pages = [
            ("LLDP / CDP neighbors", "neighbor", self.neighbor_view, self.neighbor_search),
            ("MAC address table", "MAC", self.mac_view, self.mac_search),
            ("Speed / bandwidth", "port", ports["bandwidth"]["view"], ports["bandwidth"]["search"]),
            ("Broadcast storm", "port", ports["broadcast"]["view"], ports["broadcast"]["search"]),
            ("Inventory", "part", ports["inventory"]["view"], ports["inventory"]["search"]),
            ("Traffic errors", "port", ports["errors"]["view"], ports["errors"]["search"])]
        self.tabs = [Tab(title) for title, *_ in self._pages]
        self.neighbor_count, self.mac_count = self.tabs[0].badge, self.tabs[1].badge
        for key, tab in zip(("bandwidth", "broadcast", "inventory", "errors"), self.tabs[2:]):
            ports[key]["count"] = tab.badge
        bar = QHBoxLayout()
        bar.setContentsMargins(20, 0, 20, 0)
        bar.setSpacing(14)
        group = QButtonGroup(self)
        for n, tab in enumerate(self.tabs):
            group.addButton(tab, n)
            bar.addWidget(tab)
        bar.addStretch(1)
        bar.addWidget(self.port_chip)
        self._searches, self._tables = QStackedWidget(), QStackedWidget()
        for _, _, view, search in self._pages:
            self._searches.addWidget(search)
            self._tables.addWidget(view)
        self._searches.setFixedHeight(32)
        # Gives way to the port's chip in a narrow window, whose page would
        # else be wider than it.
        self._searches.setMinimumWidth(48)
        self._searches.setMaximumWidth(300)
        self._searches.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        bar.addWidget(self._searches, 100)
        group.idClicked.connect(self._show_tab)
        self.shown = QLabel()
        self.shown.setObjectName("muted")
        foot = QHBoxLayout()
        foot.setContentsMargins(20, 9, 20, 10)
        foot.addWidget(self.shown, 1)
        foot.addWidget(self.status)
        line = QFrame()
        line.setObjectName("divider")
        line.setFixedHeight(1)
        card = QFrame()
        card.setObjectName("card")
        # A set height: the rows change every poll, and the page under a
        # scrolled reader mustn't grow or shrink with them.
        card.setMinimumHeight(380)
        layout = QVBoxLayout(card)
        layout.setContentsMargins(1, 1, 1, 1)
        layout.setSpacing(0)
        layout.addLayout(bar)
        layout.addWidget(line)
        layout.addWidget(self._tables, 1)
        layout.addLayout(foot)
        self.tabs[0].setChecked(True)
        self._show_tab(0)
        return card

    def _show_tab(self, n: int) -> None:
        self._searches.setCurrentIndex(n)
        self._tables.setCurrentIndex(n)
        self._show_chip()
        self._update_shown()

    def _show_chip(self) -> None:
        """The port's chip belongs to the MAC table, the one it narrows."""
        self.port_chip.setVisible(self.mac_proxy.port is not None and self._tables.currentIndex() == 1)

    def _update_shown(self) -> None:
        """The line under the table shown: how many rows, and what of them."""
        if not hasattr(self, "shown"):
            return
        at = self._tables.currentIndex()
        _, noun, view, _ = self._pages[at]
        shown, total = view.model().rowCount(), view.model().sourceModel().rowCount()
        text = f"Showing {shown} of {total} {noun}{'s' if total != 1 else ''}" if total else ""
        note = (self.neighbor_status, None, *(table["status"] for table in self._port_tables.values()))[at]
        self.shown.setText(" · ".join(part for part in (text, note.text() if note else "") if part))

    def _mark_rows(self) -> None:
        """Select the port shown in the tables that have a row for it."""
        port = self.panel.current if self.panel else None
        views = [self.neighbor_view] + [table["view"] for table in self._port_tables.values()]
        for view in views:
            model, found = view.model(), None
            for row in range(model.rowCount()) if port else ():
                if (model.index(row, SWITCH_COLUMN).data(Qt.ItemDataRole.UserRole + 1) == self._active.ip
                        and model.index(row, PORT_COLUMN).data(Qt.ItemDataRole.UserRole + 1)
                        == port.if_index):
                    found = row
                    break
            if found is None:
                view.clearSelection()
            elif not view.selectionModel().isRowSelected(found, QModelIndex()):
                view.selectRow(found)

    def _build_port_table(self, key: str, placeholder: str,
                          columns: tuple[str, ...], widths: tuple[int, ...],
                          sort_column: int) -> None:
        """A searchable table of one row per port; a click on a
        row selects that port on the panel."""
        if not hasattr(self, "_port_tables"):
            self._port_tables: dict[str, dict] = {}
        search = QLineEdit()
        search.setObjectName("search")
        search.setPlaceholderText(placeholder)
        search.setClearButtonEnabled(True)
        icon = QAction(search)
        search.addAction(icon, QLineEdit.ActionPosition.LeadingPosition)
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
        view.verticalHeader().setDefaultSectionSize(36)
        header = view.horizontalHeader()
        header.setStretchLastSection(True)
        header.setHighlightSections(False)
        header.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        for column, width in enumerate(widths):
            header.resizeSection(column, width)
        header.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        view.setColumnHidden(SWITCH_COLUMN, True)  # until there are two
        status = QLabel("", self)
        status.hide()
        table = {"model": model, "proxy": proxy, "view": view, "search": search,
                 "icon": icon, "status": status}
        self._port_tables[key] = table
        search.textChanged.connect(lambda text: self._filter_port_table(key, text))
        view.clicked.connect(lambda index: self._port_row_clicked(proxy, index))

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
                ("—" if pps is None else f"{pps:,.0f} packets/s", -1 if pps is None else pps),
                ("Storm" if storm else "Normal" if pps is not None else "—", (storm, pps or 0)),
            ], STATE_COLORS[STORM] if storm else ""))
        return rows

    def _error_rows(self, section: SwitchSection) -> list[tuple[PortInfo, list[tuple[str, object]], str]]:
        """Each linked port's errors, and those of the others that have had
        some: (port, [(text, sort key)], colour). The ones still coming first."""
        rows = []
        for port in section.info.ports + section.info.lags:
            total = port.in_errors + port.out_errors
            if not port.oper_up and not total:
                continue
            gain = section.error_gain.get(port.if_index, 0)
            rows.append((port, [
                (f"{port.in_errors:,} packets", port.in_errors),
                (f"{port.out_errors:,} packets", port.out_errors),
                (f"+{gain:,} packets" if gain else "0 packets", gain),
                ("Rising" if gain else "Past errors" if total else "Clean", (gain, total)),
            ], STATE_COLORS[ERROR] if gain else ""))
        return rows

    def _fill_port_tables(self) -> None:
        if not hasattr(self, "_port_tables"):
            return
        self._fill_port_table("bandwidth", self._bandwidth_rows)
        self._fill_port_table("broadcast", self._broadcast_rows)
        self._fill_port_table("errors", self._error_rows)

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
                    item.setData(QBrush(QColor(color)) if color else None, Qt.ItemDataRole.ForegroundRole)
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
        table["count"].setToolTip(f"{shown} of {total} {'parts' if key == 'inventory' else 'ports'} shown")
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
        elif key == "errors":
            rising = sum(1 for row in range(total) if table["model"].item(row, 6).text() == "Rising")
            table["status"].setText(
                "" if not total else
                f"{rising} port(s) with new errors in the last {ERROR_HOLD_SECONDS // 60} min" if rising else
                f"No new errors in the last {ERROR_HOLD_SECONDS // 60} min")
        elif key == "inventory":
            read = [section for section in self.sections.values() if section.info is not None]
            table["status"].setText(
                "Reading the inventory…" if any(section.inventory is None for section in read) else
                "The switch shares no inventory over SNMP (ENTITY-MIB)" if read and not total else "")
        else:
            percents = [table["model"].item(row, 6).data(Qt.ItemDataRole.UserRole)
                        for row in range(table["model"].rowCount())]
            busy = sum(1 for percent in percents if percent >= BUSY_PERCENT)
            table["status"].setText(
                f"{busy} at {BUSY_PERCENT} % or more of their speed"
                if any(percent >= 0 for percent in percents) else
                "Measuring: traffic rates show after two polls")
        self._mark_rows()
        self._update_shown()

    def _fill_inventory(self) -> None:
        """Every switch's parts; one that lists none has its own model and
        serial, which the switch may give elsewhere. A transceiver's row
        goes with its port."""
        wanted = []
        for switch_order, section in enumerate(self.sections.values()):
            info = section.info
            if info is None:
                continue
            parts = section.inventory
            if not parts and (info.model or info.serial):
                parts = [switch_ports.Part(section.name, "Chassis", info.model, info.serial)]
            ports = {name: port.if_index for port in info.ports for name in (port.name, port.descr) if name}
            for order, part in enumerate(parts or []):
                wanted.append((section.ip, section.name, (switch_order, order), part, ports.get(part.name)))
        table = self._port_tables["inventory"]
        shown = [(*row[:3], astuple(row[3]), row[4]) for row in wanted]
        if shown != self._inventory_shown:  # else left as it is, its selection too
            self._inventory_shown = shown
            view, model = table["view"], table["model"]
            mono = fonts.mono(QFont(view.font()))
            view.setSortingEnabled(False)
            model.removeRows(0, model.rowCount())
            for ip, name, order, part, if_index in wanted:
                cells = (name, part.name, part.kind, part.model or "—", part.serial or "—", part.descr or "—")
                items = [QStandardItem(text) for text in cells]
                for item, text in zip(items, cells):
                    item.setData((text == "—", text.lower()), Qt.ItemDataRole.UserRole)
                    item.setToolTip(text if len(text) > 20 else "")
                items[SWITCH_COLUMN].setData(order, Qt.ItemDataRole.UserRole)
                items[SWITCH_COLUMN].setData(ip, Qt.ItemDataRole.UserRole + 1)
                items[PORT_COLUMN].setData(order, Qt.ItemDataRole.UserRole)
                items[PORT_COLUMN].setData(if_index, Qt.ItemDataRole.UserRole + 1)
                for column in (3, 4):
                    items[column].setFont(mono)
                model.appendRow(items)
            view.setSortingEnabled(True)
        self._filter_port_table("inventory", None)

    def _port_row_clicked(self, proxy, index: QModelIndex) -> None:
        """Show the port of the clicked row."""
        ip = proxy.index(index.row(), SWITCH_COLUMN).data(Qt.ItemDataRole.UserRole + 1)
        if_index = proxy.index(index.row(), PORT_COLUMN).data(Qt.ItemDataRole.UserRole + 1)
        section = self.sections.get(ip)
        info = section.info if section else None
        port = next((p for p in info.ports + info.lags if p.if_index == if_index), None) if info else None
        if port is not None:
            self._select_from_table(section, port)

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
                name_font = QFont(self.neighbor_view.font())
                name_font.setWeight(QFont.Weight.DemiBold)
                items[2].setFont(name_font)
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
        self._mark_rows()
        self._update_shown()

    def _neighbor_clicked(self, index: QModelIndex) -> None:
        """Show the port the clicked neighbour is heard on."""
        ip = self.neighbor_proxy.index(index.row(), SWITCH_COLUMN).data(Qt.ItemDataRole.UserRole + 1)
        if_index = self.neighbor_proxy.index(index.row(), 1).data(Qt.ItemDataRole.UserRole + 1)
        section = self.sections.get(ip)
        info = section.info if section else None
        port = next((p for p in info.ports + info.lags if p.if_index == if_index), None) if info else None
        if port is not None:
            self._select_from_table(section, port)

    def _mac_clicked(self, index: QModelIndex) -> None:
        """Show the port the clicked MAC was learned on."""
        ip = self.mac_proxy.index(index.row(), SWITCH_COLUMN).data(Qt.ItemDataRole.UserRole + 1)
        if_index = self.mac_proxy.index(index.row(), PORT_COLUMN).data(Qt.ItemDataRole.UserRole + 1)
        section = self.sections.get(ip)
        info = section.info if section else None
        port = next((p for p in info.ports + info.lags if p.if_index == if_index), None) if info else None
        if port is not None:
            self._select_from_table(section, port)

    # --- details ---

    def _select(self, section: SwitchSection, port: PortInfo) -> None:
        """A port clicked on one of the panels: only one is selected at a time."""
        for other in self.sections.values():
            if other is not section and other.panel.current is not None:
                other.panel.current = None
                other.panel.update()
        # The detail coming, or going from one switch to another, moves what's
        # under it: not what was clicked.
        held = self._hold or section
        top = self._top_of(held)
        self._active = section
        self._filter_port(section, port)
        self._show_port(port)
        self._open_detail()
        bar = self._page.verticalScrollBar()
        bar.setValue(bar.value() + self._top_of(held) - top)
        self._mark_rows()

    def _select_from_table(self, section: SwitchSection, port: PortInfo) -> None:
        """A port picked by its row in a table."""
        self._hold = self._tables_card
        try:
            section.panel.select(port)
        finally:
            self._hold = None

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
        elif section is not None and (kind := section.panel.kinds.get(port.if_index)) and kind != "lag":
            lines.append(KINDS[kind][1])
        return "\n".join(lines)

    def detail_rows(self) -> dict[str, str]:
        """{label: value} of the port detail shown (for tests)."""
        rows = {}
        for index in range(self.details.count()):
            cell = self.details.itemAt(index).widget()
            if cell is not None:
                rows[cell.findChild(QLabel).text()] = cell.findChild(WrapText).text()
        return rows

    def _clear_details(self) -> None:
        while self.details.count():
            item = self.details.takeAt(0)
            if item.widget():
                item.widget().hide()
                item.widget().deleteLater()
        self._shown = None

    def _add_row(self, label: str, value: str) -> None:
        """A field for the detail being worked out (see _show_port)."""
        self._rows.append((label, value))

    def _place_row(self, label: str, value: str) -> WrapText:
        """One field in the next row: label, then value."""
        index = self.details.count()
        cell = QWidget()
        layout = QHBoxLayout(cell)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(8)
        name = QLabel(label)
        name.setObjectName("muted")
        name.setFixedWidth(88)
        name.setWordWrap(True)
        name.setAlignment(Qt.AlignmentFlag.AlignTop)
        field = WrapText(value)
        field.setObjectName("monoValue" if label.startswith(MONO_FIELDS) else "value")
        layout.addWidget(name)
        layout.addWidget(field, 1)
        self.details.addWidget(cell, index, 0, Qt.AlignmentFlag.AlignTop)
        cell.show()  # now, not by the layout later: the card's height is asked for at once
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

    def _show_port(self, port: PortInfo) -> None:
        """Show `port`'s detail. Called again on every poll: when nothing
        it shows has changed, the grid is left alone (rebuilding it would
        shrink the page for a moment and scroll it back up)."""
        ip = self._active.ip if self._active else None
        if (ip, port.if_index) != (self._graph_ip, self._graph_port):
            self._follow_in_graph(port)
        # A Port-channel's, then each of its members'.
        members = [p for p in self.info.ports if p.lag_index == port.if_index] if port.is_lag else []
        config = "\n\n".join(map(switch_ports.port_config, [port, *members]))
        if self.config_text.text() != config:
            self.config_text.setText(config)
        state = port.state
        self._rows = []
        if self._multi():
            self._add_row("Switch", self._active.name)
        kind = self.panel.kinds.get(port.if_index, "")
        if kind and kind not in ("hub", "lag"):
            self._add_row("Type", KINDS[kind][1])
        heard = [n for n in self.info.neighbors if n.if_index == port.if_index] if self.info else []
        if port.neighbor:
            name, _, remote = port.neighbor.partition(" (")
            self._add_row("Neighbor", name)
            if remote:
                self._add_row("Remote port", remote.removesuffix(")"))
        if port.neighbor_ip:
            self._add_row("IP address", port.neighbor_ip)
        if heard and (about := " · ".join(x for x in (heard[0].platform, heard[0].protocol) if x)):
            self._add_row("Platform", about)
        speed = switch_ports.format_speed(port.speed_mbps)
        # The speed, the errors and the broadcasts are in the tiles.
        if port.oper_up and port.duplex == "half":  # usually a mismatch
            self._add_row("Duplex", "half")
        if not (port.oper_up and speed):
            self._add_row("Link", "up" if port.oper_up else
                          "down" if port.admin_up else "admin down (shutdown)")
        if port.alias:
            self._add_row("Description", port.alias)
        if port.trunk:
            native = port.native_vlan or port.vlan
            self._add_row("VLAN", "trunk" + (f" (native {native})" if native else ""))
        elif port.vlan:
            self._add_row("VLAN", str(port.vlan)
                          + (f" · voice {port.voice_vlan}" if port.voice_vlan else ""))
        if port.is_lag:
            self._add_row(f"Members ({len(port.members)})",
                          "\n".join(self._member_lines(port)) or "none on the panel")
        if port.lag:
            self._add_row("Port-channel", port.lag)
        known = [name for name in (self._device_lookup(mac) for mac in port.macs[:LIST_MACS])
                 if name]
        if known:
            self._add_row("Device", "\n".join(known))
        vendors = list(dict.fromkeys(v for v in (self._vendor_lookup(mac)
                                                 for mac in port.macs[:LIST_MACS]) if v))[:3]
        if vendors:
            self._add_row("Vendor", "\n".join(vendors))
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
        if port.broadcast_storm:
            self._add_row("Broadcast", f"storm in the last {STORM_HOLD_SECONDS} s")
        self._show_rates(port)
        self._show_counts(port)
        shown = (ip, port.if_index, port.name, state, tuple(self._rows))
        if shown == self._shown:
            return
        rows, self._rows = self._rows, None
        if (self._shown is not None and self._shown[:4] == shown[:4]
                and [label for label, _ in self._shown[4]] == [label for label, _ in rows]):
            # The same fields (a new traffic rate, say): change the text only.
            for index, (_, value) in enumerate(rows):
                cell = self.details.itemAt(index).widget()
                cell.findChild(WrapText).setText(value)
            self._shown = shown
            self._place_detail()
            return
        self._clear_details()
        self._shown = shown
        self.port_title.setText(port.name)
        self.port_pill.setText(STATE_LABELS[state])
        color = QColor(STATE_COLORS[state])
        ink = self._colors["muted"] if state in (NOT_CONNECTED, DISABLED) else (
            color.lighter(145) if self._dark() else color).name()
        self.port_pill.setStyleSheet(
            f"background: rgba({color.red()}, {color.green()}, {color.blue()}, 28); color: {ink};"
            " border-radius: 9px; padding: 3px 9px; font-size: 12px; font-weight: 600;")
        for label, value in rows:
            self._place_row(label, value)
        self._place_detail()

    def _show_rates(self, port: PortInfo) -> None:
        """The tiles: the graph's latest rates, so that the two agree (the
        poll of all the ports reads 0 between two refreshes of the switch's
        counters), and the poll's until the graph has some."""
        rates = self.rates.get(port.if_index, (None, None))
        if self.graph_in and self.graph_out:
            rates = self.graph_in[-1][1], self.graph_out[-1][1]
        if not port.oper_up:
            rates = None, None
        busiest = max((rate for rate in rates if rate is not None), default=None)
        for name, text in zip(self.traffic, (
                *(switch_ports.format_rate(rate) for rate in rates),
                f"{busiest / port.speed_mbps / 10_000:.1f}%"
                if busiest is not None and port.speed_mbps else "")):
            self.traffic[name].setText(text or "—")

    def _show_counts(self, port: PortInfo) -> None:
        """MACs learned now; broadcasts in, as in the Broadcast storm tab;
        errors (both ways) since the switch last cleared its counters; the
        link's speed."""
        pps = self._active.broadcast_pps.get(port.if_index) if port.oper_up else None
        _, broadcasts = self._active.broadcast_counts.get(port.if_index, (0.0, None))
        errors = port.in_errors + port.out_errors
        for name, text, tip in (
                ("MACs", short_count(len(port.macs)), f"{len(port.macs):,} MACs learned"),
                ("Broadcast", "—" if pps is None else f"{short_count(round(pps))} pkt/s",
                 "" if broadcasts is None else f"{broadcasts:,} broadcast packets in, in total"),
                ("Errors", short_count(errors),
                 f"In {port.in_errors:,} · out {port.out_errors:,}, in total"),
                ("Speed", (switch_ports.format_speed(port.speed_mbps) if port.oper_up else "") or "—",
                 f"{port.duplex} duplex".capitalize() if port.oper_up and port.duplex else "")):
            self.counts[name].setText(text)
            self.counts[name].setToolTip(tip)

    # --- live traffic graph ---

    def _reset_graph(self) -> None:
        """No port graphed (its switch taken off): an empty chart."""
        self._graph_timer.stop()
        self._graph_ip = None
        self._graph_port = None
        self._graph_last = None
        self._graph_readings.clear()
        self.graph_in.clear()
        self.graph_out.clear()
        self._draw_graph()

    def _follow_in_graph(self, port: PortInfo) -> None:
        """Graph this port from now on: a fresh history, sampled at once."""
        self._graph_ip = self._active.ip if self._active else None
        self._graph_port = port.if_index
        self._graph_last = None
        self._graph_readings.clear()
        self.graph_in.clear()
        self.graph_out.clear()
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
            readings = self._graph_readings
            while len(readings) > 1 and now - readings[1][0] >= GRAPH_AVERAGE_SECONDS:
                readings.popleft()
            since, *before = readings[0]
            rate_in, rate_out = (switch_ports.traffic_rate(a, b, now - since)
                                 for a, b in zip(before, counters))
            if any(a is not None and b is not None and b < a for a, b in zip(self._graph_last[1:], counters)):
                readings.clear()  # the counters were reset: start over from here
                rate_in = rate_out = None
            if rate_in is not None:
                self.graph_in.append((now, rate_in))
            if rate_out is not None:
                self.graph_out.append((now, rate_out))
            self._draw_graph()
            port = self.panel.current if self.panel else None
            if port is not None and port.if_index == if_index:
                self._show_rates(port)
        self._graph_last = (now, counters[0], counters[1])
        self._graph_readings.append(self._graph_last)

    def _draw_graph(self) -> None:
        self.chart.set_points(list(self.graph_in), list(self.graph_out))

    def keyPressEvent(self, event) -> None:
        # Whatever has the focus: none of the fields and tables keep Esc.
        if event.key() == Qt.Key.Key_Escape and not self.detail_box.isHidden():
            self.close_detail()
        else:
            super().keyPressEvent(event)

    def closeEvent(self, event) -> None:
        self._poll_timer.stop()
        self._graph_timer.stop()
        if self._arp_thread is not None:
            self._arp_thread.done.disconnect()
            self._arp_thread.stop()
            retire(self._arp_thread)
            self._arp_thread = None
        for section in self.sections.values():
            self._stop_threads(section)
        if self._graph_thread is not None:
            self._graph_thread.done.disconnect()
            retire(self._graph_thread)
            self._graph_thread = None
        super().closeEvent(event)
