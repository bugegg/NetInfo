"""Topology window: the network's switches and what they're linked to,
found over LLDP / CDP and drawn as a tree (ui/topology_view.py).

Starts from the switches typed (the selected hosts, when opened from the
grid), reads each over SNMP, and follows the switches their neighbour
tables name, hop by hop, until it has read them all or MAX_SWITCHES. Then
the networks of what was found are scanned for the switches LLDP / CDP
didn't tell of, and so on from those, till nothing new turns up.
Read-only, like the Switch Panel.
"""

from __future__ import annotations

import html
import ipaddress
import time
from collections import Counter
from collections.abc import Callable

from PyQt6.QtCore import QEvent, QPointF, QRectF, QSize, QStandardPaths, Qt, QTimer, pyqtSignal
from PyQt6.QtGui import QColor, QPainter, QPen, QPixmap
from PyQt6.QtWidgets import (
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMenu,
    QPushButton,
    QScrollArea,
    QSplitter,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from . import glyphs
from .client_find_thread import ClientFindThread, ClientsFindThread, SwitchScanThread
from .panel_theme import logo_tile, palette
from .switch_panel_widgets import CommunityField
from .switch_panel_window import KINDS, STATE_COLORS, SwitchPanelThread, neighbor_kind, parse_hosts
from .threads import retire, track
from .topology_list import PLURALS, DeviceList
from .topology_view import (
    KIND_COLORS,
    OTHER_COLOR,
    SWITCHES,
    Edge,
    Node,
    Placed,
    Topology,
    TopologyView,
    build_topology,
    core_group,
    short_name,
)
from .topology_widgets import LimitBox, NeighborList, Pill, Toggle, Toolbar, boxed, field
from ..fileio import topology_export
from ..fileio.hostfile import HostListError, parse_host_list
from ..ping import snmp_arp, switch_ports, switch_scan
from ..ping.client_finder import ClientResult, ClientTables, Spot, locate, port_towards
from ..ping.switch_ports import STATE_LABELS, PortInfo, SwitchInfo


class Spinner(QWidget):
    """A turning arc: something is under way. It turns only while shown."""

    def __init__(self, size: int, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setFixedSize(size, size)
        self.track = QColor("#d0d0d0")
        self._angle = 0
        self._timer = QTimer(self)
        self._timer.setInterval(40)
        self._timer.timeout.connect(self._turn)

    def _turn(self) -> None:
        self._angle = (self._angle - 14) % 360  # Qt's angles run anticlockwise
        self.update()

    def showEvent(self, event) -> None:
        self._timer.start()
        super().showEvent(event)

    def hideEvent(self, event) -> None:
        self._timer.stop()
        super().hideEvent(event)

    def paintEvent(self, event) -> None:
        width = max(2.0, self.width() / 10)
        ring = QRectF(self.rect()).adjusted(width, width, -width, -width)
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.setPen(QPen(self.track, width))
        painter.drawEllipse(ring)
        painter.setPen(QPen(QColor("#2563eb"), width, cap=Qt.PenCapStyle.RoundCap))
        painter.drawArc(ring, self._angle * 16, 100 * 16)


def _mono(text: str) -> str:
    return f'<span style="font-family: \'JetBrains Mono\', Menlo, monospace;">{html.escape(text)}</span>'


def _table(rows: list[tuple[str, str]], c: dict) -> str:
    cells = "".join(
        f'<tr><td style="color: {c["muted"]}; padding: 5px 14px 5px 0;">{key}</td>'
        f'<td style="padding: 5px 0;">{value}</td></tr>' for key, value in rows)
    return f'<table cellspacing="0" cellpadding="0">{cells}</table>'


def _port_rows(port: PortInfo, c: dict) -> list[tuple[str, str]]:
    """A port as the switch tells it: state, link, VLAN, description and more."""
    color = STATE_COLORS.get(port.state, c["muted"])
    rows = [("Status", f'<span style="color: {color};">●</span> '
                       f"{html.escape(STATE_LABELS.get(port.state, port.state))}")]
    link = "up" if port.oper_up else "down"
    if not port.admin_up:
        link = "admin down (shutdown)"
    speed = " ".join(part for part in (switch_ports.format_speed(port.speed_mbps),
                                       f"{port.duplex} duplex" if port.duplex else "") if part)
    rows.append(("Link", html.escape(f"{link} · {speed}" if speed else link)))
    if port.descr and port.descr != port.name:
        rows.append(("Interface", _mono(port.descr)))
    if port.trunk:
        native = port.native_vlan or port.vlan
        text = "trunk" + (f", native {native}" if native else "")
        if port.allowed_vlans:
            text += f", allowed {port.allowed_vlans}"
        rows.append(("VLAN", html.escape(text)))
    elif port.vlan:
        rows.append(("VLAN", html.escape(str(port.vlan) + (f" · voice {port.voice_vlan}"
                                                          if port.voice_vlan else ""))))
    if port.alias:
        rows.append(("Description", html.escape(port.alias)))
    if port.is_lag and port.members:
        rows.append(("Members", _mono(", ".join(port.members))))
    if port.lag:
        rows.append(("Port-channel", _mono(port.lag)))
    if port.macs:
        rows.append(("MACs", str(len(port.macs))))
    if port.changed_ago is not None:
        rows.append(("Last change", html.escape(
            f"{switch_ports.format_ago(port.changed_ago)} link {'up' if port.oper_up else 'down'}")))
    if port.err_disabled:
        rows.append(("Error", f'<span style="color: {STATE_COLORS[switch_ports.ERROR]};">'
                              f"err-disabled · {html.escape(port.err_disabled)}</span>"))
    if port.in_errors or port.out_errors:
        rows.append(("Errors (total)", f"in {port.in_errors:,} · out {port.out_errors:,}"))
    return rows


#: The details panel's width, beside the diagram.
SIDE_WIDTH = 380
LIST_WIDTH = 262
#: What floats over the diagram's bottom edge: its height and its margin.
OVERLAY_ROOM = 56
HOW_TO = ("Drag a device or group to move it. Double-click a switch to open its panel. "
          "⌘ / Ctrl + scroll or pinch to zoom.")
NOTHING_PICKED = "Click a device or a link to see its details."
#: Glyphs for the diagram's tiles, where they aren't the kind's usual one.
TILE_GLYPHS = {"switch": "swap", "firewall": "shield", "ap": "wifi"}


#: How many switches are read at once.
PARALLEL_READS = 8
#: The most addresses a subnet typed may have (a /20).
MAX_SCAN = 4096
#: The most addresses scanned by themselves in one discovery: 32 /24s.
MAX_AUTO_SCAN = 8192
#: Finding another client this soon (seconds) looks in the MAC tables just read.
CLIENT_TABLES_TTL = 60
#: What's set in the window is saved this long (ms) after the last change.
REMEMBER_MS = 1000
#: Following neighbours stops after this many switches (the field's default).
MAX_SWITCHES = 100


class TopologyWindow(QWidget):
    """A non-modal window: the switches to start from and the SNMP
    community, then the diagram of everything found from them."""

    #: The communities typed, once used: for Settings.
    community_typed = pyqtSignal(str)

    def __init__(self, ip: str = "", communities: list[str] | None = None,
                 parent: QWidget | None = None, settings=None,
                 open_switch_panel: Callable[[str, list[str], list[str]], object] | None = None,
                 vendor_lookup: Callable[[str], str] | None = None) -> None:
        super().__init__(parent, Qt.WindowType.Window)
        self.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
        self.setWindowTitle("Topology")
        self.setObjectName("topologyWindow")
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        self.resize(1280, 860)
        self._settings = settings
        self._open_switch_panel = open_switch_panel
        self._vendor_lookup = vendor_lookup
        #: Finding a client's port, and the tables last read for that.
        self._finding: ClientFindThread | None = None
        self._client_tables: dict[str, ClientTables] = {}
        self._client_tables_at = 0.0
        #: The (IP, MAC) last looked for, and if that was on every switch.
        self._found_client = ("", "")
        self._searched_all = True
        #: Looking for the ports of the devices LLDP / CDP doesn't link, by
        #: their MAC addresses: which ones, those found, and the switches
        #: last looked on, with the devices looked for.
        self._placing: ClientsFindThread | None = None
        self._unlinked: list[str] = []
        self._placed: dict[str, Placed] = {}
        self._placed_from: set[str] = set()
        #: The switches read, by the address asked, and why the others weren't.
        self.infos: dict[str, SwitchInfo] = {}
        self.failed: dict[str, str] = {}
        #: Waiting to be read, being read, and every address asked for so far.
        self._queue: list[str] = []
        self._reading: dict[str, SwitchPanelThread] = {}
        self._asked: set[str] = set()
        #: Those Stop called off: read when it's followed on from a switch.
        self._stopped: list[str] = []
        #: Looking for the switches in the subnets typed: what was typed, the
        #: addresses typed on their own, and the names of the switches found.
        self._scanning: SwitchScanThread | None = None
        self._scan_text = ""
        self._scan_hosts: list[str] = []
        self._scan_names: set[str] = set()
        self._scan_error = ""
        #: Every address scanned, whatever answered, and the networks: those
        #: scanned by themselves, and those left out for MAX_AUTO_SCAN.
        self._scanned: set[str] = set()
        self._auto_scanned = 0  # how many of them weren't typed
        #: What the scan under way asks, and the networks that is if not typed.
        self._scan_asks: list[str] = []
        self._scan_nets: list[str] = []
        self._answered: dict[str, switch_scan.Found] = {}
        self._networks: list[str] = []
        self._networks_left: list[str] = []
        self._communities: list[str] = communities or ["public"]

        # -- header ----------------------------------------------------------
        self.logo = QLabel()
        brand = QLabel("Topology")
        brand.setObjectName("brand")
        tagline = QLabel("Switches and what they're linked to, from LLDP / CDP")
        tagline.setObjectName("muted")
        titles = QVBoxLayout()
        titles.setSpacing(0)
        titles.addWidget(brand)
        titles.addWidget(tagline)
        header = QHBoxLayout()
        header.setSpacing(14)
        header.addWidget(self.logo)
        header.addLayout(titles)
        header.addStretch(1)
        self.spinner = Spinner(16)  # beside the status, while searching
        self.spinner.hide()
        header.addWidget(self.spinner)
        #: How the search is going, or what's wrong with what was typed.
        self.status = Pill("Type the core switch's address and press Discover.")
        header.addWidget(self.status, 0, Qt.AlignmentFlag.AlignVCenter)

        # -- where to start ----------------------------------------------------
        self.host = QLineEdit(ip)
        self.host.setObjectName("field")
        self.host.setPlaceholderText("Core switch IP, or a subnet: 10.0.0.0/24")
        self.host.setToolTip("The switches to start from, separated by commas or spaces;\n"
                             "a subnet (10.0.0.0/24) or range (10.0.0.1-50) finds every switch in it;\n"
                             "the switches they're linked to are found from them")
        self.host.returnPressed.connect(self.start)
        self.community = CommunityField(self._communities)
        self.community.edit.setToolTip(
            "SNMP read communities (v2c/v1): a comma or Enter adds the one typed")
        self.community.edit.returnPressed.connect(self.start)
        #: Edited by the user since the last Discover.
        self._community_changed = False
        #: The switches as last typed, not those that came from the grid.
        self._typed_hosts: str | None = None
        self.community.edited.connect(lambda: setattr(self, "_community_changed", True))
        self.follow = Toggle("Follow neighbor switches")
        self.follow.setChecked(True)
        self.follow.setToolTip("Read each switch the ones read hear over LLDP / CDP too, "
                               "and the ones they hear, and so on;\n"
                               "then scan the private networks of the devices found for more switches")
        self.max_switches = LimitBox(MAX_SWITCHES)
        self.max_switches.setToolTip("Stop following neighbours after reading this many switches")
        self.button = QToolButton()
        self.button.setObjectName("runButton")
        self.button.setText("Discover")
        self.button.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextBesideIcon)
        self.button.setIconSize(QSize(19, 14))
        self.button.setMinimumWidth(112)
        self.button.setFixedHeight(36)
        self.button.clicked.connect(self._button_clicked)
        form = QFrame()
        form.setObjectName("card")
        form_layout = QHBoxLayout(form)
        form_layout.setContentsMargins(16, 14, 16, 16)
        form_layout.setSpacing(16)
        for widget in (self.host, self.community, self.max_switches):
            widget.setFixedHeight(36)
        self.follow.setFixedHeight(36)
        form_layout.addLayout(field("Seed switches", self.host), 5)
        form_layout.addLayout(field("SNMP community", self.community), 4)
        form_layout.addLayout(field("Limit", self.max_switches), 3)
        form_layout.addWidget(self.follow, 0, Qt.AlignmentFlag.AlignBottom)
        form_layout.addWidget(self.button, 0, Qt.AlignmentFlag.AlignBottom)

        # -- the diagram -------------------------------------------------------
        self.save_button = QToolButton()
        self.save_button.setObjectName("ghostButton")
        self.save_button.setText("Export")
        self.save_button.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextBesideIcon)
        self.save_button.setIconSize(QSize(19, 14))
        self.save_button.setToolTip("Save the diagram as an image, or the devices or links as a table")
        self.save_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.save_button.setEnabled(False)
        self.save_button.setPopupMode(QToolButton.ToolButtonPopupMode.InstantPopup)
        menu = QMenu(self.save_button)
        menu.addAction("Diagram (PNG)…", self._ask_save)
        menu.addAction("Devices (CSV)…", lambda: self._ask_export("devices"))
        menu.addAction("Links and ports (CSV)…", lambda: self._ask_export("links"))
        self.save_button.setMenu(menu)
        self.expand_button = QToolButton()
        self.expand_button.setObjectName("ghostButton")
        self.expand_button.setText("Show all")
        self.expand_button.setToolTip("Show everything again: every level, and what was hidden "
                                      "under a switch")
        self.expand_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.expand_button.setEnabled(False)
        self.expand_button.clicked.connect(self._expand_all)
        # Around it, in groups: a level fewer, a level more.
        self.level_less = self._small_button("−", "Show one level fewer: first whatever isn't a switch "
                                             "goes, then the switches most hops from the core")
        self.level_more = self._small_button("+", "Show one level more")
        self.level_less.clicked.connect(lambda: self._change_level(-1))
        self.level_more.clicked.connect(lambda: self._change_level(1))
        self.auto_button = QToolButton()
        self.auto_button.setObjectName("ghostButton")
        self.auto_button.setText("Rearrange")
        self.auto_button.setToolTip("Lay the diagram out afresh: every device and group dragged by hand goes "
                                    "back, and the zoom fits it all in")
        self.auto_button.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextBesideIcon)
        self.auto_button.setIconSize(QSize(19, 14))
        self.auto_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.auto_button.setEnabled(False)
        self.zoom_out = self._small_button("−", "Zoom out (⌘ / Ctrl + scroll, or pinch)")
        self.zoom_label = self._small_button("100%", "Back to 100%")
        self.zoom_label.setMinimumWidth(58)
        self.zoom_in = self._small_button("+", "Zoom in (⌘ / Ctrl + scroll, or pinch)")
        self.zoom_fit = self._small_button("Fit", "Zoom to show the whole diagram")
        self.zoom_out.clicked.connect(lambda: self.zoom_by(1 / 1.25))
        self.zoom_in.clicked.connect(lambda: self.zoom_by(1.25))
        self.zoom_label.clicked.connect(lambda: self.set_zoom(1.0))
        self.zoom_fit.clicked.connect(self.zoom_to_fit)
        self.more_button = self._small_button("Read more", "", "flatButton")
        self.more_button.hide()
        self.more_button.clicked.connect(self.read_skipped)
        self.extra_button = self._small_button(
            "Extra links", "Also draw (faintly) the links that aren't the tree's: second "
            "uplinks and links across between switches. Each device's details list them all.",
            "segment")
        self.extra_button.setCheckable(True)
        self.extra_button.toggled.connect(self._show_extra)
        self.group_button = self._small_button(
            "Groups", "Once the search is done, put each switch on the core in a frame with "
            "everything under it, its own switches in frames inside that. Off: one tree.", "segment")
        self.group_button.setCheckable(True)
        self.group_button.setChecked(True)
        self.group_button.toggled.connect(self._regroup)
        self.details_button = self._small_button(
            "Details", "Show or hide the details beside the diagram", "segment")
        self.details_button.setCheckable(True)
        self.details_button.toggled.connect(self._show_side)
        for button in (self.level_less, self.expand_button, self.level_more,
                       self.zoom_out, self.zoom_label, self.zoom_in, self.zoom_fit):
            button.setObjectName("flatButton")
        self.level_less.hide()
        self.level_more.hide()
        actions = QWidget()
        top = QHBoxLayout(actions)
        top.setContentsMargins(0, 0, 0, 0)
        top.setSpacing(8)
        top.addWidget(boxed(self.level_less, self.expand_button, self.level_more))
        top.addWidget(self.auto_button)
        top.addWidget(self.save_button)
        toolbar = self.toolbar = Toolbar(
            boxed(self.extra_button, self.group_button, self.details_button, name="segments"), actions)
        view = self.view = TopologyView()
        view.glyph_of = lambda kind: TILE_GLYPHS.get(
            kind, KINDS[kind][0] if kind in KINDS else "devices")
        view.state_colors = STATE_COLORS
        view.bottom_room = OVERLAY_ROOM
        view.clicked.connect(self._clicked)
        view.activated.connect(self._activated)
        view.toggled.connect(self._toggled)
        view.link_clicked.connect(self._link_clicked)
        view.zoom_requested.connect(self.zoom_by)
        view.background_clicked.connect(self._deselect)
        view.panned.connect(self._pan)
        self.auto_button.clicked.connect(self.rearrange)
        scroll = self.scroll = QScrollArea()
        scroll.setObjectName("diagramScroll")
        scroll.setWidget(view)
        scroll.setWidgetResizable(False)
        view.setAutoFillBackground(False)  # setWidget turned it on: the card's colour
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignTop)
        scroll.viewport().setAutoFillBackground(False)
        scroll.viewport().installEventFilter(self)  # its width less a scroll bar
        # Over the diagram's bottom edge: what was found, and the zoom.
        self.stats = QLabel()
        self.stats.setObjectName("stats")
        self.stats_box = boxed(self.stats, self.more_button, name="floating")
        self.stats_box.setParent(scroll)
        self.stats_box.hide()
        self.zoom_box = boxed(self.zoom_out, self.zoom_label, self.zoom_in, self.zoom_fit,
                              name="floating")
        self.zoom_box.setParent(scroll)
        # In the middle of the empty diagram, till the first switch answers.
        self.searching = QWidget(scroll)
        self.searching.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
        self.searching_spinner = Spinner(40)
        self.searching_label = QLabel()
        self.searching_label.setObjectName("muted")
        self.searching_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        searching_layout = QVBoxLayout(self.searching)
        searching_layout.setSpacing(12)
        searching_layout.addStretch()
        searching_layout.addWidget(self.searching_spinner, 0, Qt.AlignmentFlag.AlignHCenter)
        searching_layout.addWidget(self.searching_label)
        searching_layout.addStretch()
        self.searching.hide()
        # The details of what's clicked, beside the diagram.
        self.tile = QLabel()
        self.tile.setFixedSize(40, 40)
        self.detail_title = QLabel()
        self.detail_title.setObjectName("sideTitle")
        self.detail_title.setWordWrap(True)
        self.detail_ip = QLabel()
        self.detail_ip.setObjectName("sideIp")
        self.detail_ip.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.detail = QLabel(NOTHING_PICKED)
        self.detail.setObjectName("sideBody")
        self.detail.setWordWrap(True)
        self.detail.setTextFormat(Qt.TextFormat.RichText)
        self.detail.setAlignment(Qt.AlignmentFlag.AlignTop | Qt.AlignmentFlag.AlignLeft)
        self.detail.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse
                                            | Qt.TextInteractionFlag.LinksAccessibleByMouse)
        self.detail.linkActivated.connect(self._search_all)
        self.neighbors_title = QLabel()
        self.neighbors_title.setObjectName("section")
        self.neighbors = NeighborList(show_own=False)
        #: A link clicked: its ports, as a device's neighbours are shown.
        self.link_card = NeighborList()
        self.link_card.picked.connect(lambda n: self._picked(self.view.topology.nodes[n])
                                      if n in self.view.topology.nodes else None)
        self.neighbors.picked.connect(lambda n: self._picked(self.view.topology.nodes[n])
                                      if n in self.view.topology.nodes else None)
        self.open_button = QPushButton("Open Switch Panel")
        self.open_button.setObjectName("strongButton")
        self.open_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.open_button.clicked.connect(self._open_detail)
        self._detail_node: Node | None = None
        #: The switch the button opens: the one shown, or the one a client is on.
        self._panel_node: Node | None = None
        names = QVBoxLayout()
        names.setSpacing(1)
        names.addStretch(1)
        names.addWidget(self.detail_title)
        names.addWidget(self.detail_ip)
        names.addStretch(1)
        who = QHBoxLayout()
        who.setSpacing(12)
        who.addWidget(self.tile, 0, Qt.AlignmentFlag.AlignTop)
        who.addLayout(names, 1)
        body = QWidget()
        body_layout = QVBoxLayout(body)
        body_layout.setContentsMargins(14, 14, 14, 14)
        body_layout.setSpacing(10)
        body_layout.addLayout(who)
        body_layout.addWidget(self.link_card)
        body_layout.addWidget(self.detail)
        body_layout.addWidget(self.neighbors_title)
        body_layout.addWidget(self.neighbors)
        body_layout.addSpacing(6)
        body_layout.addWidget(self.open_button)
        body_layout.addStretch(1)
        detail_scroll = QScrollArea()
        detail_scroll.setObjectName("sideScroll")
        detail_scroll.setWidget(body)
        detail_scroll.setWidgetResizable(True)
        detail_scroll.setFrameShape(QFrame.Shape.NoFrame)
        detail_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.side = QFrame()
        self.side.setObjectName("card")
        self.side.setMinimumWidth(240)
        self.close_side = QToolButton()
        self.close_side.setObjectName("flatButton")
        self.close_side.setToolTip("Hide the details (Esc)")
        self.close_side.setCursor(Qt.CursorShape.PointingHandCursor)
        self.close_side.clicked.connect(self.hide_detail)
        side_title = QLabel("Details")
        side_title.setObjectName("cardTitle")
        side_top = QHBoxLayout()
        side_top.setContentsMargins(14, 11, 10, 11)
        side_top.addWidget(side_title, 1)
        side_top.addWidget(self.close_side)
        hint = QLabel(HOW_TO)
        hint.setObjectName("hint")
        hint.setWordWrap(True)
        side_layout = QVBoxLayout(self.side)
        side_layout.setContentsMargins(1, 1, 1, 1)
        side_layout.setSpacing(0)
        side_layout.addLayout(side_top)
        side_layout.addWidget(self._divider())
        side_layout.addWidget(detail_scroll, 1)
        side_layout.addWidget(self._divider())
        side_layout.addWidget(hint)
        self._clear_detail()
        self.side.hide()  # shown with what's clicked, or by Details
        diagram = QFrame()
        diagram.setObjectName("canvas")
        diagram_layout = QVBoxLayout(diagram)
        diagram_layout.setContentsMargins(1, 1, 1, 8)
        diagram_layout.setSpacing(0)
        diagram_layout.addWidget(toolbar)
        diagram_layout.addWidget(scroll, 1)
        # Every device found, on the other side.
        self.devices = DeviceList(view.describe)
        self.devices.picked.connect(self._picked)
        self.devices.activated.connect(self._activated)
        self.devices.find_client.connect(self.find_client)
        # The list and the details beside the diagram, in a splitter: drag
        # an edge to size one, the list's all the way to put it away.
        self.splitter = QSplitter(Qt.Orientation.Horizontal)
        self.splitter.setHandleWidth(14)
        self.splitter.addWidget(self.devices)
        self.splitter.addWidget(diagram)
        self.splitter.addWidget(self.side)
        for i, stretch in enumerate((0, 1, 0)):
            self.splitter.setStretchFactor(i, stretch)
            self.splitter.setCollapsible(i, i == 0)
        self.splitter.setSizes([LIST_WIDTH, 10_000, SIDE_WIDTH])

        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 16, 20, 20)
        layout.setSpacing(14)
        layout.addLayout(header)
        layout.addWidget(form)
        layout.addWidget(self.splitter, 1)
        self._side_sized = False
        self._restore(ip)
        self.apply_theme()

    def _show_side(self, on: bool) -> None:
        self.side.setVisible(on)
        if on and not self._side_sized and self.isVisible():
            # The first time at its own width: a splitter gives what was
            # hidden its least. Later on as the user left it.
            self._side_sized = True
            devices, diagram, side = self.splitter.sizes()
            self.splitter.setSizes([devices, diagram + side - SIDE_WIDTH, SIDE_WIDTH])

    # --- what's set, kept for the next time ---

    def _restore(self, ip: str) -> None:
        """Set it as it was left, but for the switches when `ip` names them;
        from then on what the user changes is remembered."""
        self._remember_timer = QTimer(self)
        self._remember_timer.setSingleShot(True)
        self._remember_timer.setInterval(REMEMBER_MS)
        self._remember_timer.timeout.connect(self._remember)
        saved = self._settings
        if hasattr(saved, "topology_hosts"):
            if not ip:
                self.host.setText(saved.topology_hosts)
            self.max_switches.setValue(max(1, saved.topology_limit))
            self.follow.setChecked(saved.topology_follow)
            self.group_button.setChecked(saved.topology_groups)
            self.extra_button.setChecked(saved.topology_extra_links)
        # The signals only the user's own changes give.
        self.host.textEdited.connect(self._hosts_edited)
        for changed in (self.community.edited, self.max_switches.activated, self.follow.clicked,
                        self.group_button.clicked, self.extra_button.clicked):
            changed.connect(lambda *_: self._remember_timer.start())

    def _hosts_edited(self) -> None:
        self._typed_hosts = self.host.text().strip()
        self._remember_timer.start()

    def _remember(self) -> None:
        self._remember_timer.stop()
        saved = self._settings
        if hasattr(saved, "topology_hosts"):
            if self._typed_hosts is not None:
                saved.topology_hosts = self._typed_hosts
            saved.topology_limit = self.max_switches.value()
            saved.topology_follow = self.follow.isChecked()
            saved.topology_groups = self.group_button.isChecked()
            saved.topology_extra_links = self.extra_button.isChecked()
            saved.save()
        # Only whole ones: what's still being typed isn't a community yet.
        if self._community_changed and self.community.names and not self.community.edit.text():
            self._community_changed = False
            self.community_typed.emit(", ".join(self.community.names))

    # --- theme ---

    def apply_theme(self) -> None:
        dark = bool(getattr(self._settings, "dark_background", False))
        c = self._colors = palette(dark)
        self.logo.setPixmap(logo_tile("topology", c, self.devicePixelRatioF()))
        self.button.setIcon(glyphs.icon("stop" if self.busy else "search", "#ffffff", 14, 5))
        self.save_button.setIcon(glyphs.icon("save", c["ink"], 14, 5))
        self.auto_button.setIcon(glyphs.icon("refresh", c["ink"], 14, 5))
        self.close_side.setIcon(glyphs.icon("close", c["muted"], 16))
        self.community.set_colors(c)
        for spinner in (self.spinner, self.searching_spinner):
            spinner.track = QColor(c["border"])
            spinner.update()
        self.follow.colors = {"accent": c["accent"], "track": c["field"], "ink": c["ink"]}
        self.max_switches.arrow = c["muted"]
        self.status.dark = dark
        self.view.colors = c | {"bg": c["canvas"]}
        self.devices.set_colors(c)
        self.neighbors.set_colors(c)
        self.link_card.set_colors(c)
        self._draw_tile()
        self.view.update()
        self.setStyleSheet(f"""
            QWidget#topologyWindow {{ background: {c['bg']}; }}
            QWidget {{ font-size: 13px; color: {c['ink']}; }}
            QLabel {{ background: transparent; border: none; }}
            QLabel#muted {{ color: {c['muted']}; }}
            QLabel#brand {{ font-size: 18px; font-weight: 700; }}
            QLabel#fieldLabel {{ font-size: 12px; font-weight: 500; }}
            QLabel#cardTitle {{ font-size: 14px; font-weight: 600; }}
            QLabel#sideTitle {{ font-size: 14px; font-weight: 600; }}
            QLabel#sideIp {{ font-family: 'JetBrains Mono', Menlo, monospace; font-size: 12px;
                color: {c['muted']}; }}
            QLabel#section {{ font-size: 11px; font-weight: 600; color: {c['muted']}; }}
            QLabel#hint {{ font-size: 12px; color: {c['muted']}; padding: 12px 14px; }}
            QLabel#stats {{ color: {c['muted']}; padding: 0 8px; font-size: 12px; }}
            QFrame#card {{ background: {c['surface']}; border: 1px solid {c['border']};
                border-radius: 12px; }}
            QFrame#canvas {{ background: {c['canvas']}; border: 1px solid {c['border']};
                border-radius: 12px; }}
            QFrame#toolbar {{ background: {c['surface']}; border: none;
                border-bottom: 1px solid {c['border']};
                border-top-left-radius: 11px; border-top-right-radius: 11px; }}
            QFrame#divider {{ background: {c['border']}; border: none; }}
            QLabel#setTitle {{ font-size: 11px; color: {c['muted']}; }}
            QFrame#neighbors {{ background: {c['surface']}; border: 1px solid {c['border']};
                border-radius: 8px; }}
            QFrame#segments {{ background: {c['segment']}; border: none; border-radius: 8px; }}
            QFrame#box, QFrame#floating {{ background: {c['surface']};
                border: 1px solid {c['border']}; border-radius: 8px; }}
            QScrollArea#sideScroll, QScrollArea#sideScroll > QWidget > QWidget {{
                background: transparent; border: none; }}
            QTreeWidget#deviceTree {{ background: {c['surface']}; border: none; outline: none; }}
            QTreeWidget#deviceTree::item, QTreeWidget#deviceTree::branch {{
                background: transparent; border: none; }}
            QLineEdit#field, QLineEdit#search, QFrame#chipField, QComboBox {{ padding: 0 10px;
                border: 1px solid {c['field']}; border-radius: 8px; background: {c['surface']};
                color: {c['ink']}; font-size: 13px; }}
            QLineEdit#search {{ min-height: 30px; padding: 0 6px; background: {c['canvas']};
                border-color: {c['border']}; }}
            QFrame#chipField {{ padding: 0; }}
            QLineEdit#chipEdit {{ background: transparent; border: none; padding: 0;
                color: {c['ink']}; font-size: 13px; }}
            QToolButton#hostChip {{ background: {c['fill']}; color: {c['accent']}; border: none;
                border-radius: 6px; padding: 4px 8px; font-size: 12px; font-weight: 600;
                font-family: 'JetBrains Mono', Menlo, monospace; }}
            QToolButton#hostChip:hover {{ background: {c['select']}; }}
            QLineEdit#field:focus, QLineEdit#search:focus, QComboBox:focus {{
                border: 1px solid {c['accent']}; }}
            QComboBox::drop-down {{ border: none; width: 28px; }}
            QComboBox::down-arrow {{ image: none; }}
            QComboBox QAbstractItemView {{ background: {c['surface']}; color: {c['ink']};
                border: 1px solid {c['border']}; selection-background-color: {c['select']};
                selection-color: {c['ink']}; }}
            QToolButton#runButton {{ background: {c['accent']}; color: white; border: none;
                border-radius: 8px; font-weight: 600; padding: 0 14px; }}
            QToolButton#runButton:hover {{ background: #1d4ed8; }}
            QPushButton#strongButton {{ background: {c['strong']}; color: white; border: none;
                border-radius: 8px; font-weight: 600; min-height: 36px; }}
            QPushButton#strongButton:hover {{ background: {'#2563eb' if dark else '#1e293b'}; }}
            QToolButton#ghostButton {{ background: {c['surface']}; border: 1px solid {c['border']};
                border-radius: 8px; padding: 7px 12px; font-weight: 500; }}
            QToolButton#ghostButton::menu-indicator {{ image: none; width: 0; }}
            QToolButton#ghostButton:hover {{ background: {c['hover']}; }}
            QToolButton#ghostButton:disabled, QToolButton#flatButton:disabled {{
                color: {c['line']}; }}
            QToolButton#flatButton {{ background: transparent; border: none; border-radius: 6px;
                padding: 5px 8px; font-weight: 500; }}
            QToolButton#flatButton:hover {{ background: {c['hover']}; }}
            QToolButton#segment {{ background: transparent; border: 1px solid transparent;
                border-radius: 6px; padding: 5px 10px; font-weight: 500; color: {c['muted']}; }}
            QToolButton#segment:checked {{ background: {c['surface']};
                border-color: {c['border']}; color: {c['ink']}; font-weight: 600; }}
            QToolButton#findButton {{ background: {c['fill']}; color: {c['accent']}; border: none;
                border-radius: 8px; padding: 7px 10px; font-weight: 600; }}
            QToolButton#findButton:hover {{ background: {c['select']}; }}
            QScrollArea#diagramScroll, QScrollArea#diagramScroll > QWidget#qt_scrollarea_viewport {{
                background: transparent; border: none; }}
            QAbstractScrollArea::corner {{ background: transparent; border: none; }}
            QSplitter::handle {{ background: transparent; }}
            QScrollBar {{ background: transparent; border: none; }}
            QScrollBar:vertical {{ width: 10px; }}
            QScrollBar:horizontal {{ height: 10px; }}
            QScrollBar::handle {{ background: {c['field']}; border-radius: 3px; margin: 2px; }}
            QScrollBar::handle:vertical {{ min-height: 30px; }}
            QScrollBar::handle:horizontal {{ min-width: 30px; }}
            QScrollBar::add-line, QScrollBar::sub-line {{ width: 0; height: 0; }}
            QScrollBar::add-page, QScrollBar::sub-page {{ background: transparent; }}
        """)
        self._place_overlays()

    def eventFilter(self, obj, event) -> bool:
        if obj is self.scroll.viewport() and event.type() == QEvent.Type.Resize:
            self._place_overlays()
            # Laid out for the room with the details hidden, so showing or
            # sizing them moves nothing: what's under them scrolls into view.
            room = self.scroll.viewport().width()
            if self.side.isVisible():
                room += self._side_room()
            self.view.set_available_width(room)
            self.view.set_available_height(self.scroll.viewport().height())
        return False

    def _side_room(self) -> int:
        """What the details take beside the diagram. Off the diagram's own
        edge: a splitter resizes it before them."""
        return self.splitter.width() - self.splitter.widget(1).geometry().right() - 1

    def _place_overlays(self) -> None:
        """What floats over the diagram: in its bottom corners, and (while
        there's nothing yet) its middle."""
        self.searching.setGeometry(self.scroll.rect())
        room = self.scroll.viewport().geometry()
        for box, right in ((self.stats_box, False), (self.zoom_box, True)):
            box.setMinimumHeight(self.zoom_box.sizeHint().height())
            box.adjustSize()
            x = room.right() - box.width() - 12 if right else room.left() + 12
            box.move(x, room.bottom() - box.height() - 8)
            box.raise_()

    @staticmethod
    def _divider() -> QFrame:
        line = QFrame()
        line.setObjectName("divider")
        line.setFixedHeight(1)
        return line

    def _pan(self, shift: QPointF) -> None:
        bars = self.scroll.horizontalScrollBar(), self.scroll.verticalScrollBar()
        bars[0].setValue(bars[0].value() - round(shift.x()))
        bars[1].setValue(bars[1].value() - round(shift.y()))

    # --- zoom ---

    def _small_button(self, text: str, tip: str, name: str = "ghostButton") -> QToolButton:
        button = QToolButton()
        button.setObjectName(name)
        button.setText(text)
        button.setToolTip(tip)
        button.setCursor(Qt.CursorShape.PointingHandCursor)
        return button

    def set_zoom(self, zoom: float, anchor: QPointF | None = None) -> None:
        """Zoom the diagram, keeping the point under `anchor` (in the view,
        as shown; else the middle of what's shown) where it is."""
        view, bars = self.view, (self.scroll.horizontalScrollBar(), self.scroll.verticalScrollBar())
        viewport = self.scroll.viewport()
        if anchor is None:
            anchor = QPointF(bars[0].value() + viewport.width() / 2,
                             bars[1].value() + viewport.height() / 2)
        on_screen = anchor - QPointF(bars[0].value(), bars[1].value())
        logical = anchor / view.zoom
        view.set_zoom(zoom)
        self.zoom_label.setText(f"{round(view.zoom * 100)}%")
        target = logical * view.zoom - on_screen
        bars[0].setValue(int(target.x()))
        bars[1].setValue(int(target.y()))

    def zoom_by(self, factor: float, anchor: QPointF | None = None) -> None:
        self.set_zoom(self.view.zoom * factor, anchor)

    def _show_extra(self, on: bool) -> None:
        self.view.set_show_extra(on)
        self._update_status()

    def _regroup(self) -> None:
        """Frames once everything is read (they'd jump about before that)."""
        grouped = self.group_button.isChecked() and not self.busy
        if grouped != self.view.grouped:
            self.view.set_grouped(grouped)
            if not self.busy:
                self.rearrange()
            self._toggled()
            self._update_status()

    def rearrange(self) -> None:
        """Lay it out afresh for the room there is, and show all of it."""
        self.view.reset_layout()
        room = self.scroll.viewport().width()
        if self.side.isVisible():
            room += self._side_room()
        self.view.set_available_width(room)
        self.zoom_to_fit()
        self.scroll.horizontalScrollBar().setValue(0)
        self.scroll.verticalScrollBar().setValue(0)

    def zoom_to_fit(self) -> None:
        viewport = self.scroll.viewport()
        self.set_zoom(self.view.fit_zoom(viewport.width() - 4,
                                         viewport.height() - 4 - OVERLAY_ROOM))

    # --- reading ---

    @property
    def busy(self) -> bool:
        return bool(self._queue or self._reading or self._scanning or self._placing)

    def _button_clicked(self) -> None:
        if self.busy:
            self.stop()
        else:
            self.start()

    def start(self) -> None:
        """Start over from the switches typed."""
        hosts = parse_hosts(self.host.text())
        if not hosts:
            self.status.say("✗ Type a switch's IP address.", "error")
            return
        single: list[str] = []
        scan: list[str] = []  # every address of the subnets and ranges
        ranges: list[str] = []
        for text in hosts:
            try:
                addresses = [h.host for h in parse_host_list(text, max_addresses=MAX_SCAN)]
                for ip in addresses:
                    ipaddress.IPv4Address(ip)
                if not addresses:
                    raise ValueError
            except HostListError:
                addresses = [""] * (MAX_SCAN + 1)
            except ValueError:
                self.status.say(f"✗ \"{text}\" is not an IPv4 address or subnet.", "error")
                return
            if len(scan) + len(addresses) > MAX_SCAN:
                self.status.say(f"✗ {text}: too many addresses, the most is {MAX_SCAN:,} (a /20).", "error")
                return
            if addresses == [text]:
                single.append(text)
            else:
                ranges.append(text)
                scan += addresses
        self.community.commit()
        communities = list(self.community.names)
        if not communities:
            self.status.say("✗ Type an SNMP community.", "error")
            return
        self.stop()
        self._communities = communities
        if self._community_changed:
            self._community_changed = False
            self.community_typed.emit(", ".join(communities))
        self._client_tables = {}
        self._placed.clear()
        self._placed_from.clear()
        self.infos.clear()
        self.failed.clear()
        self._asked.clear()
        self._stopped.clear()
        self.view.skipped.clear()
        self.view.max_level = None
        self.view.opened.clear()
        self.hide_detail()
        self._scan_error = ""
        self._scan_names.clear()
        self._scanned.clear()
        self._auto_scanned = 0
        self._answered.clear()
        self._networks.clear()
        self._networks_left.clear()
        if scan:  # the ones typed are read with those found, each switch once
            self._scan_hosts = single
            self._redraw()
            self._scan(list(dict.fromkeys(scan + single)), ", ".join(ranges))
            return
        self._scan_hosts = []
        for ip in single:
            self._enqueue(ip)
        self._redraw()
        self._pump()

    def _scan(self, addresses: list[str], text: str, networks: list[str] | None = None) -> None:
        self._scan_text = text
        self._scan_asks, self._scan_nets = addresses, networks or []
        thread = self._scanning = track(SwitchScanThread(addresses, self._communities))
        thread.found.connect(self._scan_found)
        thread.failed.connect(self._scan_failed)
        self._update_busy()
        self._update_status()
        thread.start()

    def _scan_networks(self) -> bool:
        """Scan the networks of the switches asked and the devices heard that
        weren't yet; False when there's none."""
        known = [network for info in self.infos.values() for network in info.networks]
        ips = [*self._asked, *(node.ip for node in self.view.topology.nodes.values() if node.ip)]
        networks = {n for ip in ips if (n := switch_scan.network_of(ip, known, MAX_SCAN))}
        addresses: list[str] = []
        names: list[str] = []
        self._networks_left.clear()
        for network in sorted(networks):
            new = [ip for ip in map(str, network.hosts()) if ip not in self._scanned]
            if not new:
                continue
            if self._auto_scanned + len(addresses) + len(new) > MAX_AUTO_SCAN:
                self._networks_left.append(str(network))
                continue
            addresses += new
            names.append(str(network))
        if not addresses:
            return False
        self._scan(list(dict.fromkeys(addresses)),
                   ", ".join(names) if len(names) <= 2 else f"{len(names)} networks", names)
        return True

    def _scan_found(self, answered: list[switch_scan.Found]) -> None:
        """The addresses were asked: read the switches among what answered,
        but not again one read by another of its addresses."""
        self._answered.update((f.ip, f) for f in answered)
        answered = list(self._answered.values())
        typed = set(self._scan_hosts) | self._asked | set(self._stopped)
        found = switch_scan.one_address_each(
            [f for f in answered if f.ip in typed or switch_scan.is_switch(f, neighbor_kind)], typed)
        self._scan_names |= {short_name(f.name) for f in found if f.name}
        # One typed is read (and said not to answer) whatever it is, unless
        # it's another address of one that's typed too.
        same = {f.ip for f in answered} - {f.ip for f in found}
        hosts = [ip for ip in self._scan_hosts if ip not in same] + [f.ip for f in found]
        if not hosts and not self._asked:
            others = f" ({len(answered)} other device{'s' if len(answered) != 1 else ''} did)" if answered else ""
            self._scan_error = f"✗ No switch in {self._scan_text} answered SNMP{others}"
        self._scan_over(hosts)

    def _scan_failed(self, error: str) -> None:
        self._scan_error = f"✗ Couldn't search {self._scan_text}: {error}"
        self._scan_over(self._scan_hosts)

    def _scan_over(self, hosts: list[str]) -> None:
        thread, self._scanning = self._scanning, None
        if thread is not None:
            retire(thread)
        # Only now: one stopped part-way is scanned again.
        self._scanned.update(self._scan_asks)
        self._networks += self._scan_nets
        if self._scan_nets:
            self._auto_scanned += len(self._scan_asks)
        for ip in hosts:
            self._enqueue(ip)
        self._pump()

    def stop(self) -> None:
        """Read no more; the reads under way are called off."""
        thread, self._scanning = self._scanning, None
        if thread is not None:
            thread.found.disconnect()
            thread.failed.disconnect()
            thread.stop()
            retire(thread)
        self._scan_error = "Stopped before any switch answered"
        unread = [*self._reading, *self._queue]
        self._stopped += unread
        self._asked.difference_update(unread)
        placing, self._placing = self._placing, None
        if placing is not None:
            placing.found.disconnect()
            placing.failed.disconnect()
            placing.stop()
            retire(placing)
        self._queue.clear()
        for thread in self._reading.values():
            thread.done.disconnect()
            thread.stop()
            retire(thread)
        self._reading.clear()
        self._update_busy()
        self._update_status()

    def read_also(self, ip: str) -> None:
        """Read one more switch (a neighbour double-clicked), and follow on
        from it if that's on. One that didn't answer, or whose read was
        stopped, is asked again."""
        if ip in self.infos or ip in self._reading or ip in self._queue:
            return
        self._asked.discard(ip)
        self.failed.pop(ip, None)
        self._enqueue(ip, forced=True)
        self._pump()

    def _enqueue(self, ip: str, forced: bool = False) -> None:
        if ip in self._asked:
            return
        if not forced and len(self._asked) >= self.max_switches.value():
            self.view.skipped.add(ip)  # past the limit: say so, offer to read on
            return
        self.view.skipped.discard(ip)
        self._asked.add(ip)
        self._queue.append(ip)

    def _communities_for(self, ip: str) -> list[str]:
        """The communities typed, the one `ip` answered the Switch Panel
        with last time first."""
        text = getattr(self._settings, "switch_communities", "") or ""
        known = dict(line.split(" ", 1) for line in text.splitlines() if " " in line).get(ip)
        return [known] + [c for c in self._communities if c != known] if known else self._communities

    def _pump(self) -> None:
        while self._queue and len(self._reading) < PARALLEL_READS:
            ip = self._queue.pop(0)
            thread = track(SwitchPanelThread(ip, self._communities_for(ip), macs=False))
            thread.done.connect(self._read_done)
            self._reading[ip] = thread
            thread.start()
        if not self.busy and self.follow.isChecked() and self._asked and self._scan_networks():
            return  # every switch heard is read: now the ones nobody hears
        if not self.busy and self._place_unlinked():
            return
        core = ", ".join(self._core_switches())
        if not self.busy and core and core != getattr(self._settings, "topology_core", core):
            self._settings.topology_core = core  # for the Switch Panel's IP addresses
            self._settings.save()
        self._update_busy()
        self._update_status()

    def _place_unlinked(self) -> bool:
        """Look for the ports of the devices read that LLDP / CDP doesn't
        link: access points linked to nothing, and switches linked to no
        other switch. False when there's none, or no switch more to look on."""
        topo = build_topology(list(self.infos.values()), neighbor_kind)
        switches = self._switches()
        root = next(iter(core_group(topo)), "")

        def linked(node: Node) -> bool:
            near = topo.neighbors(node.id)
            return any(topo.nodes[n].kind in SWITCHES for n in near) if node.scanned else bool(near)
        # One placed before that a switch read since hears: that's where it is.
        stale = [ip for ip, spot in self._placed.items()
                 if not spot.heard_as and linked(topo.nodes[f"sw:{ip}"])]
        if stale:
            self._placed = {ip: spot for ip, spot in self._placed.items() if ip not in stale}
            self._redraw()
        alone = [ip for ip in self.infos if f"sw:{ip}" != root and not linked(topo.nodes[f"sw:{ip}"])]
        looked_on = {info.ip for info in switches} | set(alone)
        if not alone or looked_on <= self._placed_from:
            return False
        self._placed_from = looked_on
        self._unlinked = alone
        # From the core down, not on every switch; and the unlinked switches'
        # own tables, for their uplinks and what's behind them.
        start = [topo.nodes[n].ip for n in core_group(topo)]
        start += [ip for ip in alone if topo.nodes[f"sw:{ip}"].scanned]
        thread = self._placing = track(ClientsFindThread(
            alone + [root[3:]], switches, self._towards(topo), start=start, **self._arp_options()))
        thread.found.connect(self._unlinked_found)
        thread.failed.connect(lambda _: self._unlinked_found({}))
        self._update_busy()
        self._update_status()
        thread.start()
        return True

    def _unlinked_found(self, results: dict[str, ClientResult]) -> None:
        thread, self._placing = self._placing, None
        if thread is not None:
            retire(thread)
        if results:
            self._client_tables = next(iter(results.values())).tables
            self._client_tables_at = time.monotonic()
            self._placed = self._places(results)
        self._redraw()
        self._pump()

    def _places(self, results: dict[str, ClientResult]) -> dict[str, Placed]:
        """Where each unlinked device is, by the switches' MAC tables."""
        topo = build_topology(list(self.infos.values()), neighbor_kind)
        tables, towards = self._client_tables, self._towards(topo)
        switches = [ip for ip in self._unlinked if topo.nodes[f"sw:{ip}"].scanned]
        # An unlinked switch learns everything else on its uplink. That port
        # is the one the linked switches' MACs are on: nothing is under it.
        others = [ip for ip in self.infos if ip not in self._unlinked]
        above = {t.arp[ip] for t in tables.values() for ip in others if ip in t.arp}
        above |= {results[ip].mac for ip in others if ip in results and results[ip].mac}
        uplinks = {ip: port_towards(above, tables[ip]) for ip in switches if ip in tables}
        for ip, if_index in uplinks.items():
            if if_index:
                towards.setdefault((ip, if_index), others[0])
        placed: dict[str, Placed] = {}

        def spot_of(ip: str) -> Spot | None:
            """The port it's on; None when it's only seen towards another switch."""
            spots = [s for s in locate(results[ip].mac, tables, towards) if s.switch != ip]
            return spots[0] if results[ip].mac and spots and not spots[0].towards else None

        def under(switch: str, ip: str) -> bool:
            while switch in placed and switch != ip:
                switch = placed[switch].switch
            return switch == ip
        for ip in switches:
            spot = spot_of(ip)
            if spot is not None and not under(spot.switch, ip):
                placed[ip] = Placed(spot.switch, spot.if_index, uplink=uplinks.get(ip, 0))
        for ip, place in placed.items():
            towards[place.switch, place.if_index] = ip
        spots = {ip: spot for ip in self._unlinked if ip not in switches
                 and (spot := spot_of(ip)) is not None}
        on_port = Counter((s.switch, s.if_index) for s in spots.values())
        for ip, spot in spots.items():
            alone = on_port[spot.switch, spot.if_index] == 1
            placed[ip] = Placed(spot.switch, spot.if_index,
                                self._heard_as(results[ip], spot) if alone else "")
        return placed

    def _heard_as(self, result: ClientResult, spot: Spot) -> str:
        """The name of the access point heard on the port `result` is on, when
        it's the same one: Reyee ones may all send 10.44.77.254 over LLDP.
        "" when there's none, or it's there with an address of its own."""
        heard = [n for n in self.infos[spot.switch].neighbors if n.if_index == spot.if_index]
        names = {short_name(n.name) for n in heard}
        if len(names) != 1 or heard[0].name in ("", switch_ports.NO_NAME):
            return ""
        # A Reyee one says only "Ruijie", which it's named itself.
        kind = neighbor_kind(heard[0].name, heard[0].platform)
        if kind != "ap" and (kind or names != {short_name(self.infos[result.ip].name)}):
            return ""
        fdb = result.tables[spot.switch].fdb
        here = {mac for (mac, _), if_index in fdb.items() if if_index == spot.if_index}
        for ip in {n.ip for n in heard if n.ip}:
            macs = {t.arp[ip] for t in result.tables.values() if ip in t.arp}
            if ip in self._answered or macs & here - {result.mac}:
                return ""
        return heard[0].name

    def _read_done(self, info: SwitchInfo) -> None:
        self._reading.pop(info.ip, None)
        if info.error and not info.ports:
            self.failed[info.ip] = info.error
        else:
            self.infos[info.ip] = info
            if self.follow.isChecked():
                self._follow(info)
        self._redraw()
        self._pump()

    def _follow(self, info: SwitchInfo) -> None:
        """Queue the switches `info` hears that aren't read or asked for yet,
        and first those a Stop left unread."""
        for ip in self._stopped:
            self._enqueue(ip)
        self._stopped.clear()
        names = {short_name(i.name) for i in self.infos.values() if i.name} | self._scan_names
        for neighbor in info.neighbors:
            if not neighbor.ip or neighbor.ip in self._asked:
                continue
            if short_name(neighbor.name) in names:
                continue  # read already, by another of its addresses
            if neighbor_kind(neighbor.name, neighbor.platform) in SWITCHES:
                self._enqueue(neighbor.ip)

    def read_skipped(self) -> None:
        """Read the switches left out by the limit (and so on from them)."""
        skipped = sorted(self.view.skipped)
        self.max_switches.setValue(max(self.max_switches.value(),
                                       len(self._asked) + len(skipped)))
        for ip in skipped:
            self._enqueue(ip, forced=True)
        self._pump()

    def _update_busy(self) -> None:
        busy = self.busy
        self.button.setText("Stop" if busy else "Discover")
        self.button.setIcon(glyphs.icon("stop" if busy else "search", "#ffffff", 14, 5))
        self.spinner.setVisible(busy)
        waiting = list(self._reading) + self._queue
        self.searching_label.setText(
            f"Searching…\nReading {waiting[0] if len(waiting) == 1 else f'{len(waiting)} switches'}"
            if waiting else f"Searching…\nLooking for switches in {self._scan_text}" if self._scanning else "")
        self.searching.setGeometry(self.scroll.rect())
        self.searching.setVisible(busy and not self.view.topology.nodes)
        self._regroup()

    def _update_status(self) -> None:
        topo = self.view.topology
        skipped = len(self.view.skipped)
        self.more_button.setVisible(bool(skipped))
        self.more_button.setText(f"Read {skipped} more")
        self.more_button.setToolTip(
            f"{skipped} switch{'es' if skipped != 1 else ''} heard but not read: the limit of "
            f"{self.max_switches.value()} was reached. Read them, and what they lead to.")
        infos, failed = len(self.infos), len(self.failed)
        tip = "\n".join(f"{ip}: {error}" for ip, error in self.failed.items())
        silent = infos and len(topo.nodes) == infos and not topo.edges
        if self._scanning:
            self.status.say(f"Looking for switches in {self._scan_text}…", "busy")
        elif self._placing:
            self.status.say("Tracing unlinked devices from the core down…", "busy")
        elif self.busy:
            done = len(self._asked) - len(self._reading) - len(self._queue)
            self.status.say(f"Searching… {done} of {len(self._asked)} done", "busy", tip)
        elif infos:
            text = f"Discovery complete · {len(topo.nodes)} device{'s' if len(topo.nodes) != 1 else ''}"
            if failed:
                text += f" · {failed} didn't answer"
            if self._networks:
                tip += ("\n" if tip else "") + "Networks scanned: " + ", ".join(self._networks)
            if self._networks_left:
                count = len(self._networks_left)
                text += f" · {count} network{'s' if count != 1 else ''} not scanned"
                tip += "\nNot scanned, too many addresses: " + ", ".join(self._networks_left)
            if skipped:
                text += f" · {skipped} past the limit"
            if silent:
                text += " · no LLDP or CDP neighbors heard"
                tip = "LLDP may be off, or the switch doesn't share it over SNMP" + ("\n" + tip if tip else "")
            self.status.say(text, "warn" if failed or skipped or silent or self._networks_left else "ok", tip)
        elif failed:
            self.status.say(f"✗ {failed} didn't answer" if failed > 1 else f"✗ {tip}", "error", tip)
        elif self._scan_error:
            self.status.say(self._scan_error, "error" if self._scan_error.startswith("✗") else "idle")
        extra, switches = len(self.view.extra), len(self._switches())
        self.stats.setText("&nbsp;&nbsp; ".join(
            f"<b>{count}</b>&nbsp;{one if count == 1 else many}" for count, one, many in (
                (switches, "switch", "switches"),
                (len(topo.nodes) - switches, "other device", "other devices"),
                (len(topo.edges), "link", "links"), (extra, "extra link", "extra links"))
            if count or one != "extra link"))
        self.stats.setToolTip("Switches read, the other devices they hear, and the links between; "
                              "extra links aren't the tree's, and are drawn when Extra links is on")
        self.stats_box.setVisible(bool(infos))
        self._place_overlays()

    def _redraw(self) -> None:
        self.view.set_topology(build_topology(list(self.infos.values()), neighbor_kind,
                                              self._placed))
        if self._detail_node is not None and self._detail_node.id not in self.view.topology.nodes:
            self._clear_detail()
        self.devices.set_topology(self.view.topology)
        self.view.set_available_width(self.scroll.viewport().width())
        self._toggled()
        self.save_button.setEnabled(bool(self.view.topology.nodes))
        self.auto_button.setEnabled(bool(self.view.topology.nodes))
        self._update_status()

    # --- the diagram ---

    def _show_detail(self, title: str, body: str, node: Node | None = None) -> None:
        """What's picked: a device (with its tile, links and panel), or a
        link (only its own text)."""
        self._detail_node = self._panel_node = node
        self.detail_title.setText(title)
        self.detail_title.setVisible(bool(title))
        self.link_card.hide()  # a link's, shown by _link_clicked
        self.detail.setText(body)
        self.detail.setVisible(bool(body))
        self.detail.setToolTip(node.platform if node else "")
        self.detail_ip.setText(node.ip if node else "")
        self.detail_ip.setVisible(bool(node and node.ip))
        links = self._links_of(node) if node else []
        self.neighbors.set_links(self._link_sets(node, links) if node else [], node.name if node else "")
        self.neighbors.setVisible(bool(links))
        self.neighbors_title.setText(f"NEIGHBORS · {len({n for n, *_ in links})}")
        self.neighbors_title.setVisible(bool(links))
        readable = bool(node and node.ip and not node.scanned and node.kind in SWITCHES)
        self.open_button.setText("Read this switch" if readable else "Open Switch Panel")
        self.open_button.setVisible(readable or bool(
            node and node.scanned and self._open_switch_panel is not None))
        self._draw_tile()

    def _link_sets(self, node: Node, links: list[tuple[str, str, str, str]]
                   ) -> list[tuple[str, list[tuple[str, str, str, str]]]]:
        """A device's links in sets: one for each neighbour it has several
        links to, the others by what kind of device they go to."""
        topo = self.view.topology
        count = Counter(n for n, *_ in links)
        edges = {e.b if e.a == node.id else e.a: e for e in topo.edges if node.id in (e.a, e.b)}
        sets: dict[tuple[str, str], list[tuple[str, str, str, str]]] = {}
        for link in links:
            kind = topo.nodes[link[0]].kind
            sets.setdefault((kind if kind in KINDS else "", link[0] if count[link[0]] > 1 else ""), []).append(link)
        named = []
        for (kind, several), rows in sets.items():
            if several:
                title = f"{KINDS[kind][1] if kind else 'Device'} · {edges[several].label(node.id)}"
            elif len(rows) == 1:
                title = KINDS[kind][1] if kind else "Other device"
            else:
                title = f"{PLURALS.get(kind) or KINDS[kind][1] + 's'} · {len(rows)}"
            named.append((title, rows))
        return named

    def _clear_detail(self) -> None:
        self._show_detail("", NOTHING_PICKED)

    def _draw_tile(self) -> None:
        node = self._detail_node
        self.tile.setVisible(node is not None)
        if node is None:
            return
        color = KIND_COLORS.get(node.kind, OTHER_COLOR)
        if node.scanned:
            color = self._colors["core" if node.id in core_group(self.view.topology) else "accent"]
        ratio = self.devicePixelRatioF()
        tile = QPixmap(round(40 * ratio), round(40 * ratio))
        tile.setDevicePixelRatio(ratio)
        tile.fill(Qt.GlobalColor.transparent)
        painter = QPainter(tile)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QColor(color))
        painter.drawRoundedRect(QRectF(0, 0, 40, 40), 10, 10)
        painter.drawPixmap(QPointF(10, 10), glyphs.pixmap(self.view.glyph_of(node.kind), "#ffffff", 20))
        painter.end()
        self.tile.setPixmap(tile)

    def _links_of(self, node: Node) -> list[tuple[str, str, str, str]]:
        """Every link of a device: (the other one, its name, this one's
        port, the other's), what it hangs off first."""
        nodes, up = self.view.topology.nodes, self.view.uplink_of(node.id)
        links = []
        for edge in self.view.topology.edges:
            if node.id in (edge.a, edge.b):
                other = edge.b if edge.a == node.id else edge.a
                links += [(other, nodes[other].name,
                           *((k.a_port, k.b_port) if edge.a == node.id else (k.b_port, k.a_port)))
                          for k in edge.links]
        return sorted(links, key=lambda link: link[0] != up)

    def _open_detail(self) -> None:
        if self._panel_node is not None:
            self._activated(self._panel_node)

    def hide_detail(self) -> None:
        self._stop_finding()
        self.details_button.setChecked(False)
        self._clear_detail()
        self._deselect()

    def _deselect(self) -> None:
        self.view.clear_selection()
        self.devices.select(None)

    def keyPressEvent(self, event) -> None:
        if event.key() == Qt.Key.Key_Escape and self.side.isVisible():
            self.hide_detail()
        else:
            super().keyPressEvent(event)

    def port_of(self, node_id: str, if_index: int) -> PortInfo | None:
        """A read switch's port (or Port-channel) by ifIndex."""
        info = self.infos.get(node_id[3:]) if node_id.startswith("sw:") else None
        if info is None or not if_index:
            return None
        return next((p for p in info.ports + info.lags if p.if_index == if_index), None)

    def _picked(self, node: Node) -> None:
        """One picked in the list: shown in the middle of the diagram."""
        self.view.reveal(node.id)
        self._clicked(node)
        # Once the details just opened have taken their room.
        QTimer.singleShot(0, self._center_current)

    def _center_current(self) -> None:
        view, viewport = self.view, self.scroll.viewport()
        rect = view.rects.get(view.current) if view.current else None
        if rect is not None:
            at = rect.center() * view.zoom
            self.scroll.horizontalScrollBar().setValue(round(at.x() - viewport.width() / 2))
            self.scroll.verticalScrollBar().setValue(round(at.y() - viewport.height() / 2))

    def _clicked(self, node: Node) -> None:
        """A device clicked: what it is and every link it has."""
        self._stop_finding()
        self.devices.select(node.id)
        c = self._colors
        topo = self.view.topology
        rows = []
        if node.platform:
            model = " ".join(node.platform.split())
            rows.append(("Model", html.escape(model if len(model) <= 90 else model[:89] + "…")))
        if node.chassis:
            rows.append(("LLDP ID", _mono(node.chassis)))
        if node.kind in KINDS:
            core = node.id in core_group(topo)
            rows.append(("Type", "Core switch" if core else html.escape(KINDS[node.kind][1])))
        if node.protocol:
            rows.append(("Discovered", f'<span style="color: {c["accent"]}; background: {c["fill"]}; '
                                       f'font-weight: 600;">&nbsp;'
                                       f'{node.protocol.replace(", ", " and ")}&nbsp;</span>'))
        up = self.view.uplink_of(node.id)
        edge = next((e for e in topo.edges if up and {e.a, e.b} == {up, node.id}), None)
        if edge is not None and edge.label(up):
            rows.append(("Uplink", _mono(edge.label(up))))
        rows.append(("SNMP", "Read" if node.scanned or node.id.removeprefix("sw:") in self.infos
                     else "Not read"))
        self._show_detail(node.name, _table(rows, c), node)
        self.details_button.setChecked(True)

    # --- finding a client ---

    def _leads_to(self, topo: Topology | None = None) -> dict[tuple[str, int], Node]:
        """What's on each (switch's address, ifIndex), a Port-channel's too;
        a read switch rather than anything else heard on the same port."""
        topo = topo or self.view.topology
        nodes = topo.nodes
        found: dict[tuple[str, int], Node] = {}
        for edge in topo.edges:
            for link in edge.links:
                for end, if_index, other in ((edge.a, link.a_if, edge.b), (edge.b, link.b_if, edge.a)):
                    if not nodes[end].scanned or not if_index:
                        continue
                    port = self.port_of(end, if_index)
                    for index in {if_index, port.lag_index if port else 0} - {0}:
                        key, node = (nodes[end].ip, index), nodes[other]
                        old = found.get(key)
                        if old is None or ((node.scanned, node.kind in SWITCHES)
                                           > (old.scanned, old.kind in SWITCHES)):
                            found[key] = node
        return found

    def _switches(self) -> list[SwitchInfo]:
        """The switches read, without the access points that were too."""
        nodes = self.view.topology.nodes
        return [info for ip, info in self.infos.items()
                if (node := nodes.get(f"sw:{ip}")) is not None and node.scanned]

    def _core_switches(self) -> list[str]:
        """The addresses of the core (and its pair), those that were read."""
        nodes = self.view.topology.nodes
        return [nodes[n].ip for n in core_group(self.view.topology) if nodes[n].ip in self.infos]

    def _towards(self, topo: Topology | None = None) -> dict[tuple[str, int], str]:
        """The read switch each (switch, ifIndex) leads to."""
        return {at: node.ip for at, node in self._leads_to(topo).items() if node.scanned}

    def _arp_options(self) -> dict[str, object]:
        """Where else to look an IP's MAC up, for client_finder."""
        settings = self._settings
        return {"routers": snmp_arp.parse_routers(getattr(settings, "snmp_arp_routers", "") or ""),
                "guess_routers": bool(getattr(settings, "snmp_arp_auto", True)),
                "community": ",".join(self._communities)}

    def _search_all(self, _link: str) -> None:
        self.find_client(*self._found_client, everywhere=True)

    def find_client(self, ip: str, mac: str, everywhere: bool = False) -> None:
        """Look for the switch port of the client with `ip` or `mac`: from
        the core down to it, or on every switch at once if `everywhere`."""
        self._stop_finding()
        self._deselect()
        self.details_button.setChecked(True)
        switches = self._switches()
        if self.busy or not switches:
            self._show_detail(ip or mac, "Wait for the discovery to finish, then search again."
                              if self.busy else "No switch has been read to look on.")
            return
        self._found_client = ip, mac
        read = {info.ip for info in switches}
        topo = self.view.topology
        core = [] if everywhere else [n for n in core_group(topo) if topo.nodes[n].ip in read]
        self._searched_all = not core or len(switches) == len(core)
        count = len(switches)
        self._show_detail(ip or mac, f"Tracing it from {html.escape(topo.nodes[core[0]].name)} down…"
                          if core else f"Searching the MAC table{'s' if count > 1 else ''} of "
                                       f"{count} switch{'es' if count > 1 else ''}…")
        fresh = time.monotonic() - self._client_tables_at < CLIENT_TABLES_TTL
        thread = self._finding = track(ClientFindThread(
            ip, mac, switches, self._towards(),
            known=self._client_tables if fresh else None,
            start=[topo.nodes[n].ip for n in core], **self._arp_options()))
        thread.found.connect(self._client_found)
        thread.failed.connect(self._client_failed)
        thread.start()

    def _stop_finding(self) -> None:
        thread, self._finding = self._finding, None
        if thread is not None:
            thread.found.disconnect()
            thread.failed.disconnect()
            thread.stop()
            retire(thread)

    def _finding_done(self) -> None:
        thread, self._finding = self._finding, None
        if thread is not None:
            retire(thread)

    def _client_failed(self, error: str) -> None:
        self._finding_done()
        self._show_detail(self.detail_title.text(), html.escape(f"Couldn't search: {error}"))

    def _client_found(self, result: ClientResult) -> None:
        self._finding_done()
        if time.monotonic() - self._client_tables_at >= CLIENT_TABLES_TTL:
            self._client_tables_at = time.monotonic()  # else some are from before
        self._client_tables = result.tables
        c = self._colors
        rows = []
        if result.ip:
            rows.append(("IP address", _mono(result.ip)))
        if result.mac:
            rows.append(("MAC", _mono(result.mac)))
            vendor = self._vendor_lookup(result.mac) if self._vendor_lookup else ""
            if vendor:
                rows.append(("Vendor", html.escape(vendor)))
        spot = result.spots[0] if result.spots else None
        node = self.view.topology.nodes.get(f"sw:{spot.switch}") if spot else None
        note = ""
        if spot is None or node is None:
            note = (("Not on any port of the switches read." if self._searched_all else
                     "The core hasn't learned its MAC address.") + " It may be off or idle: ping it, then "
                    "search again." if result.mac else
                    "No MAC address is known for this IP: no switch or router read has it in its "
                    "ARP table. Search by its MAC address instead.")
        else:
            rows, note = self._spot_rows(result, spot, node, rows)
        if result.unread:
            note += (" " if note else "") + ("No MAC table from: " + ", ".join(result.unread) + ".")
        body = _table(rows, c) + (f"<p>{html.escape(note)}</p>" if note else "")
        if not self._searched_all and (spot is None or spot.towards):
            body += f'<p><a href="all" style="color: {c["accent"]};">Search every switch</a></p>'
        self._show_detail(result.ip or result.mac, body)
        if node is not None:
            self._panel_node = node
            self.open_button.setVisible(self._open_switch_panel is not None)
            self.devices.select(node.id)
            self.view.reveal(node.id)
            QTimer.singleShot(0, self._center_current)
        self.details_button.setChecked(True)

    def _spot_rows(self, result: ClientResult, spot: Spot, node: Node,
                   rows: list[tuple[str, str]]) -> tuple[list[tuple[str, str]], str]:
        """The rows for a client found on a port, and what to know of it."""
        nodes, leads_to = self.view.topology.nodes, self._leads_to()
        top = [("Switch", f"<b>{html.escape(node.name)}</b>"),
               ("Port", f"<b>{_mono(spot.port)}</b>")]
        port = self.port_of(node.id, spot.if_index)
        details = _port_rows(port, self._colors) if port is not None else []
        if spot.vlan:  # the client's own, rather than all of the port's
            details = [row for row in details if row[0] != "VLAN"]
            details.append(("VLAN", str(spot.vlan)))
        # The port's own count is from the discovery, which leaves MACs out.
        details = [row for row in details if row[0] != "MACs"] + [("MACs on port", str(spot.macs))]
        note = ""
        other = leads_to.get((spot.switch, spot.if_index))
        if spot.towards:
            name = other.name if other is not None else spot.towards
            note = (f"Its exact port isn't known: this port leads to {name}, which hasn't "
                    "learned its MAC address.")
        elif other is not None:
            top.append(("Device on port", html.escape(other.name)))
            if other.ip and other.ip in result.ip.split(", "):
                pass  # the client is that device
            elif other.kind in SWITCHES:
                note = f"It's behind {other.name}, a switch that wasn't read."
            elif other.kind == "ap":
                note = f"It's most likely a wireless client of {other.name}."
            else:
                note = f"It's behind {other.name}, or is that device."
        elif spot.macs > switch_ports.UPLINK_MACS:
            note = "Many devices are on this port: there may be another switch or access point on it."
        also = [f"{nodes[key].name} {s.port}" for s in result.spots[1:]
                if not s.towards and (key := f"sw:{s.switch}") in nodes]
        if also and not spot.towards:
            details.append(("Also seen on", html.escape(", ".join(also))))
        return top + rows + details, note

    def _link_clicked(self, edge: Edge) -> None:
        """A line clicked: the ports at both ends, of each link of a Port-channel."""
        self._stop_finding()
        self.devices.select(None)
        nodes = self.view.topology.nodes
        rects = self.view.rects
        # The upper (else left) end first, as the diagram has them.
        first, second = edge.a, edge.b
        ra, rb = rects.get(first), rects.get(second)
        if ra is not None and rb is not None and (rb.top(), rb.left()) < (ra.top(), ra.left()):
            first, second = second, first
        body = "<p>Dashed: found in the MAC address table, not over LLDP / CDP.</p>" if edge.by_mac else ""
        self._show_detail(f"{nodes[first].name} ↔ {nodes[second].name}", body)
        ports = [(link.a_port, link.b_port) if first == edge.a else (link.b_port, link.a_port)
                 for link in edge.links]
        self.link_card.set_links([(edge.label(first) if len(ports) > 1 else "1 link",
                                   [(second, nodes[second].name, *pair) for pair in ports])],
                                 nodes[first].name)
        self.link_card.show()
        self.details_button.setChecked(True)

    def _toggled(self) -> None:
        view = self.view
        grouped = bool(view.levels)
        self.level_less.setVisible(grouped)
        self.level_more.setVisible(grouped)
        self.level_less.setEnabled(view.level() > 1)
        self.level_more.setEnabled(view.level() < view.levels)
        self.expand_button.setText(f"Level {view.level()}/{view.levels}" if grouped else "Show all")
        self.expand_button.setEnabled(view.anything_hidden())

    def _change_level(self, step: int) -> None:
        """A hop fewer or more, the core staying where it is."""
        view, bar = self.view, self.scroll.horizontalScrollBar()
        core = next(iter(core_group(view.topology)), "")
        before = view.rects[core].center().x() * view.zoom - bar.value() if core in view.rects else None
        view.set_level(view.level() + step)
        if before is not None and core in view.rects:
            bar.setValue(round(view.rects[core].center().x() * view.zoom - before))

    def _expand_all(self) -> None:
        self.view.expand_all()
        self._toggled()

    def _activated(self, node: Node) -> None:
        """A switch read: its Switch Panel. A switch not read: read it."""
        if node.scanned:
            if self._open_switch_panel is not None:
                # The one it answered to first.
                info = self.infos.get(node.ip)
                worked = [info.community] if info is not None and info.community else []
                self._open_switch_panel(node.ip, list(dict.fromkeys(worked + self._communities)),
                                        self._core_switches())
        elif node.ip and node.kind in SWITCHES:
            self.read_also(node.ip)

    def save_image(self, path: str) -> bool:
        """The diagram as a PNG, on the diagram's colour (it's drawn on none)."""
        view = self.view
        ratio = view.devicePixelRatioF()
        size = view.sizeHint()  # the drawing, without the empty room under it
        image = QPixmap(int(size.width() * ratio), int(size.height() * ratio))
        image.setDevicePixelRatio(ratio)
        image.fill(QColor(self._colors["canvas"]))
        view.render(image)
        return image.save(path, "PNG")

    def export_data(self, path: str, what: str) -> int:
        """Save the "devices" or the "links" as a CSV file, all of them,
        whatever the diagram has hidden; how many. Raises OSError."""
        topo = self.view.topology
        cores = core_group(topo)

        def type_of(node: Node) -> str:
            return "Core switch" if node.id in cores else KINDS[node.kind][1] if node.kind in KINDS else ""
        columns, rows_of = ((topology_export.DEVICE_COLUMNS, topology_export.device_rows)
                            if what == "devices" else
                            (topology_export.LINK_COLUMNS, topology_export.link_rows))
        rows = rows_of(topo, self.view.uplink_of, type_of)
        topology_export.save_csv(path, columns, rows)
        return len(rows)

    def _ask_path(self, title: str, name: str, suffix: str, kind: str) -> str:
        """Where to save it, offering Downloads; "" when cancelled."""
        folder = QStandardPaths.writableLocation(QStandardPaths.StandardLocation.DownloadLocation)
        path, _ = QFileDialog.getSaveFileName(
            self, title, f"{folder}/{name}-{time.strftime('%Y%m%d-%H%M%S')}{suffix}", f"{kind} (*{suffix})")
        return path if not path or path.lower().endswith(suffix) else path + suffix

    def _ask_export(self, what: str) -> None:
        path = self._ask_path(f"Export {what}", f"topology-{what}", ".csv", "CSV file")
        if not path:
            return
        try:
            count = self.export_data(path, what)
        except OSError as error:
            self.status.say(f"✗ Couldn't save {path}.", "error", str(error))
            return
        self.status.say(f"Exported {count} {what if count != 1 else what[:-1]}", "ok", path)

    def _ask_save(self) -> None:
        path = self._ask_path("Save topology", "topology", ".png", "PNG image")
        if not path:
            return
        if self.save_image(path):
            self.status.say("Saved the diagram", "ok", path)
        else:
            self.status.say(f"✗ Couldn't save {path}.", "error")

    def closeEvent(self, event) -> None:
        if self._remember_timer.isActive():
            self._remember()
        self.stop()
        self._stop_finding()
        super().closeEvent(event)
