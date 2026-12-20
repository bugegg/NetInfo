"""Topology window: the network's switches and what they're linked to,
found over LLDP / CDP and drawn as a tree (ui/topology_view.py).

Starts from the switches typed (the selected hosts, when opened from the
grid), reads each over SNMP, and follows the switches their neighbour
tables name, hop by hop, until it has read them all or MAX_SWITCHES.
Read-only, like the Switch Panel.
"""

from __future__ import annotations

import html
import ipaddress
from collections.abc import Callable

from PyQt6.QtCore import QEvent, QPointF, QRectF, QSize, Qt, QTimer, pyqtSignal
from PyQt6.QtGui import QAction, QColor, QPainter, QPen, QPixmap
from PyQt6.QtWidgets import (
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QScrollArea,
    QSplitter,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from . import glyphs
from .panel_theme import logo_tile, palette
from .switch_panel_window import KINDS, STATE_COLORS, SwitchPanelThread, neighbor_kind, parse_hosts
from .threads import retire, track
from .topology_list import DeviceList
from .topology_view import (
    KIND_COLORS,
    OTHER_COLOR,
    SWITCHES,
    Edge,
    Node,
    TopologyView,
    build_topology,
    core_group,
    short_name,
)
from .topology_widgets import LimitBox, NeighborList, Pill, Toggle, boxed, field
from ..ping import snmp, switch_ports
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


def _heading(text: str, c: dict, big: bool = False) -> str:
    size = 14 if big else 13
    return (f'<p style="margin-top: 12px; margin-bottom: 4px; font-size: {size}px; '
            f'font-weight: 700;">{text}</p>')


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
SIDE_WIDTH = 290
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
#: Following neighbours stops after this many switches (the field's default).
MAX_SWITCHES = 100


class TopologyWindow(QWidget):
    """A non-modal window: the switches to start from and the SNMP
    community, then the diagram of everything found from them."""

    #: The communities typed, once used: for Settings.
    community_typed = pyqtSignal(str)

    def __init__(self, ip: str = "", communities: list[str] | None = None,
                 parent: QWidget | None = None, settings=None,
                 open_switch_panel: Callable[[str], object] | None = None) -> None:
        super().__init__(parent, Qt.WindowType.Window)
        self.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
        self.setWindowTitle("Topology")
        self.setObjectName("topologyWindow")
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        self.resize(1280, 860)
        self._settings = settings
        self._open_switch_panel = open_switch_panel
        #: The switches read, by the address asked, and why the others weren't.
        self.infos: dict[str, SwitchInfo] = {}
        self.failed: dict[str, str] = {}
        #: Waiting to be read, being read, and every address asked for so far.
        self._queue: list[str] = []
        self._reading: dict[str, SwitchPanelThread] = {}
        self._asked: set[str] = set()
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
        self.host.setPlaceholderText("Core switch IP (or several)")
        self.host.setToolTip("The switches to start from, separated by commas or spaces;\n"
                             "the switches they're linked to are found from them")
        self.host.returnPressed.connect(self.start)
        self.community = QLineEdit(", ".join(self._communities))
        self.community.setObjectName("field")
        self.community.setPlaceholderText("public, s3cret")
        self.community.setEchoMode(QLineEdit.EchoMode.Password)
        self.community.setToolTip("SNMP read communities (v2c/v1), comma-separated")
        self.community.returnPressed.connect(self.start)
        #: Edited by the user since the last Discover.
        self._community_changed = False
        self.community.textEdited.connect(lambda: setattr(self, "_community_changed", True))
        self.reveal = QAction(self.community)
        self.reveal.triggered.connect(self._toggle_reveal)
        self.community.addAction(self.reveal, QLineEdit.ActionPosition.TrailingPosition)
        self.follow = Toggle("Follow neighbor switches")
        self.follow.setChecked(True)
        self.follow.setToolTip("Read each switch the ones read hear over LLDP / CDP too, "
                               "and the ones they hear, and so on")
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
        self.save_button.setText("Export PNG")
        self.save_button.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextBesideIcon)
        self.save_button.setIconSize(QSize(19, 14))
        self.save_button.setToolTip("Save the diagram as a PNG image")
        self.save_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.save_button.setEnabled(False)
        self.save_button.clicked.connect(self._ask_save)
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
        self.details_button.toggled.connect(lambda on: self.side.setVisible(on))
        for button in (self.level_less, self.expand_button, self.level_more,
                       self.zoom_out, self.zoom_label, self.zoom_in, self.zoom_fit):
            button.setObjectName("flatButton")
        self.level_less.hide()
        self.level_more.hide()
        toolbar = QFrame()
        toolbar.setObjectName("toolbar")
        top = QHBoxLayout(toolbar)
        top.setContentsMargins(12, 10, 12, 10)
        top.setSpacing(8)
        top.addWidget(boxed(self.extra_button, self.group_button, self.details_button, name="segments"))
        top.addStretch(1)
        top.addWidget(boxed(self.level_less, self.expand_button, self.level_more))
        top.addWidget(self.auto_button)
        top.addWidget(self.save_button)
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
        self.detail.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.neighbors_title = QLabel()
        self.neighbors_title.setObjectName("section")
        self.neighbors = NeighborList()
        self.neighbors.picked.connect(lambda n: self._picked(self.view.topology.nodes[n])
                                      if n in self.view.topology.nodes else None)
        self.open_button = QPushButton("Open Switch Panel")
        self.open_button.setObjectName("strongButton")
        self.open_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.open_button.clicked.connect(self._open_detail)
        self._detail_node: Node | None = None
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
        self.apply_theme()

    # --- theme ---

    def apply_theme(self) -> None:
        dark = bool(getattr(self._settings, "dark_background", False))
        c = self._colors = palette(dark)
        self.logo.setPixmap(logo_tile("topology", c, self.devicePixelRatioF()))
        self.button.setIcon(glyphs.icon("stop" if self.busy else "search", "#ffffff", 14, 5))
        self.save_button.setIcon(glyphs.icon("save", c["ink"], 14, 5))
        self.auto_button.setIcon(glyphs.icon("refresh", c["ink"], 14, 5))
        self.close_side.setIcon(glyphs.icon("close", c["muted"], 16))
        self._toggle_reveal(reveal=self.community.echoMode() == QLineEdit.EchoMode.Normal)
        for spinner in (self.spinner, self.searching_spinner):
            spinner.track = QColor(c["border"])
            spinner.update()
        self.follow.colors = {"accent": c["accent"], "track": c["field"], "ink": c["ink"]}
        self.max_switches.arrow = c["muted"]
        self.status.dark = dark
        self.view.colors = c | {"bg": c["canvas"]}
        self.devices.set_colors(c)
        self.neighbors.set_colors(c)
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
            QLineEdit#field, QLineEdit#search, QComboBox {{ padding: 0 10px;
                border: 1px solid {c['field']}; border-radius: 8px; background: {c['surface']};
                color: {c['ink']}; font-size: 13px; }}
            QLineEdit#search {{ min-height: 30px; padding: 0 6px; background: {c['canvas']};
                border-color: {c['border']}; }}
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

    def _toggle_reveal(self, checked: bool = False, reveal: bool | None = None) -> None:
        if reveal is None:
            reveal = self.community.echoMode() == QLineEdit.EchoMode.Password
        self.community.setEchoMode(QLineEdit.EchoMode.Normal if reveal
                                   else QLineEdit.EchoMode.Password)
        colors = getattr(self, "_colors", palette(False))
        self.reveal.setIcon(glyphs.icon("eyeoff" if reveal else "eye", colors["muted"], 16))

    def eventFilter(self, obj, event) -> bool:
        if obj is self.scroll.viewport() and event.type() == QEvent.Type.Resize:
            self._place_overlays()
            # Laid out for the room with the details hidden, so showing or
            # sizing them moves nothing: what's under them scrolls into view.
            room = self.scroll.viewport().width()
            if self.side.isVisible():
                room += self.side.width() + self.splitter.handleWidth()
            self.view.set_available_width(room)
            self.view.set_available_height(self.scroll.viewport().height())
        return False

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
            room += self.side.width() + self.splitter.handleWidth()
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
        return bool(self._queue or self._reading)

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
        for ip in hosts:
            try:
                if ipaddress.ip_address(ip).version != 4:
                    raise ValueError
            except ValueError:
                self.status.say(f"✗ \"{ip}\" is not an IPv4 address.", "error")
                return
        communities = snmp.parse_communities(self.community.text())
        if not communities:
            self.status.say("✗ Type an SNMP community.", "error")
            return
        self.stop()
        self._communities = communities
        if self._community_changed:
            self._community_changed = False
            self.community_typed.emit(", ".join(communities))
        self.infos.clear()
        self.failed.clear()
        self._asked.clear()
        self.view.skipped.clear()
        self.view.max_level = None
        self.view.opened.clear()
        self.hide_detail()
        for ip in hosts:
            self._enqueue(ip)
        self._redraw()
        self._pump()

    def stop(self) -> None:
        """Read no more; the reads under way are called off."""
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
        from it if that's on."""
        if ip in self._asked:
            return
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
        self._update_busy()
        self._update_status()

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
        """Queue the switches `info` hears that aren't read or asked for yet."""
        names = {short_name(i.name) for i in self.infos.values() if i.name}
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
            if waiting else "")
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
        if self.busy:
            done = len(self._asked) - len(self._reading) - len(self._queue)
            self.status.say(f"Searching… {done} of {len(self._asked)} done", "busy", tip)
        elif infos:
            text = f"Discovery complete · {len(topo.nodes)} device{'s' if len(topo.nodes) != 1 else ''}"
            if failed:
                text += f" · {failed} didn't answer"
            if skipped:
                text += f" · {skipped} past the limit"
            if silent:
                text += " · no LLDP or CDP neighbors heard"
                tip = tip or ("LLDP may be off, or the switch doesn't share it over SNMP")
            self.status.say(text, "warn" if failed or skipped or silent else "ok", tip)
        elif failed:
            self.status.say(f"✗ {failed} didn't answer" if failed > 1 else f"✗ {tip}", "error", tip)
        elif self._asked:
            self.status.say("Stopped before any switch answered", "idle")
        extra = len(self.view.extra)
        self.stats.setText("&nbsp;&nbsp; ".join(
            f"<b>{count}</b>&nbsp;{one if count == 1 else many}" for count, one, many in (
                (infos, "switch", "switches"),
                (len(topo.nodes) - infos, "other device", "other devices"),
                (len(topo.edges), "link", "links"), (extra, "extra link", "extra links"))
            if count or one != "extra link"))
        self.stats.setToolTip("Switches read, the other devices they hear, and the links between; "
                              "extra links aren't the tree's, and are drawn when Extra links is on")
        self.stats_box.setVisible(bool(infos))
        self._place_overlays()

    def _redraw(self) -> None:
        self.view.set_topology(build_topology(list(self.infos.values()), neighbor_kind))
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
        self._detail_node = node
        self.detail_title.setText(title)
        self.detail_title.setVisible(bool(title))
        self.detail.setText(body)
        self.detail.setToolTip(node.platform if node else "")
        self.detail_ip.setText(node.ip if node else "")
        self.detail_ip.setVisible(bool(node and node.ip))
        links = self._links_of(node) if node else []
        self.neighbors.set_links(links)
        self.neighbors.setVisible(bool(links))
        self.neighbors_title.setText(f"NEIGHBORS · {len({n for n, *_ in links})}")
        self.neighbors_title.setVisible(bool(links))
        readable = bool(node and node.ip and not node.scanned and node.kind in SWITCHES)
        self.open_button.setText("Read this switch" if readable else "Open Switch Panel")
        self.open_button.setVisible(readable or bool(
            node and node.scanned and self._open_switch_panel is not None))
        self._draw_tile()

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
        if self._detail_node is not None:
            self._activated(self._detail_node)

    def hide_detail(self) -> None:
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
        self.devices.select(node.id)
        c = self._colors
        topo = self.view.topology
        rows = []
        if node.platform:
            model = " ".join(node.platform.split())
            rows.append(("Model", html.escape(model if len(model) <= 90 else model[:89] + "…")))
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
        rows.append(("SNMP", "Read" if node.scanned else "Not read"))
        self._show_detail(node.name, _table(rows, c), node)
        self.details_button.setChecked(True)

    def _link_clicked(self, edge: Edge) -> None:
        """A line clicked: both ends' ports, each link of a Port-channel."""
        self.devices.select(None)
        c = self._colors
        nodes = self.view.topology.nodes
        rects = self.view.rects
        # The upper (else left) end first, as the diagram has them.
        first, second = edge.a, edge.b
        ra, rb = rects.get(first), rects.get(second)
        if ra is not None and rb is not None and (rb.top(), rb.left()) < (ra.top(), ra.left()):
            first, second = second, first
        body = ""
        lags = sorted({link.lag for link in edge.links if link.lag})
        if len(edge.links) > 1:
            body += f"<p>{len(edge.links)} links" + (f" in {', '.join(lags)}" if lags else "") + "</p>"
        for n, link in enumerate(edge.links, 1):
            if len(edge.links) > 1:
                body += _heading(f"Link {n}", c, big=True)
            for end in (first, second):
                port_name, if_index = ((link.a_port, link.a_if) if end == edge.a
                                       else (link.b_port, link.b_if))
                node = nodes[end]
                body += _heading(f"{html.escape(node.name)} · {_mono(port_name or '?')}", c)
                port = self.port_of(end, if_index)
                if port is not None:
                    body += _table(_port_rows(port, c), c)
                elif not node.scanned:
                    rows = [("Port", "as the device names it, over LLDP / CDP")]
                    if node.ip:
                        rows.append(("IP address", _mono(node.ip)))
                    body += _table(rows, c)
                else:
                    body += _table([("Port", "not found on the switch")], c)
        for lag_name in lags:  # the Port-channel itself, from the switch read
            for end in (first, second):
                info = self.infos.get(end[3:]) if end.startswith("sw:") else None
                lag = next((p for p in info.lags if p.name == lag_name), None) if info else None
                if lag is not None:
                    body += _heading(f"{html.escape(nodes[end].name)} · {_mono(lag.name)}", c)
                    body += _table(_port_rows(lag, c), c)
        self._show_detail(f"{nodes[first].name} ↔ {nodes[second].name}", body)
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
                self._open_switch_panel(node.ip)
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

    def _ask_save(self) -> None:
        path, _ = QFileDialog.getSaveFileName(self, "Save topology", "topology.png",
                                              "PNG image (*.png)")
        if path and not self.save_image(path):
            self.status.say(f"✗ Couldn't save {path}.", "error")

    def closeEvent(self, event) -> None:
        self.stop()
        super().closeEvent(event)
