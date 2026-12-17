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

from PyQt6.QtCore import QEvent, QPointF, QRectF, QSize, Qt, QTimer
from PyQt6.QtGui import QAction, QColor, QPainter, QPen, QPixmap
from PyQt6.QtWidgets import (
    QCheckBox,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QScrollArea,
    QSplitter,
    QSpinBox,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from . import glyphs
from .dashboard import BLUE, theme_colors
from .switch_panel_window import KINDS, STATE_COLORS, SwitchPanelThread, neighbor_kind, parse_hosts
from .threads import retire, track
from .topology_view import SWITCHES, Edge, Node, TopologyView, build_topology, core_group, short_name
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
        painter.setPen(QPen(QColor(BLUE), width, cap=Qt.PenCapStyle.RoundCap))
        painter.drawArc(ring, self._angle * 16, 100 * 16)


def _mono(text: str) -> str:
    return f'<span style="font-family: \'JetBrains Mono\', Menlo, monospace;">{html.escape(text)}</span>'


def _heading(text: str, c: dict, big: bool = False) -> str:
    size = 14 if big else 13
    return (f'<p style="margin-top: 12px; margin-bottom: 4px; font-size: {size}px; '
            f'font-weight: 700;">{text}</p>')


def _table(rows: list[tuple[str, str]], c: dict) -> str:
    cells = "".join(
        f'<tr><td style="color: {c["muted"]}; padding: 2px 12px 2px 0;">{key}</td>'
        f'<td style="padding: 2px 0;">{value}</td></tr>' for key, value in rows)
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
SIDE_WIDTH = 360
HOW_TO = ("Click a link or a device for its details · drag a device to move it · "
          "− on a device hides what's under it · double-click a switch to open its "
          "Switch Panel · ⌘ / Ctrl + scroll or pinch to zoom")

#: How many switches are read at once.
PARALLEL_READS = 8
#: Following neighbours stops after this many switches (the field's default).
MAX_SWITCHES = 100


class TopologyWindow(QWidget):
    """A non-modal window: the switches to start from and the SNMP
    community, then the diagram of everything found from them."""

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
        self.reveal = QAction(self.community)
        self.reveal.triggered.connect(self._toggle_reveal)
        self.community.addAction(self.reveal, QLineEdit.ActionPosition.TrailingPosition)
        self.follow = QCheckBox("Follow neighbor switches")
        self.follow.setChecked(True)
        self.follow.setToolTip("Read each switch the ones read hear over LLDP / CDP too, "
                               "and the ones they hear, and so on")
        self.max_switches = QSpinBox()
        self.max_switches.setRange(1, 500)
        self.max_switches.setValue(MAX_SWITCHES)
        self.max_switches.setPrefix("up to ")
        self.max_switches.setSuffix(" switches")
        self.max_switches.setToolTip("Stop following neighbours after reading this many switches")
        self.button = QToolButton()
        self.button.setObjectName("runButton")
        self.button.setText("Discover")
        self.button.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextBesideIcon)
        self.button.setIconSize(QSize(14, 14))
        self.button.setMinimumWidth(130)
        self.button.clicked.connect(self._button_clicked)
        form = QFrame()
        form.setObjectName("card")
        form_layout = QHBoxLayout(form)
        form_layout.setContentsMargins(18, 12, 12, 12)
        form_layout.setSpacing(12)
        form_layout.addWidget(QLabel("Switches:"))
        form_layout.addWidget(self.host, 3)
        form_layout.addSpacing(12)
        form_layout.addWidget(QLabel("SNMP community:"))
        form_layout.addWidget(self.community, 2)
        form_layout.addSpacing(12)
        form_layout.addWidget(self.follow)
        form_layout.addWidget(self.max_switches)
        form_layout.addSpacing(8)
        form_layout.addWidget(self.button)

        # -- the diagram -------------------------------------------------------
        # One line: what was found (who didn't answer in its tooltip), or
        # what's wrong with what was typed.
        self.status = QLabel("Type the core switch's address and press Discover.")
        self.status.setObjectName("muted")
        self.status.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.save_button = QToolButton()
        self.save_button.setObjectName("ghostButton")
        self.save_button.setText("Save image")
        self.save_button.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextBesideIcon)
        self.save_button.setIconSize(QSize(14, 14))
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
        self.level_less = self._small_button("−", "Show one level fewer: first the devices that aren't "
                                             "switches go, then the innermost frames")
        self.level_more = self._small_button("+", "Show one level more")
        self.level_less.clicked.connect(lambda: self._change_level(-1))
        self.level_more.clicked.connect(lambda: self._change_level(1))
        self.auto_button = QToolButton()
        self.auto_button.setObjectName("ghostButton")
        self.auto_button.setText("Rearrange")
        self.auto_button.setToolTip("Lay the diagram out afresh: every device dragged by hand goes "
                                    "back, and the zoom fits it all in")
        self.auto_button.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextBesideIcon)
        self.auto_button.setIconSize(QSize(14, 14))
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
        top = QHBoxLayout()
        top.setSpacing(6)
        self.spinner = Spinner(16)  # beside the status, while searching
        self.spinner.hide()
        top.addWidget(self.spinner)
        top.addWidget(self.status, 1)
        self.more_button = self._small_button("Read more", "")
        self.more_button.hide()
        self.more_button.clicked.connect(self.read_skipped)
        top.addWidget(self.more_button)
        for button in (self.zoom_out, self.zoom_label, self.zoom_in, self.zoom_fit):
            top.addWidget(button)
        top.addSpacing(10)
        self.extra_button = self._small_button(
            "Extra links", "Also draw (faintly) the links that aren't the tree's: second "
            "uplinks and links across between switches. Each device's details list them all.")
        self.extra_button.setCheckable(True)
        self.extra_button.toggled.connect(self._show_extra)
        top.addWidget(self.extra_button)
        self.group_button = self._small_button(
            "Groups", "Once the search is done, put each switch on the core in a frame with "
            "everything under it, its own switches in frames inside that. Off: one tree.")
        self.group_button.setCheckable(True)
        self.group_button.setChecked(True)
        self.group_button.toggled.connect(self._regroup)
        top.addWidget(self.group_button)
        self.details_button = self._small_button("Details", "Show or hide the details beside the diagram")
        self.details_button.setCheckable(True)
        self.details_button.toggled.connect(lambda on: self.side.setVisible(on))
        top.addWidget(self.details_button)
        top.addWidget(self.auto_button)
        for button in (self.level_less, self.expand_button, self.level_more):
            top.addWidget(button)
        self.level_less.hide()
        self.level_more.hide()
        top.addWidget(self.save_button)
        view = self.view = TopologyView()
        view.glyph_of = lambda kind: KINDS[kind][0] if kind in KINDS else "devices"
        view.state_colors = STATE_COLORS
        view.clicked.connect(self._clicked)
        view.activated.connect(self._activated)
        view.toggled.connect(self._toggled)
        view.link_clicked.connect(self._link_clicked)
        view.zoom_requested.connect(self.zoom_by)
        view.background_clicked.connect(self.view.clear_selection)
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
        self.detail_title = QLabel("Details")
        self.detail_title.setObjectName("sideTitle")
        self.detail_title.setWordWrap(True)
        self.detail = QLabel(HOW_TO)
        self.detail.setObjectName("sideBody")
        self.detail.setWordWrap(True)
        self.detail.setTextFormat(Qt.TextFormat.RichText)
        self.detail.setAlignment(Qt.AlignmentFlag.AlignTop | Qt.AlignmentFlag.AlignLeft)
        self.detail.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        detail_scroll = QScrollArea()
        detail_scroll.setObjectName("sideScroll")
        detail_scroll.setWidget(self.detail)
        detail_scroll.setWidgetResizable(True)
        detail_scroll.setFrameShape(QFrame.Shape.NoFrame)
        detail_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.side = QFrame()
        self.side.setObjectName("side")
        self.side.setMinimumWidth(240)
        side_layout = QVBoxLayout(self.side)
        side_layout.setContentsMargins(14, 12, 6, 12)
        side_layout.setSpacing(8)
        self.close_side = self._small_button("✕", "Hide the details (Esc)")
        self.close_side.clicked.connect(self.hide_detail)
        side_top = QHBoxLayout()
        side_top.addWidget(self.detail_title, 1)
        side_top.addWidget(self.close_side, 0, Qt.AlignmentFlag.AlignTop)
        side_layout.addLayout(side_top)
        side_layout.addWidget(detail_scroll, 1)
        self.side.hide()  # shown with what's clicked, or by Details
        diagram = QFrame()
        diagram.setObjectName("card")
        diagram_layout = QVBoxLayout(diagram)
        diagram_layout.setContentsMargins(18, 14, 18, 12)
        diagram_layout.setSpacing(10)
        diagram_layout.addLayout(top)
        # The details beside the diagram, in a splitter: drag its edge to
        # size it, Details (or ✕) to hide it.
        self.splitter = QSplitter(Qt.Orientation.Horizontal)
        self.splitter.setChildrenCollapsible(False)
        self.splitter.setHandleWidth(10)
        self.splitter.addWidget(scroll)
        self.splitter.addWidget(self.side)
        self.splitter.setStretchFactor(0, 1)
        self.splitter.setStretchFactor(1, 0)
        self.splitter.setSizes([10_000, SIDE_WIDTH])
        diagram_layout.addWidget(self.splitter, 1)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 16, 20, 16)
        layout.setSpacing(12)
        layout.addLayout(header)
        layout.addWidget(form)
        layout.addWidget(diagram, 1)
        self.apply_theme()

    # --- theme ---

    def apply_theme(self) -> None:
        dark = bool(getattr(self._settings, "dark_background", False))
        c = self._colors = theme_colors(dark)
        self.logo.setPixmap(glyphs.pixmap("topology", BLUE, 34))
        self.button.setIcon(glyphs.icon("stop" if self.busy else "run", "#ffffff", 13))
        self.save_button.setIcon(glyphs.icon("save", c["ink"], 14))
        self.auto_button.setIcon(glyphs.icon("refresh", c["ink"], 14))
        self._toggle_reveal(reveal=self.community.echoMode() == QLineEdit.EchoMode.Normal)
        for spinner in (self.spinner, self.searching_spinner):
            spinner.track = QColor(c["border"])
            spinner.update()
        self.view.colors = c
        self.view.update()
        self.setStyleSheet(f"""
            QWidget#topologyWindow {{ background: {c['bg']}; }}
            QWidget {{ font-size: 13px; color: {c['ink']}; }}
            QLabel#muted {{ color: {c['muted']}; }}
            QLabel#brand {{ font-size: 22px; font-weight: 700; }}
            QFrame#card {{ background: {c['surface']}; border: 1px solid {c['border']};
                border-radius: 12px; }}
            QFrame#card QLabel, QFrame#card QCheckBox {{ background: transparent; border: none; }}
            QFrame#card QLabel#muted {{ color: {c['muted']}; }}
            QFrame#side {{ background: {c['bg']}; border: 1px solid {c['border']};
                border-radius: 10px; }}
            QFrame#side QLabel {{ background: transparent; border: none; }}
            QLabel#sideTitle {{ font-size: 15px; font-weight: 700; }}
            QScrollArea#sideScroll, QScrollArea#sideScroll > QWidget > QWidget {{
                background: transparent; border: none; }}
            QLineEdit#field, QSpinBox {{ padding: 6px 10px; border: 1px solid {c['border']};
                border-radius: 7px; background: {c['surface']}; color: {c['ink']}; font-size: 14px; }}
            QLineEdit#field:focus {{ border: 1px solid {BLUE}; }}
            QToolButton#runButton {{ background: {BLUE}; color: white; border: none;
                border-radius: 7px; font-size: 14px; font-weight: 600; padding: 8px 18px; }}
            QToolButton#runButton:hover {{ background: #006ee6; }}
            QToolButton#ghostButton {{ background: transparent; border: 1px solid {c['border']};
                border-radius: 7px; padding: 5px 12px; font-weight: 600; }}
            QToolButton#ghostButton:hover {{ background: {c['fill']}; }}
            QToolButton#ghostButton:checked {{ background: {c['fill']}; border-color: {BLUE}; }}
            QToolButton#ghostButton:disabled {{ color: {c['muted']}; }}
            QScrollArea#diagramScroll, QScrollArea#diagramScroll > QWidget {{
                background: transparent; border: none; }}
        """)

    def _toggle_reveal(self, checked: bool = False, reveal: bool | None = None) -> None:
        if reveal is None:
            reveal = self.community.echoMode() == QLineEdit.EchoMode.Password
        self.community.setEchoMode(QLineEdit.EchoMode.Normal if reveal
                                   else QLineEdit.EchoMode.Password)
        colors = getattr(self, "_colors", theme_colors(False))
        self.reveal.setIcon(glyphs.icon("eyeoff" if reveal else "eye", colors["muted"], 16))

    def eventFilter(self, obj, event) -> bool:
        if obj is self.scroll.viewport() and event.type() == QEvent.Type.Resize:
            self.searching.setGeometry(self.scroll.rect())
            # Laid out for the room with the details hidden, so showing or
            # sizing them moves nothing: what's under them scrolls into view.
            room = self.scroll.viewport().width()
            if self.side.isVisible():
                room += self.side.width() + self.splitter.handleWidth()
            self.view.set_available_width(room)
        return False

    def _pan(self, shift: QPointF) -> None:
        bars = self.scroll.horizontalScrollBar(), self.scroll.verticalScrollBar()
        bars[0].setValue(bars[0].value() - round(shift.x()))
        bars[1].setValue(bars[1].value() - round(shift.y()))

    # --- zoom ---

    def _small_button(self, text: str, tip: str) -> QToolButton:
        button = QToolButton()
        button.setObjectName("ghostButton")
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
        self.set_zoom(self.view.fit_zoom(viewport.width() - 4, viewport.height() - 4))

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
        self.stop()
        self._communities = communities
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
        self.button.setIcon(glyphs.icon("stop" if busy else "run", "#ffffff", 13))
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
        parts = []
        if self.busy:
            done = len(self._asked) - len(self._reading) - len(self._queue)
            parts.append(f"Searching… {done} of {len(self._asked)} done")
        if self.infos:
            heard = len(topo.nodes) - len(self.infos)
            parts.append(f"{len(self.infos)} switch{'es' if len(self.infos) != 1 else ''} read · "
                         f"{heard} other device{'s' if heard != 1 else ''} · "
                         f"{len(topo.edges)} link{'s' if len(topo.edges) != 1 else ''}")
            if self.view.skipped:
                parts.append(f"limit of {self.max_switches.value()} reached: "
                             f"{len(self.view.skipped)} more not read")
            if self.view.extra_hidden:
                parts.append(f"{self.view.extra_hidden} extra not drawn")
        if self.failed:
            parts.append(f"✗ {len(self.failed)} didn't answer" if self.infos or len(self.failed) > 1
                         else f"✗ {next(iter(self.failed))}: {next(iter(self.failed.values()))}")
        if self.infos and not self.busy and len(topo.nodes) == len(self.infos) and not topo.edges:
            parts.append("no LLDP or CDP neighbors heard")
        self.status.setToolTip("\n".join(f"{ip}: {error}" for ip, error in self.failed.items())
                               if self.failed else
                               "No LLDP or CDP neighbors heard: LLDP may be off, or the switch "
                               "doesn't share it over SNMP" if "no LLDP" in " ".join(parts) else HOW_TO)
        if not parts and self._asked:
            parts.append("Stopped before any switch answered")
        if parts:
            self.status.setText(" · ".join(parts))

    def _redraw(self) -> None:
        self.view.set_topology(build_topology(list(self.infos.values()), neighbor_kind))
        self.view.set_available_width(self.scroll.viewport().width())
        self._toggled()
        self.save_button.setEnabled(bool(self.view.topology.nodes))
        self.auto_button.setEnabled(bool(self.view.topology.nodes))
        self._update_status()

    # --- the diagram ---

    def _show_detail(self, title: str, body: str) -> None:
        self.detail_title.setText(title)
        self.detail.setText(body)
        self.details_button.setChecked(True)

    def hide_detail(self) -> None:
        self.details_button.setChecked(False)
        self.detail_title.setText("Details")
        self.detail.setText(HOW_TO)
        self.view.clear_selection()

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

    def _clicked(self, node: Node) -> None:
        """A device clicked: what it is and every link it has."""
        c = self._colors
        rows = []
        if node.ip:
            rows.append(("IP address", _mono(node.ip)))
        if node.kind in KINDS:
            rows.append(("Kind", html.escape(KINDS[node.kind][1])))
        if node.platform:
            rows.append(("Platform", html.escape(node.platform)))
        if node.protocol:
            rows.append(("Heard over", node.protocol.replace(", ", " and ")))
        rows.append(("Read over SNMP", "yes" if node.scanned else "no"))
        body = _table(rows, c)
        names = {n.id: n.name for n in self.view.topology.nodes.values()}
        links = []
        for edge in self.view.topology.edges:
            if node.id not in (edge.a, edge.b):
                continue
            other = edge.b if edge.a == node.id else edge.a
            for link in edge.links:
                mine, theirs = ((link.a_port, link.b_port) if edge.a == node.id
                                else (link.b_port, link.a_port))
                links.append((_mono(mine or "?"),
                              f"{html.escape(names[other])} {_mono(theirs)}".strip()))
        if links:
            body += _heading(f"Links ({len(links)})", c) + _table(links, c)
        self._show_detail(node.name, body)

    def _link_clicked(self, edge: Edge) -> None:
        """A line clicked: both ends' ports, each link of a Port-channel."""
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
        """A row of frames fewer or more, the core staying where it is."""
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
        """The diagram as a PNG, on the card's colour (it's drawn on none)."""
        view = self.view
        ratio = view.devicePixelRatioF()
        image = QPixmap(int(view.width() * ratio), int(view.height() * ratio))
        image.setDevicePixelRatio(ratio)
        image.fill(QColor(self._colors["surface"]))
        view.render(image)
        return image.save(path, "PNG")

    def _ask_save(self) -> None:
        path, _ = QFileDialog.getSaveFileName(self, "Save topology", "topology.png",
                                              "PNG image (*.png)")
        if path and not self.save_image(path):
            self.status.setText(f"✗ Couldn't save {path}.")

    def closeEvent(self, event) -> None:
        self.stop()
        super().closeEvent(event)
