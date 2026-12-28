"""The main window: toolbar, host grid, ping-history pane and status bar."""

from __future__ import annotations

import itertools
import subprocess
import weakref
import re
import time
from dataclasses import fields, replace
from pathlib import Path

from PyQt6.QtCore import QCoreApplication, QEvent, QObject, QStandardPaths, Qt, QTimer, QUrl
from PyQt6.QtGui import (
    QAction,
    QActionGroup,
    QDesktopServices,
    QFont,
    QGuiApplication,
    QKeySequence,
)
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QDialog,
    QFileDialog,
    QFontDialog,
    QInputDialog,
    QLineEdit,
    QHeaderView,
    QLabel,
    QMainWindow,
    QMenu,
    QMessageBox,
    QSplitter,
    QStyle,
    QTableView,
)

from .. import __version__
from ..osinfo import IS_WINDOWS
from ..app_update import AppUpdateError, Release, install_update, is_newer, self_update_supported
from ..fileio import export, hostfile, saved_hosts
from ..fileio.vendor_db import VendorDB
from ..model.columns import COLUMNS
from ..model.history import HistoryFilterProxy, HistoryModel, HistoryRecord
from ..model.host import HostEntry
from ..model.samples import SampleStore
from ..model.table_model import HostFilterProxy, HostTableModel
from ..ping import mtu, port_scan, snmp, snmp_arp, vendor_update
from ..ping.device_info import DeviceInfoJob
from ..ping.engine import EngineOptions
from ..ping.icmp import _IP_DONTFRAG
from ..ping.usage import Usage
from ..ping.network_interfaces import list_interfaces as list_network_interfaces
from ..settings import DisplayMode, HistoryMode, Settings
from . import fonts, threads
from .dashboard import Dashboard, WindowThemer, apply_theme, theme_combo_popups
from .add_hosts_dialog import AddHostsDialog
from .app_update_thread import UpdateCheckThread, UpdateDownloadThread
from .device_info_thread import DeviceInfoThread
from .lldp_cdp_window import LldpCdpThread, LldpCdpWindow
from .mtu_thread import MtuThread
from .engine_thread import EngineThread
from .network_select_dialog import NetworkSelectDialog
from .options_dialog import OptionsDialog
from .netpath_window import NetPathThread, NetPathWindow
from .route_monitor_window import RouteMonitorWindow
from .port_scan_window import PortScanThread, PortScanWindow
from .repeat_ping_window import RepeatPingThread, RepeatPingWindow
from .speedtest_window import SpeedTestThread, SpeedTestWindow
from .snmp_test_window import SnmpTestWindow
from .switch_panel_window import SwitchPanelThread, SwitchPanelWindow
from .topology_window import TopologyWindow
from .dns_check_window import DnsCheckThread, DnsCheckWindow
from .tracepath_window import TracepathThread, TracepathWindow
from .ping_graph import PingGraphWindow
from . import terminal
from .updates_dialog import UpdatesDialog
from .usage_thread import UsageThread
from .vendor_update_thread import VendorUpdateThread

#: How often a host with unresolved MAC/hostname/vendor is tried again. This
#: doubles as the retry delay below, since each attempt lands on a tick.
DEVICE_INFO_REFRESH_MS = 10000
#: How soon after a host first answers its MAC, name and vendor are looked
#: up, rather than at the next DEVICE_INFO_REFRESH_MS tick. Long enough for
#: the rest of a network scan's first replies to arrive and share a sweep.
DEVICE_INFO_SOON_MS = 1000
#: One initial attempt plus this many retries (10s apart) before a host that
#: still won't resolve is left alone for the rest of the session.
DEVICE_INFO_MAX_RETRIES = 5
DEVICE_INFO_MAX_ATTEMPTS = DEVICE_INFO_MAX_RETRIES + 1
#: CPU and memory usage are read this often from each host that answers SNMP,
#: the disk and uptime (they change slowly) only this often.
USAGE_REFRESH_MS = 1000
DISK_REFRESH_SECONDS = 60
#: Wait this long after launch before the automatic update check, so it
#: never competes with the window opening and the first pings.
UPDATE_CHECK_DELAY_MS = 3000
#: The monthly MAC vendor database check waits longer still: it's the least
#: urgent thing at launch.
VENDOR_CHECK_DELAY_MS = 15000


def show_in_folder(path: Path) -> None:
    """Open the folder `path` is in, with it selected (Finder, Explorer)."""
    command = f'explorer /select,"{path}"' if IS_WINDOWS else ["/usr/bin/open", "-R", str(path)]
    try:
        subprocess.Popen(command)
    except OSError:
        pass  # it's saved all the same


class MainWindow(QMainWindow):
    def __init__(self, settings: Settings) -> None:
        # Before any widget exists, so every one starts out in the bundled
        # font (ui/fonts.py), not the system's.
        fonts.load()
        super().__init__()
        self.settings = settings
        # Tool windows and dialogs take the app's theme as they open.
        # Weakly: a lambda holding the window would tie it into a cycle
        # through the app-wide filter. Removed again on closing.
        me = weakref.ref(self)
        self._window_themer = WindowThemer(
            self, lambda: bool((window := me()) is not None and window.settings.dark_background))
        QApplication.instance().installEventFilter(self._window_themer)
        snmp.set_community(settings.snmp_community)
        self._keys = itertools.count(1)
        #: Where the host list is kept between runs; None (tests) keeps
        #: nothing. __main__ sets it through restore_saved_hosts().
        self.saved_hosts_path = None
        self._save_hosts_timer = QTimer(self)
        self._save_hosts_timer.setInterval(30_000)
        self._save_hosts_timer.timeout.connect(self.save_hosts_now)
        self._engine: EngineThread | None = None
        self._dont_fragment_supported = self._probe_dont_fragment_support()
        self._current_file = ""
        self._vendor_db = VendorDB()
        self._vendor_db.seed_from()
        self._vendor_update_thread: VendorUpdateThread | None = None
        self._update_check_thread: UpdateCheckThread | None = None
        self._updates_dialog: UpdatesDialog | None = None
        self._update_download_thread: UpdateDownloadThread | None = None
        #: The automatic check at launch only speaks up when there's an update.
        self._update_check_silent = True
        self._device_info_thread: DeviceInfoThread | None = None
        self._mtu_thread: MtuThread | None = None
        self._mtu_pending = 0
        #: Hosts the automatic MTU check has already tried, so each is
        #: checked once (Check MTU in the menu re-checks on demand).
        self._mtu_tried: set[int] = set()
        #: Rounds still running, each with the hosts it has yet to hear from:
        #: a slow one holds up only itself.
        self._usage_threads: dict[UsageThread, set[int]] = {}
        #: When each host's disk usage and uptime were last asked for (time.monotonic).
        self._disk_asked: dict[int, float] = {}
        #: The community each host answered to, so the others aren't sent to
        #: it every time (each may be logged there as a failed login).
        self._usage_community: dict[int, str] = {}
        self._lldp_cdp_window: LldpCdpWindow | None = None
        #: Attempts made so far per host key, capped at DEVICE_INFO_MAX_ATTEMPTS.
        self._device_info_attempts: dict[int, int] = {}

        self.setWindowTitle("NetInfoView")
        self.resize(1440, 900)
        self.setMinimumSize(1050, 680)

        self._model = HostTableModel()
        self._model.mark_odd_even = settings.mark_odd_even_rows
        self._model.dark_background = settings.dark_background
        self._proxy = HostFilterProxy()
        self._proxy.setSourceModel(self._model)
        self._proxy.set_display_mode(settings.display_mode)

        self._history = HistoryModel(settings.max_accumulated_pings)
        self._history.mode = settings.history_mode
        self._history_proxy = HistoryFilterProxy()
        self._history_proxy.setSourceModel(self._history)

        #: Every ping per host, for the graph windows (unlike the lower pane,
        #: unaffected by its recording filter).
        self._samples = SampleStore()
        #: The one Ping Graph window: every host graphed while it is open is
        #: overlaid in it, so their latency can be compared over the same time.
        self._graph_window: PingGraphWindow | None = None
        #: When pinging last stopped (None while pinging), so graph windows
        #: freeze on Stop rather than scrolling on with nothing to show.
        self._stopped_at: float | None = time.time()

        self._build_views()
        self._build_actions()
        self._build_context_menu()
        self._register_shortcuts()
        self._last_scan_label = QLabel()
        self.statusBar().addPermanentWidget(self._last_scan_label)
        self.takeCentralWidget()
        self._dashboard = Dashboard(self, list_network_interfaces())
        self.setCentralWidget(self._dashboard)

        #: What _update_status_text last showed, to tell it from a message.
        self._status_text = "0 devices"
        self.statusBar().showMessage(self._status_text)
        self._apply_view_settings()

        self._device_info_timer = QTimer(self)
        self._device_info_timer.timeout.connect(self._refresh_device_info)
        self._device_info_timer.timeout.connect(self._auto_check_mtu)
        self._device_info_timer.start(DEVICE_INFO_REFRESH_MS)
        self._usage_timer = QTimer(self)
        self._usage_timer.timeout.connect(self._refresh_usage)
        self._usage_timer.start(USAGE_REFRESH_MS)
        #: Fires DEVICE_INFO_SOON_MS after a host first answers.
        #: Stop ends the lookups too: none until the next Start.
        self._device_info_stopped = False
        self._device_info_soon = QTimer(self)
        self._device_info_soon.setSingleShot(True)
        self._device_info_soon.timeout.connect(self._refresh_device_info)
        #: Hosts that have answered at least once, and whether one did while
        #: a sweep was running (it gets a sweep of its own straight after).
        self._answered_keys: set[int] = set()
        self._device_info_wanted = False

        # Only the packaged app can replace itself; running from source, the
        # check is left to the Check for Updates toolbar button.
        if self_update_supported():
            QTimer.singleShot(
                UPDATE_CHECK_DELAY_MS, lambda: self.check_for_updates(silent=True)
            )
            QTimer.singleShot(VENDOR_CHECK_DELAY_MS, self._auto_update_vendor_database)

    # -- construction ------------------------------------------------------

    def _build_views(self) -> None:
        self._table = QTableView()
        self._table.setObjectName("hostGrid")
        self._table.setModel(self._proxy)
        self._table.setSortingEnabled(True)
        self._table.setAlternatingRowColors(False)
        self._table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self._table.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        self._table.setContextMenuPolicy(Qt.ContextMenuPolicy.ActionsContextMenu)
        # Hides the service actions a host doesn't offer before the menu shows.
        self._table.installEventFilter(self)
        self._table.viewport().installEventFilter(self)
        self._table.verticalHeader().setVisible(False)
        self._table.verticalHeader().setDefaultSectionSize(20)
        header = self._table.horizontalHeader()
        header.setSectionsMovable(True)
        header.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        for index, column in enumerate(COLUMNS):
            self._table.setColumnWidth(index, column.width)
        # Sorted by IP Address ascending out of the box.
        ip_address_column = next(i for i, c in enumerate(COLUMNS) if c.key == "ip_address")
        self._table.sortByColumn(ip_address_column, Qt.SortOrder.AscendingOrder)
        self._table.selectionModel().selectionChanged.connect(self._update_status_bar)
        self._table.doubleClicked.connect(self._on_table_double_clicked)

        self._history_view = QTableView()
        self._history_view.setModel(self._history_proxy)
        self._history_view.setSelectionBehavior(
            QAbstractItemView.SelectionBehavior.SelectRows
        )
        self._history_view.verticalHeader().setVisible(False)
        self._history_view.verticalHeader().setDefaultSectionSize(20)
        self._history_view.horizontalHeader().setStretchLastSection(True)
        for index, width in enumerate((150, 170, 130, 180, 60, 60, 50, 110)):
            self._history_view.setColumnWidth(index, width)

        self._splitter = QSplitter(Qt.Orientation.Vertical)
        self._splitter.addWidget(self._table)
        self._splitter.addWidget(self._history_view)
        self._splitter.setStretchFactor(0, 3)
        self._splitter.setStretchFactor(1, 1)
        self._splitter.setSizes([420, 180])
        self.setCentralWidget(self._splitter)

    @staticmethod
    def _probe_dont_fragment_support() -> bool:
        """A throwaway socket, synchronous and closed immediately, to size the
        Options dialog before any asyncio loop (and the real pinger) exists."""
        import socket

        if IS_WINDOWS:
            return True  # IcmpSendEcho always takes the DF flag
        try:
            probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP)
        except OSError:
            return False
        try:
            probe.setsockopt(socket.IPPROTO_IP, _IP_DONTFRAG, 0)
            return True
        except OSError:
            return False
        finally:
            probe.close()

    def _icon(self, standard: QStyle.StandardPixmap):
        return self.style().standardIcon(standard)

    def _build_actions(self) -> None:
        sp = QStyle.StandardPixmap

        self.action_start = QAction(self._icon(sp.SP_MediaPlay), "&Start Pinging", self)
        self.action_start.setShortcut(QKeySequence("F5"))
        self.action_start.triggered.connect(self.start_pinging)

        self.action_stop = QAction(self._icon(sp.SP_MediaStop), "S&top Pinging", self)
        self.action_stop.setShortcut(QKeySequence("F6"))
        self.action_stop.setEnabled(False)
        self.action_stop.triggered.connect(self.stop_pinging)

        self.action_load = QAction("&Load Host List...", self)
        self.action_load.setShortcut(QKeySequence.StandardKey.Open)
        self.action_load.triggered.connect(self.load_host_list)

        self.action_save_hosts = QAction("Sa&ve Host List...", self)
        self.action_save_hosts.setShortcut(QKeySequence.StandardKey.Save)
        self.action_save_hosts.triggered.connect(self.save_host_list)

        self.action_export = QAction(
            self._icon(sp.SP_DialogSaveButton), "Save &Results...", self
        )
        self.action_export.setShortcut(QKeySequence("Ctrl+Shift+S"))
        self.action_export.triggered.connect(self.export_results)

        self.action_quit = QAction("E&xit", self)
        self.action_quit.setShortcut(QKeySequence.StandardKey.Quit)
        self.action_quit.triggered.connect(self.close)

        self.action_add = QAction(self._icon(sp.SP_FileDialogNewFolder), "&Add Hosts...", self)
        self.action_add.setShortcut(QKeySequence("Ctrl+N"))
        self.action_add.triggered.connect(self.add_hosts)

        self.action_remove = QAction(self._icon(sp.SP_TrashIcon), "&Remove Selected", self)
        self.action_remove.setShortcut(QKeySequence.StandardKey.Delete)
        self.action_remove.triggered.connect(self.remove_selected)

        self.action_clear_all = QAction(self._icon(sp.SP_TrashIcon), "&Clear All Hosts", self)
        self.action_clear_all.setToolTip("Remove every host from the list")
        self.action_clear_all.triggered.connect(self.clear_all_hosts)

        self.action_enable = QAction("&Enable Selected", self)
        self.action_enable.triggered.connect(lambda: self.set_selected_enabled(True))

        self.action_disable = QAction("&Disable Selected", self)
        self.action_disable.triggered.connect(lambda: self.set_selected_enabled(False))

        self.action_copy = QAction(self._icon(sp.SP_FileDialogDetailedView), "&Copy", self)
        self.action_copy.setShortcut(QKeySequence.StandardKey.Copy)
        self.action_copy.triggered.connect(self.copy_selected)

        self.action_select_all = QAction("Select &All", self)
        self.action_select_all.setShortcut(QKeySequence.StandardKey.SelectAll)
        self.action_select_all.triggered.connect(self._table.selectAll)

        self.action_clear_stats = QAction("Clear &Statistics", self)
        self.action_clear_stats.triggered.connect(self.clear_statistics)

        self.action_properties = QAction(
            self._icon(sp.SP_FileDialogInfoView), "&Properties", self
        )
        self.action_properties.setShortcut(QKeySequence("Ctrl+I"))
        self.action_properties.triggered.connect(self.show_properties)

        self.action_graph = QAction("Show Ping &Graph", self)
        self.action_graph.setShortcut(QKeySequence("Ctrl+G"))
        self.action_graph.triggered.connect(self.show_graph)

        self.action_repeat_ping = QAction("&Repeat Ping…", self)
        self.action_repeat_ping.setShortcut(QKeySequence("Ctrl+Shift+P"))
        self.action_repeat_ping.setToolTip(
            "Cisco-style ping … repeat: echoes back to back, thousands a second, "
            "with size, DF bit, data pattern and sweep"
        )
        self.action_repeat_ping.triggered.connect(self.repeat_ping)

        self.action_check_mtu = QAction("Check &MTU", self)
        self.action_check_mtu.setToolTip(
            "Find the largest packet that reaches each selected host unfragmented"
        )
        self.action_check_mtu.triggered.connect(self.check_mtu)

        self.action_trace_mtu = QAction("&Trace Path MTU", self)
        self.action_trace_mtu.setToolTip(
            "Show the path MTU to each hop on the way to the selected host, "
            "to find where it drops"
        )
        self.action_trace_mtu.triggered.connect(self.trace_path_mtu)

        self.action_net_path = QAction("&Net Path", self)
        self.action_net_path.setToolTip(
            "Map every route to the selected host, hop by hop, and keep watching it"
        )
        self.action_net_path.triggered.connect(self.net_path)

        self.action_ssh = QAction("&SSH…", self)
        self.action_ssh.setToolTip("Open an SSH session to the selected host in Terminal")
        self.action_ssh.triggered.connect(self.open_ssh)

        self.action_telnet = QAction("T&elnet", self)
        self.action_telnet.setToolTip("Open a Telnet session to the selected host in Terminal")
        self.action_telnet.triggered.connect(self.open_telnet)

        self.action_open_http = QAction("Open &HTTP", self)
        self.action_open_http.setToolTip("Open http://<host> in the default web browser")
        self.action_open_http.triggered.connect(lambda: self.open_web("http"))

        self.action_open_https = QAction("Open HTTP&S", self)
        self.action_open_https.setToolTip("Open https://<host> in the default web browser")
        self.action_open_https.triggered.connect(lambda: self.open_web("https"))

        self.action_rdp = QAction("Remote &Desktop", self)
        self.action_rdp.setToolTip(
            "Open a Remote Desktop (RDP) session to the selected host")
        self.action_rdp.triggered.connect(self.open_rdp)

        self.action_snmp_test = QAction("Test SN&MP…", self)
        self.action_snmp_test.setToolTip(
            "Ask the selected host for its SNMP name and description, to check the community"
        )
        self.action_snmp_test.triggered.connect(self.test_snmp)

        self.action_switch_ports = QAction("S&witch Panel…", self)
        self.action_switch_ports.setIconText("Switch Panel")
        self.action_switch_ports.setToolTip(
            "Draw the selected switch's front panel from SNMP: each port's state, "
            "VLAN, devices and neighbor"
        )
        self.action_switch_ports.triggered.connect(self.switch_ports)

        self.action_port_scan = QAction("&Port Scan…", self)
        self.action_port_scan.setShortcut(QKeySequence("Ctrl+P"))
        self.action_port_scan.setToolTip("Find which TCP ports the selected host has open")
        self.action_port_scan.triggered.connect(self.port_scan)

        self.action_speed_test = QAction("Speed &Test", self)
        self.action_speed_test.setShortcut(QKeySequence("Ctrl+Shift+T"))
        self.action_speed_test.setToolTip(
            "Measure the Internet connection's download, upload, ping and jitter"
        )
        self.action_speed_test.triggered.connect(self.speed_test)

        self.action_topology = QAction("T&opology…", self)
        self.action_topology.setIconText("Topology")
        self.action_topology.setToolTip(
            "Draw the network's switches and what they're linked to, found over LLDP / CDP "
            "from the selected switch"
        )
        self.action_topology.triggered.connect(self.topology)

        self.action_dns_check = QAction("&DNS Check", self)
        self.action_dns_check.setShortcut(QKeySequence("Ctrl+Shift+D"))
        self.action_dns_check.setToolTip(
            "Check a domain's DNS and e-mail records: NS, A/AAAA, MX, SPF, DMARC, DKIM and PTR"
        )
        self.action_dns_check.triggered.connect(self.dns_check)

        # The same window, checking the selected host (right-click menu).
        self.action_dns_check_host = QAction("DNS Check", self)
        self.action_dns_check_host.setToolTip(
            "Check the selected host's DNS: its domain's records, or an IP's PTR and blocklists"
        )
        self.action_dns_check_host.triggered.connect(self.dns_check_host)

        self.action_route_monitor = QAction("Ping &Monitor", self)
        self.action_route_monitor.setShortcut(QKeySequence("Ctrl+R"))
        self.action_route_monitor.setToolTip(
            "Ping every hop on the way to the selected host over time, logged and graphed"
        )
        self.action_route_monitor.triggered.connect(self.route_monitor)

        self.action_lldp_cdp = QAction(
            self._icon(sp.SP_DriveNetIcon), "Check &LLDP/CDP", self
        )
        self.action_lldp_cdp.setIconText("LLDP/CDP")
        self.action_lldp_cdp.setShortcut(QKeySequence("Ctrl+L"))
        self.action_lldp_cdp.setToolTip(
            "Pick a network interface and listen on it for LLDP/CDP "
            "announcements: which switch, port and VLAN it's plugged into"
        )
        self.action_lldp_cdp.triggered.connect(self.check_lldp_cdp)

        self.action_options = QAction(self._icon(sp.SP_FileDialogListView), "&Options...", self)
        self.action_options.setShortcut(QKeySequence("Ctrl+,"))
        self.action_options.triggered.connect(self.show_options)

        self.action_update_vendor_db = QAction(
            self._icon(sp.SP_BrowserReload), "&Update MAC Vendor Database...", self
        )
        self.action_update_vendor_db.setToolTip(
            "Download the IEEE MAC vendor registry and store it locally"
        )
        self.action_update_vendor_db.triggered.connect(self.update_vendor_database)

        self.action_autosize = QAction("&Auto Size Columns", self)
        self.action_autosize.setShortcut(QKeySequence("Ctrl+Plus"))
        self.action_autosize.triggered.connect(self.auto_size_columns)

        self.action_font = QAction("Choose &Font...", self)
        self.action_font.triggered.connect(self.choose_font)

        self.action_always_on_top = self._checkable(
            "Always On &Top", self.settings.always_on_top, self._toggle_always_on_top
        )
        self.action_dark = self._checkable(
            "&Black Background", self.settings.dark_background, self._toggle_dark
        )
        self.action_odd_even = self._checkable(
            "&Mark Odd/Even Rows", self.settings.mark_odd_even_rows, self._toggle_odd_even
        )
        self.action_show_history = self._checkable(
            "Show &Lower Pane", self.settings.show_history_pane, self._toggle_history_pane
        )
        self.action_show_history.setShortcut(QKeySequence("Ctrl+Alt+L"))
        self.action_show_sidebar = self._checkable(
            "Show S&idebar", self.settings.show_sidebar, self._toggle_sidebar
        )
        self.action_show_sidebar.setShortcut(QKeySequence("Ctrl+Alt+S"))
        self.action_auto_scroll = self._checkable(
            "Auto &Scroll Lower Pane", self.settings.auto_scroll_history,
            self._toggle_auto_scroll,
        )
        self.action_clear_history = QAction("&Clear Lower Pane", self)
        self.action_clear_history.triggered.connect(self._history.clear)

        self.action_check_updates = QAction(
            self._icon(sp.SP_ArrowUp), "Check for &Updates...", self
        )
        self.action_check_updates.setToolTip(
            "Check GitHub for a newer version of NetInfoView and install it"
        )
        self.action_check_updates.triggered.connect(lambda: self.check_for_updates())

        self.action_about = QAction("&About", self)
        self.action_about.triggered.connect(self.show_about)

    def _checkable(self, title: str, checked: bool, slot) -> QAction:
        action = QAction(title, self)
        action.setCheckable(True)
        action.setChecked(checked)
        action.toggled.connect(slot)
        return action

    #: The service actions on the right-click menu and the TCP port each needs.
    def _service_actions(self) -> list[tuple[QAction, int]]:
        return [(self.action_ssh, 22), (self.action_telnet, 23),
                (self.action_open_http, 80), (self.action_open_https, 443),
                (self.action_rdp, 3389)]

    def _update_service_actions(self) -> None:
        """Hide SSH/Telnet/HTTP/HTTPS for a host whose port scan found that
        port closed. Shown when the host wasn't scanned, or its port wasn't
        in the scanned list, since then nobody knows."""
        entry = next((e for e in self._selected_entries() if e.ip_address), None)
        scanned = port_scan.parse_ports(self.settings.port_scan_ports).tcp or port_scan.STATIC_PORTS
        for action, port in self._service_actions():
            closed = (entry is not None and entry.ports_scanned and port in scanned
                      and port not in entry.open_ports)
            action.setVisible(not closed)

    def eventFilter(self, watched: QObject, event: QEvent) -> bool:
        if event.type() == QEvent.Type.ContextMenu and watched in (
                self._table, self._table.viewport()):
            self._update_service_actions()
        return super().eventFilter(watched, event)

    def _add_table_separator(self) -> None:
        """QTableView (unlike QMenu) has no addSeparator() of its own, so
        build the separator QAction by hand for its right-click menu."""
        separator = QAction(self)
        separator.setSeparator(True)
        self._table.addAction(separator)

    def _build_context_menu(self) -> None:
        """The table's right-click menu: what acts on the selected hosts.
        Adding hosts, filtering, exporting and settings live in the sidebar
        and header (ui/dashboard.py), Check LLDP/CDP behind the sidebar's
        Discovery button, and MTU is checked automatically; Enable/Disable, Clear Statistics, Mark Odd/Even Rows, Always
        On Top, Choose Font and the Lower Pane options were dropped
        from the menu (their actions, and any shortcuts, still exist).
        """
        self._table.addAction(self.action_graph)
        self._table.addAction(self.action_repeat_ping)
        self._table.addAction(self.action_trace_mtu)
        self._table.addAction(self.action_net_path)
        self._table.addAction(self.action_dns_check_host)
        self._table.addAction(self.action_route_monitor)
        self._add_table_separator()
        self._table.addAction(self.action_ssh)
        self._table.addAction(self.action_telnet)
        self._table.addAction(self.action_open_http)
        self._table.addAction(self.action_open_https)
        self._table.addAction(self.action_rdp)
        self._add_table_separator()
        self._table.addAction(self.action_snmp_test)
        self._table.addAction(self.action_switch_ports)
        self._table.addAction(self.action_topology)
        self._table.addAction(self.action_port_scan)
        self._add_table_separator()

        self._table.addAction(self.action_remove)
        self._table.addAction(self.action_clear_all)
        self._add_table_separator()

        # Not on the menu any more (the All/Online/Offline buttons replace
        # them), but _set_display_mode keeps their checks in step.
        display_group = QActionGroup(self)
        self._display_actions: dict[DisplayMode, QAction] = {}
        for mode, title in (
            (DisplayMode.ALL, "Show &All Hosts"),
            (DisplayMode.SUCCEEDED, "Show Only &Succeeded"),
            (DisplayMode.FAILED, "Show Only &Failed"),
        ):
            action = QAction(title, self, checkable=True)
            action.setChecked(self.settings.display_mode is mode)
            action.triggered.connect(lambda _, m=mode: self._set_display_mode(m))
            display_group.addAction(action)
            self._display_actions[mode] = action


        history_group = QActionGroup(self)
        for mode, title in (
            (HistoryMode.ALL, "Record &Every Ping"),
            (HistoryMode.STATUS_CHANGES, "Record Status &Changes Only"),
            (HistoryMode.FAILED_ONLY, "Record &Failed Pings Only"),
        ):
            action = QAction(title, self, checkable=True)
            action.setChecked(self.settings.history_mode is mode)
            action.triggered.connect(lambda _, m=mode: self._set_history_mode(m))
            history_group.addAction(action)

        self._add_table_separator()
        self._table.addAction(self.action_about)

    def _register_shortcuts(self) -> None:
        """The sidebar and header buttons show these actions, but a shortcut
        only fires for an action on a visible widget: put them all on the
        window itself so F5, Ctrl+N and the rest work wherever focus is."""
        for action in self.findChildren(QAction):
            if not action.shortcut().isEmpty():
                self.addAction(action)

    # -- host list ---------------------------------------------------------

    def _entries_from_parsed(self, parsed, *, join_tab: bool = True) -> list[HostEntry]:
        """HostEntries for parsed hosts. Hosts added while a tab is open join
        it (`join_tab`); a loaded file's ungrouped hosts don't: it replaces
        the whole list, so they'd all land in whatever tab was open."""
        start = self._model.rowCount()
        return [
            HostEntry(
                key=next(self._keys),
                host=host.host,
                port=host.port,
                description=host.description,
                group=host.group or ((self._proxy.group or "") if join_tab else ""),
                enabled=host.enabled,
                order=start + offset + 1,
            )
            for offset, host in enumerate(parsed)
        ]

    def add_hosts(self) -> None:
        # Start straight away on OK. A running engine already picked the new
        # hosts up through _push_targets. This lives here rather than in
        # _run_add_hosts_dialog, which start_pinging itself calls (via
        # _offer_network_scan) and would otherwise start a second engine.
        if self._run_add_hosts_dialog():
            self.start_pinging()

    def _run_add_hosts_dialog(self) -> bool:
        """Shows Add Hosts, pre-filled with what was entered last time, and
        adds whatever was entered. Returns whether anything was actually
        added, so callers like _offer_network_scan() know whether
        start_pinging() now has something to work with."""
        dialog = AddHostsDialog(
            self,
            self.settings.last_added_hosts,
            skip_first=self.settings.add_hosts_skip_first,
            skip_last=self.settings.add_hosts_skip_last,
            replace=self.settings.add_hosts_replace,
            max_addresses=self.settings.max_range_addresses,
        )
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return False
        self.settings.last_added_hosts = dialog.text()
        self.settings.add_hosts_skip_first = dialog.skip_first()
        self.settings.add_hosts_skip_last = dialog.skip_last()
        self.settings.add_hosts_replace = dialog.replace()
        entries = self._entries_from_parsed(dialog.hosts())
        if not entries:
            return False
        if dialog.replace():
            if self._proxy.group is None:
                self._clear_hosts()
            else:  # a tab's Replace leaves the other tabs' hosts alone
                self._remove_rows([row for row, entry in enumerate(self._model.entries())
                                   if entry.group == self._proxy.group])
        self._model.add_entries(entries)
        self._adopt_groups()
        self._show_new_hosts()
        self._push_targets()
        self._update_status_bar()
        return True

    def quick_add_hosts(self, text: str) -> tuple[int, str]:
        """Adds the hosts typed in the overview's quick-add field (spaces,
        commas or semicolons between them) and starts pinging, as Add Hosts
        does. Hosts already in the list are skipped. Returns (number added,
        error message)."""
        lines = "\n".join(t for t in re.split(r"[\s,;]+", text) if t)
        try:
            parsed = hostfile.parse_host_list(
                lines, max_addresses=self.settings.max_range_addresses)
        except hostfile.HostListError as exc:
            return 0, str(exc)
        if not parsed:
            return 0, "No hosts found"
        invalid = hostfile.invalid_hosts_message(parsed)
        if invalid:
            return 0, invalid
        known = {(e.host.casefold(), e.port): e for e in self._model.entries()}
        tab = self._proxy.group
        fresh, moved = [], 0
        for host in parsed:
            key = (host.host.casefold(), host.port)
            if key not in known:
                known[key] = None  # typed twice: added once
                fresh.append(host)
                continue
            entry = known[key]
            if entry is not None and tab is not None and entry.group != tab:
                # Already listed: with a tab open, it moves into the tab.
                entry.group = tab
                self._model.refresh_row_for_key(entry.key)
                moved += 1
        if moved:
            self._proxy.invalidateFilter()
            self._dashboard.refresh()
        entries = self._entries_from_parsed(fresh)
        if not entries:
            self._update_status_bar()
            return moved, ""
        self._model.add_entries(entries)
        self._show_new_hosts()
        self._push_targets()
        self._update_status_bar()
        self.start_pinging()
        return len(entries) + moved, ""

    def load_host_list(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self, "Load Host List", "", "Text files (*.txt);;All files (*)"
        )
        if not path:
            return
        try:
            with open(path, "rb") as handle:
                text = hostfile.decode_host_list(handle.read())
        except OSError as exc:
            QMessageBox.warning(self, "Load Host List", f"Could not read the file:\n{exc}")
            return
        try:
            parsed = hostfile.parse_host_list(
                text, max_addresses=self.settings.max_range_addresses
            )
        except hostfile.HostListError as exc:
            QMessageBox.warning(self, "Load Host List", str(exc))
            return
        self._model.set_entries(self._entries_from_parsed(parsed, join_tab=False))
        self._adopt_groups()
        self.show_host_tab(None)  # the open tab may hold none of the new hosts
        self._show_new_hosts()
        self._history.clear()
        self._forget_removed_hosts()
        self._current_file = path
        self._push_targets()
        self._update_status_bar()

    def save_host_list(self) -> None:
        path, _ = QFileDialog.getSaveFileName(
            self, "Save Host List", self._current_file or "hosts.txt",
            "Text files (*.txt);;All files (*)",
        )
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(hostfile.format_host_list(self._model.entries()))
        except OSError as exc:
            QMessageBox.warning(self, "Save Host List", f"Could not write the file:\n{exc}")
            return
        self._current_file = path

    def export_results(self) -> None:
        filters = ";;".join(f"{f.label} (*.{f.extension})" for f in export.ExportFormat)
        path, chosen = QFileDialog.getSaveFileName(self, "Save Results", "", filters)
        if not path:
            return
        fmt = next(
            (f for f in export.ExportFormat if f.label == chosen.rsplit(" (", 1)[0]),
            export.ExportFormat.TEXT,
        )
        entries = self._selected_entries() or self._visible_entries()
        try:
            export.save(path, entries, fmt)
        except OSError as exc:
            QMessageBox.warning(self, "Save Results", f"Could not write the file:\n{exc}")
            return
        self.statusBar().showMessage(f"Saved {len(entries)} item(s) to {path}", 5000)

    def export_csv(self) -> None:
        """The Export button: save every host as a CSV file, whatever
        is selected, searched for or filtered out, with the grid's columns
        as it shows them. Asks where first, offering Downloads."""
        folder = Path(QStandardPaths.writableLocation(
            QStandardPaths.StandardLocation.DownloadLocation))
        name = time.strftime("NetInfoView-%Y%m%d-%H%M%S.csv")
        chosen, _ = QFileDialog.getSaveFileName(
            self, "Export CSV", str(folder / name), "CSV file (*.csv)")
        if not chosen:
            return
        path = Path(chosen if chosen.lower().endswith(".csv") else chosen + ".csv")
        entries = self._all_entries()
        try:
            export.save(str(path), entries, export.ExportFormat.CSV,
                        self._dashboard.shown_columns())
        except OSError as exc:
            QMessageBox.warning(self, "Export CSV", f"Could not write the file:\n{exc}")
            return
        # The status bar's own text is rewritten by every batch of pings, so
        # the button says it's done, and the file is shown in its folder.
        self._dashboard.show_exported()
        show_in_folder(path)

    # -- selection helpers -------------------------------------------------

    def _selected_rows(self) -> list[int]:
        return sorted(
            {
                self._proxy.mapToSource(index).row()
                for index in self._table.selectionModel().selectedRows()
            }
        )

    def _selected_entries(self) -> list[HostEntry]:
        return [
            entry
            for entry in (self._model.entry_at(row) for row in self._selected_rows())
            if entry is not None
        ]

    def _visible_entries(self) -> list[HostEntry]:
        entries = []
        for row in range(self._proxy.rowCount()):
            entry = self._model.entry_at(self._proxy.mapToSource(self._proxy.index(row, 0)).row())
            if entry is not None:
                entries.append(entry)
        return entries

    def _all_entries(self) -> list[HostEntry]:
        """Every host, in the grid's sort order."""
        everything = HostFilterProxy()
        everything.setSourceModel(self._model)
        everything.sort(self._proxy.sortColumn(), self._proxy.sortOrder())
        return [self._model.entries()[everything.mapToSource(everything.index(row, 0)).row()]
                for row in range(everything.rowCount())]

    def remove_selected(self) -> None:
        rows = self._selected_rows()
        if not rows:
            return
        self._remove_rows(rows)
        self._push_targets()
        self._update_status_bar()

    def _remove_rows(self, rows: list[int]) -> None:
        if rows:
            self._model.remove_rows(rows)
            self._forget_removed_hosts()

    # -- host tabs -----------------------------------------------------------

    def host_tabs(self) -> list[str]:
        """The overview's tab names, in order (not counting All hosts)."""
        return [name for name in self.settings.host_tabs.split("\n") if name]

    def _set_host_tabs(self, names: list[str]) -> None:
        self.settings.host_tabs = "\n".join(dict.fromkeys(n for n in names if n))
        # A filter goes with its tab.
        modes = self._tab_display_modes()
        self._save_tab_display_modes({n: m for n, m in modes.items() if n in names})
        self._dashboard.refresh_tabs()

    def _tab_display_modes(self) -> dict[str, DisplayMode]:
        """Each tab's own All / Online / Offline filter, by tab name."""
        modes = {}
        for line in self.settings.tab_display_modes.split("\n"):
            mode, _, name = line.partition("\t")
            if name and mode in DisplayMode._value2member_map_:
                modes[name] = DisplayMode(mode)
        return modes

    def _save_tab_display_modes(self, modes: dict[str, DisplayMode]) -> None:
        self.settings.tab_display_modes = "\n".join(
            f"{mode.value}\t{name}" for name, mode in modes.items() if mode is not DisplayMode.ALL)

    def _display_mode_for(self, tab: str | None) -> DisplayMode:
        if tab is None:
            return self.settings.display_mode
        return self._tab_display_modes().get(tab, DisplayMode.ALL)

    def _adopt_groups(self) -> None:
        """A tab for every group the hosts carry (from a host-list file)."""
        tabs = self.host_tabs()
        new = [e.group for e in self._model.entries() if e.group and e.group not in tabs]
        if new:
            self._set_host_tabs(tabs + new)

    def show_host_tab(self, name: str | None) -> None:
        """Show only the hosts of tab `name`; None shows every host."""
        self._proxy.set_group(name)
        self._apply_display_mode(self._display_mode_for(name))  # the tab's own filter
        self._dashboard.refresh_tabs()
        self._dashboard.refresh()
        self._update_status_bar()

    @staticmethod
    def clean_tab_name(name: str) -> str:
        return " ".join(name.split())

    def next_tab_name(self) -> str:
        """A name for a new tab: Tab 1, or the lowest number not taken."""
        taken = set(self.host_tabs())
        number = 1
        while f"Tab {number}" in taken:
            number += 1
        return f"Tab {number}"

    def add_host_tab(self, name: str) -> str:
        """Add tab `name` and open it; returns why not, or ""."""
        name = self.clean_tab_name(name)
        if not name:
            return "A tab needs a name"
        if name in self.host_tabs():
            return f"There's already a tab named {name}"
        self._set_host_tabs(self.host_tabs() + [name])
        self.show_host_tab(name)
        return ""

    def rename_host_tab(self, old: str, new: str) -> str:
        new = self.clean_tab_name(new)
        if not new:
            return "A tab needs a name"
        if new == old:
            return ""
        if new in self.host_tabs():
            return f"There's already a tab named {new}"
        for entry in self._model.entries():
            if entry.group == old:
                entry.group = new
                self._model.refresh_row_for_key(entry.key)
        modes = self._tab_display_modes()
        self._save_tab_display_modes({new if n == old else n: m for n, m in modes.items()})
        self._set_host_tabs([new if n == old else n for n in self.host_tabs()])
        if self._proxy.group == old:
            self._proxy.set_group(new)
        self._dashboard.refresh_tabs()
        return ""

    def reorder_host_tabs(self, names: list[str]) -> None:
        """Put the tabs in the order of `names` (the same tabs, dragged)."""
        if sorted(names) == sorted(self.host_tabs()):
            self._set_host_tabs(names)
        else:
            self._dashboard.refresh_tabs()

    def remove_host_tab(self, name: str) -> None:
        """Close tab `name` and remove its hosts from the list."""
        self._remove_rows([row for row, e in enumerate(self._model.entries()) if e.group == name])
        self._push_targets()
        self._set_host_tabs([n for n in self.host_tabs() if n != name])
        if self._proxy.group == name:
            self.show_host_tab(None)
        else:
            self._proxy.invalidateFilter()
            self._dashboard.refresh()
            self._update_status_bar()

    def clear_all_hosts(self) -> None:
        """The toolbar trash button: wipes the whole host list, regardless
        of selection — distinct from Remove Selected (right-click menu),
        which only drops the rows you've picked."""
        total = self._model.rowCount()
        if not total:
            return
        answer = QMessageBox.question(
            self,
            "Clear All Hosts",
            f"Remove all {total} host(s) from the list?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        self._clear_hosts()
        self._push_targets()
        self._update_status_bar()

    def _clear_hosts(self) -> None:
        """Empty the host list along with everything kept per host."""
        self._model.set_entries([])
        self._history.clear()
        self._forget_removed_hosts()
        self._device_info_attempts.clear()
        self._answered_keys.clear()
        self._mtu_tried.clear()
        self._disk_asked.clear()
        self._usage_community.clear()

    def set_selected_enabled(self, enabled: bool) -> None:
        for entry in self._selected_entries():
            entry.enabled = enabled
            self._model.refresh_row_for_key(entry.key)
        self._proxy.invalidateFilter()
        self._push_targets()

    def clear_statistics(self) -> None:
        for entry in self._selected_entries() or self._model.entries():
            entry.reset_statistics()
            self._samples.discard(entry.key)
            self._model.refresh_row_for_key(entry.key)

    def copy_selected(self) -> None:
        entries = self._selected_entries() or self._visible_entries()
        if not entries:
            return
        text = export.render(entries, export.ExportFormat.TAB)
        QGuiApplication.clipboard().setText(text)
        self.statusBar().showMessage(f"Copied {len(entries)} item(s)", 3000)

    def show_properties(self) -> None:
        entries = self._selected_entries()
        if not entries:
            return
        body = "\n".join(
            f"{column.title}: {column.display(entries[0])}" for column in COLUMNS
        )
        QMessageBox.information(self, entries[0].display_name, body)

    def _on_table_double_clicked(self, index) -> None:
        entry = self._model.entry_at(self._proxy.mapToSource(index).row())
        if entry is not None:
            self.open_graph(entry.key)

    def show_graph(self) -> None:
        """Graph the selected hosts, overlaid in one window to compare them."""
        keys = [entry.key for entry in self._selected_entries()]
        if keys:
            self.open_graph(*keys)

    def open_graph(self, *keys: int) -> PingGraphWindow:
        """Graph these hosts, overlaid on the graph window if one is already
        open; closing that window starts the next graph afresh."""
        window = self._graph_window
        # A just-closed window lingers until Qt deletes it; don't reuse it.
        if window is None or not window.isVisible():
            window = PingGraphWindow(
                list(keys), self._samples, self._describe_host, self,
                timeout_ms=lambda: self.settings.ping_timeout_ms,
                dark=lambda: self.settings.dark_background,
            )
            window.destroyed.connect(self._on_graph_window_destroyed)
            self._graph_window = window
            window.freeze(self._stopped_at)
        else:
            window.add_hosts(list(keys))
        window.show()
        window.raise_()
        window.activateWindow()
        return window

    def _on_graph_window_destroyed(self) -> None:
        self._graph_window = None

    def check_mtu(self) -> None:
        """Path MTU discovery for the selected hosts, in the MTU column."""
        if self._mtu_thread is not None:
            self.statusBar().showMessage("An MTU check is already running", 3000)
            return
        targets = [(e.key, e.ip_address) for e in self._selected_entries() if e.ip_address]
        if not targets:
            self.statusBar().showMessage("Select hosts with an IP address to check MTU", 3000)
            return
        self._start_mtu_check(targets)

    def trace_path_mtu(self) -> TracepathWindow | None:
        """Trace Path MTU to the first selected host, in a window of its own,
        or waiting for a target to be typed if none is selected."""
        entry = next((e for e in self._selected_entries() if e.ip_address), None)
        if entry is None:
            window = TracepathWindow(parent=self)
        else:
            window = TracepathWindow(entry.display_name, entry.ip_address, self)
        window.show()
        window.raise_()
        window.activateWindow()
        return window

    def net_path(self) -> NetPathWindow:
        """Net Path to the first selected host, in a window of its own, or
        waiting for a target to be typed if none is selected."""
        entry = next((e for e in self._selected_entries() if e.ip_address), None)
        from .dashboard import computer_name
        _, address = self._dashboard._network_text()
        source = (computer_name(), address)
        if entry is None:
            window = NetPathWindow(parent=self, source=source)
        else:
            window = NetPathWindow(entry.display_name, entry.ip_address, self, source=source)
        window.show()
        window.raise_()
        window.activateWindow()
        return window

    def _terminal_target(self, what: str) -> str | None:
        entry = next((e for e in self._selected_entries() if e.ip_address), None)
        if entry is None:
            self.statusBar().showMessage(f"Select a host with an IP address for {what}", 3000)
            return None
        return entry.ip_address

    def open_ssh(self) -> None:
        """SSH to the first selected host in Terminal, asking for the user
        name (the last one used is filled in)."""
        ip = self._terminal_target("SSH")
        if ip is None:
            return
        username, ok = QInputDialog.getText(
            self, "SSH", f"User name for {ip}:", QLineEdit.EchoMode.Normal,
            self.settings.ssh_username,
        )
        username = username.strip()
        if not ok:
            return
        if username and not terminal.valid_username(username):
            QMessageBox.warning(self, "SSH", f"\"{username}\" is not a valid user name.")
            return
        if username != self.settings.ssh_username:
            self.settings.ssh_username = username
            self.settings.save()
        terminal.open_in_terminal(terminal.ssh_command(ip, username))

    def open_telnet(self) -> None:
        """Telnet to the first selected host in Terminal."""
        ip = self._terminal_target("Telnet")
        if ip is not None:
            terminal.open_in_terminal(terminal.telnet_command(ip))

    def open_web(self, scheme: str) -> None:
        """Open the first selected host's web page in the default browser."""
        ip = self._terminal_target(scheme.upper())
        if ip is not None:
            host = f"[{ip}]" if ":" in ip else ip
            QDesktopServices.openUrl(QUrl(f"{scheme}://{host}/"))

    def open_rdp(self) -> None:
        """Open the first selected host in the system's Remote Desktop app
        (Windows App on macOS, mstsc on Windows) through a .rdp file."""
        ip = self._terminal_target("Remote Desktop")
        if ip is None:
            return
        path = terminal.rdp_file(ip)
        if not QDesktopServices.openUrl(QUrl.fromLocalFile(str(path))):
            QMessageBox.warning(
                self, "Remote Desktop",
                "No Remote Desktop app is installed.\n"
                "On macOS, install Windows App from the App Store.")

    def test_snmp(self) -> SnmpTestWindow:
        """Test SNMP against the first selected host, with the community
        from Settings filled in; the window can try others."""
        entry = next((e for e in self._selected_entries() if e.ip_address), None)
        window = SnmpTestWindow(
            entry.ip_address if entry else "", self.settings.snmp_community, self,
            saved_community=lambda: self.settings.snmp_community,
            save_community=self._use_snmp_community,
            answered=self._retry_device_info,
        )
        window.show()
        window.raise_()
        window.activateWindow()
        if entry is not None:
            window.start()
        return window

    def switch_ports(self) -> SwitchPanelWindow:
        """The front panels of the selected hosts, read over SNMP with the
        communities from Settings; MACs behind a port are named from the
        grid's hosts."""
        from ..ping import snmp
        hosts = list(dict.fromkeys(e.ip_address for e in self._selected_entries() if e.ip_address))
        window = SwitchPanelWindow(
            ", ".join(hosts),
            [c.decode() for c in snmp.communities()], self,
            device_lookup=self._device_for_mac,
            vendor_lookup=lambda mac: self._vendor_db.lookup(mac) or "",
            settings=self.settings, arp_sources=self._arp_sources,
        )
        window.community_typed.connect(self._use_snmp_community)
        window.show()
        window.raise_()
        window.activateWindow()
        if hosts:
            window.start()
        return window

    def topology(self) -> TopologyWindow:
        """The Topology window (one at a time), starting from the selected
        hosts with the communities from Settings; it reads when Discover
        is pressed, or straight away when hosts are selected."""
        from ..ping import snmp
        hosts = list(dict.fromkeys(e.ip_address for e in self._selected_entries() if e.ip_address))
        window = next(iter(self.findChildren(TopologyWindow)), None)
        if window is None:
            window = TopologyWindow(
                ", ".join(hosts), [c.decode() for c in snmp.communities()], self,
                settings=self.settings, open_switch_panel=self._switch_panel_for,
                vendor_lookup=lambda mac: self._vendor_db.lookup(mac) or "",
            )
            window.community_typed.connect(self._use_snmp_community)
        elif hosts:
            window.host.setText(", ".join(hosts))
        window.show()
        window.raise_()
        window.activateWindow()
        if hosts and not window.busy:
            window.start()
        return window

    def _arp_sources(self, switches: list[str]) -> list[str]:
        """Whose ARP tables have the IPs of what's on `switches`: the core
        the Topology found last, the routers in Settings, and, as those may
        be of another network, the usual gateways and the switches' own."""
        known = snmp_arp.parse_routers(f"{self.settings.topology_core} {self.settings.snmp_arp_routers}")
        guessed = snmp_arp.guess_gateways(switches) if self.settings.snmp_arp_auto else []
        return list(dict.fromkeys(known + guessed + switches))

    def _switch_panel_for(self, ip: str, communities: list[str],
                          core: list[str]) -> SwitchPanelWindow:
        """The Switch Panel of one switch (a node of the Topology), read with
        the `communities` used there: they may not be those in Settings.
        The IP addresses are from the ARP table of its `core`."""
        from ..ping import snmp
        window = SwitchPanelWindow(
            ip, communities or [c.decode() for c in snmp.communities()], self,
            device_lookup=self._device_for_mac,
            vendor_lookup=lambda mac: self._vendor_db.lookup(mac) or "",
            settings=self.settings,
            arp_sources=lambda switches: core or self._arp_sources(switches),
        )
        window.community_typed.connect(self._use_snmp_community)
        window.show()
        window.raise_()
        window.activateWindow()
        window.start()
        return window

    def _device_for_mac(self, mac: str) -> str:
        """"ACC-PC-1 · 10.0.1.40" for the grid host with `mac`, else ""."""
        mac = mac.upper().replace("-", ":")
        for e in self._model.entries():
            if e.mac_address and e.mac_address.upper().replace("-", ":") == mac:
                name = e.hostname or e.dns_name or (e.host if e.host != e.ip_address else "")
                return " · ".join(part for part in (name, e.ip_address) if part)
        return ""

    def repeat_ping(self) -> RepeatPingWindow:
        """Repeat Ping (Cisco style) to the first selected host, or waiting
        for a target to be typed; it starts when Ping is pressed."""
        entry = next((e for e in self._selected_entries() if e.ip_address), None)
        window = RepeatPingWindow(entry.ip_address if entry else "", self)
        window.show()
        window.raise_()
        window.activateWindow()
        return window

    def speed_test(self) -> SpeedTestWindow:
        """The Speed Test window (one at a time); it starts when Start is
        pressed, since a run moves a lot of data."""
        window = next(iter(self.findChildren(SpeedTestWindow)), None) or SpeedTestWindow(self)
        window.show()
        window.raise_()
        window.activateWindow()
        return window

    def dns_check(self) -> DnsCheckWindow:
        """The DNS Check window (one at a time); it checks when a domain is
        entered."""
        window = next(iter(self.findChildren(DnsCheckWindow)), None) or DnsCheckWindow(
            self.settings, self)
        window.show()
        window.raise_()
        window.activateWindow()
        window.domain.setFocus()
        return window

    def dns_check_host(self) -> DnsCheckWindow:
        """DNS Check the first selected host: its name when that's a domain,
        else its IP; just the window when nothing is selected."""
        window = self.dns_check()
        entry = next((e for e in self._selected_entries() if e.host or e.ip_address), None)
        if entry is None:
            return window
        from ..ping import dns_check as dns

        name = entry.host.strip()
        target = name if dns.parse_ip(name) or "." in name else entry.ip_address or name
        if window._thread is None:  # not while a check is running
            window.domain.setText(target)
            window.start()
        return window

    def port_scan(self) -> PortScanWindow:
        """Port Scan the first selected host (its common ports straight
        away), or wait for a host to be typed if none is selected."""
        entry = next((e for e in self._selected_entries() if e.ip_address), None)
        window = PortScanWindow(entry.ip_address if entry else "", self)
        window.show()
        window.raise_()
        window.activateWindow()
        if entry is not None:
            window.start()
        return window

    def _use_snmp_community(self, community: str) -> None:
        """Make it the one in Settings: typed in a Switch Panel or Topology
        window and used, or found good by Test SNMP."""
        self.settings.snmp_community = community
        self.settings.save()
        self._share_snmp_community()
        self._retry_device_info()

    def _share_snmp_community(self) -> None:
        """Use the communities in Settings from now on, in the Switch Panel
        and Topology windows open too, unless others were typed there."""
        before = {c.decode() for c in snmp.communities()}
        snmp.set_community(self.settings.snmp_community)
        now = [c.decode() for c in snmp.communities()]
        if set(now) == before:
            return
        for window in self.findChildren(SwitchPanelWindow) + self.findChildren(TopologyWindow):
            if set(snmp.parse_communities(window.community.text())) == before:
                window.community.setText(", ".join(now))

    def _retry_device_info(self) -> None:
        """Give every host that ran out of tries for its name or MAC another
        go, e.g. once SNMP has been switched on or its community fixed."""
        self._device_info_attempts.clear()

    def route_monitor(self) -> RouteMonitorWindow:
        """Ping Monitor (ui/route_monitor_window.py) in a window of its own, aimed at the first selected
        host, or waiting for a target to be typed if none is selected."""
        entry = next((e for e in self._selected_entries() if e.ip_address), None)
        if entry is None:
            window = RouteMonitorWindow(parent=self)
        else:
            window = RouteMonitorWindow(entry.ip_address, entry.display_name, self)
        window.show()
        window.raise_()
        window.activateWindow()
        return window

    def check_lldp_cdp(self) -> LldpCdpWindow:
        """Open the LLDP/CDP Status window and start listening on the first
        interface straight away; it's about this Mac's own ports, so the host
        selection doesn't matter. If it's open already, its interface list is
        refreshed and, unless it's still listening, it checks again."""
        window = self._lldp_cdp_window
        # A just-closed window lingers until Qt deletes it; don't reuse it.
        if window is not None and window.isVisible():
            window.refresh_interfaces()  # a no-op while it's listening
        else:
            window = LldpCdpWindow(self)
            window.destroyed.connect(self._on_lldp_cdp_window_destroyed)
            self._lldp_cdp_window = window
        window.show()
        window.raise_()
        window.activateWindow()
        if not window.running and window.button.isEnabled():
            window.start()
        return window

    def _on_lldp_cdp_window_destroyed(self) -> None:
        self._lldp_cdp_window = None

    def _auto_check_mtu(self) -> None:
        """Check the MTU of each host once, as soon as it has answered a
        ping, alongside the device-info sweep's timer."""
        if self._mtu_thread is not None:
            return  # still busy; the next tick picks up the rest
        targets = [
            (e.key, e.ip_address)
            for e in self._model.entries()
            if e.enabled
            and e.ip_address
            and e.last_status is not None
            and e.last_status.succeeded
            and e.key not in self._mtu_tried
        ]
        if targets:
            self._start_mtu_check(targets, workers=mtu.BACKGROUND_WORKERS)

    def _start_mtu_check(
        self, targets: list[tuple[int, str]], workers: int = mtu.MAX_WORKERS
    ) -> None:
        self._mtu_tried.update(key for key, _ in targets)
        self._mtu_pending = len(targets)
        self.statusBar().showMessage(f"Checking MTU of {len(targets)} host(s)...")
        thread = MtuThread(targets, workers)
        thread.result_ready.connect(self._on_mtu_result)
        thread.finished.connect(self._on_mtu_finished)
        self._mtu_thread = thread
        thread.start()

    def _on_mtu_result(self, key: int, mtu: int | None) -> None:
        self._mtu_pending -= 1
        entry = self._model.entry_for_key(key)
        if entry is not None:  # it may have been removed meanwhile
            entry.mtu = mtu
            entry.mtu_no_reply = mtu is None
            self._model.refresh_row_for_key(key)
        if self._mtu_pending:
            self.statusBar().showMessage(f"Checking MTU... {self._mtu_pending} left")

    def _on_mtu_finished(self) -> None:
        thread, self._mtu_thread = self._mtu_thread, None
        if thread is not None:
            thread.wait()
        self.statusBar().showMessage("MTU check finished", 5000)

    def _refresh_usage(self) -> None:
        """Read the CPU and memory usage (the disk's and the uptime too, when due) of every
        host not still being read, while pinging. Only those that answered SNMP when their serial was
        looked up: the rest aren't asked over and over for nothing."""
        for entry in self._model.entries():
            if entry.last_status is not None and not entry.is_up:
                self._set_usage(entry, Usage())  # down: what it said is old
                self._disk_asked.pop(entry.key, None)
        if self._engine is None:
            return
        now = time.monotonic()
        busy = set().union(*self._usage_threads.values())
        communities = [c.decode() for c in snmp.communities()]
        targets = []
        for e in self._model.entries():
            if not (e.enabled and e.ip_address and e.is_up and e.serial_looked_up) or e.key in busy:
                continue
            disk = now - self._disk_asked.get(e.key, float("-inf")) >= DISK_REFRESH_SECONDS
            if disk:
                self._disk_asked[e.key] = now
            known = self._usage_community.get(e.key)
            targets.append((e.key, e.ip_address, [known] if known else communities, disk))
        if not targets:
            return
        thread = UsageThread(targets)
        disks = {key for key, _, _, disk in targets if disk}
        thread.result_ready.connect(
            lambda key, usage: self._on_usage_result(thread, key, usage, key in disks))
        thread.finished.connect(lambda: self._on_usage_finished(thread))
        self._usage_threads[thread] = {key for key, *_ in targets}
        thread.start()

    def _set_usage(self, entry: HostEntry, usage: Usage) -> None:
        new = (usage.cpu, usage.memory, usage.disk, usage.uptime)
        if new != (entry.cpu_usage, entry.memory_usage, entry.disk_usage, entry.uptime):
            entry.cpu_usage, entry.memory_usage, entry.disk_usage, entry.uptime = new
            self._model.refresh_row_for_key(entry.key)

    def _on_usage_result(self, thread: UsageThread, key: int, usage: Usage | None,
                         disk: bool) -> None:
        self._usage_threads.get(thread, set()).discard(key)
        entry = self._model.entry_for_key(key)
        if entry is None:  # removed meanwhile
            return
        if usage is None:
            self._disk_asked.pop(key, None)
            if self._usage_community.pop(key, None) is None:
                self._set_usage(entry, Usage())
            return  # one answer missed: every community again next time
        self._usage_community[key] = usage.community
        if not disk:
            usage.disk, usage.uptime = entry.disk_usage, entry.uptime
        self._set_usage(entry, usage)

    def _on_usage_finished(self, thread: UsageThread) -> None:
        self._usage_threads.pop(thread, None)
        thread.wait()

    def _describe_host(self, key: int) -> tuple[str, str] | None:
        entry = self._model.entry_for_key(key)
        return None if entry is None else (entry.display_name, entry.ip_address)

    def _forget_removed_hosts(self) -> None:
        self._samples.retain({e.key for e in self._model.entries()})

    # -- pinging -----------------------------------------------------------

    def _engine_options(self) -> EngineOptions:
        return EngineOptions.from_settings(self.settings)

    def _push_targets(self) -> None:
        if self._engine is not None:
            self._engine.update_targets([e.to_target() for e in self._model.entries()])

    def start_pinging(self) -> None:
        if self._engine is not None:
            return
        if not self._model.entries() and not self._offer_network_scan():
            return
        # Each Start looks hosts up afresh, as the first one did: hosts still
        # missing a MAC, name, vendor or port scan get their full set of
        # tries again, and a sweep follows straight after each first answer.
        # Hosts already fully resolved are still left alone.
        self._device_info_attempts.clear()
        self._device_info_stopped = False
        self._answered_keys.clear()
        targets = [entry.to_target() for entry in self._model.entries()]
        self._engine = EngineThread(targets, self._engine_options())
        self._engine.results_ready.connect(self._on_results)
        self._engine.finished_pinging.connect(self._on_engine_finished)
        self._engine.start()
        self._freeze_graphs(None)
        self.action_start.setEnabled(False)
        self.action_stop.setEnabled(True)
        self._update_status_bar()

    def _offer_network_scan(self) -> bool:
        """No hosts yet: offer to scan a whole connected network, or to type
        hosts/IPs in by hand (the same Add Hosts dialog Edit > Add Hosts uses).

        Returns True once the host list has been populated and start_pinging
        should proceed, False if there was nothing to offer or the user
        cancelled outright.
        """
        interfaces = list_network_interfaces()
        if not interfaces:
            # Nothing to scan, but manual entry is always available.
            return self._run_add_hosts_dialog()

        dialog = NetworkSelectDialog(interfaces, self)
        if dialog.exec() != QDialog.DialogCode.Accepted:
            if dialog.manual_entry_requested:
                return self._run_add_hosts_dialog()
            return False
        iface = dialog.selected_interface()
        if iface is None:
            return False

        try:
            parsed = hostfile.parse_host_list(
                iface.cidr, max_addresses=self.settings.max_range_addresses
            )
        except hostfile.HostListError as exc:
            # A corporate /8 or the like: too big to scan whole.
            QMessageBox.warning(self, "Scan a Network", str(exc))
            return False
        entries = self._entries_from_parsed(parsed)
        self._model.set_entries(entries)
        self._forget_removed_hosts()
        self._show_new_hosts()
        self._update_status_bar()
        return True

    def stop_pinging(self) -> None:
        if self._engine is not None:
            self._engine.stop_pinging()
            self._freeze_graphs(time.time())
            self._device_info_stopped = True
            if self._device_info_thread is not None:
                self._device_info_thread.stop()

    def _freeze_graphs(self, at: float | None) -> None:
        self._stopped_at = at
        if self._graph_window is not None:
            self._graph_window.freeze(at)

    def _on_engine_finished(self) -> None:
        if self._stopped_at is None:
            self._freeze_graphs(time.time())
        engine, self._engine = self._engine, None
        if engine is not None:
            engine.wait(2000)
        self.action_start.setEnabled(True)
        self.action_stop.setEnabled(False)
        self._update_status_bar()

    def _on_results(self, batch) -> None:
        records: list[HistoryRecord] = []
        newly_answered = False
        for key, result in batch:
            if result.succeeded and key not in self._answered_keys:
                self._answered_keys.add(key)
                newly_answered = True
            entry = self._model.entry_for_key(key)
            if entry is None:
                continue
            self._samples.add(key, result)
            if self._history.should_record(result, entry.last_status):
                records.append(
                    HistoryRecord(
                        timestamp=result.timestamp,
                        host=entry.display_name,
                        ip=result.destination_ip or entry.ip_address,
                        status=result.status,
                        rtt_ms=result.rtt_ms,
                        ttl=result.ttl,
                        key=key,
                        bytes=result.bytes,
                        seq=result.seq,
                    )
                )
        self._model.apply_results(batch)
        if newly_answered:
            self._device_info_wanted = True
            if not self._device_info_soon.isActive():
                self._device_info_soon.start(DEVICE_INFO_SOON_MS)
        self._history.append_many(records)
        if records and self.settings.auto_scroll_history:
            self._history_view.scrollToBottom()
        if self._proxy.display_mode is not DisplayMode.ALL:
            # The proxy already re-filtered the rows apply_results reported
            # changed (it does for every dataChanged); only the count is new.
            # The dashboard's own once-a-second tick picks up the rest.
            self._update_status_text()

    def _refresh_device_info(self) -> None:
        """Kick off a background sweep to fill in MAC, hostname, vendor, a
        port-based device-type guess (if enabled) and — for a host entered
        as a name rather than a literal IP — every IP that name resolves to.

        Only hosts whose most recent ping succeeded are considered — a host
        that's down or unreachable has nothing useful to look up. Once a host
        is fully resolved it's left alone for good (resolved once, not
        re-queried); if it still isn't after an attempt, it gets up to
        DEVICE_INFO_MAX_RETRIES more tries, DEVICE_INFO_REFRESH_MS apart,
        then is left alone too rather than retried forever.

        MAC comes from the ARP table (LAN hosts only, plus the routers in
        Options read over SNMP for hosts beyond it), hostname from reverse
        DNS/mDNS, vendor from the local IEEE OUI database keyed off the MAC,
        and the device-type guess from probing a configurable list of common
        ports (ping.port_scan), run for every host that opted into it —
        useful across the board, not just for a host with a locally
        administered MAC (ping.arp.is_locally_administered) that has no
        vendor to find, though that's the case it matters most for.
        All of this is blocking I/O — subprocess calls, DNS queries, TCP
        connects — so it runs on a DeviceInfoThread rather than this (GUI)
        thread: doing it here once scanned a few hundred hosts made the
        whole app freeze every tick waiting on reverse-DNS timeouts.
        """
        if self._device_info_stopped:
            return
        if self._device_info_thread is not None:
            return  # previous sweep still running; skip this tick, don't pile up
        self._device_info_wanted = False

        custom_ports = port_scan.parse_ports(self.settings.port_scan_ports)
        scan_ports = bool(custom_ports)
        jobs: list[DeviceInfoJob] = []
        for entry in self._model.entries():
            if not entry.ip_address:
                continue
            if not entry.is_up:
                continue
            fully_resolved = (
                entry.mac_address and entry.hostname and entry.dns_name and entry.vendor
                and (entry.ports_scanned or not scan_ports)
                and entry.all_ips_resolved and entry.serial_looked_up
            )
            if fully_resolved:
                continue  # done for good
            attempts = self._device_info_attempts.get(entry.key, 0)
            if attempts >= DEVICE_INFO_MAX_ATTEMPTS:
                continue  # exhausted its retries; leave it alone
            self._device_info_attempts[entry.key] = attempts + 1
            jobs.append(
                DeviceInfoJob(
                    key=entry.key,
                    ip=entry.ip_address,
                    host=entry.host,
                    known_mac=entry.mac_address,
                    needs_hostname=not entry.hostname,
                    needs_dns_name=not entry.dns_name,
                    needs_ports=scan_ports and not entry.ports_scanned,
                    needs_all_ips=not entry.all_ips_resolved,
                    needs_serial=not entry.serial_looked_up,
                )
            )

        if not jobs:
            return

        thread = DeviceInfoThread(
            jobs, self._vendor_db, ports=custom_ports,
            snmp_routers=snmp_arp.parse_routers(self.settings.snmp_arp_routers),
            snmp_community=self.settings.snmp_community,
            snmp_auto=self.settings.snmp_arp_auto,
        )
        thread.results_ready.connect(self._on_device_info_ready)
        thread.finished.connect(self._on_device_info_finished)
        self._device_info_thread = thread
        thread.start()

    def _on_device_info_ready(self, results: list) -> None:
        for result in results:
            entry = self._model.entry_for_key(result.key)
            if entry is None:
                continue
            touched = False
            if result.mac and not entry.mac_address:
                entry.mac_address = result.mac
                touched = True
            if result.hostname and not entry.hostname:
                entry.hostname = result.hostname
                touched = True
            if result.dns_name and not entry.dns_name:
                entry.dns_name = result.dns_name
                touched = True
            if result.vendor and not entry.vendor:
                entry.vendor = result.vendor
                touched = True
            if result.ports_scanned and not entry.ports_scanned:
                entry.ports_scanned = True
                entry.open_ports = result.open_ports
                entry.device_type_guess = result.device_type
                touched = True
            if result.serial_looked_up and not entry.serial_looked_up:
                entry.serial_looked_up = True
                entry.serial, entry.model = result.serial, result.model
                touched = touched or bool(result.serial or result.model)
            if result.all_ips_looked_up and not entry.all_ips_resolved:
                entry.all_ips_resolved = True
                entry.all_resolved_ips = result.all_ips
                touched = True
            if touched:
                self._model.refresh_row_for_key(entry.key)

    def _on_device_info_finished(self) -> None:
        thread, self._device_info_thread = self._device_info_thread, None
        if thread is not None:
            thread.wait(2000)
        if self._device_info_wanted and not self._device_info_soon.isActive():
            # A host first answered mid-sweep: look it up now, not next tick.
            self._device_info_soon.start(0)

    # -- view options ------------------------------------------------------

    def _apply_view_settings(self) -> None:
        self._dashboard.set_inspector_collapsed(not self.settings.show_history_pane)
        self._dashboard.set_sidebar_collapsed(not self.settings.show_sidebar)
        self._toggle_always_on_top(self.settings.always_on_top)
        self._apply_palette()
        if self.settings.font_family:
            self._apply_font(QFont(self.settings.font_family, self.settings.font_size or -1))

    def _apply_palette(self) -> None:
        apply_theme(self)

    def _apply_font(self, font: QFont) -> None:
        self._table.setFont(font)
        self._history_view.setFont(font)
        self._table.verticalHeader().setDefaultSectionSize(max(24, font.pointSize() + 12))
        self._history_view.verticalHeader().setDefaultSectionSize(max(24, font.pointSize() + 12))

    def choose_font(self) -> None:
        font, ok = QFontDialog.getFont(self._table.font(), self, "Choose Font")
        if not ok:
            return
        self.settings.font_family = font.family()
        self.settings.font_size = font.pointSize()
        self._apply_font(font)

    def auto_size_columns(self) -> None:
        self._table.resizeColumnsToContents()
        self._history_view.resizeColumnsToContents()

    def _show_new_hosts(self) -> None:
        """Hosts that were just added have never been pinged, so Show Only
        Succeeded/Failed hides every one of them — and since display_mode is
        saved between sessions, adding hosts looked like it did nothing.
        Switch back to Show All Hosts so they're visible."""
        self._dashboard.search.clear()
        if self._proxy.display_mode is not DisplayMode.ALL:
            self._set_display_mode(DisplayMode.ALL)

    def _set_display_mode(self, mode: DisplayMode) -> None:
        """Set the open tab's filter: each tab keeps its own."""
        tab = self._proxy.group
        if tab is None:
            self.settings.display_mode = mode
        else:
            modes = self._tab_display_modes()
            modes[tab] = mode
            self._save_tab_display_modes(modes)
        self._apply_display_mode(mode)
        self._update_status_bar()

    def _apply_display_mode(self, mode: DisplayMode) -> None:
        self._display_actions[mode].setChecked(True)
        self._proxy.set_display_mode(mode)

    def _set_history_mode(self, mode: HistoryMode) -> None:
        self.settings.history_mode = mode
        self._history.mode = mode

    def _toggle_history_pane(self, checked: bool) -> None:
        self.settings.show_history_pane = checked
        self._dashboard.set_inspector_collapsed(not checked)

    def _toggle_sidebar(self, checked: bool) -> None:
        self.settings.show_sidebar = checked
        self._dashboard.set_sidebar_collapsed(not checked)

    def _toggle_auto_scroll(self, checked: bool) -> None:
        self.settings.auto_scroll_history = checked

    def _toggle_odd_even(self, checked: bool) -> None:
        self.settings.mark_odd_even_rows = checked
        self._model.mark_odd_even = checked
        self._table.viewport().update()

    def _toggle_dark(self, checked: bool) -> None:
        self.settings.dark_background = checked
        self._model.dark_background = checked
        self._apply_palette()
        for window in (*self.findChildren(DnsCheckWindow), *self.findChildren(RouteMonitorWindow),
                       *self.findChildren(PingGraphWindow), *self.findChildren(SwitchPanelWindow),
                       *self.findChildren(TopologyWindow)):
            window.apply_theme()
        if checked:  # open tool windows' drop-downs, as they'd get on opening
            for window in QApplication.topLevelWidgets():
                if window.property("themed"):
                    theme_combo_popups(window)

    def _toggle_always_on_top(self, checked: bool) -> None:
        self.settings.always_on_top = checked
        was_visible = self.isVisible()
        self.setWindowFlag(Qt.WindowType.WindowStaysOnTopHint, checked)
        if was_visible:
            self.show()

    def show_options(self) -> None:
        dialog = OptionsDialog(self.settings, self, self._dont_fragment_supported)
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return
        updated = dialog.result_settings()
        previous = replace(self.settings)
        # Changed in place: the windows open now hold this same object.
        for field in fields(previous):
            setattr(self.settings, field.name, getattr(updated, field.name))
        self.settings.save()  # now, not only on quitting
        self._share_snmp_community()
        snmp_options = ("snmp_arp_routers", "snmp_community", "snmp_arp_auto")
        if any(getattr(previous, name) != getattr(self.settings, name) for name in snmp_options):
            # New routers to ask may find MACs for hosts that ran out of tries.
            self._device_info_attempts.clear()
        self._history.set_capacity(self.settings.max_accumulated_pings)
        if self._engine is not None:
            self._engine.update_options(self._engine_options())

    def update_vendor_database(self) -> None:
        """Download the IEEE registries and replace the local vendor table."""
        if self._vendor_update_thread is not None:
            return
        self.statusBar().showMessage("Downloading the IEEE MAC vendor registry...")
        self._start_vendor_update(auto=False)
        if (dialog := self._open_updates_dialog()) is not None:
            dialog.set_vendor_busy()

    def _auto_update_vendor_database(self) -> None:
        """Once a month, quietly fetch a newer vendor database if one has
        been published; only a found update is mentioned, and only in the
        status bar."""
        if self._vendor_update_thread is None and vendor_update.auto_check_due(self._vendor_db):
            self._start_vendor_update(auto=True)

    def _start_vendor_update(self, auto: bool) -> None:
        self.action_update_vendor_db.setEnabled(False)
        thread = VendorUpdateThread(self._vendor_db, auto=auto)
        thread.succeeded.connect(self._on_vendor_update_succeeded)
        thread.failed.connect(self._on_vendor_update_failed)
        thread.finished.connect(self._on_vendor_update_finished)
        self._vendor_update_thread = thread
        thread.start()

    def _on_vendor_update_succeeded(self, count: int) -> None:
        if (dialog := self._open_updates_dialog()) is not None:
            dialog.set_vendor_done(count)
        if not count:  # nothing newer than what's here
            thread = self._vendor_update_thread
            if thread is not None and not thread.auto:
                self.statusBar().showMessage("MAC vendor database is already up to date.", 6000)
            return
        self.statusBar().showMessage(
            f"MAC vendor database updated: {count:,} entries.", 6000
        )
        # Entries that were waiting on a vendor lookup can resolve immediately.
        for entry in self._model.entries():
            if entry.mac_address and not entry.vendor:
                vendor = self._vendor_db.lookup(entry.mac_address)
                if vendor:
                    entry.vendor = vendor
                    self._model.refresh_row_for_key(entry.key)

    def _on_vendor_update_failed(self, message: str) -> None:
        thread = self._vendor_update_thread
        if thread is not None and thread.auto:
            return  # offline, say: tried again at the next launch
        if (dialog := self._open_updates_dialog()) is not None:
            dialog.set_vendor_error(message)
            self._update_status_bar()
            return
        QMessageBox.warning(self, "Update MAC Vendor Database", message)
        self._update_status_bar()

    def _on_vendor_update_finished(self) -> None:
        thread, self._vendor_update_thread = self._vendor_update_thread, None
        if thread is not None:
            thread.wait(2000)
        self.action_update_vendor_db.setEnabled(True)
        if (dialog := self._open_updates_dialog()) is not None:
            dialog.vendor_button.setEnabled(True)

    # -- app updates -------------------------------------------------------

    def show_updates(self) -> None:
        """The sidebar's Check for updates: the Updates window, which checks
        for a newer app straight away and shows the vendor database."""
        dialog = self._updates_dialog
        if dialog is None:
            dialog = self._updates_dialog = UpdatesDialog(self)
        dialog.show_vendor_info()
        if self._vendor_update_thread is not None and not self._vendor_update_thread.auto:
            dialog.set_vendor_busy()
        dialog.show()
        dialog.raise_()
        dialog.activateWindow()
        if self._update_download_thread is not None:
            dialog.set_app_downloading(self._update_download_thread.release.version)
        elif self._update_check_thread is not None:
            # The quiet check at launch is still running: let it report here.
            self._update_check_silent = False
            dialog.set_app_checking()
        else:
            self.check_for_updates()

    def _open_updates_dialog(self) -> UpdatesDialog | None:
        dialog = self._updates_dialog
        return dialog if dialog is not None and dialog.isVisible() else None

    def install_release(self, release: Release) -> None:
        if self_update_supported() and release.asset_url:
            self._start_update_download(release)
        else:
            QDesktopServices.openUrl(QUrl(release.page_url))

    def check_for_updates(self, silent: bool = False) -> None:
        """Ask GitHub Releases for a newer version; offer to install it.

        ``silent`` (the check at launch) stays quiet unless there is one.
        """
        if self._update_check_thread is not None or self._update_download_thread is not None:
            return
        self._update_check_silent = silent
        self.action_check_updates.setEnabled(False)
        if not silent and (dialog := self._open_updates_dialog()) is not None:
            dialog.set_app_checking()
        if not silent:
            self.statusBar().showMessage("Checking for updates...")
        thread = UpdateCheckThread()
        thread.found.connect(self._on_update_check_found)
        thread.failed.connect(self._on_update_check_failed)
        thread.finished.connect(self._on_update_check_finished)
        self._update_check_thread = thread
        thread.start()

    def _on_update_check_found(self, release: Release) -> None:
        silent = self._update_check_silent
        if not silent:
            self._update_status_bar()
        if not silent and (dialog := self._open_updates_dialog()) is not None:
            if is_newer(release.version):
                dialog.set_app_available(
                    release, self_update_supported() and bool(release.asset_url))
            else:
                dialog.set_app_latest()
            return
        if not is_newer(release.version):
            if not silent:
                QMessageBox.information(
                    self, "Check for Updates",
                    f"NetInfoView {__version__} is the latest version.",
                )
            return
        box = QMessageBox(self)
        box.setIcon(QMessageBox.Icon.Information)
        box.setWindowTitle("Update Available")
        box.setText(
            f"NetInfoView {release.version} is available "
            f"(you have {__version__})."
        )
        if release.notes:
            box.setDetailedText(release.notes)
        can_install = self_update_supported() and bool(release.asset_url)
        if can_install:
            box.setInformativeText(
                "Install it now? NetInfoView will restart; your settings are kept."
            )
            install = box.addButton("Install and Restart", QMessageBox.ButtonRole.AcceptRole)
        else:
            box.setInformativeText("Open the download page?")
            install = box.addButton("Open Download Page", QMessageBox.ButtonRole.AcceptRole)
        box.addButton("Later", QMessageBox.ButtonRole.RejectRole)
        box.exec()
        if box.clickedButton() is not install:
            return
        if not can_install:
            QDesktopServices.openUrl(QUrl(release.page_url))
            return
        self._start_update_download(release)

    def _on_update_check_failed(self, message: str) -> None:
        if self._update_check_silent:
            return  # offline at launch, say: not worth a dialog
        self._update_status_bar()
        if (dialog := self._open_updates_dialog()) is not None:
            dialog.set_app_error(message)
            return
        QMessageBox.warning(self, "Check for Updates", message)

    def _on_update_check_finished(self) -> None:
        thread, self._update_check_thread = self._update_check_thread, None
        if thread is not None:
            thread.wait(2000)
        if self._update_download_thread is None:
            self.action_check_updates.setEnabled(True)

    def _start_update_download(self, release: Release) -> None:
        self.action_check_updates.setEnabled(False)
        self.statusBar().showMessage(f"Downloading NetInfoView {release.version}...")
        if (dialog := self._open_updates_dialog()) is not None:
            dialog.set_app_downloading(release.version)
        thread = UpdateDownloadThread(release)
        thread.downloaded.connect(self._on_update_downloaded)
        thread.failed.connect(self._on_update_download_failed)
        thread.finished.connect(self._on_update_download_finished)
        self._update_download_thread = thread
        thread.start()

    def _on_update_downloaded(self, downloaded) -> None:
        try:
            install_update(downloaded)
        except (AppUpdateError, OSError) as exc:
            self._update_status_bar()
            if (dialog := self._open_updates_dialog()) is not None:
                dialog.set_app_error(f"Could not install the update: {exc}")
                return
            QMessageBox.warning(self, "Update", f"Could not install the update: {exc}")
            return
        self.close()
        QCoreApplication.quit()

    def _on_update_download_failed(self, message: str) -> None:
        if (dialog := self._open_updates_dialog()) is not None:
            dialog.set_app_error(message)
            self._update_status_bar()
            return
        QMessageBox.warning(self, "Update", message)
        self._update_status_bar()

    def _on_update_download_finished(self) -> None:
        thread, self._update_download_thread = self._update_download_thread, None
        if thread is not None:
            thread.wait(2000)
        self.action_check_updates.setEnabled(True)

    def show_about(self) -> None:
        last_updated = self._vendor_db.last_updated()
        if last_updated:
            vendor_line = (
                f"MAC vendor database: {self._vendor_db.entry_count():,} entries, "
                f"last updated {last_updated}."
            )
        else:
            vendor_line = (
                "MAC vendor database: not downloaded yet "
                "(Options > Update MAC Vendor Database)."
            )
        QMessageBox.about(
            self,
            "About NetInfoView",
            f"<b>NetInfoView {__version__}</b><br>A ping monitor for macOS.<br><br>"
            "Pings many hosts on an interval over ICMP or TCP and reports "
            "per-host statistics.<br><br>"
            "A clean-room reimplementation of NirSoft's PingInfoView for Windows.<br><br>"
            f"{vendor_line}",
        )

    # -- status bar --------------------------------------------------------

    def _update_status_bar(self, *_) -> None:
        self._update_status_text()
        self._history_proxy.set_filter_keys({e.key for e in self._selected_entries()})
        if hasattr(self, "_dashboard"):
            self._dashboard.refresh()

    def _update_status_text(self) -> None:
        """Just the status bar's message: cheap enough for every result batch."""
        total = self._proxy.rowCount()
        selected = len(self._table.selectionModel().selectedRows())
        state = "Pinging" if self._engine is not None else "Stopped"
        message = f"{total} devices · {state}"
        # Say when a filter is hiding rows, or newly added hosts (not yet
        # pinged) look as if they were never added under Show Only Succeeded.
        hidden = self._model.rowCount() - total
        if hidden:
            message += f" · {hidden} hidden by filter"
        if selected:
            message += f" · {selected} selected"
        if tasks := self.running_tasks():
            message += " · Running: " + ", ".join(tasks)
        self._status_text = message
        self.statusBar().showMessage(message)

    def running_tasks(self) -> list[str]:
        """What the app is doing in the background, in any window; the
        pinging itself is told apart."""
        return threads.task_names((
            self._mtu_thread, self._vendor_update_thread, self._update_check_thread,
            self._update_download_thread, self._device_info_thread, *self._usage_threads))

    def refresh_tasks(self) -> None:
        """Keep the tasks in the status bar current, but leave a message
        ("Copied 3 item(s)") there until it goes."""
        if self.statusBar().currentMessage() in ("", self._status_text):
            self._update_status_text()

    # -- shutdown ----------------------------------------------------------

    def restore_saved_hosts(self, path) -> None:
        """Keep the host list in `path` from now on, starting with the one
        saved there last time (if the list is still empty)."""
        self.saved_hosts_path = path
        if not self._model.rowCount():
            entries = saved_hosts.load(lambda: next(self._keys), path)
            if entries:
                self._model.set_entries(entries)
                self._adopt_groups()
                self._update_status_bar()
        self._save_hosts_timer.start()

    def save_hosts_now(self) -> None:
        if self.saved_hosts_path is None:
            return
        try:
            saved_hosts.save(self._model.entries(), self.saved_hosts_path)
        except OSError:
            pass  # the next save tries again

    def closeEvent(self, event) -> None:
        # No more app-wide theming once the window goes: its widgets are
        # torn down next, and the filter mustn't see them half-destroyed.
        app = QApplication.instance()
        if app is not None and self._window_themer is not None:
            app.removeEventFilter(self._window_themer)
        if self._device_info_thread is not None:
            self._device_info_thread.stop()  # waited for below
        if self._engine is not None:
            self._engine.stop_pinging()
            self._engine.wait(3000)
        if self._vendor_update_thread is not None:
            self._vendor_update_thread.wait(3000)
        for thread in (self._update_check_thread, self._update_download_thread):
            if thread is not None:
                thread.wait(3000)
        if self._device_info_thread is not None:
            self._device_info_thread.wait(3000)
        if self._mtu_thread is not None:
            self._mtu_thread.wait(3000)
        self._usage_timer.stop()
        for thread in list(self._usage_threads):
            thread.stop()
        for thread in list(self._usage_threads):
            thread.wait(5000)
        for window in self.findChildren(TracepathWindow):
            window.close()
        for window in self.findChildren(NetPathWindow):
            window.close()
        for window in self.findChildren(LldpCdpWindow):
            window.close()
        for window in self.findChildren(SwitchPanelWindow):
            window.close()
        for window in self.findChildren(TopologyWindow):
            window.close()
        for window in self.findChildren(PortScanWindow):
            window.close()
        for window in self.findChildren(RepeatPingWindow):
            window.close()
        for window in self.findChildren(SpeedTestWindow):
            window.close()
        for window in self.findChildren(DnsCheckWindow):
            window.close()
        for thread in QCoreApplication.instance().findChildren(TracepathThread):
            thread.wait(3000)
        for thread in QCoreApplication.instance().findChildren(NetPathThread):
            thread.wait(3000)
        for thread in QCoreApplication.instance().findChildren(LldpCdpThread):
            thread.wait(3000)
        for thread in QCoreApplication.instance().findChildren(SwitchPanelThread):
            thread.wait(3000)
        for thread in QCoreApplication.instance().findChildren(PortScanThread):
            thread.wait(3000)
        for thread in QCoreApplication.instance().findChildren(RepeatPingThread):
            thread.wait(3000)
        for thread in QCoreApplication.instance().findChildren(SpeedTestThread):
            thread.wait(3000)
        for thread in QCoreApplication.instance().findChildren(DnsCheckThread):
            thread.wait(3000)
        self._vendor_db.close()
        self._save_hosts_timer.stop()
        self.save_hosts_now()
        self.settings.save()
        super().closeEvent(event)
