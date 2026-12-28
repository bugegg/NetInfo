"""Interaction coverage for the redesigned monitoring shell."""
import pytest
from PyQt6.QtCore import Qt
from test_main_window import window, qapp, _entries_with_statuses
from NetInfoView.ping.result import PingResult, PingStatus
from NetInfoView.settings import DisplayMode
from NetInfoView.model.columns import COLUMNS


def test_search_combines_with_status_filter(window):
    entries = _entries_with_statuses(window, '10.0.0.1\n10.0.0.2\n10.0.0.3')
    entries[0].hostname = 'Office-Router'
    entries[1].hostname = 'Office-Printer'
    entries[0].apply(PingResult(PingStatus.SUCCEEDED, 4))
    entries[1].apply(PingResult(PingStatus.TIMEOUT))
    window._model.set_entries(entries)
    window._dashboard.search.setText('OFFICE')
    assert window._proxy.rowCount() == 2
    window._set_display_mode(DisplayMode.SUCCEEDED)
    assert window._proxy.rowCount() == 1
    window._dashboard.filter_buttons[DisplayMode.FAILED].click()
    assert window._proxy.rowCount() == 1
    assert window._proxy.mapToSource(window._proxy.index(0, 0)).row() == 1
    window._dashboard.search.clear()
    window._set_display_mode(DisplayMode.ALL)
    assert window._proxy.rowCount() == 3


def test_summary_uses_real_results_and_does_not_count_pending_as_offline(window):
    entries = _entries_with_statuses(window, '10.0.0.1\n10.0.0.2\n10.0.0.3')
    entries[0].apply(PingResult(PingStatus.SUCCEEDED, 4))
    entries[1].apply(PingResult(PingStatus.TIMEOUT))
    window._dashboard.refresh()
    assert [s.text() for s in window._dashboard.stats] == ['3', '1', '1', '4 ms']
    window._dashboard.search.setText('missing')
    assert window._proxy.rowCount() == 0
    assert window._dashboard.stats[0].text() == '3'


def test_inspector_tracks_selection_and_lower_pane_visibility(window):
    entries = _entries_with_statuses(window, '10.0.0.1\n10.0.0.2')
    entries[0].hostname = 'Router'
    window._table.selectRow(0)
    assert 'Router' in window._dashboard.selection_title.text()
    assert window._history_proxy.filter_keys == {entries[0].key}
    window._toggle_history_pane(False)
    assert window._dashboard.inspector_collapsed
    window._toggle_history_pane(True)
    assert not window._dashboard.inspector_collapsed
    window._table.clearSelection()
    assert window._dashboard.selection_title.text() == 'Select a device to inspect'


def test_sidebar_collapses_to_its_icons(window):
    dash = window._dashboard
    dash.sidebar_toggle.click()
    assert dash.sidebar_collapsed and not window.settings.show_sidebar
    assert dash.sidebar.width() == dash.sidebar.minimumWidth() < 80
    assert dash.brand_label.isHidden() and not dash.sidebar_toggle.isHidden()
    assert dash.nav_devices.toolButtonStyle() == Qt.ToolButtonStyle.ToolButtonIconOnly
    dash.sidebar_toggle.click()
    assert not dash.sidebar_collapsed and window.settings.show_sidebar
    assert not dash.brand_label.isHidden()


def test_dragging_the_sidebar_edge_collapses_and_expands_it(window):
    from PyQt6.QtCore import QPoint
    from PyQt6.QtTest import QTest
    from NetInfoView.ui.dashboard import SidebarGrip
    window.show()
    grip = window._dashboard.findChild(SidebarGrip)
    QTest.mousePress(grip, Qt.MouseButton.LeftButton, pos=QPoint(2, 100))
    QTest.mouseMove(grip, QPoint(-60, 100))
    assert window._dashboard.sidebar_collapsed
    QTest.mouseMove(grip, QPoint(20, 100))
    assert not window._dashboard.sidebar_collapsed
    QTest.mouseRelease(grip, Qt.MouseButton.LeftButton, pos=QPoint(20, 100))


def test_inspector_folds_away_and_unfolds(window):
    dash = window._dashboard
    dash.pane_toggle.click()
    assert dash.inspector_collapsed and not window.settings.show_history_pane
    assert not dash.pane_open_button.isHidden()  # in the status bar
    dash.pane_open_button.click()
    assert not dash.inspector_collapsed and window.settings.show_history_pane
    assert dash.pane_open_button.isHidden()


def test_inspector_reopens_at_its_old_height(window):
    dash = window._dashboard
    window.resize(1200, 900)
    window.show()
    splitter = window._splitter
    total = sum(splitter.sizes())
    splitter.setSizes([total - 333, 333])
    dash._on_splitter_moved()
    dash.pane_toggle.click()
    assert splitter.sizes()[1] == 0  # the table gets all the room
    dash.pane_open_button.click()
    assert splitter.sizes()[1] == 333


def test_dragging_the_divider_up_unfolds_the_inspector(window):
    dash = window._dashboard
    window.resize(1200, 800)
    window.show()
    window.action_show_history.setChecked(False)
    splitter = window._splitter
    total = sum(splitter.sizes())
    splitter.setSizes([total - 300, 300])
    dash._on_splitter_moved()
    assert not dash.inspector_collapsed and window.action_show_history.isChecked()


def test_dragging_the_divider_down_folds_the_inspector(window):
    dash = window._dashboard
    window.resize(1200, 800)
    window.show()
    splitter = window._splitter
    total = sum(splitter.sizes())
    splitter.setSizes([total, 0])
    dash._on_splitter_moved()
    assert dash.inspector_collapsed and not window.action_show_history.isChecked()


def test_columns_menu_retains_access_to_every_existing_column(window):
    from PyQt6.QtWidgets import QToolButton
    from NetInfoView.ui.dashboard import EXCLUDED_COLUMNS, grid_title
    button = next(b for b in window._dashboard.findChildren(QToolButton) if b.text() == 'Columns')
    offered = [c for c in COLUMNS if c.key not in EXCLUDED_COLUMNS]
    assert [a.text() for a in button.menu().actions()] == [grid_title(c) for c in offered]
    index = next(i for i, c in enumerate(COLUMNS) if c.key == 'open_ports')
    assert window._table.isColumnHidden(index)
    next(a for a in button.menu().actions() if a.text() == 'Open Ports').trigger()
    assert not window._table.isColumnHidden(index)
    # At the right end of the grid's header, and on a right-click of the grid's header.
    header = window._table.horizontalHeader()
    assert button.parent() is header
    assert header.contextMenuPolicy() == Qt.ContextMenuPolicy.CustomContextMenu


def test_latency_axis_ticks_are_whole_numbers_and_labels_fit():
    from NetInfoView.ui.dashboard import x_intervals, y_steps

    assert y_steps(250) == 5  # 0, 50, ... 250, not 62.5 steps
    assert all(float(c / y_steps(c)).is_integer() for c in (10, 12, 15, 20, 25, 30, 40, 60, 80))
    assert x_intervals(600, 70) == 6
    assert x_intervals(330, 70) == 4
    assert x_intervals(200, 70) == 2


def test_buttons_keep_their_own_label_when_the_action_changes(window):
    from PyQt6.QtWidgets import QToolButton

    button = window._dashboard.nav_settings
    icon_key = button.icon().cacheKey()
    window.action_options.setEnabled(False)
    assert not button.isEnabled()
    window.action_options.setEnabled(True)
    assert button.isEnabled() and button.text() == 'Settings'
    assert button.icon().cacheKey() == icon_key


def test_an_unnamed_host_is_not_titled_with_its_address_twice(window):
    entries = _entries_with_statuses(window, '10.0.0.1\n10.0.0.2')
    entries[0].ip_address = '10.0.0.1'
    entries[1].ip_address, entries[1].hostname = '10.0.0.2', 'Router'
    window._model.set_entries(entries)
    dashboard = window._dashboard
    window._table.selectRow(0)
    assert dashboard.selection_title.text() == '10.0.0.1'
    assert dashboard.selection_ip.isHidden()
    window._table.selectRow(1)
    assert dashboard.selection_title.text() == 'Router'
    assert not dashboard.selection_ip.isHidden() and dashboard.selection_ip.text() == '10.0.0.2'


def test_hostname_fills_spare_width_and_can_still_be_resized(window):
    from NetInfoView.ui.dashboard import STRETCH_MIN_WIDTH, column_index
    from PyQt6.QtWidgets import QHeaderView

    dashboard = window._dashboard
    header = window._table.horizontalHeader()
    host = column_index('hostname')
    window.resize(1900, 900)
    window.show()
    dashboard.fit_stretch_column()
    assert header.sectionResizeMode(host) == QHeaderView.ResizeMode.Interactive
    visible = [i for i in range(header.count()) if not header.isSectionHidden(i)]
    # It fills the gap exactly, unless the screen is too narrow for the
    # 1900px asked for (a 1440px laptop): then it stops at its minimum.
    others = sum(header.sectionSize(i) for i in visible if i != host)
    assert header.sectionSize(host) == max(STRETCH_MIN_WIDTH,
                                           window._table.viewport().width() - others)

    # Show every column: Hostname keeps a usable width instead of collapsing.
    for i in range(header.count()):
        dashboard.set_column_visible(i, True)
    assert header.sectionSize(host) >= STRETCH_MIN_WIDTH

    # Dragged by hand: it keeps that width from then on.
    header.resizeSection(host, 333)
    window.resize(1700, 900)
    dashboard.fit_stretch_column()
    assert header.sectionSize(host) == 333
    window.hide()


def test_the_added_host_column_is_not_offered(window):
    from PyQt6.QtWidgets import QToolButton
    from NetInfoView.ui.dashboard import column_index

    assert window._table.isColumnHidden(column_index('host_name'))
    button = next(b for b in window._dashboard.findChildren(QToolButton) if b.text() == 'Columns')
    names = [a.text() for a in button.menu().actions()]
    assert names.count('Hostname') == 1 and 'Host Name' not in names and 'Added as' not in names


def test_count_columns_have_short_titles(window):
    from PyQt6.QtCore import Qt
    from PyQt6.QtWidgets import QToolButton
    from NetInfoView.ui.dashboard import column_index

    def title(key):
        return window._proxy.headerData(column_index(key), Qt.Orientation.Horizontal,
                                        Qt.ItemDataRole.DisplayRole)

    assert (title('total_sent'), title('succeed_count'), title('failed_count')) == (
        'Total', 'Succeed', 'Failed')
    button = next(b for b in window._dashboard.findChildren(QToolButton) if b.text() == 'Columns')
    names = [a.text() for a in button.menu().actions()]
    assert 'Succeed' in names and 'Failed' in names and 'Succeed Count' not in names
    assert 'Total' in names and 'Total Sent Pings' not in names


def test_open_ports_are_listed_one_per_line(window):
    entries = _entries_with_statuses(window, '10.0.0.1')
    entries[0].ip_address = '10.0.0.1'
    entries[0].open_ports = ['53/udp', 139, 445]
    window._model.set_entries(entries)
    window._table.selectRow(0)
    from NetInfoView.ui.dashboard import open_ports_html

    shown = window._dashboard.overview_fields['Open ports'].text()
    assert shown == open_ports_html(['53/udp', 139, 445])
    assert shown.count('<tr>') == 3


def test_open_ports_are_named_by_their_service():
    from NetInfoView.ui.dashboard import open_ports_html, service_name

    assert service_name(22) == 'SSH'
    assert service_name('161/udp') == 'SNMP'
    assert service_name(443) == 'HTTPS'
    assert service_name(25) == 'SMTP'  # not a scanner default: the OS services database
    assert service_name(64999) == ''
    assert service_name('junk') == ''
    shown = open_ports_html([22, '161/udp', 64999])
    assert '<td style=\'padding-right:14px\'>SSH</td><td>22</td>' in shown
    assert '<td style=\'padding-right:14px\'>—</td><td>64999</td>' in shown


def test_settings_opens_the_options_dialog(window):
    opened = []
    window.action_options.triggered.disconnect()
    window.action_options.triggered.connect(lambda: opened.append(True))
    settings = window._dashboard.nav_settings
    assert settings.menu() is None  # no drop-down in the way
    settings.click()
    assert opened == [True]
    assert window.action_about in window._table.actions()
    # Dark mode lives on the header switch now, not the right-click menu.
    assert window.action_dark not in window._table.actions()


def test_devices_opens_add_hosts(window):
    opened = []
    window.action_add.triggered.disconnect()
    window.action_add.triggered.connect(lambda: opened.append(True))
    devices = window._dashboard.nav_devices
    assert devices.menu() is None
    devices.click()
    assert opened == [True]
    for action in (window.action_remove, window.action_clear_all):
        assert action in window._table.actions()
    # Off the menu; Ctrl+I still opens it.
    assert window.action_properties in window.actions()


def test_right_click_menu_keeps_only_host_actions_and_view_toggles(window):
    names = [a.text() for a in window._table.actions() if not a.isSeparator()]
    assert names == [
        window.action_graph.text(),
        window.action_repeat_ping.text(),
        window.action_trace_mtu.text(), window.action_net_path.text(),
        window.action_dns_check_host.text(),
        window.action_route_monitor.text(),
        window.action_ssh.text(), window.action_telnet.text(),
        window.action_open_http.text(), window.action_open_https.text(),
        window.action_rdp.text(),
        window.action_snmp_test.text(), window.action_switch_ports.text(),
        window.action_topology.text(),
        window.action_port_scan.text(),
        window.action_remove.text(), window.action_clear_all.text(),
        window.action_about.text(),
    ]
    # Dropped from the menu, still working through their shortcuts.
    for action in (window.action_copy, window.action_add, window.action_load):
        assert action not in window._table.actions() and action in window.actions()


def test_vendor_database_update_sits_with_check_for_updates(window, monkeypatch):
    monkeypatch.setattr(window, "check_for_updates", lambda silent=False: None)  # offline
    # One window for both: the app, and the MAC vendor database.
    window._dashboard.nav_updates.click()
    dialog = window._updates_dialog
    assert dialog is not None and dialog.isVisible()
    assert "entries" in dialog.vendor_status.text() or "Not downloaded" in dialog.vendor_status.text()
    dialog.close()


def test_discovery_opens_lldp_cdp(window):
    opened = []
    window.action_lldp_cdp.triggered.disconnect()
    window.action_lldp_cdp.triggered.connect(lambda: opened.append(True))
    discovery = window._dashboard.nav_discovery
    assert discovery.menu() is None
    discovery.click()
    assert opened == [True]
    assert window.action_trace_mtu in window._table.actions()


def test_the_bundled_fonts_are_used_on_every_system(window):
    from PyQt6.QtGui import QFontDatabase, QFontInfo
    from PyQt6.QtWidgets import QApplication
    from NetInfoView.ui import fonts

    assert fonts.load()
    assert {fonts.UI_FAMILY, fonts.MONO_FAMILY} <= set(QFontDatabase.families())
    assert QApplication.font().family() == fonts.UI_FAMILY
    assert QFontInfo(window._dashboard.stats[0].font()).family() == fonts.UI_FAMILY
    assert fonts.mono().family() == fonts.MONO_FAMILY
    # The fonts' licences ship with them.
    assert (fonts.FONT_DIR / 'Inter-OFL.txt').exists()
    assert (fonts.FONT_DIR / 'JetBrainsMono-OFL.txt').exists()


def test_inspector_has_ping_history_and_details_tabs(window):
    tabs = window._dashboard.tabs
    assert [tabs.tabText(i) for i in range(tabs.count())] == ['Ping history', 'Details']
    assert tabs.currentIndex() == 0
    # Details holds the device's field grid (what used to be "Overview").
    assert tabs.widget(1).widget() is window._dashboard.overview


def test_default_column_order(window):
    from PyQt6.QtCore import Qt

    header = window._table.horizontalHeader()
    shown = [header.logicalIndex(v) for v in range(header.count())
             if not header.isSectionHidden(header.logicalIndex(v))]
    titles = [window._proxy.headerData(i, Qt.Orientation.Horizontal, Qt.ItemDataRole.DisplayRole)
              for i in shown]
    assert titles == ['Status', 'IP address', 'Hostname', 'DNS Name', 'MAC address', 'Vendor',
                      'Serial', 'Model', 'MTU', 'Total', 'Succeed', 'Failed', 'Latency', 'Last Failed On',
                      'Uptime', 'CPU', 'Memory', 'Disk']


def test_sidebar_footer_shows_live_computer_name_and_ip(window, monkeypatch):
    from NetInfoView.ui import dashboard
    monkeypatch.setattr(dashboard.QSysInfo, "machineHostName", lambda: "office-pc.corp.example")
    assert dashboard.computer_name() == "office-pc"
    d = window._dashboard
    monkeypatch.setattr(d, "_network_text", lambda: ("Local network", "10.0.0.5"))
    d.refresh()
    assert d.connection_state.text() == "Go Live!"
    assert d.connection_ip.text() == "10.0.0.5"
    assert d.computer_name.text()
    monkeypatch.setattr(d, "_network_text", lambda: ("No network", ""))
    d.refresh()
    assert d.connection_state.text() == "Not connected"


def test_latency_chart_span_can_be_picked(window):
    from NetInfoView.ui.dashboard import CHART_RANGES

    chart = window._dashboard.chart
    assert chart.window_seconds == 60  # a minute, as before
    assert [chart.range_combo.itemData(i) for i in range(chart.range_combo.count())] == [
        seconds for _, seconds in CHART_RANGES
    ]
    chart.range_combo.setCurrentIndex(chart.range_combo.findData(1800))
    assert chart.window_seconds == 1800
    chart.resize(500, 220)
    chart.grab()  # paints without raising


def test_latency_chart_scrolls_back_through_history_and_no_further(window):
    entries = _entries_with_statuses(window, '10.0.0.1\n10.0.0.2')
    stopped = 1_000_000.0
    window._stopped_at = stopped
    for i in range(300):  # five minutes of pings
        window._samples.add(entries[0].key, PingResult(
            PingStatus.SUCCEEDED, rtt_ms=10, timestamp=stopped - 300 + i))
    window._table.selectRow(0)
    chart = window._dashboard.chart
    chart.resize(500, 220)
    chart.grab()
    chart.scroll_by(120)
    assert chart.offset == 120
    chart.scroll_by(10_000)  # only as far as the oldest ping
    assert chart.offset == pytest.approx(300 - 60)
    chart.scroll_by(-10_000)
    assert chart.offset == 0
    chart.scroll_by(60)
    window._table.selectRow(1)  # another host starts at now
    chart.grab()
    assert chart.offset == 0


def test_status_dot_is_green_while_busy_else_red_and_never_blinks(window, monkeypatch):
    d = window._dashboard
    monkeypatch.setattr(d, "_network_text", lambda: ("Local network", "10.0.0.5"))
    busy = [False]
    monkeypatch.setattr(d, "busy", lambda: busy[0])
    d.refresh()
    assert d.connection_dot.objectName() == "dotOffline"
    busy[0] = True
    d.refresh()
    assert d.connection_dot.objectName() == "dotOnline"
    with monkeypatch.context() as m:
        m.setattr(window, "_engine", object())
        for _ in range(2):
            d._blink()  # the grid's dots only
            assert d.connection_dot.objectName() == "dotOnline"
    monkeypatch.setattr(d, "_network_text", lambda: ("No network", ""))
    d.refresh()
    assert d.connection_dot.objectName() == "dotOffline"


def test_busy_counts_pinging_and_worker_threads(window, monkeypatch):
    from NetInfoView.ui import threads

    d = window._dashboard
    monkeypatch.setattr(threads, "_running", set())
    window._engine = None
    assert not d.busy()
    monkeypatch.setattr(threads, "_running", {_Running("Net Path")})
    assert d.busy()


class _Running:
    """A worker thread that's busy."""

    def __init__(self, task):
        self.TASK = task

    def isRunning(self):
        return True


def test_status_bar_names_the_running_tasks(window, monkeypatch):
    from NetInfoView.ui import threads

    bar, tick = window.statusBar(), window._dashboard._tick
    window.show()
    running = {_Running("Reading switch"), _Running("Reading switch"), _Running("Net Path")}
    monkeypatch.setattr(threads, "_running", running)
    monkeypatch.setattr(window, "_device_info_thread", _Running("Device info lookup"))
    tick()
    assert bar.currentMessage() == (
        "0 devices · Stopped · Running: Device info lookup, Net Path, Reading switch ×2")
    bar.showMessage("Copied 3 item(s)", 3000)
    running.clear()
    tick()  # a message stays until it goes
    assert bar.currentMessage() == "Copied 3 item(s)"
    bar.clearMessage()
    window._device_info_thread = None
    tick()
    assert bar.currentMessage() == "0 devices · Stopped"
    window.hide()


def test_right_click_dns_check_checks_the_selected_host(window, monkeypatch):
    from NetInfoView.ui.dns_check_window import DnsCheckWindow
    started = []
    monkeypatch.setattr(DnsCheckWindow, 'start', lambda self: started.append(self.domain.text()))
    entries = _entries_with_statuses(window, 'mail.example.com\n49.229.24.133\nrouter')
    entries[2].ip_address = '10.0.0.1'
    window._model.set_entries(entries)
    for row in range(3):  # the table's sort order decides which row is which
        window._table.clearSelection()
        window._table.selectRow(row)
        dns_window = window.dns_check_host()
    assert sorted(started) == ['10.0.0.1', '49.229.24.133', 'mail.example.com']
    dns_window.close()


def test_a_host_added_by_name_shows_it_even_when_unresolved(window):
    from NetInfoView.model.columns import COLUMNS
    hostname = next(c for c in COLUMNS if c.key == 'hostname')
    entries = _entries_with_statuses(window, 'meyer-mat.com\n49.229.24.133')
    assert hostname.value(entries[0]) == 'meyer-mat.com'
    assert hostname.value(entries[1]) in ('', None)
    entries[0].hostname = 'web01'
    assert hostname.value(entries[0]) == 'web01'


def test_search_finds_serial_and_model(window):
    entries = _entries_with_statuses(window, '10.0.0.1\n10.0.0.2')
    entries[0].serial, entries[0].model = 'JAE2419174K', 'C9200L-24T-4X'
    window._proxy.set_search_text('jae2419174k')
    assert window._proxy.rowCount() == 1
    window._proxy.set_search_text('C9200L')
    assert window._proxy.rowCount() == 1
    window._proxy.set_search_text('')


def test_serial_and_model_cells_have_copy_buttons(window):
    from NetInfoView.ui.dashboard import CopyDelegate, column_index
    for key in ('serial', 'model'):
        assert isinstance(window._table.itemDelegateForColumn(column_index(key)), CopyDelegate)


def test_native_widgets_follow_app_theme_not_system(window):
    from PyQt6.QtCore import Qt
    from PyQt6.QtGui import QGuiApplication
    from NetInfoView.ui.dashboard import apply_theme
    hints = QGuiApplication.styleHints()
    for dark, scheme in ((True, Qt.ColorScheme.Dark), (False, Qt.ColorScheme.Light)):
        window.settings.dark_background = dark
        apply_theme(window)
        if hints.colorScheme() == Qt.ColorScheme.Unknown:
            pytest.skip("this Qt platform (offscreen in CI) has no color scheme")
        assert hints.colorScheme() == scheme


def test_online_hosts_dots_blink_while_pinging(window, monkeypatch):
    from PyQt6.QtCore import QRectF
    from PyQt6.QtGui import QColor, QImage, QPainter

    from NetInfoView.ui.dashboard import draw_badge
    d = window._dashboard
    monkeypatch.setattr(d, "_network_text", lambda: ("Local network", "10.0.0.5"))
    monkeypatch.setattr(window, "_engine", None)
    d.refresh()
    assert d.status_delegate.dot_on and not d.blink_timer.isActive()
    with monkeypatch.context() as m:
        m.setattr(window, "_engine", object())
        d.refresh()
        assert d.blink_timer.isActive()
        d._blink()
        assert not d.status_delegate.dot_on
        d._blink()
        assert d.status_delegate.dot_on
        d._blink()
    d.refresh()  # stopped at a faint moment: back on
    assert d.status_delegate.dot_on and not d.blink_timer.isActive()

    def dot(on):
        image = QImage(100, 30, QImage.Format.Format_RGB32)
        image.fill(QColor("white"))
        painter = QPainter(image)
        draw_badge(painter, QRectF(0, 0, 100, 30), "Online", "#dcf6e4", "#15803d", dot_on=on)
        painter.end()
        return image.pixelColor(10, 15)
    assert dot(True).name() == "#15803d" and dot(False).lightness() > dot(True).lightness() + 80
