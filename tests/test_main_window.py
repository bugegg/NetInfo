"""Qt-dependent tests for MainWindow. Needs a QApplication, created once below
(no display required — PyQt6 can build widgets headlessly for this)."""

import pytest
from PyQt6.QtCore import QObject, pyqtSignal
from PyQt6.QtWidgets import QApplication, QDialog, QMessageBox, QToolButton

from NetInfoView.fileio.hostfile import parse_host_list
from NetInfoView.ping import port_scan
from NetInfoView.ping.network_interfaces import NetworkInterface
from NetInfoView.ping.result import PingResult, PingStatus
from NetInfoView.settings import Settings
from NetInfoView.ui.add_hosts_dialog import AddHostsDialog
from NetInfoView.ui.main_window import MainWindow
from NetInfoView.ui.network_select_dialog import NetworkSelectDialog

#: Captured before the `window` fixture mocks port_scan.scan_many for speed,
#: so the one test that wants the genuine implementation can restore it.
_REAL_SCAN_MANY = port_scan.scan_many


@pytest.fixture(scope="session")
def qapp():
    app = QApplication.instance() or QApplication([])
    yield app


@pytest.fixture
def window(qapp, tmp_path, monkeypatch):
    # Keep the vendor DB test-local rather than touching the user's real one.
    monkeypatch.setattr(
        "NetInfoView.fileio.vendor_db.default_db_path",
        lambda: tmp_path / "vendor.sqlite",
    )
    # Port scanning does real (slow, 0.6s/call) TCP connects; tests that
    # don't specifically exercise it get an instant no-op so the suite that
    # drives several device-info sweeps per test stays fast and deterministic.
    monkeypatch.setattr(
        "NetInfoView.ping.device_info.port_scan.scan_many",
        lambda ip_by_key, ports=None, udp_ports=None, **_: {key: [] for key in ip_by_key},
    )
    # Export offers Downloads: never the real one.
    (tmp_path / "Downloads").mkdir()
    monkeypatch.setattr("NetInfoView.ui.main_window.QStandardPaths.writableLocation",
                        lambda where: str(tmp_path / "Downloads"))
    monkeypatch.setattr("NetInfoView.ui.main_window.show_in_folder", lambda path: None)
    # Likewise DNS names: no real queries to whatever DNS this machine uses.
    monkeypatch.setattr("NetInfoView.ping.dns_ptr.system_nameservers", lambda: [])
    monkeypatch.setattr("NetInfoView.ping.dns_ptr.lookup", lambda ip, servers=None: "")
    monkeypatch.setattr("NetInfoView.ping.netbios.lookup_mac", lambda ip: "")
    monkeypatch.setattr("NetInfoView.ping.arp_scan.scan", lambda ips: {})
    # And no SNMP walks of the guessed gateways of the test networks.
    monkeypatch.setattr(
        "NetInfoView.ping.device_info.snmp_arp.lookup_many",
        lambda ips, routers, community, **_: {},
    )
    # Nor of a core's ARP table, for the Switch Panel's IP addresses.
    monkeypatch.setattr("NetInfoView.ping.snmp_arp.table", lambda router, community: {})
    win = MainWindow(Settings())
    yield win
    win._vendor_db.close()


def _entries_with_statuses(window, hosts_text):
    entries = window._entries_from_parsed(parse_host_list(hosts_text))
    window._model.set_entries(entries)
    return entries


def test_device_info_sweep_skips_hosts_without_a_successful_ping(window, monkeypatch):
    entries = _entries_with_statuses(
        window, "192.168.70.1 Alive\n192.168.70.2 Dead\n192.168.70.3 NeverPinged\n"
    )
    entries[0].apply(
        PingResult(PingStatus.SUCCEEDED, 5.0, "192.168.70.1", 64, "192.168.70.1")
    )
    entries[1].apply(PingResult(PingStatus.TIMEOUT, destination_ip="192.168.70.2"))
    # entries[2] stays completely unpinged.

    resolved_ips = []
    monkeypatch.setattr(
        "NetInfoView.ping.hostname.resolve",
        lambda ip: resolved_ips.append(ip) or "",
    )
    monkeypatch.setattr(
        "NetInfoView.ping.arp.lookup", lambda ip, force_refresh=False: ""
    )

    window._refresh_device_info()
    assert window._device_info_thread is not None, "the alive host should trigger a sweep"
    window._device_info_thread.wait(3000)

    assert resolved_ips == ["192.168.70.1"]


def test_a_host_answering_for_the_first_time_is_looked_up_soon(window, monkeypatch):
    """Not at the next 10 s device-info tick: a second or so after it answers."""
    from NetInfoView.ui import main_window
    entries = _entries_with_statuses(window, "192.168.70.1\n192.168.70.2\n")
    ok = PingResult(PingStatus.SUCCEEDED, 5.0, "192.168.70.1", 64, "192.168.70.1")
    assert not window._device_info_soon.isActive()
    window._on_results([(entries[0].key, ok)])
    assert window._device_info_soon.isActive()
    assert window._device_info_soon.interval() == main_window.DEVICE_INFO_SOON_MS
    window._device_info_soon.stop()
    window._on_results([(entries[0].key, ok)])  # answered before: nothing new
    assert not window._device_info_soon.isActive()


def test_device_info_sweep_does_nothing_when_nothing_has_succeeded(window, monkeypatch):
    entries = _entries_with_statuses(window, "192.168.70.9 Dead\n")
    entries[0].apply(PingResult(PingStatus.TIMEOUT, destination_ip="192.168.70.9"))

    def fail(*a, **k):
        raise AssertionError("hostname.resolve should not run for a dead-only sweep")
    monkeypatch.setattr("NetInfoView.ping.hostname.resolve", fail)

    window._refresh_device_info()
    assert window._device_info_thread is None


def _run_sweep_and_wait(window):
    """Dispatches one sweep and pumps the event loop until it's cleaned up.

    A bare QThread.wait() doesn't process the queued cross-thread signals
    that reset window._device_info_thread back to None — that needs the Qt
    event loop running, which processEvents() provides without a full
    app.exec().
    """
    window._refresh_device_info()
    thread = window._device_info_thread
    if thread is None:
        return False
    thread.wait(3000)
    for _ in range(50):
        QApplication.processEvents()
        if window._device_info_thread is None:
            break
    return True


def test_fully_resolved_host_is_never_queried_again(window, monkeypatch):
    entries = _entries_with_statuses(window, "192.168.81.1 Resolves\n")
    entries[0].apply(
        PingResult(PingStatus.SUCCEEDED, 5.0, "192.168.81.1", 64, "192.168.81.1")
    )
    call_count = [0]
    monkeypatch.setattr(
        "NetInfoView.ping.hostname.resolve",
        lambda ip: (call_count.__setitem__(0, call_count[0] + 1), "device.local")[1],
    )
    monkeypatch.setattr(
        "NetInfoView.ping.arp.lookup", lambda ip, force_refresh=False: "00:11:22:DD:EE:FF"
    )
    window._vendor_db.replace_all([("001122", "Example Co")], updated_at="now")

    for _ in range(3):
        _run_sweep_and_wait(window)

    entry = entries[0]
    assert (entry.hostname, entry.mac_address, entry.vendor) == (
        "device.local", "00:11:22:DD:EE:FF", "Example Co",
    )
    assert call_count[0] == 1, "a fully-resolved host must not be queried again"


def test_unresolvable_host_gets_exactly_six_attempts_then_stops(window, monkeypatch):
    entries = _entries_with_statuses(window, "192.168.82.1 NeverResolves\n")
    key = entries[0].key
    entries[0].apply(
        PingResult(PingStatus.SUCCEEDED, 5.0, "192.168.82.1", 64, "192.168.82.1")
    )
    call_count = [0]
    monkeypatch.setattr(
        "NetInfoView.ping.hostname.resolve",
        lambda ip: (call_count.__setitem__(0, call_count[0] + 1), "")[1],
    )
    monkeypatch.setattr("NetInfoView.ping.arp.lookup", lambda ip, force_refresh=False: "")

    for _ in range(9):  # more ticks than the retry budget allows
        _run_sweep_and_wait(window)

    assert call_count[0] == 6, "expected exactly 1 initial attempt + 5 retries"
    assert window._device_info_attempts[key] == 6


FAKE_INTERFACES = [
    NetworkInterface("en0", "192.168.1.105", "255.255.255.0", "192.168.1.0/24"),
]


def test_start_with_no_hosts_offers_a_network_and_populates_it(window, monkeypatch):
    assert window._model.rowCount() == 0
    monkeypatch.setattr(
        "NetInfoView.ui.main_window.list_network_interfaces",
        lambda: FAKE_INTERFACES,
    )

    def accept_first(self):
        self._list.setCurrentRow(0)
        return QDialog.DialogCode.Accepted
    monkeypatch.setattr(NetworkSelectDialog, "exec", accept_first)

    assert window._offer_network_scan() is True
    assert window._model.rowCount() == 254  # a /24 minus network + broadcast
    names = [e.display_name for e in window._model.entries()]
    assert names[0] == "192.168.1.1" and names[-1] == "192.168.1.254"


def test_cancelling_the_network_dialog_leaves_the_host_list_empty(window, monkeypatch):
    monkeypatch.setattr(
        "NetInfoView.ui.main_window.list_network_interfaces",
        lambda: FAKE_INTERFACES,
    )
    monkeypatch.setattr(
        NetworkSelectDialog, "exec", lambda self: QDialog.DialogCode.Rejected
    )

    assert window._offer_network_scan() is False
    assert window._model.rowCount() == 0


def test_start_pinging_skips_the_dialog_when_hosts_already_exist(window, monkeypatch):
    _entries_with_statuses(window, "192.168.1.1 Already Here\n")

    def fail(*a, **k):
        raise AssertionError("the dialog should not appear when hosts already exist")
    monkeypatch.setattr("NetInfoView.ui.main_window.list_network_interfaces", fail)

    window.start_pinging()
    assert window._engine is not None
    window.stop_pinging()
    window._engine.wait(2000)


def test_no_interfaces_found_falls_through_to_manual_entry(window, monkeypatch):
    monkeypatch.setattr(
        "NetInfoView.ui.main_window.list_network_interfaces", lambda: []
    )

    def accept_with_hosts(self):
        self._editor.setPlainText("192.168.1.1 Router\n")
        return QDialog.DialogCode.Accepted
    monkeypatch.setattr(AddHostsDialog, "exec", accept_with_hosts)

    assert window._offer_network_scan() is True
    assert [e.host for e in window._model.entries()] == ["192.168.1.1"]


def test_no_interfaces_found_and_manual_entry_cancelled_returns_false(window, monkeypatch):
    monkeypatch.setattr(
        "NetInfoView.ui.main_window.list_network_interfaces", lambda: []
    )
    monkeypatch.setattr(
        AddHostsDialog, "exec", lambda self: QDialog.DialogCode.Rejected
    )
    assert window._offer_network_scan() is False
    assert window._model.rowCount() == 0


def test_enter_hosts_manually_button_opens_add_hosts_dialog(window, monkeypatch):
    monkeypatch.setattr(
        "NetInfoView.ui.main_window.list_network_interfaces",
        lambda: FAKE_INTERFACES,
    )

    def request_manual(self):
        self.manual_entry_requested = True
        return QDialog.DialogCode.Rejected
    monkeypatch.setattr(NetworkSelectDialog, "exec", request_manual)

    def accept_with_hosts(self):
        self._editor.setPlainText("10.0.0.5 Printer\n")
        return QDialog.DialogCode.Accepted
    monkeypatch.setattr(AddHostsDialog, "exec", accept_with_hosts)

    assert window._offer_network_scan() is True
    assert [e.host for e in window._model.entries()] == ["10.0.0.5"]


def test_default_ping_interval_is_one_second():
    assert Settings().ping_interval_seconds == 1.0


def test_table_defaults_to_sorted_by_ip_address_ascending(window):
    entries = _entries_with_statuses(window, "192.168.1.50\n192.168.1.2\n192.168.1.100\n")
    for entry, ip in zip(entries, ("192.168.1.50", "192.168.1.2", "192.168.1.100")):
        entry.ip_address = ip
    window._model.set_entries(entries)

    shown = [
        window._proxy.data(window._proxy.index(row, 1))
        for row in range(window._proxy.rowCount())
    ]
    assert shown == ["192.168.1.2", "192.168.1.50", "192.168.1.100"]


# -- port scanning integration ------------------------------------------


def test_port_scan_runs_by_default_and_fills_in_the_columns(window, monkeypatch):
    monkeypatch.setattr(
        "NetInfoView.ping.device_info.port_scan.scan_many",
        lambda ip_by_key, ports=None, udp_ports=None, **_: {key: [22, 80] for key in ip_by_key},
    )
    monkeypatch.setattr(
        "NetInfoView.ping.device_info.port_scan.guess_device_type",
        lambda ports: "Something SSH-ish",
    )
    monkeypatch.setattr("NetInfoView.ping.hostname.resolve", lambda ip: "")
    monkeypatch.setattr("NetInfoView.ping.arp.lookup", lambda ip, force_refresh=False: "")

    entries = _entries_with_statuses(window, "192.168.90.1 Scanned\n")
    entries[0].apply(
        PingResult(PingStatus.SUCCEEDED, 5.0, "192.168.90.1", 64, "192.168.90.1")
    )
    assert _run_sweep_and_wait(window)

    entry = entries[0]
    assert entry.ports_scanned is True
    assert entry.open_ports == [22, 80]
    assert entry.device_type_guess == "Something SSH-ish"


def test_port_scan_can_be_disabled_with_an_empty_ports_field(window, monkeypatch):
    def fail(*a, **k):
        raise AssertionError("scan_many must not run when the ports field is empty")
    monkeypatch.setattr("NetInfoView.ping.device_info.port_scan.scan_many", fail)
    monkeypatch.setattr("NetInfoView.ping.hostname.resolve", lambda ip: "real.local")
    monkeypatch.setattr(
        "NetInfoView.ping.arp.lookup", lambda ip, force_refresh=False: "E8:13:6E:00:00:00"
    )
    window._vendor_db.replace_all([("E8136E", "Example Co")], updated_at="now")
    window.settings.port_scan_ports = ""

    entries = _entries_with_statuses(window, "192.168.90.2 NoScan\n")
    entries[0].apply(
        PingResult(PingStatus.SUCCEEDED, 5.0, "192.168.90.2", 64, "192.168.90.2")
    )
    _run_sweep_and_wait(window)

    entry = entries[0]
    assert entry.ports_scanned is False
    assert entry.hostname == "real.local"
    assert entry.vendor == "Example Co"


def test_port_scan_still_runs_for_a_host_with_a_known_vendor(window, monkeypatch):
    """Scanning is enabled (unlike the test above); this host's MAC already
    has a real vendor, but the scan should still run — the point of the
    feature is to report whatever ports a host has open, for any host."""
    monkeypatch.setattr(
        "NetInfoView.ping.device_info.port_scan.scan_many",
        lambda ip_by_key, ports=None, udp_ports=None, **_: {key: [22] for key in ip_by_key},
    )
    monkeypatch.setattr("NetInfoView.ping.hostname.resolve", lambda ip: "")
    monkeypatch.setattr(
        "NetInfoView.ping.arp.lookup", lambda ip, force_refresh=False: "E8:13:6E:00:00:00"
    )
    window._vendor_db.replace_all([("E8136E", "Example Co")], updated_at="now")
    window.settings.port_scan_ports = "2222, 9999"

    entries = _entries_with_statuses(window, "192.168.90.9 KnownVendor\n")
    entries[0].apply(
        PingResult(PingStatus.SUCCEEDED, 5.0, "192.168.90.9", 64, "192.168.90.9")
    )
    _run_sweep_and_wait(window)

    entry = entries[0]
    assert entry.vendor == "Example Co"
    assert entry.ports_scanned is True
    assert entry.open_ports == [22]


def test_port_scan_can_be_disabled_with_an_all_invalid_ports_field(window, monkeypatch):
    """A field that parses to nothing (garbage text, no valid port numbers)
    behaves the same as an empty one, rather than silently scanning zero
    ports in a tight, pointless loop."""
    def fail(*a, **k):
        raise AssertionError("scan_many must not run when nothing valid was entered")
    monkeypatch.setattr("NetInfoView.ping.device_info.port_scan.scan_many", fail)
    monkeypatch.setattr("NetInfoView.ping.hostname.resolve", lambda ip: "")
    monkeypatch.setattr("NetInfoView.ping.arp.lookup", lambda ip, force_refresh=False: "")
    window.settings.port_scan_ports = "not, a, port, list"

    entries = _entries_with_statuses(window, "192.168.90.3\n")
    entries[0].apply(
        PingResult(PingStatus.SUCCEEDED, 5.0, "192.168.90.3", 64, "192.168.90.3")
    )
    _run_sweep_and_wait(window)

    assert entries[0].ports_scanned is False


def test_custom_ports_field_is_actually_used_for_the_scan(window, monkeypatch):
    """The point of this feature: typing a custom port list into Options
    changes which ports actually get probed."""
    monkeypatch.setattr("NetInfoView.ping.hostname.resolve", lambda ip: "")
    monkeypatch.setattr("NetInfoView.ping.arp.lookup", lambda ip, force_refresh=False: "")

    seen_ports = []

    def fake_scan_many(ip_by_key, ports=None, udp_ports=None, **_):
        seen_ports.append(set(ports))
        return {key: [] for key in ip_by_key}
    monkeypatch.setattr(
        "NetInfoView.ping.device_info.port_scan.scan_many", fake_scan_many
    )
    window.settings.port_scan_ports = "2222, 9999"

    entries = _entries_with_statuses(window, "192.168.90.4\n")
    entries[0].apply(
        PingResult(PingStatus.SUCCEEDED, 5.0, "192.168.90.4", 64, "192.168.90.4")
    )
    _run_sweep_and_wait(window)

    assert seen_ports == [{2222, 9999}]


def test_port_scan_against_a_real_local_listener(window, monkeypatch):
    """One end-to-end pass with no mocking of the scan itself — a real TCP
    listener on localhost, found by the real scan_many/guess_device_type.

    settings.port_scan_ports (parsed by the Options dialog's text field) is
    the real path's actual source of ports now, not port_scan.STATIC_PORTS
    directly — main_window._refresh_device_info() always parses and passes
    an explicit ports dict, so patching the module constant alone wouldn't
    reach the scan.
    """
    import socket as socket_module

    # Undo the window fixture's speed-focused no-op mock for this one test.
    monkeypatch.setattr(
        "NetInfoView.ping.device_info.port_scan.scan_many", _REAL_SCAN_MANY
    )

    server = socket_module.socket(socket_module.AF_INET, socket_module.SOCK_STREAM)
    server.bind(("127.0.0.1", 0))  # an ephemeral port, so nothing can conflict
    port = server.getsockname()[1]
    window.settings.port_scan_ports = str(port)
    server.listen(1)
    try:
        monkeypatch.setattr("NetInfoView.ping.hostname.resolve", lambda ip: "")
        monkeypatch.setattr(
            "NetInfoView.ping.arp.lookup", lambda ip, force_refresh=False: ""
        )
        entries = _entries_with_statuses(window, "127.0.0.1 Loopback\n")
        entries[0].apply(
            PingResult(PingStatus.SUCCEEDED, 1.0, "127.0.0.1", 64, "127.0.0.1")
        )
        assert _run_sweep_and_wait(window)
        entry = entries[0]
        assert entry.ports_scanned is True
        assert entry.open_ports == [port]
    finally:
        server.close()


def test_udp_port_scan_against_a_real_local_listener(window, monkeypatch):
    """Same as test_port_scan_against_a_real_local_listener but for a
    "123/udp"-style entry in the Options field, end to end through the real
    settings-parsing -> device_info -> port_scan path."""
    import socket as socket_module

    monkeypatch.setattr(
        "NetInfoView.ping.device_info.port_scan.scan_many", _REAL_SCAN_MANY
    )

    import threading

    # A UDP service that answers: silence alone doesn't count as open.
    server = socket_module.socket(socket_module.AF_INET, socket_module.SOCK_DGRAM)
    server.bind(("127.0.0.1", 0))
    port = server.getsockname()[1]

    def answer():
        while True:
            try:
                _, peer = server.recvfrom(512)
                server.sendto(b"ack", peer)
            except OSError:
                return

    threading.Thread(target=answer, daemon=True).start()
    window.settings.port_scan_ports = f"{port}/udp"
    try:
        monkeypatch.setattr("NetInfoView.ping.hostname.resolve", lambda ip: "")
        monkeypatch.setattr(
            "NetInfoView.ping.arp.lookup", lambda ip, force_refresh=False: ""
        )
        entries = _entries_with_statuses(window, "127.0.0.1 Loopback\n")
        entries[0].apply(
            PingResult(PingStatus.SUCCEEDED, 1.0, "127.0.0.1", 64, "127.0.0.1")
        )
        assert _run_sweep_and_wait(window)
        entry = entries[0]
        assert entry.ports_scanned is True
        assert entry.open_ports == [f"{port}/udp"]
    finally:
        server.close()


# -- all-IPs-for-a-name integration --------------------------------------


def test_named_host_gets_all_its_resolved_ips(window, monkeypatch):
    monkeypatch.setattr("NetInfoView.ping.hostname.resolve", lambda ip: "")
    monkeypatch.setattr("NetInfoView.ping.arp.lookup", lambda ip, force_refresh=False: "")
    monkeypatch.setattr(
        "NetInfoView.ping.device_info.resolve_all_ips",
        lambda host: ["203.0.113.1", "203.0.113.2", "203.0.113.3"],
    )

    entries = _entries_with_statuses(window, "cdn.example.com\n")
    entries[0].apply(
        PingResult(PingStatus.SUCCEEDED, 5.0, "203.0.113.1", 64, "203.0.113.1")
    )
    assert _run_sweep_and_wait(window)

    entry = entries[0]
    assert entry.all_ips_resolved is True
    assert entry.all_resolved_ips == ["203.0.113.1", "203.0.113.2", "203.0.113.3"]


def test_literal_ip_host_gets_an_empty_all_ips_list_not_a_retry_loop(window, monkeypatch):
    """A host already given as a literal IP has nothing to discover — it
    should settle immediately rather than burn through retry attempts."""
    monkeypatch.setattr("NetInfoView.ping.hostname.resolve", lambda ip: "real.local")
    monkeypatch.setattr(
        "NetInfoView.ping.arp.lookup", lambda ip, force_refresh=False: "E8:13:6E:00:00:00"
    )
    window._vendor_db.replace_all([("E8136E", "Example Co")], updated_at="now")

    entries = _entries_with_statuses(window, "192.168.95.1\n")
    key = entries[0].key
    entries[0].apply(
        PingResult(PingStatus.SUCCEEDED, 5.0, "192.168.95.1", 64, "192.168.95.1")
    )
    assert _run_sweep_and_wait(window)

    entry = entries[0]
    assert entry.all_ips_resolved is True
    assert entry.all_resolved_ips == []
    assert window._device_info_attempts[key] == 1, "should resolve fully on the first pass"


# -- clear all hosts ------------------------------------------------------


def test_clear_all_hosts_removes_everything_on_confirm(window, monkeypatch):
    _entries_with_statuses(window, "192.168.1.1\n192.168.1.2\n192.168.1.3\n")
    assert window._model.rowCount() == 3
    monkeypatch.setattr(
        "NetInfoView.ui.main_window.QMessageBox.question",
        lambda *a, **k: QMessageBox.StandardButton.Yes,
    )

    window.clear_all_hosts()

    assert window._model.rowCount() == 0


def test_clear_all_hosts_does_nothing_on_cancel(window, monkeypatch):
    _entries_with_statuses(window, "192.168.1.1\n192.168.1.2\n")
    monkeypatch.setattr(
        "NetInfoView.ui.main_window.QMessageBox.question",
        lambda *a, **k: QMessageBox.StandardButton.No,
    )

    window.clear_all_hosts()

    assert window._model.rowCount() == 2


def test_clear_all_hosts_on_an_empty_list_skips_the_confirmation(window, monkeypatch):
    assert window._model.rowCount() == 0

    def fail(*a, **k):
        raise AssertionError("should not prompt when there's nothing to clear")
    monkeypatch.setattr("NetInfoView.ui.main_window.QMessageBox.question", fail)

    window.clear_all_hosts()  # must not raise


def test_remove_selected_is_still_available_on_the_context_menu(window):
    names = [
        action.text()
        for action in window._table.actions()
        if not action.isSeparator() and action.menu() is None
    ]
    assert "&Remove Selected" in names


def test_check_for_updates_has_a_sidebar_button(window):
    buttons = [
        b for b in window._dashboard.findChildren(QToolButton)
        if b.text() == "Check for updates"
    ]
    assert len(buttons) == 1
    assert not buttons[0].icon().isNull()
    # It opens the Updates window (app + MAC vendor database), no menu.
    assert buttons[0].menu() is None
    assert window.action_check_updates not in window._table.actions()


def test_shortcuts_work_without_a_toolbar(window):
    assert window.action_start in window.actions()
    assert window.action_add in window.actions()


def test_add_hosts_ok_disabled_until_a_host_is_entered(qapp):
    dialog = AddHostsDialog()
    ok = dialog._ok_button
    assert not ok.isEnabled()  # only the placeholder is showing
    dialog._editor.setPlainText("   \n")
    assert not ok.isEnabled()
    dialog._editor.setPlainText("192.168.1.1 Router")
    assert ok.isEnabled()
    dialog._editor.setPlainText("Group: Servers\n#")
    assert not ok.isEnabled()


def test_add_hosts_ok_enabled_for_initial_text(qapp):
    assert AddHostsDialog(initial_text="8.8.8.8")._ok_button.isEnabled()


def test_add_hosts_typing_a_huge_cidr_does_not_expand_it(qapp, monkeypatch):
    """Typing /24 passes through /2 (a billion addresses); that used to hang."""
    import time

    dialog = AddHostsDialog()
    started = time.perf_counter()
    for text in ("192.168.1.0/2", "192.168.1.0/24"):
        dialog._editor.setPlainText(text)
    assert time.perf_counter() - started < 1.0
    assert dialog._ok_button.isEnabled()


def test_add_hosts_refuses_an_oversized_range_and_stays_open(qapp, monkeypatch):
    warnings = []
    monkeypatch.setattr(QMessageBox, "warning", lambda *args: warnings.append(args[2]))
    dialog = AddHostsDialog(initial_text="10.0.0.0/8")
    dialog.accept()
    assert dialog.result() != QDialog.DialogCode.Accepted
    assert "16,777,216 addresses" in warnings[0]


def test_add_hosts_refuses_an_invalid_host_and_stays_open(qapp, monkeypatch):
    warnings = []
    monkeypatch.setattr(QMessageBox, "warning", lambda *args: warnings.append(args[2]))
    dialog = AddHostsDialog(initial_text="10.0.0.1\nbad_host!\n#--- notes ---")
    dialog.accept()
    assert dialog.result() != QDialog.DialogCode.Accepted
    assert warnings == ["Not a valid IP address or host name: bad_host!"]


def test_status_bar_counts_hosts_hidden_by_display_mode(window):
    from NetInfoView.settings import DisplayMode

    window._set_display_mode(DisplayMode.SUCCEEDED)
    _entries_with_statuses(window, "192.168.1.1\n192.168.1.2")
    window._update_status_bar()
    assert window.statusBar().currentMessage() == "0 devices · Stopped · 2 hidden by filter"


def test_adding_hosts_switches_a_filtered_view_back_to_show_all(window, monkeypatch):
    from NetInfoView.settings import DisplayMode

    window._set_display_mode(DisplayMode.SUCCEEDED)

    def accept_with_hosts(self):
        self._editor.setPlainText("192.168.1.1\n192.168.1.2")
        return QDialog.DialogCode.Accepted

    monkeypatch.setattr(AddHostsDialog, "exec", accept_with_hosts)
    monkeypatch.setattr(window, "start_pinging", lambda: None)
    window.action_add.trigger()

    assert window._proxy.display_mode is DisplayMode.ALL
    assert window.settings.display_mode is DisplayMode.ALL
    assert window._display_actions[DisplayMode.ALL].isChecked()
    assert window._proxy.rowCount() == 2


def test_add_hosts_starts_pinging_on_ok(window, monkeypatch):
    def accept_with_hosts(self):
        self._editor.setPlainText("192.168.1.1")
        return QDialog.DialogCode.Accepted

    started = []
    monkeypatch.setattr(AddHostsDialog, "exec", accept_with_hosts)
    monkeypatch.setattr(window, "start_pinging", lambda: started.append(True))
    window.action_add.trigger()
    assert started == [True]


def test_add_hosts_cancel_does_not_start_pinging(window, monkeypatch):
    started = []
    monkeypatch.setattr(AddHostsDialog, "exec", lambda self: QDialog.DialogCode.Rejected)
    monkeypatch.setattr(window, "start_pinging", lambda: started.append(True))
    window.action_add.trigger()
    assert started == []


def test_add_hosts_remembers_the_last_entry(window, monkeypatch):
    seen = []

    def accept_with_hosts(self):
        seen.append((self.text(), self.skip_first(), self.skip_last()))
        self._editor.setPlainText("192.168.1.0/24 Office")
        self._skip_first.setChecked(True)
        return QDialog.DialogCode.Accepted

    monkeypatch.setattr(AddHostsDialog, "exec", accept_with_hosts)
    monkeypatch.setattr(window, "start_pinging", lambda: None)
    window.action_add.trigger()
    window.action_add.trigger()

    assert seen == [("", False, False), ("192.168.1.0/24 Office", True, False)]
    assert window.settings.last_added_hosts == "192.168.1.0/24 Office"


def test_last_added_hosts_survives_a_settings_round_trip(qapp, monkeypatch):
    from PyQt6.QtCore import QSettings

    store: dict = {}
    monkeypatch.setattr(QSettings, "setValue", lambda self, k, v: store.__setitem__(k, v))
    monkeypatch.setattr(QSettings, "value", lambda self, k, d=None: store.get(k, d))
    Settings(last_added_hosts="10.0.0.1\n10.0.0.2", add_hosts_skip_last=True).save()
    loaded = Settings.load()
    assert loaded.last_added_hosts == "10.0.0.1\n10.0.0.2"
    assert loaded.add_hosts_skip_last is True


def test_add_hosts_replaces_the_current_list_by_default(window, monkeypatch):
    window._model.set_entries(window._entries_from_parsed(parse_host_list("10.0.0.1")))

    def accept_with_hosts(self):
        assert self.replace()  # on unless the user unticks it
        self._editor.setPlainText("172.16.10.22")
        return QDialog.DialogCode.Accepted

    monkeypatch.setattr(AddHostsDialog, "exec", accept_with_hosts)
    monkeypatch.setattr(window, "start_pinging", lambda: None)
    window.action_add.trigger()
    assert [e.host for e in window._model.entries()] == ["172.16.10.22"]


def test_add_hosts_can_still_add_to_the_list(window, monkeypatch):
    window._model.set_entries(window._entries_from_parsed(parse_host_list("10.0.0.1")))

    def accept_with_hosts(self):
        self._editor.setPlainText("172.16.10.22")
        self._replace.setChecked(False)
        return QDialog.DialogCode.Accepted

    monkeypatch.setattr(AddHostsDialog, "exec", accept_with_hosts)
    monkeypatch.setattr(window, "start_pinging", lambda: None)
    window.action_add.trigger()
    assert [e.host for e in window._model.entries()] == ["10.0.0.1", "172.16.10.22"]
    assert window.settings.add_hosts_replace is False  # remembered for next time



def test_restarting_pings_gives_unresolved_hosts_their_lookups_again(window, monkeypatch):
    """After Stop, Start looks hosts up again as the first Start did: a host
    that ran out of tries gets a fresh set, and its next answer triggers a
    sweep straight away."""
    from NetInfoView.ui import main_window

    entries = _entries_with_statuses(window, "192.168.1.1 Router\n")
    key = entries[0].key
    window._device_info_attempts[key] = main_window.DEVICE_INFO_MAX_ATTEMPTS
    window._answered_keys.add(key)

    window.start_pinging()
    try:
        assert window._device_info_attempts == {}
        assert window._answered_keys == set()
    finally:
        window.stop_pinging()
        window._engine.wait(2000)


def test_quick_add_hosts(window, monkeypatch):
    monkeypatch.setattr(window, "start_pinging", lambda: None)
    assert window.quick_add_hosts("10.0.0.1, 10.0.0.2;10.0.0.1") == (2, "")
    assert window.quick_add_hosts("10.0.0.2") == (0, "")  # already there
    assert window.quick_add_hosts(",;,") == (0, "No hosts found")
    count, error = window.quick_add_hosts("192.168.1.300, 10.0.0.9")
    assert count == 0 and error == "Not a valid IP address or host name: 192.168.1.300"
    count, error = window.quick_add_hosts("10.0.0.0/8")
    assert count == 0 and "limit" in error
    count, error = window.quick_add_hosts("fe80::1")
    assert count == 0 and "IPv6" in error


def test_updates_window_reports_every_outcome(window, monkeypatch):
    from NetInfoView.app_update import AppUpdateError, Release
    from NetInfoView.ui import main_window as mw

    calls = []
    monkeypatch.setattr(window, "check_for_updates", lambda silent=False: calls.append(silent))
    window.show_updates()
    dialog = window._updates_dialog
    assert calls == [False]
    # An offline error's "<urlopen error …>" stays readable (escaped, not a tag).
    dialog.set_app_error("Could not check: <urlopen error [Errno 8]>")
    assert "&lt;urlopen error" in dialog.app_status.text()

    # A failed install lands in the window, which can try again.
    def broken(_):
        raise AppUpdateError("unpack failed")
    monkeypatch.setattr(mw, "install_update", broken)
    monkeypatch.setattr(QMessageBox, "warning", lambda *a, **k: calls.append("box"))
    dialog.set_app_downloading("9.9")
    window._on_update_downloaded("/tmp/x")
    assert "unpack failed" in dialog.app_status.text() and dialog.app_button.isEnabled()
    assert "box" not in calls

    # Opened while the quiet launch check runs: that check reports here.
    class Running:
        pass
    window._update_check_thread = Running()
    window._update_check_silent = True
    dialog.close()
    window.show_updates()
    assert not window._update_check_silent and "Checking" in dialog.app_status.text()
    window._update_check_thread = None
    release = Release(version="99.0", page_url="https://example.invalid", asset_url="", notes="")
    window._on_update_check_found(release)
    assert "99.0" in dialog.app_status.text()
    dialog.close()


def test_quick_add_alerts_on_a_bad_address(window, monkeypatch):
    alerts = []
    monkeypatch.setattr(QMessageBox, "warning", lambda *a, **k: alerts.append(a[2]))
    field = window._dashboard.quick_add
    field.setText("192.168.1.999")
    window._dashboard._quick_add()
    assert alerts == ["Not a valid IP address or host name: 192.168.1.999"]
    assert field.text() == "192.168.1.999" and field.property("error")
    assert window._model.rowCount() == 0


# -- host tabs -----------------------------------------------------------------

def _visible_hosts(window):
    return sorted(e.host for e in window._visible_entries())


def test_host_tabs_add_filter_rename_and_delete(window, monkeypatch):
    monkeypatch.setattr(window, "start_pinging", lambda: None)
    window.quick_add_hosts("10.0.0.1")
    assert window.add_host_tab("  Core   switches ") == ""
    assert window.host_tabs() == ["Core switches"]
    assert window._proxy.group == "Core switches"  # opened
    assert _visible_hosts(window) == []
    window.quick_add_hosts("10.0.0.2")  # joins the open tab
    assert _visible_hosts(window) == ["10.0.0.2"]
    assert window._dashboard.host_tab_bar.count() == 2

    assert window.add_host_tab("Core switches") != ""  # no duplicates
    assert window.add_host_tab("   ") != ""

    assert window.rename_host_tab("Core switches", "Core") == ""
    assert window.host_tabs() == ["Core"]
    assert window._model.entries()[1].group == "Core"
    assert _visible_hosts(window) == ["10.0.0.2"]

    window.show_host_tab(None)
    assert _visible_hosts(window) == ["10.0.0.1", "10.0.0.2"]
    window.remove_host_tab("Core")
    assert window.host_tabs() == []
    assert [e.host for e in window._model.entries()] == ["10.0.0.1"]  # its host went with it


def test_loaded_groups_become_tabs(window):
    window._model.set_entries(window._entries_from_parsed(parse_host_list("10.0.0.1\n")))
    window._model.entries()[0].group = "Branch"
    window._adopt_groups()
    assert window.host_tabs() == ["Branch"]


def test_ungrouped_hosts_after_a_group_round_trip():
    from types import SimpleNamespace

    from NetInfoView.fileio.hostfile import format_host_list

    entries = [SimpleNamespace(host=h, port=None, enabled=True, description="", group=g)
               for h, g in (("10.0.0.1", "Lab"), ("10.0.0.2", ""))]
    parsed = parse_host_list(format_host_list(entries))
    assert [(p.host, p.group) for p in parsed] == [("10.0.0.1", "Lab"), ("10.0.0.2", "")]


def test_new_tabs_get_default_names(window):
    assert window.next_tab_name() == "Tab 1"
    window._dashboard.add_tab_button.click()
    window._dashboard.add_tab_button.click()
    assert window.host_tabs() == ["Tab 1", "Tab 2"]
    assert window._proxy.group == "Tab 2"  # opened
    window.remove_host_tab("Tab 1")
    assert window.next_tab_name() == "Tab 1"  # the gap is reused


def test_clicking_a_tabs_close_button_deletes_it(window, monkeypatch):
    from PyQt6.QtCore import Qt
    from PyQt6.QtTest import QTest

    monkeypatch.setattr(window, "start_pinging", lambda: None)
    window.add_host_tab("Lab")
    window.quick_add_hosts("10.0.0.1")
    bar = window._dashboard.host_tab_bar
    bar.resize(bar.sizeHint())
    assert not bar.closable(0)  # All hosts stays
    QTest.mouseClick(bar, Qt.MouseButton.LeftButton, pos=bar.close_rect(1).center().toPoint())
    assert window.host_tabs() == []
    assert window._proxy.group is None
    assert window._model.entries() == []  # its host went with it


def test_quick_adding_a_listed_host_in_a_tab_moves_it_there(window, monkeypatch):
    monkeypatch.setattr(window, "start_pinging", lambda: None)
    window.quick_add_hosts("10.0.0.1 10.0.0.2")
    window.add_host_tab("Lab")
    assert window.quick_add_hosts("10.0.0.1, 10.0.0.3") == (2, "")  # one moved, one new
    assert _visible_hosts(window) == ["10.0.0.1", "10.0.0.3"]
    assert window._model.rowCount() == 3  # nothing duplicated
    assert window.quick_add_hosts("10.0.0.1") == (0, "")  # already in this tab


def test_each_tab_keeps_its_own_status_filter(window):
    from NetInfoView.settings import DisplayMode

    window.add_host_tab("Lab")
    window._set_display_mode(DisplayMode.FAILED)
    window.add_host_tab("Core")
    assert window._proxy.display_mode is DisplayMode.ALL  # a new tab shows all
    window._set_display_mode(DisplayMode.SUCCEEDED)
    window.show_host_tab(None)
    assert window._proxy.display_mode is DisplayMode.ALL  # All hosts' own
    window.show_host_tab("Lab")
    assert window._proxy.display_mode is DisplayMode.FAILED
    assert window._dashboard.filter_buttons[DisplayMode.FAILED].isChecked()
    window.rename_host_tab("Lab", "Branch")
    window.show_host_tab("Core")
    window.show_host_tab("Branch")
    assert window._proxy.display_mode is DisplayMode.FAILED  # kept through a rename
    window.remove_host_tab("Branch")
    assert "Branch" not in window.settings.tab_display_modes  # gone with its tab
    window.show_host_tab("Core")
    assert window._proxy.display_mode is DisplayMode.SUCCEEDED


def test_a_loaded_host_list_does_not_join_the_open_tab(window, monkeypatch, tmp_path):
    from NetInfoView.ui import main_window

    monkeypatch.setattr(window, "start_pinging", lambda: None)
    window.add_host_tab("A")
    path = tmp_path / "hosts.txt"
    path.write_bytes("\ufeff10.0.0.1\nGroup: B\n10.0.0.2\n".encode("utf-8"))
    monkeypatch.setattr(main_window.QFileDialog, "getOpenFileName",
                        lambda *a, **k: (str(path), ""))
    window.load_host_list()
    assert [(e.host, e.group) for e in window._model.entries()] == [
        ("10.0.0.1", ""), ("10.0.0.2", "B")]
    assert window._proxy.group is None


def test_tabs_can_be_dragged_into_a_new_order(window, monkeypatch):
    from PyQt6.QtCore import QPoint, Qt
    from PyQt6.QtTest import QTest

    monkeypatch.setattr(window, "start_pinging", lambda: None)
    for name in ("A", "B", "C"):
        window.add_host_tab(name)
    window.quick_add_hosts("10.0.0.1")  # joins C, the open tab
    bar = window._dashboard.host_tab_bar
    bar.resize(bar.sizeHint())
    bar.show()
    # Drag C (index 3) onto A (index 1).
    start, end = bar.tabRect(3).center(), bar.tabRect(1).center()
    QTest.mousePress(bar, Qt.MouseButton.LeftButton, pos=start)
    for x in range(start.x(), end.x() - 1, -5):
        QTest.mouseMove(bar, QPoint(x, start.y()))
    QTest.mouseRelease(bar, Qt.MouseButton.LeftButton, pos=end)
    assert window.host_tabs() == ["C", "A", "B"]
    assert [bar.tabText(i) for i in range(bar.count())] == ["All hosts", "C", "A", "B"]
    assert bar.counts[1] == 1 and bar.counts[2] == 0  # each count went with its tab
    assert window._proxy.group == "C"
    assert [e.group for e in window._model.entries()] == ["C"]
    # The dropped tab and the ones it passed glide into place.
    assert bar._slide and bar._slide_timer.isActive()
    for _ in range(40):
        bar._step_slide()
    assert not bar._slide and not bar._slide_timer.isActive()


def test_all_hosts_cannot_be_dragged(window):
    from PyQt6.QtCore import QPoint, Qt
    from PyQt6.QtTest import QTest

    window.add_host_tab("A")
    bar = window._dashboard.host_tab_bar
    bar.resize(bar.sizeHint())
    bar.show()
    start = bar.tabRect(0).center()
    QTest.mousePress(bar, Qt.MouseButton.LeftButton, pos=start)
    QTest.mouseMove(bar, QPoint(start.x() + 200, start.y()))
    QTest.mouseRelease(bar, Qt.MouseButton.LeftButton, pos=QPoint(start.x() + 200, start.y()))
    assert [bar.tabText(i) for i in range(bar.count())] == ["All hosts", "A"]


def test_the_dragged_tab_opens_when_dropped(window):
    from PyQt6.QtCore import QPoint, Qt
    from PyQt6.QtTest import QTest

    for name in ("A", "B", "C"):
        window.add_host_tab(name)
    bar = window._dashboard.host_tab_bar
    bar.resize(bar.sizeHint())
    bar.show()
    # Drag A just past B and drop it where the press was: A, not B, opens.
    start = bar.tabRect(1).center()
    QTest.mousePress(bar, Qt.MouseButton.LeftButton, pos=start)
    for x in range(start.x(), start.x() + bar.tabRect(2).width(), 5):
        QTest.mouseMove(bar, QPoint(x, start.y()))
    QTest.mouseRelease(bar, Qt.MouseButton.LeftButton, pos=start)
    assert window.host_tabs() == ["B", "A", "C"]
    assert window._proxy.group == "A"


def test_all_hosts_stays_the_first_tab(window):
    for name in ("A", "B"):
        window.add_host_tab(name)
    bar = window._dashboard.host_tab_bar
    bar.moveTab(2, 0)  # B dropped before All hosts
    bar.reordered.emit()
    assert window.host_tabs() == ["B", "A"]
    assert [bar.tabText(i) for i in range(bar.count())] == ["All hosts", "B", "A"]
    # A list that isn't the same tabs is refused: nothing lost.
    window.reorder_host_tabs(["A"])
    assert window.host_tabs() == ["B", "A"]


def test_export_button_saves_a_csv_file(window, monkeypatch, tmp_path):
    _entries_with_statuses(window, "10.0.0.1\n10.0.0.2\n")
    shown = []
    monkeypatch.setattr("NetInfoView.ui.main_window.show_in_folder", shown.append)
    answers = [lambda offered: "", lambda offered: offered]  # Cancel, then Save
    monkeypatch.setattr(
        "NetInfoView.ui.main_window.QFileDialog.getSaveFileName",
        lambda parent, title, offered, filters: (answers.pop(0)(offered), filters))
    window._dashboard.export_button.click()
    assert not shown and not list((tmp_path / "Downloads").iterdir())
    assert window._dashboard.export_button.text() == "Export"
    window._dashboard.export_button.click()
    (path,) = (tmp_path / "Downloads").glob("NetInfoView-*.csv")
    assert shown == [path] and window._dashboard.export_button.text() == "Saved ✓"
    window._dashboard._export_label_timer.timeout.emit()
    assert window._dashboard.export_button.text() == "Export"
    text = path.read_text(encoding="utf-8-sig")
    assert "10.0.0.1" in text and "10.0.0.2" in text
    assert "," in text.splitlines()[0]


def test_the_window_keeps_its_hosts_between_runs(window, tmp_path):
    path = tmp_path / "hosts.json"
    window.restore_saved_hosts(path)
    _entries_with_statuses(window, "10.0.0.1\n10.0.0.2\n")
    window.save_hosts_now()
    window._model.set_entries([])
    window.restore_saved_hosts(path)
    assert [e.host for e in window._model.entries()] == ["10.0.0.1", "10.0.0.2"]


def test_export_button_saves_every_host_whatever_is_shown(window, tmp_path, monkeypatch):
    import csv

    from NetInfoView.model.columns import COLUMNS
    from NetInfoView.ui import main_window
    entries = _entries_with_statuses(window, "10.0.0.10\n10.0.0.2\n10.0.0.1")
    for entry in entries:
        entry.ip_address = entry.host
    entries[0].group = "Office"
    entries[1].cpu_usage = 95.0
    entries[1].apply(PingResult(PingStatus.SUCCEEDED, 4))
    window._proxy.sort([c.key for c in COLUMNS].index("ip_address"))
    window._proxy.set_search_text("10.0.0.2")
    window._table.selectRow(0)
    assert window._proxy.rowCount() == 1 and window._selected_entries()
    out = tmp_path / "all.csv"  # typed without the .csv
    monkeypatch.setattr(main_window.QFileDialog, "getSaveFileName",
                        lambda *args: (str(tmp_path / "all"), ""))
    window.export_csv()
    with open(out, encoding="utf-8-sig", newline="") as handle:
        rows = list(csv.DictReader(handle))
    assert [row["IP address"] for row in rows] == ["10.0.0.1", "10.0.0.2", "10.0.0.10"]
    # The columns as the grid has them: titles, order and texts.
    assert list(rows[0])[:4] == ["Status", "IP address", "Hostname", "DNS Name"]
    assert list(rows[0])[-4:] == ["Uptime", "CPU", "Memory", "Disk"]
    assert "Host Name" not in rows[0] and "Open Ports" not in rows[0]
    assert (rows[1]["CPU"], rows[1]["Status"], rows[1]["Latency"]) == ("95%", "Online", "4 ms")
    assert rows[0]["Latency"] == ""
    keys = [c.key for c in COLUMNS]
    window._dashboard.set_column_visible(keys.index("open_ports"), True)
    window._dashboard.set_column_visible(keys.index("vendor"), False)
    header = window._table.horizontalHeader()
    header.moveSection(header.visualIndex(keys.index("hostname")), 0)
    titles = [c.title for c in window._dashboard.shown_columns()]
    assert titles[:2] == ["Hostname", "Status"]
    assert "Open Ports" in titles and "Vendor" not in titles
    assert window._proxy.rowCount() == 1  # what's shown is left alone


def test_stop_ends_the_device_info_lookups_until_the_next_start(window, monkeypatch):
    from NetInfoView.ui import main_window as mw

    started = []

    class Sweep(QObject):
        TASK = "Device info lookup"
        results_ready = pyqtSignal(list)
        finished = pyqtSignal()

        def __init__(self, *args, **kwargs):
            super().__init__()
            self.stopped = False
            started.append(self)

        def start(self):
            pass

        def stop(self):
            self.stopped = True

        def isRunning(self):
            return True

        def wait(self, _ms=0):
            return True

    class Engine(QObject):
        results_ready = pyqtSignal(list)
        finished_pinging = pyqtSignal()

        def __init__(self, *args):
            super().__init__()

        def start(self):
            pass

        def stop_pinging(self):
            self.finished_pinging.emit()

        def wait(self, _ms=0):
            return True

    monkeypatch.setattr(mw, "DeviceInfoThread", Sweep)
    monkeypatch.setattr(mw, "EngineThread", Engine)
    _entries_with_statuses(window, "192.168.1.1")
    (entry,) = window._model.entries()
    entry.ip_address = "192.168.1.1"
    entry.last_status = PingStatus.SUCCEEDED
    window.start_pinging()
    window._refresh_device_info()
    assert len(started) == 1
    window._device_info_wanted = True  # a host answered meanwhile
    window.stop_pinging()
    assert started[0].stopped
    started[0].finished.emit()
    window._device_info_soon.stop()
    window._refresh_device_info()  # as its timers would
    assert len(started) == 1 and window._device_info_thread is None
    window.start_pinging()
    window._refresh_device_info()
    assert len(started) == 2
    window._device_info_thread = None
    window.stop_pinging()
