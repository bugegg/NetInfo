"""Finding the switches in a subnet (ping/switch_scan.py) and starting the
Topology window from one."""

from __future__ import annotations

import pytest
from PyQt6.QtCore import QObject, pyqtSignal
from test_main_window import qapp, window  # noqa: F401
from test_switch_ports import _i, agent  # noqa: F401
from test_topology import _FakeRead, topology_window  # noqa: F401

from NetInfoView.ping import switch_scan as ss
from NetInfoView.ping.switch_ports import Cancelled
from NetInfoView.ui.switch_panel_window import neighbor_kind


def _found(ip, name="", descr="", services=0, started=0.0):
    return ss.Found(ip, name, descr, b"x", services, started)


def test_scan_finds_what_answers(agent):  # noqa: F811
    agent["mib"][ss.SYS_SERVICES] = _i(6)
    # The second address has no agent.
    (found,) = ss.scan(["127.0.0.1", "127.0.0.2"], ["wrong", "s3cret"], port=agent["port"], wait=0.3)
    assert (found.ip, found.name, found.services) == ("127.0.0.1", "HQ-3F-SW02", 6)
    with pytest.raises(Cancelled):
        ss.scan(["127.0.0.1"], ["s3cret"], lambda: True, port=agent["port"], wait=0.3)


@pytest.mark.parametrize("found, switch", [
    (_found("10.0.0.1", "x", "Ruijie", 6), True),
    (_found("10.0.0.1", "x", "cisco WS-C2960X", 0), True),
    (_found("10.0.0.1", "AP1-101", "", 2), False),
    (_found("10.0.0.1", "x", "Linux", 72), False),
])
def test_is_switch(found, switch):
    assert ss.is_switch(found, neighbor_kind) is switch


def test_a_switch_with_several_addresses_is_one():
    devices = [_found("10.0.0.2", "core", started=5), _found("10.0.0.10", "core", started=5.2),
               _found("10.0.0.3", "core", started=900), _found("10.0.0.4"), _found("10.0.0.5")]
    assert [f.ip for f in ss.one_address_each(devices, set())] == [
        "10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5"]
    assert "10.0.0.10" in [f.ip for f in ss.one_address_each(devices, {"10.0.0.10"})]


class _FakeScan(QObject):
    found = pyqtSignal(list)
    failed = pyqtSignal(str)
    finished = pyqtSignal()
    ANSWERS: list = []
    asked: list = []
    hold = False

    def __init__(self, addresses, communities):
        super().__init__()
        _FakeScan.asked.append(addresses)

    def start(self):
        if not _FakeScan.hold:
            asked = _FakeScan.asked[-1]
            self.found.emit([f for f in _FakeScan.ANSWERS if f.ip in asked])

    def stop(self):
        pass

    def isRunning(self):
        return False


@pytest.fixture
def scan_window(topology_window, monkeypatch):  # noqa: F811
    from NetInfoView.ui import topology_window as tw
    monkeypatch.setattr(tw, "SwitchScanThread", _FakeScan)
    monkeypatch.setattr(tw.TopologyWindow, "_place_unlinked", lambda self: False)
    _FakeScan.asked, _FakeScan.hold = [], False
    _FakeScan.ANSWERS = [_found("10.0.0.1", "core", services=6), _found("10.0.0.2", "acc1", services=2),
                         _found("10.0.0.7", "nvr", "Linux", 72)]
    return topology_window


def test_window_reads_every_switch_in_a_subnet(scan_window):
    w = scan_window
    w.follow.setChecked(False)
    w.host.setText("10.0.0.0/24")
    w.start()
    assert len(_FakeScan.asked[0]) == 254
    assert _FakeRead.started == ["10.0.0.1", "10.0.0.2"]  # not the NVR
    assert not w.busy and "Discovery complete" in w.status.text()
    # One typed as well is read whatever it is; a range works too.
    _FakeRead.started = []
    w.host.setText("10.9.9.9, 10.0.0.1-5")
    w.start()
    assert _FakeRead.started == ["10.9.9.9", "10.0.0.1", "10.0.0.2"]
    assert "1 didn't answer" in w.status.text()


def test_window_subnet_without_switches_too_big_or_stopped(scan_window):
    w = scan_window
    _FakeScan.ANSWERS = [_found("10.0.0.7", "nvr", "Linux", 72)]
    w.host.setText("10.0.0.0/24")
    w.start()
    assert "No switch in 10.0.0.0/24 answered SNMP (1 other device did)" in w.status.text()
    for text, said in (("10.0.0.0/8", "too many addresses"), ("10.0.0.0/99", "not an IPv4")):
        w.host.setText(text)
        w.start()
        assert said in w.status.text() and not w.busy
    _FakeScan.hold = True
    w.host.setText("10.0.0.0/24")
    w.start()
    assert w.busy and "Looking for switches in 10.0.0.0/24" in w.status.text()
    w.button.click()
    assert not w.busy and "Stopped" in w.status.text() and w.button.text() == "Discover"


@pytest.mark.parametrize("ip, networks, network", [
    ("172.16.1.250", [], "172.16.1.0/24"),
    ("172.16.1.250", ["172.16.0.0/22"], "172.16.0.0/22"),
    ("172.16.1.250", ["172.16.0.0/16", "10.0.0.0/24"], "172.16.1.0/24"),  # too big to scan
    ("172.16.1.250", ["172.16.1.250/32"], "172.16.1.0/24"),
    ("8.8.8.8", [], None), ("169.254.1.1", [], None), ("", [], None),
])
def test_network_of(ip, networks, network):
    found = ss.network_of(ip, networks, 4096)
    assert (str(found) if found else None) == network


def test_lldp_first_then_its_network_then_the_other_networks(scan_window):
    """A switch nobody hears is found by scanning; one it hears is followed,
    and the network a device is in elsewhere is scanned too."""
    w = scan_window
    from test_topology import _switch
    from NetInfoView.ping.switch_ports import Neighbor
    _FakeRead.INFOS["10.0.0.52"] = _switch("10.0.0.52", "quiet", [
        Neighbor(1, "Gi0/1", "far-sw", "Gi0/1", "10.7.0.9", "cisco WS-C2960X", "CDP"),
        Neighbor(2, "Gi0/2", "isp", "Gi0/1", "8.8.8.8", "router", "CDP")])
    _FakeRead.INFOS["10.7.0.9"] = _switch("10.7.0.9", "far-sw", [])
    _FakeRead.INFOS["10.7.0.20"] = _switch("10.7.0.20", "hidden", [])
    _FakeScan.ANSWERS += [
        _found("10.0.0.52", "quiet", services=2, started=50),
        _found("10.7.0.9", "far-sw", services=2, started=90),
        _found("10.7.0.20", "hidden", services=2, started=70),
        _found("10.7.0.1", "core", services=6)]  # the core's address in that network
    w.start()  # from 10.0.0.1
    assert _FakeRead.started == ["10.0.0.1", "10.0.0.2", "10.0.0.52", "10.7.0.9", "10.7.0.20"]
    scanned = {ip.rsplit(".", 1)[0] for asked in _FakeScan.asked for ip in asked}
    assert scanned == {"10.0.0", "10.0.3", "10.7.0"}  # 10.0.3: a phone's; never 8.8.8
    assert len({ip for asked in _FakeScan.asked for ip in asked}) == sum(map(len, _FakeScan.asked))
    assert not w.busy and "Networks scanned" in w.status.toolTip()


def test_too_many_networks_are_said_not_scanned(scan_window, monkeypatch):
    from NetInfoView.ui import topology_window as tw
    monkeypatch.setattr(tw, "MAX_AUTO_SCAN", 300)
    w = scan_window
    w.start()
    assert len(_FakeScan.asked) == 1 and "1 network not scanned" in w.status.text()


def test_fetch_reads_the_switchs_networks(agent):  # noqa: F811
    from NetInfoView.ping import switch_ports as sp
    agent["mib"][sp.IP_NET_MASK + (10, 0, 5, 1)] = (0x40, bytes([255, 255, 254, 0]))
    info = sp.fetch("127.0.0.1", ["s3cret"], timeout=1, port=agent["port"], macs=False)
    assert info.networks == ["10.0.4.0/23"]


def test_an_access_point_found_by_scanning_isnt_a_switch(scan_window):
    """A Reyee one bridges and says only "Ruijie": its model tells, once read."""
    from test_topology import _switch
    w = scan_window
    _FakeRead.INFOS["10.0.0.77"] = _switch("10.0.0.77", "Ruijie", [])
    _FakeRead.INFOS["10.0.0.77"].model = "RG-RAP2200(E)"
    _FakeRead.INFOS["10.0.0.78"] = _switch("10.0.0.78", "Ruijie", [])
    _FakeRead.INFOS["10.0.0.78"].model = "RG-NBS3300-16MG4XS-HP"
    _FakeScan.ANSWERS += [_found("10.0.0.77", "Ruijie", "Ruijie", 6, started=10),
                          _found("10.0.0.78", "Ruijie", "Ruijie", 6, started=90)]
    w.start()
    ap, switch = (w.view.topology.nodes[f"sw:10.0.0.{n}"] for n in (77, 78))
    assert (ap.kind, ap.scanned) == ("ap", False)
    assert (switch.kind, switch.scanned) == ("switch", True)
    assert "10.0.0.77" not in [info.ip for info in w._switches()]
    w._clicked(ap)
    assert "Access point" in w.detail.text() and "Not read" not in w.detail.text()
    assert w.open_button.isHidden()
