"""Finding the switches in a subnet (ping/switch_scan.py) and starting the
Topology window from one."""

from __future__ import annotations

from dataclasses import replace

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


def test_a_garbled_answer_doesnt_end_the_scan(agent):  # noqa: F811
    """One device answering nonsense (here an empty PDU) isn't the others' fault."""
    import socket
    import threading

    from NetInfoView.ping import ber
    odd = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    odd.bind(("127.0.0.1", 0))
    odd.settimeout(5)
    real = socket.socket.sendto
    nonsense = ber.encode(ber.SEQUENCE, ber.encode_int(1) + ber.encode(ber.OCTET_STRING, b"x")
                          + ber.encode(0xA2, b""))

    class Socket(socket.socket):
        def sendto(self, data, to):  # the odd one's address: its own port
            return real(self, data, odd.getsockname() if to[0] == "127.0.0.9" else to)

    def answer():
        _, peer = odd.recvfrom(65535)
        real(odd, nonsense, peer)
    thread = threading.Thread(target=answer, daemon=True)
    thread.start()
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(ss.socket, "socket", Socket)
        found = ss.scan(["127.0.0.9", "127.0.0.1"], ["s3cret"], port=agent["port"], wait=0.3)
    thread.join(5)
    odd.close()
    assert not thread.is_alive() and [f.ip for f in found] == ["127.0.0.1"]


@pytest.mark.parametrize("tag, uptime", [
    (0x43, b"\x7f" * 200), (4, b"up 200 days, " * 12), (2, b"\x80" + b"\0" * 130), (2, b"\xff")])
def test_an_uptime_that_isnt_one_doesnt_end_the_scan(agent, tag, uptime):  # noqa: F811
    """Its switch is found all the same, and isn't taken for another's address."""
    agent["mib"][ss.SYS_UPTIME] = (tag, uptime)
    (found,) = ss.scan(["127.0.0.1"], ["s3cret"], port=agent["port"], wait=0.2)
    assert found.ip == "127.0.0.1" and found.started != found.started
    assert ss.one_address_each([found, found], set()) == [found, found]


def test_only_networks_not_typed_count_against_the_most_scanned(scan_window, monkeypatch):
    from NetInfoView.ui import topology_window as tw
    monkeypatch.setattr(tw, "MAX_AUTO_SCAN", 300)
    w = scan_window
    w.host.setText("10.0.0.0/24")
    w.start()
    assert [len(asked) for asked in _FakeScan.asked] == [254, 254]
    assert "not scanned" not in w.status.text() and "10.0.3.0/24" in w.status.toolTip()


def test_a_network_whose_scan_was_stopped_is_scanned_again(scan_window):
    w = scan_window
    _FakeScan.hold = True
    w.start()
    first = _FakeScan.asked[0]
    w.stop()
    assert "Networks scanned" not in w.status.toolTip()
    _FakeScan.hold = False
    w.read_also("10.0.0.9")
    assert set(first) <= set(_FakeScan.asked[1])
    assert "Networks scanned" in w.status.toolTip() and not w.busy


def test_a_switch_whose_read_was_stopped_is_read_when_scanned(scan_window, monkeypatch):
    from test_topology import _switch
    answer = _FakeRead.start
    monkeypatch.setattr(_FakeRead, "start", lambda self: answer(self) if self.ip == "10.0.0.1"
                        else _FakeRead.started.append(self.ip))
    w = scan_window
    w.start()
    assert list(w._reading) == ["10.0.0.2"]
    w.stop()
    monkeypatch.setattr(_FakeRead, "start", answer)
    _FakeRead.INFOS["10.0.0.9"] = _switch("10.0.0.9", "other", [])
    w.read_also("10.0.0.9")
    assert "10.0.0.2" in w.infos


@pytest.mark.parametrize("heard", [True, False])
def test_switches_a_scan_found_are_read_after_a_stop(scan_window, monkeypatch, heard):
    """Following on from one of them reads the rest, heard by it or not."""
    if not heard:
        _FakeRead.INFOS["10.0.0.1"].neighbors = []
    answer = _FakeRead.start
    monkeypatch.setattr(_FakeRead, "start", lambda self: _FakeRead.started.append(self.ip))
    w = scan_window
    w.host.setText("10.0.0.0/24")
    w.start()
    assert set(w._reading) == {"10.0.0.1", "10.0.0.2"}
    w.stop()
    monkeypatch.setattr(_FakeRead, "start", answer)
    w.read_also("10.0.0.1")
    assert set(w.infos) == {"10.0.0.1", "10.0.0.2"} and not w.busy


def test_only_the_one_picked_is_read_after_a_stop_without_following(scan_window, monkeypatch):
    answer = _FakeRead.start
    monkeypatch.setattr(_FakeRead, "start", lambda self: None)
    w = scan_window
    w.follow.setChecked(False)
    w.host.setText("10.0.0.0/24")
    w.start()
    w.stop()
    monkeypatch.setattr(_FakeRead, "start", answer)
    w.read_also("10.0.0.1")
    assert set(w.infos) == {"10.0.0.1"} and not w.busy


def test_a_switch_left_by_a_stop_isnt_read_by_another_address_too(scan_window, monkeypatch):
    """The one picked is silent, so its network is scanned before the ones
    left are read; that finds both addresses of one of those."""
    answer = _FakeRead.start
    monkeypatch.setattr(_FakeRead, "start", lambda self: _FakeRead.started.append(self.ip))
    _FakeScan.ANSWERS = [_found("10.0.0.2", "acc1", services=2), _found("10.0.0.20", "acc1", services=2)]
    _FakeRead.INFOS["10.0.0.20"] = replace(_FakeRead.INFOS["10.0.0.2"], ip="10.0.0.20")
    w = scan_window
    w.host.setText("10.0.0.20")
    w.start()
    w.stop()
    monkeypatch.setattr(_FakeRead, "start", answer)
    _FakeRead.started = []
    w.read_also("10.0.0.99")
    assert _FakeRead.started == ["10.0.0.99", "10.0.0.20", "10.0.0.1"]  # the last heard by it
