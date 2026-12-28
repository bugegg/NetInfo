"""The Switch Panel's topology diagram (ui/topology_view.py)."""

from __future__ import annotations

import pytest
from PyQt6.QtWidgets import QApplication
from PyQt6.QtCore import QObject, QPoint, QPointF, QRectF, pyqtSignal
from test_main_window import qapp, window  # noqa: F401

from NetInfoView.ping.switch_ports import ERROR, Neighbor, PortInfo, SwitchInfo
from NetInfoView.ui import topology_view as tv
from NetInfoView.ui.switch_panel_window import neighbor_kind


def _switch(ip, name, neighbors, ports=()):
    info = SwitchInfo(ip, name=name, model="WS-C2960X")
    info.ports = [PortInfo(i, n, oper_up=True, number=i) for i, n in ports]
    info.neighbors = list(neighbors)
    return info


def _core():
    return _switch("10.0.0.1", "core", [
        Neighbor(1, "TenGigabitEthernet1/1/1", "fw1", "port1", "10.0.0.254", "FortiGate-100F", "LLDP"),
        Neighbor(2, "GigabitEthernet1/0/2", "acc1.corp.local", "GigabitEthernet0/49",
                 "10.0.0.2", "cisco WS-C2960X", "CDP"),
        Neighbor(3, "GigabitEthernet1/0/3", "ap-x(FOC1)", "Gi0", "", "cisco AIR-AP2802I", "CDP"),
    ], ports=[(1, "Te1/1/1"), (2, "Gi1/0/2"), (3, "Gi1/0/3")])


def _access():
    return _switch("10.0.0.2", "acc1", [
        Neighbor(49, "GigabitEthernet0/49", "core.corp(FOC9)", "GigabitEthernet1/0/2",
                 "10.0.0.1", "cisco WS-C3750X", "CDP"),
        Neighbor(5, "GigabitEthernet0/5", "SEP001122334455", "Port 1", "10.0.3.4",
                 "Cisco IP Phone 8845", "CDP"),
    ], ports=[(49, "Gi0/49"), (5, "Gi0/5")])


@pytest.mark.parametrize("name, short", [
    ("GigabitEthernet1/0/48", "Gi1/0/48"), ("TenGigabitEthernet1/1/1", "Te1/1/1"),
    ("Ten-GigabitEthernet1/0/25", "XGE1/0/25"), ("Port-channel2", "Po2"), ("port1", "port1"),
    ("FastEthernet 0/1", "Fa0/1"), ("FiveGigabitEthernet1/0/1", "Fi1/0/1"),
    ("HundredGigE1/0/49", "Hu1/0/49"), ("FooBarEthernet 0/3", "Fo0/3"), ("eth0", "eth0"),
    ("vmnic2", "vmnic2"), ("GigabitEthernet1/1/5 Interface", "Gi1/1/5"),
])
def test_short_port(name, short):
    assert tv.short_port(name) == short


@pytest.mark.parametrize("name, shown", [
    ("SW-AP01.corp.local(FOC1234)", "SW-AP01"), ("core", "core"), ("10.0.0.9", "10.0.0.9"),
])
def test_display_name(name, shown):
    assert tv.display_name(name) == shown


@pytest.mark.parametrize("name, platform, kind", [
    ("fw1", "", "firewall"),
    ("lobby-1", "cisco AIR-AP2802I-S-K9", "ap"),
    ("SEP001122334455", "Cisco IP Phone 8845", "phone"),
    ("bldg-b", "cisco WS-C2960X-48FPD-L", "switch"),
    ("esx01", "VMware ESX", "server"),
    ("bldg-c", "Cisco IOS Software, C2960X Software (C2960X-UNIVERSALK9-M), Version 15.2", "switch"),
    ("x", "Cisco IOS Software, C3560CX Software (C3560CX-UNIVERSALK9-M)", "switch"),
    ("x", "Cisco IOS Software [Fuji], Catalyst L3 Switch Software (CAT3K_CAA-UNIVERSALK9-M)", "switch"),
    ("x", "Cisco IOS Software, s72033_rp Software (s72033_rp-ADVIPSERVICESK9-M)", "switch"),
    ("x", "Cisco IOS Software, C2700 Software (AP3G2-K9W8-M)", "ap"),
    ("x", "Cisco IOS Software, C2900 Software (C2900-UNIVERSALK9-M)", ""),
    ("x", "cisco C9120AXI-S", "ap"),
    ("x", "Cisco AP Software, ap1g7-k9w8 Version: 17.9.4.27", "ap"),
    ("1A1-9120AXI", "", "ap"),
    ("1A3-2802E", "", "ap"),
    ("x", "cisco C9200L-48P-4G", "switch"),
    ("B1_N2_G48", "", ""),
    ("Ruijie", "RG-RAP2200(E)", "ap"),
    ("Ruijie", "RG-NBS3300-16MG4XS-HP", ""),
    ("thing", "", ""),
])
def test_neighbor_kind(name, platform, kind):
    assert neighbor_kind(name, platform) == kind


def test_one_switch_and_what_it_hears():
    topo = tv.build_topology([_core()], neighbor_kind)
    assert {n.name: n.kind for n in topo.nodes.values()} == {
        "core": "switch", "fw1": "firewall", "acc1": "switch", "ap-x": "ap"}
    assert len(topo.edges) == 3
    fw = next(e for e in topo.edges if "n:fw1" in (e.a, e.b))
    assert fw.label("sw:10.0.0.1") == "Te1/1/1 ↔ port1"
    assert fw.label("n:fw1") == "port1 ↔ Te1/1/1"


def test_two_switches_read_share_one_link():
    """Each hears the other: one node each, one edge with one link, both
    ports known; the neighbour named with a domain and serial is the switch read."""
    topo = tv.build_topology([_core(), _access()], neighbor_kind)
    scanned = [n for n in topo.nodes.values() if n.scanned]
    assert sorted(n.name for n in scanned) == ["acc1", "core"]
    assert "n:acc1" not in topo.nodes and "n:core" not in topo.nodes
    edge = next(e for e in topo.edges if {e.a, e.b} == {"sw:10.0.0.1", "sw:10.0.0.2"})
    assert len(edge.links) == 1
    assert edge.label("sw:10.0.0.1") == "Gi1/0/2 ↔ Gi0/49"


def test_a_device_two_switches_hear_is_one_node():
    a = _switch("10.0.0.1", "a", [Neighbor(1, "Gi1/0/1", "srv.corp", "eth0", "10.0.5.5", "Linux", "LLDP")])
    b = _switch("10.0.0.2", "b", [Neighbor(1, "Gi1/0/1", "srv", "eth1", "10.0.5.5", "Linux", "LLDP")])
    topo = tv.build_topology([a, b], neighbor_kind)
    assert [n.id for n in topo.nodes.values() if not n.scanned] == ["n:srv"]
    assert len(topo.edges) == 2


def test_port_channel_members_are_one_edge_with_the_worst_state():
    info = _switch("10.0.0.1", "core", [
        Neighbor(23, "GigabitEthernet1/0/23", "sw-ap01", "Gi0/49", "10.0.0.21", "", "CDP"),
        Neighbor(24, "GigabitEthernet1/0/24", "sw-ap01", "Gi0/50", "10.0.0.21", "", "CDP"),
    ], ports=[(23, "Gi1/0/23"), (24, "Gi1/0/24")])
    for port in info.ports:
        port.lag = "Po2"
    info.ports[1].err_disabled = "bpduguard"
    topo = tv.build_topology([info], neighbor_kind)
    (edge,) = topo.edges
    assert edge.label() == "Po2 · 2 links"
    assert edge.state == ERROR


def test_levels_put_firewalls_above_and_devices_below():
    topo = tv.build_topology([_core(), _access()], neighbor_kind)
    level = tv.levels(topo)
    assert level["n:fw1"] < level["sw:10.0.0.1"] < level["sw:10.0.0.2"]
    assert level["n:sep001122334455"] > level["sw:10.0.0.2"]
    assert level["n:ap-x"] > level["sw:10.0.0.1"]


def test_view_lays_out_without_overlap(qapp):
    infos = [_switch("10.0.0.1", "core", [
        Neighbor(i, f"Gi1/0/{i}", f"ap-{i}", "Gi0", f"10.0.1.{i}", "AIR-AP", "CDP")
        for i in range(1, 15)])]
    view = tv.TopologyView()
    view.set_available_width(900)
    view.set_topology(tv.build_topology(infos, neighbor_kind))
    rects = list(view.rects.values())
    assert len(rects) == 15
    for n, a in enumerate(rects):
        assert a.left() >= 0 and a.right() <= view.width()
        for b in rects[n + 1:]:
            assert not a.intersects(b)


def _big():
    """A core with two firewalls, six access switches and five servers;
    two access switches read, one with nine APs, the other four phones and
    a link to the first."""
    def heard(i, name, platform, ip=""):
        return Neighbor(i, f"Gi1/0/{i}", name, "Gi0/1", ip, platform, "CDP")
    core = SwitchInfo("10.0.0.1", name="CORE")
    core.neighbors = ([heard(1, "FW-1", "FortiGate", "10.0.0.254"),
                       heard(2, "FW-2", "FortiGate", "10.0.0.253")]
                      + [heard(10 + i, f"SW-ACC-{i}", "cisco WS-C2960X", f"10.0.0.{10 + i}")
                         for i in range(6)]
                      + [heard(30 + i, f"srv-{i}", "Linux") for i in range(5)])
    acc0 = SwitchInfo("10.0.0.10", name="SW-ACC-0")
    acc0.neighbors = ([Neighbor(1, "Gi0/1", "CORE", "Gi1/0/10", "10.0.0.1", "cisco", "CDP")]
                      + [heard(2 + i, f"AP-{i}", "AIR-AP2802") for i in range(9)])
    acc1 = SwitchInfo("10.0.0.11", name="SW-ACC-1")
    acc1.neighbors = ([Neighbor(1, "Gi0/1", "CORE", "Gi1/0/11", "10.0.0.1", "cisco", "CDP"),
                       Neighbor(2, "Gi0/2", "SW-ACC-0", "Gi0/48", "10.0.0.10", "cisco WS-C", "CDP")]
                      + [heard(3 + i, f"PHONE-{i}", "IP Phone") for i in range(4)])
    return tv.build_topology([core, acc0, acc1], neighbor_kind)


def _segments(view):
    """Every straight piece of every line: (the node it comes down from,
    start, end). Lines from one node share its trunk; others never touch."""
    out = []
    for k, (_, upper, points, _) in enumerate(view.routes):
        out += [(upper, a, b) for a, b in zip(points, points[1:])]
    for n, (owner, trunk, y0, columns) in enumerate(view.buses):
        key = owner
        xs = [trunk[-1].x()] + [foot.x() for foot, _ in columns]
        out += [(key, a, b) for a, b in zip(trunk, trunk[1:])]
        out.append((key, QPointF(min(xs), y0), QPointF(max(xs), y0)))
        for foot, stubs in columns:
            out.append((key, QPointF(foot.x(), y0), foot))
            out += [(key, a, b) for _, _, (a, b) in stubs]
    return out


def _campus():
    """Two levels of distribution, as in a building: a core with a firewall
    and ten floor switches, some with access points, and a second switch
    with big branches of its own."""
    infos, count = [], 0

    def switch(name, above, platform="cisco WS-C2960X"):
        nonlocal count
        count += 1
        info = SwitchInfo(f"10.0.0.{count}", name=name)
        infos.append(info)
        if above is not None:
            n = len(above.neighbors) + 1
            above.neighbors.append(Neighbor(n, f"Gi1/0/{n}", name, "Gi1/0/48", info.ip, platform, "CDP"))
            info.neighbors.append(Neighbor(48, "Gi1/0/48", above.name, f"Gi1/0/{n}", above.ip,
                                           platform, "CDP"))
        return info

    def devices(info, prefix, count, platform="AIR-AP2802"):
        for i in range(count):
            n = len(info.neighbors) + 60
            info.neighbors.append(Neighbor(n, f"Gi1/0/{n}", f"{prefix}-{i}", "Gi0", "", platform, "CDP"))
    core = switch("CORE", None)
    devices(core, "FW", 1, "FortiGate")
    for i in range(10):
        devices(switch(f"FLOOR-{i}", core), f"AP{i}", (0, 0, 3, 1)[i % 4])
    dist = switch("DIST", core)
    devices(dist, "EDGE-FW", 1, "FortiGate")
    for i in range(4):
        branch = switch(f"BRANCH-{i}", dist)
        devices(branch, f"DEV{i}", 8)
        devices(switch(f"LEAF-{i}", branch), f"LAP{i}", 2)
    return tv.build_topology(infos, neighbor_kind)


@pytest.mark.parametrize("topology, grouped", [(_big, False), (_big, True), (_campus, False), (_campus, True),
                                               (lambda: _floors(), True)])
@pytest.mark.parametrize("available", [700, 1000, 1600])
def test_lines_never_run_over_each_other_or_through_a_device(qapp, available, topology, grouped):
    view = tv.TopologyView()
    view.set_available_width(available)
    view.set_grouped(grouped)
    view.set_topology(topology())
    assert bool(view.groups) == grouped and len(view.rects) == len(view.topology.nodes)
    segments = _segments(view)
    for i, (k1, a1, b1) in enumerate(segments):
        for k2, a2, b2 in segments[i + 1:]:
            if k1 == k2:
                continue
            if abs(a1.y() - b1.y()) < 0.5 and abs(a2.y() - b2.y()) < 0.5 and abs(a1.y() - a2.y()) < 0.5:
                lo = max(min(a1.x(), b1.x()), min(a2.x(), b2.x()))
                hi = min(max(a1.x(), b1.x()), max(a2.x(), b2.x()))
                assert hi - lo < 1, ("horizontal overlap", k1, k2, a1, a2)
            if abs(a1.x() - b1.x()) < 0.5 and abs(a2.x() - b2.x()) < 0.5 and abs(a1.x() - a2.x()) < 0.5:
                lo = max(min(a1.y(), b1.y()), min(a2.y(), b2.y()))
                hi = min(max(a1.y(), b1.y()), max(a2.y(), b2.y()))
                assert hi - lo < 1, ("vertical overlap", k1, k2, a1, a2)
    for k, a, b in segments:
        piece = QRectF(a, b).normalized().adjusted(-0.1, -0.1, 0.1, 0.1)
        for node_id, rect in view.rects.items():
            assert not piece.intersects(rect.adjusted(2, 2, -2, -2)), (k, node_id)
    rects = list(view.rects.values())
    for n, a in enumerate(rects):
        for b in rects[n + 1:]:
            assert not a.intersects(b)


def test_lines_down_from_a_switch_leave_as_one(qapp):
    """One with switches of their own under it and a stack beside them: not
    two lines down, side by side."""
    view = tv.TopologyView()
    view.set_available_width(1000)
    view.set_topology(_campus())
    core = "sw:10.0.0.1"
    (bus,) = [b for b in view.buses if b[0] == core]
    lines = [points for _, upper, points, _ in view.routes if upper == core]
    assert len(lines) > 2
    assert {(p[0].x(), p[1].y()) for p in lines} == {(bus[1][0].x(), bus[2])}


def test_devices_stack_under_their_switch(qapp):
    view = tv.TopologyView()
    view.set_available_width(1000)
    view.set_topology(_big())
    aps = [view.rects[f"n:ap-{i}"] for i in range(9)]
    acc0 = view.rects["sw:10.0.0.10"]
    assert all(r.top() > acc0.bottom() for r in aps)
    # Eight to a column, one under the other.
    assert len({r.left() for r in aps[:8]}) == 1
    assert [r.top() for r in aps[:8]] == sorted(r.top() for r in aps[:8])
    assert view.rects["n:ap-8"].left() > aps[0].left()
    # The firewalls in a row of their own on top.
    assert view.rects["n:fw-1"].bottom() < view.rects["sw:10.0.0.1"].top()


def test_collapsing_hides_what_hangs_under_a_node(qapp):
    view = tv.TopologyView()
    view.set_available_width(1000)
    view.set_topology(_big())
    toggled = []
    view.toggled.connect(lambda: toggled.append(1))
    acc1 = "sw:10.0.0.11"
    assert view.toggle_rect(acc1) is not None and view.toggle_rect("n:phone-0") is None
    view.toggle(acc1)
    assert not any(n.startswith("n:phone") for n in view.rects)
    assert view.hidden_under(acc1) == 4
    assert acc1 in view.rects and "sw:10.0.0.10" in view.rects  # linked to core too
    # Collapsing the core hides all but the firewalls, which aren't under it.
    view.toggle("sw:10.0.0.1")
    assert set(view.rects) == {"n:fw-1", "n:fw-2", "sw:10.0.0.1"}
    # A new reading keeps what's collapsed.
    view.set_topology(_big())
    assert "n:phone-0" not in view.rects
    view.expand_all()
    assert len(view.rects) == len(view.topology.nodes)
    assert toggled == [1, 1]


class _FakeRead(QObject):
    """Stands in for SwitchPanelThread: answers from INFOS at once."""
    done = pyqtSignal(object)
    finished = pyqtSignal()
    INFOS: dict = {}
    started: list = []

    def __init__(self, ip, communities, macs=True):
        super().__init__()
        self.ip = ip

    def start(self):
        _FakeRead.started.append(self.ip)
        self.done.emit(_FakeRead.INFOS.get(self.ip) or SwitchInfo(self.ip, error="No answer"))
        self.finished.emit()

    def stop(self):
        pass

    def isRunning(self):
        return False


class _SilentScan(QObject):
    """Stands in for SwitchScanThread: nothing answers."""
    found = pyqtSignal(list)
    failed = pyqtSignal(str)
    finished = pyqtSignal()

    def __init__(self, addresses, communities):
        super().__init__()

    def start(self):
        self.found.emit([])

    def stop(self):
        pass

    def isRunning(self):
        return False


@pytest.fixture
def topology_window(qapp, monkeypatch):
    from NetInfoView.ui import topology_window as tw
    monkeypatch.setattr(tw, "SwitchScanThread", _SilentScan)
    monkeypatch.setattr(tw, "SwitchPanelThread", _FakeRead)
    _FakeRead.INFOS = {"10.0.0.1": _core(), "10.0.0.2": _access()}
    _FakeRead.started = []
    opened = []
    w = tw.TopologyWindow("10.0.0.1", ["s3cret"], open_switch_panel=lambda ip, *_: opened.append(ip))
    w.opened = opened
    yield w
    w.close()


def test_window_follows_neighbor_switches(topology_window):
    w = topology_window
    w.start()
    # core hears acc1 (a switch: read too) and fw1 / ap-x (not switches: not read).
    assert _FakeRead.started == ["10.0.0.1", "10.0.0.2"]
    assert sorted(w.infos) == ["10.0.0.1", "10.0.0.2"]
    assert not w.busy and w.button.text() == "Discover"
    topo = w.view.topology
    assert sum(n.scanned for n in topo.nodes.values()) == 2
    assert "<b>2</b>&nbsp;switches" in w.stats.text()


def test_window_without_following_reads_only_the_one_typed(topology_window):
    w = topology_window
    w.follow.setChecked(False)
    w.start()
    assert _FakeRead.started == ["10.0.0.1"]
    # A neighbour switch double-clicked is read anyway.
    w._activated(w.view.topology.nodes["n:acc1"])
    assert _FakeRead.started == ["10.0.0.1", "10.0.0.2"]


def test_window_stops_at_the_most_switches(topology_window):
    w = topology_window
    w.max_switches.setValue(1)
    w.start()
    assert _FakeRead.started == ["10.0.0.1"]
    # It says so, and reads the rest when asked.
    assert w.view.skipped == {"10.0.0.2"}
    assert "1 past the limit" in w.status.text()
    assert w.more_button.isVisibleTo(w) and w.more_button.text() == "Read 1 more"
    assert "past the switch limit" in w.view.describe(w.view.topology.nodes["n:acc1"])
    w.more_button.click()
    assert _FakeRead.started == ["10.0.0.1", "10.0.0.2"]
    assert not w.view.skipped and not w.more_button.isVisibleTo(w)


def test_window_reports_a_switch_that_doesnt_answer(topology_window):
    w = topology_window
    w.host.setText("10.9.9.9")
    w.start()
    assert "✗ 10.9.9.9: No answer" in w.status.text()


def test_window_clicks_and_saves(topology_window, tmp_path):
    w = topology_window
    w.start()
    w._clicked(w.view.topology.nodes["n:fw1"])
    assert w.detail_title.text() == "fw1" and "port1" in w.neighbors.links[0]
    w._activated(w.view.topology.nodes["sw:10.0.0.2"])
    assert w.opened == ["10.0.0.2"]
    assert w.save_image(str(tmp_path / "topology.png"))
    assert (tmp_path / "topology.png").stat().st_size > 0


def test_window_rejects_bad_input(topology_window):
    w = topology_window
    w.host.setText("not-an-ip")
    w.start()
    assert "not an IPv4 address" in w.status.text() and not _FakeRead.started


def test_sidebar_opens_topology_for_the_selected_host(window, monkeypatch):
    from NetInfoView.ui import topology_window as tw
    monkeypatch.setattr(tw, "SwitchPanelThread", _FakeRead)
    _FakeRead.INFOS, _FakeRead.started = {}, []
    window._dashboard.nav_topology.click()
    opened = window.findChildren(tw.TopologyWindow)
    assert len(opened) == 1
    window._dashboard.nav_topology.click()  # one at a time
    assert len(window.findChildren(tw.TopologyWindow)) == 1
    opened[0].close()


def test_both_reads_of_a_link_keep_each_ends_ifindex():
    topo = tv.build_topology([_core(), _access()], neighbor_kind)
    edge = next(e for e in topo.edges if {e.a, e.b} == {"sw:10.0.0.1", "sw:10.0.0.2"})
    (link,) = edge.links
    assert (link.a_if, link.b_if) == (2, 49)


def test_clicking_a_line_selects_it(qapp):
    view = tv.TopologyView()
    view.set_available_width(1000)
    view.set_topology(_big())
    picked = []
    view.link_clicked.connect(picked.append)
    edge, _, points, _ = next(r for r in view.routes if {r[0].a, r[0].b} == {"sw:10.0.0.1", "n:fw-1"})
    middle = (points[1] + points[2]) / 2  # on a horizontal run
    assert view.edge_at(middle) is edge
    assert view.edge_at(middle + QPointF(0, 30)) is not edge
    from PyQt6.QtCore import QEvent
    from PyQt6.QtGui import QMouseEvent
    from PyQt6.QtCore import Qt as _Qt
    press = QMouseEvent(QEvent.Type.MouseButtonPress, middle, middle, _Qt.MouseButton.LeftButton,
                        _Qt.MouseButton.LeftButton, _Qt.KeyboardModifier.NoModifier)
    view.mousePressEvent(press)
    assert picked == [edge] and view.current_edge is edge and view.current is None
    # A stacked device's stub is a line too.
    (_, _, _, columns) = next(b for b in view.buses if b[0] == "sw:10.0.0.10")
    stub_edge, _, (a, b) = columns[0][1][0]
    assert view.edge_at((a + b) / 2) is stub_edge


def test_window_shows_a_links_ports(topology_window):
    from NetInfoView.ui import topology_window as tw
    w = topology_window
    core = _FakeRead.INFOS["10.0.0.1"]
    port = core.ports[1]  # Gi1/0/2, to acc1
    port.alias, port.trunk, port.native_vlan, port.speed_mbps = "Uplink acc1", True, 99, 1000
    port.lag = "Po2"
    core.lags = [PortInfo(200, "Po2", is_lag=True, oper_up=True, members=["Gi1/0/2"])]
    w.start()
    edge = next(e for e in w.view.topology.edges if {e.a, e.b} == {"sw:10.0.0.1", "sw:10.0.0.2"})
    w._link_clicked(edge)
    assert w.detail_title.text() == "core ↔ acc1"
    assert w.link_card._rows[0].ports == [("Gi1/0/2", "Gi0/49")]
    assert not w.detail.text() and not w.detail.isVisibleTo(w)  # the card says it all
    text = str(tw._port_rows(port, w._colors) + tw._port_rows(core.lags[0], w._colors))
    for expected in ("Uplink acc1", "native 99", "1 Gbps", "Po2", "Members", "Uplink / trunk"):
        assert expected in text, expected
    # A device not read: its port as it names it.
    fw = next(e for e in w.view.topology.edges if "n:fw1" in (e.a, e.b))
    w._link_clicked(fw)
    assert "port1" in w.link_card._rows[0].ports[0]


def _mouse(view, kind, pos, buttons=None):
    from PyQt6.QtCore import QEvent, Qt as _Qt
    from PyQt6.QtGui import QMouseEvent
    types = {"press": QEvent.Type.MouseButtonPress, "move": QEvent.Type.MouseMove,
             "release": QEvent.Type.MouseButtonRelease}
    left = _Qt.MouseButton.LeftButton
    event = QMouseEvent(types[kind], pos, pos, _Qt.MouseButton.NoButton if kind == "move" else left,
                        left if buttons is None else buttons, _Qt.KeyboardModifier.NoModifier)
    {"press": view.mousePressEvent, "move": view.mouseMoveEvent,
     "release": view.mouseReleaseEvent}[kind](event)


def test_dragging_a_device_moves_it_and_its_line(qapp):
    view = tv.TopologyView()
    view.set_available_width(1000)
    view.set_topology(_big())
    moved = []
    view.moved.connect(lambda: moved.append(1))
    ap = "n:ap-3"
    start = view.rects[ap].center()
    _mouse(view, "press", start)
    _mouse(view, "move", start + QPointF(2, 1))  # a click that shook: not a drag
    assert ap not in view.pinned
    _mouse(view, "move", start + QPointF(400, 120))
    _mouse(view, "release", start + QPointF(400, 120))
    assert moved == [1]
    assert view.rects[ap].center() == start + QPointF(400, 120)
    # Off the stack's bus, onto a line of its own that ends on it.
    stubs = [leaf for _, _, _, columns in view.buses for _, s in columns for _, leaf, _ in s]
    assert ap not in stubs and "n:ap-2" in stubs
    (route,) = [r for r in view.routes if ap in (r[0].a, r[0].b)]
    ends = (route[2][0], route[2][-1])
    assert any(view.rects[ap].adjusted(-1, -1, 1, 1).contains(p) for p in ends)
    # Kept through a new reading and a collapse elsewhere.
    view.set_topology(_big())
    view.toggle("sw:10.0.0.11")
    assert view.rects[ap].center() == start + QPointF(400, 120)
    # The widget grows to show a node dragged past its edge.
    view.drag_to("sw:10.0.0.11", QPointF(1500, 900))
    view.toggle("sw:10.0.0.11")
    assert view.width() >= 1500 + view.NODE_W and view.height() >= 900 + view.NODE_H
    view.reset_layout()
    assert not view.pinned and view.rects[ap].center() == start
    assert moved == [1, 1]


def test_dragging_a_switch_takes_its_stack_off_the_bus(qapp):
    view = tv.TopologyView()
    view.set_available_width(1000)
    view.set_topology(_big())
    view.drag_to("sw:10.0.0.10", QPointF(600, 900))
    assert not any(b[0] == "sw:10.0.0.10" for b in view.buses)
    lines = [r for r in view.routes if "sw:10.0.0.10" in (r[0].a, r[0].b)]
    assert len(lines) == 1 + 9  # core, nine APs (SW-ACC-1's link isn't the tree's)


def test_a_link_named_by_port_description_is_still_one_link():
    """LLDP often gives the far port's description, not its name: with
    both ends read, the description is matched to the port it belongs to."""
    core = _switch("10.0.0.1", "core", [
        Neighbor(2, "GigabitEthernet1/0/2", "acc1", "uplink to core", "10.0.0.2", "", "LLDP"),
    ], ports=[(2, "Gi1/0/2")])
    core.ports[0].alias = "to acc1 Port Gi0/49"
    acc = _switch("10.0.0.2", "acc1", [
        Neighbor(49, "GigabitEthernet0/49", "core", "to acc1 Port Gi0/49", "10.0.0.1", "", "LLDP"),
    ], ports=[(49, "Gi0/49")])
    acc.ports[0].alias = "uplink to core"
    topo = tv.build_topology([core, acc], neighbor_kind)
    (edge,) = topo.edges
    (link,) = edge.links
    assert (link.a_port, link.b_port, link.a_if, link.b_if) == ("Gi1/0/2", "Gi0/49", 2, 49)


def test_tooltip_is_just_the_device(qapp):
    view = tv.TopologyView()
    view.set_topology(_big())
    tip = view.describe(view.topology.nodes["sw:10.0.0.1"])
    assert tip.splitlines()[:2] == ["CORE", "10.0.0.1"]
    assert "→" not in tip and len(tip.splitlines()) <= 4


def test_zoom_scales_the_drawing_and_the_mouse(qapp):
    view = tv.TopologyView()
    view.set_available_width(1000)
    view.set_topology(_big())
    width, height = view.width(), view.height()
    view.set_zoom(0.5)
    # As tall as half; as wide as the room it has (centred in it).
    assert abs(view.height() - height / 2) <= 1 and view.width() == 1000
    picked = []
    view.clicked.connect(picked.append)
    _mouse(view, "press", view.rects["n:fw-1"].center() * 0.5)
    _mouse(view, "release", view.rects["n:fw-1"].center() * 0.5)
    assert [n.id for n in picked] == ["n:fw-1"]
    view.set_zoom(10)
    assert view.zoom == view.ZOOM_MAX
    view.set_zoom(0.01)
    assert view.zoom == view.ZOOM_MIN
    assert view.fit_zoom(100, 100) == view.ZOOM_MIN
    view.set_zoom(1)
    assert 0.25 < view.fit_zoom(600, 500) < 1


def test_window_zoom_buttons(topology_window):
    w = topology_window
    w.start()
    w.zoom_in.click()
    assert w.zoom_label.text() == "125%" and w.view.zoom == 1.25
    w.zoom_label.click()
    assert w.view.zoom == 1.0
    w.zoom_out.click()
    assert w.zoom_label.text() == "80%"


def test_window_status_is_one_line(topology_window):
    w = topology_window
    _FakeRead.INFOS["10.0.0.2"] = None  # acc1 doesn't answer
    w.start()
    assert "\n" not in w.status.text()
    assert "1 didn't answer" in w.status.text()
    assert "10.0.0.2: No answer" in w.status.toolTip()


def test_window_details_show_no_raw_markup(topology_window):
    w = topology_window
    w.start()
    w._clicked(w.view.topology.nodes["sw:10.0.0.1"])
    assert "&lt;" not in w.detail.text()


def test_details_hide_till_something_is_clicked(topology_window):
    w = topology_window
    w.start()
    w.show()
    assert not w.side.isVisible()
    before = w.view.rects["sw:10.0.0.1"]
    w._clicked(w.view.topology.nodes["sw:10.0.0.1"])
    assert w.side.isVisible()
    assert w.view.rects["sw:10.0.0.1"] == before  # over the diagram: nothing moves
    _mouse(w.view, "press", QPointF(2, 2))  # a click on nothing lets go of it
    _mouse(w.view, "release", QPointF(2, 2))
    assert w.side.isVisible() and w.view.current is None
    w.close_side.click()
    assert not w.side.isVisible() and not w.details_button.isChecked()
    w.details_button.click()
    assert w.side.isVisible()


def _listed(w):
    return [i.text(0) for i in w.devices._items.values() if not i.isHidden()]


def test_every_device_found_is_listed_and_searched(topology_window):
    w = topology_window
    w.start()
    w.show()
    qapp = QApplication.instance()
    assert len(_listed(w)) == len(w.view.topology.nodes)  # as they're found
    w.view.set_topology(_campus())
    w.devices.set_topology(w.view.topology)
    w._toggled()
    assert len(_listed(w)) == len(w.view.topology.nodes) and w.devices.isVisible()
    assert w.devices.tree.topLevelItem(0).text(0) == "Switches"
    w.devices.search.setText("lap leaf")
    assert _listed(w) == []
    w.devices.search.setText("lap3")
    assert _listed(w) == ["LAP3-0", "LAP3-1"] and w.devices.count.text().startswith("2 of ")
    # Past the level drawn: picked, its branch opens, and it's in view.
    w.view.set_level(1)
    ids = {n.name: n.id for n in w.view.topology.nodes.values()}
    assert ids["LAP3-0"] not in w.view.rects
    w.devices.search.returnPressed.emit()
    for _ in range(3):
        qapp.processEvents()
    assert w.view.current == ids["LAP3-0"] and w.detail_title.text() == "LAP3-0"
    assert ids["LAP3-0"] in w.view.rects and ids["LAP2-0"] not in w.view.rects
    spot = w.view.rects[ids["LAP3-0"]].center() * w.view.zoom
    assert w.scroll.viewport().rect().contains(w.view.mapTo(w.scroll.viewport(), spot.toPoint()))
    # Hidden by hand: opened again. Picked in the diagram: marked in the list.
    w.devices.search.clear()
    w.view.set_level(99)
    w.view.toggle(ids["DIST"])
    w._picked(w.view.topology.nodes[ids["LAP1-0"]])
    assert ids["LAP1-0"] in w.view.rects and w.devices.current() == ids["LAP1-0"]
    w._clicked(w.view.topology.nodes[ids["DIST"]])
    assert w.devices.current() == ids["DIST"]
    w.hide_detail()
    assert w.devices.current() is None and w.view.current is None
    # A heading folds, and stays so when there's more; a neighbour is gone to.
    top = w.devices.tree.topLevelItem(0)
    w.devices._clicked(top)
    assert not top.isExpanded()
    w.devices.set_topology(w.view.topology)
    assert not w.devices.tree.topLevelItem(0).isExpanded()
    w._clicked(w.view.topology.nodes[ids["LEAF-0"]])
    assert w.neighbors.links[0][1] == "BRANCH-0"  # what it hangs off first
    assert not w.open_button.isHidden() and w.detail_ip.text() == "10.0.0.14"
    w.open_button.click()
    assert w.opened == ["10.0.0.14"]
    w.neighbors.picked.emit(ids["LAP0-1"])
    assert w.view.current == ids["LAP0-1"] and w.open_button.isHidden()


def test_the_limit_takes_any_number(qapp):
    from NetInfoView.ui.topology_widgets import LimitBox
    box = LimitBox(100)
    box.setValue(137)
    assert box.value() == 137 and box.currentText() == "Up to 137 switches"
    assert [box.itemData(i) for i in range(box.count())] == [10, 25, 50, 100, 137, 200, 500]


def test_reveal_in_the_plain_tree(qapp):
    view = tv.TopologyView()
    view.set_topology(_campus())
    ids = {n.name: n.id for n in view.topology.nodes.values()}
    view.toggle(ids["CORE"])
    view.toggle(ids["BRANCH-1"])
    view.reveal(ids["DEV1-0"])
    assert ids["DEV1-0"] in view.rects and view.current == ids["DEV1-0"]


def test_a_long_status_does_not_widen_the_window(topology_window):
    w = topology_window
    w.start()
    w.resize(1280, 800)
    w.details_button.setChecked(True)
    w.show()
    QApplication.instance().processEvents()
    narrowest = w.minimumSizeHint().width()
    w.more_button.show()
    w.failed = {f"10.0.9.{i}": "timed out" for i in range(4)}
    w._update_status()
    w.status.say(w.status.text() * 5, "warn", w.status.toolTip())
    QApplication.instance().processEvents()
    assert w.minimumSizeHint().width() <= max(narrowest, 1280) and w.width() == 1280
    assert "10.0.9.3: timed out" in w.status.toolTip()


def test_the_empty_space_under_the_diagram_drags_and_zooms_it(topology_window, tmp_path):
    w = topology_window
    w.start()
    w.resize(700, 1200)
    w.show()
    qapp = QApplication.instance()
    w.view.set_topology(_campus())
    w.view.set_grouped(False)
    qapp.processEvents()
    viewport, bar = w.scroll.viewport(), w.scroll.horizontalScrollBar()
    # Wider than the window, and not as tall.
    w.set_zoom(1.3 * viewport.width() / w.view._content_width)
    qapp.processEvents()
    below = QPoint(viewport.width() // 2, viewport.height() - 4)
    assert w.view.sizeHint().height() < below.y()  # nothing's drawn there
    assert viewport.childAt(below) is w.view
    assert w.view.height() == viewport.height() and not w.scroll.verticalScrollBar().maximum()
    from PyQt6.QtGui import QImage
    assert w.save_image(str(tmp_path / "t.png"))  # the picture is of the drawing only
    drawing = w.view.sizeHint().height() * w.view.devicePixelRatioF()
    assert abs(QImage(str(tmp_path / "t.png")).height() - drawing) <= 1
    bar.setValue(0)
    at = QPointF(w.view.mapFrom(viewport, below)) / w.view.zoom
    assert bar.maximum() > 0
    _mouse(w.view, "press", at)
    _mouse(w.view, "move", at - QPointF(40, 0) / w.view.zoom)
    _mouse(w.view, "release", at - QPointF(40, 0) / w.view.zoom)
    assert bar.value() > 0
    w.resize(700, 700)  # it goes with the window
    qapp.processEvents()
    assert w.view.height() == max(viewport.height(), w.view.sizeHint().height())


def test_dragging_empty_space_pans(topology_window):
    w = topology_window
    w.start()
    w.resize(500, 500)
    w.show()
    w.set_zoom(2.0)
    qapp = QApplication.instance()
    qapp.processEvents()
    bar = w.scroll.horizontalScrollBar()
    bar.setValue(200)
    spot = QPointF(w.view.width() - 3, 3)  # a corner with nothing in it
    assert w.view.node_at(spot / w.view.zoom) is None
    shifts = []
    w.view.panned.connect(shifts.append)
    from PyQt6.QtCore import QEvent, Qt
    from PyQt6.QtGui import QMouseEvent
    def send(kind, pos, buttons):
        event = QMouseEvent(kind, pos, w.view.mapToGlobal(pos), Qt.MouseButton.LeftButton,
                            buttons, Qt.KeyboardModifier.NoModifier)
        qapp.sendEvent(w.view, event)
    send(QEvent.Type.MouseButtonPress, spot, Qt.MouseButton.LeftButton)
    send(QEvent.Type.MouseMove, spot + QPointF(40, 0), Qt.MouseButton.LeftButton)
    send(QEvent.Type.MouseButtonRelease, spot + QPointF(40, 0), Qt.MouseButton.NoButton)
    assert shifts and bar.value() < 200
    assert not w.side.isVisible()  # a drag isn't a click


def test_mouse_wheel_zooms(topology_window):
    w = topology_window
    w.start()
    from PyQt6.QtCore import QPoint, Qt
    from PyQt6.QtGui import QWheelEvent
    event = QWheelEvent(QPointF(50, 50), QPointF(50, 50), QPoint(0, 0), QPoint(0, 120),
                        Qt.MouseButton.NoButton, Qt.KeyboardModifier.NoModifier,
                        Qt.ScrollPhase.NoScrollPhase, False)
    QApplication.instance().sendEvent(w.view, event)
    assert w.view.zoom > 1.0


def test_a_core_pair_shares_the_top_row():
    def sw(ip, name, near):
        return _switch(ip, name, [Neighbor(i + 1, f"Gi0/{i + 1}", other, "Gi0/1", oip, "", "LLDP")
                                  for i, (other, oip) in enumerate(near)])
    accs = [(f"acc{i}", f"10.0.1.{i}") for i in range(4)]
    infos = [sw("10.0.0.1", "core1", accs + [("core2", "10.0.0.2")]),
             sw("10.0.0.2", "core2", accs + [("core1", "10.0.0.1")])]
    infos += [sw(ip, name, [("core1", "10.0.0.1"), ("core2", "10.0.0.2")]) for name, ip in accs]
    topo = tv.build_topology(infos, neighbor_kind)
    assert sorted(tv.core_group(topo)) == ["sw:10.0.0.1", "sw:10.0.0.2"]
    lv = tv.levels(topo)
    assert lv["sw:10.0.0.1"] == lv["sw:10.0.0.2"] < lv["sw:10.0.1.0"]


def test_rearrange_puts_back_and_fits(topology_window):
    w = topology_window
    assert not w.auto_button.isEnabled()
    w.start()
    assert w.auto_button.isEnabled() and w.auto_button.text() == "Rearrange"
    w.view.drag_to("n:fw-1", QPointF(600, 400))
    w.set_zoom(2.0)
    w.auto_button.click()
    assert not w.view.pinned and w.view.zoom <= 1.0


def test_extra_links_are_counted_not_drawn_till_asked(qapp):
    view = tv.TopologyView()
    view.set_available_width(1000)
    view.set_topology(_big())
    drawn = {id(r[0]) for r in view.routes} | {id(s[0]) for b in view.buses
                                              for _, stubs in b[3] for s in stubs}
    across = next(e for e in view.topology.edges
                  if {e.a, e.b} == {"sw:10.0.0.10", "sw:10.0.0.11"})
    assert id(across) in view.extra and id(across) not in drawn
    assert view.extra_hidden == len(view.extra) >= 1
    view.set_show_extra(True)
    assert view.extra_hidden == 0
    assert any(r[0] is across for r in view.routes)


def test_window_extra_links_button(topology_window):
    w = topology_window
    w.start()
    hidden = w.view.extra_hidden
    if hidden:
        assert f"<b>{hidden}</b>&nbsp;extra link" in w.stats.text()
    w.extra_button.click()
    assert w.view.show_extra and not w.view.extra_hidden


def test_window_shows_that_it_is_searching(topology_window, monkeypatch):
    """A spinner while switches are being read, a bigger one in the middle
    till there is something to draw."""
    w = topology_window
    monkeypatch.setattr(_FakeRead, "start", lambda self: None)  # no answer yet
    w.start()
    assert w.status.text() == "Searching… 0 of 1 done"
    assert w.spinner.isVisibleTo(w) and w.searching.isVisibleTo(w)
    assert "10.0.0.1" in w.searching_label.text()
    w._reading["10.0.0.1"].done.emit(_core())  # leads to 10.0.0.2
    assert w.status.text() == "Searching… 1 of 2 done" and "1</b>&nbsp;switch&" in w.stats.text()
    assert w.spinner.isVisibleTo(w) and not w.searching.isVisibleTo(w)
    w._reading["10.0.0.2"].done.emit(_access())
    assert "Searching" not in w.status.text() and not w.spinner.isVisibleTo(w)


def test_window_stopped_before_any_answer(topology_window, monkeypatch):
    w = topology_window
    monkeypatch.setattr(_FakeRead, "start", lambda self: None)
    w.start()
    w.stop()
    assert w.status.text() == "Stopped before any switch answered"
    assert not w.spinner.isVisibleTo(w) and not w.searching.isVisibleTo(w)


def test_a_device_says_what_it_was_heard_over(topology_window):
    w = topology_window
    core = _core()
    core.neighbors[0].protocol = "LLDP, CDP"
    _FakeRead.INFOS = {"10.0.0.1": core}
    w.start()
    node = w.view.topology.nodes["n:fw1"]
    assert "Heard over LLDP and CDP" in w.view.describe(node)
    w._clicked(node)
    assert "Discovered" in w.detail.text() and "LLDP and CDP" in w.detail.text()


def test_groups_are_a_frame_per_branch(qapp):
    view = tv.TopologyView()
    view.set_available_width(1400)
    view.set_topology(_campus())
    view.set_grouped(True)
    frames = {g.title: g for g in view.groups}
    assert "On CORE · 6 devices" in frames and "FLOOR-2 · 3 devices" in frames
    # A switch's frame holds all that's under it: what's on DIST is in DIST's.
    heads = {view.topology.nodes[g.head].name: g for g in view.groups if g.head}
    assert heads["BRANCH-3"].above == heads["DIST"].head
    assert heads["LEAF-3"].above == heads["BRANCH-3"].head
    assert [heads[n].layer for n in ("DIST", "BRANCH-3", "LEAF-3")] == [0, 1, 2]
    for outer, inner in (("DIST", "BRANCH-3"), ("BRANCH-3", "LEAF-3")):
        assert heads[outer].rect.contains(heads[inner].rect)
    assert heads["DIST"].title == "DIST · 49 devices"
    assert len({g.rect.top() for g in view.groups if g.above == heads["DIST"].head}) == 1
    # Every device but the core and its firewall is in one frame, inside it.
    placed = [n for g in view.groups for n in g.rects]
    assert len(placed) == len(set(placed)) == len(view.rects) - 2
    for g in view.groups:
        assert all(g.rect.contains(view.rects[n]) for n in g.rects)
        assert all(not g.rect.intersects(o.rect) or g.rect.contains(o.rect)
                   or o.rect.contains(g.rect) for o in view.groups)
        # No device of another group under a frame that isn't around it.
        assert not any(g.rect.intersects(view.rects[n]) for o in view.groups
                       if not g.rect.contains(o.rect) for n in o.rects
                       if not o.rect.contains(g.rect))
        for o in view.groups:
            if o.rect.contains(g.rect) and o is not g:
                assert not any(g.rect.intersects(view.rects[n]) for n in o.rects)
    assert "n:edge-fw-0" in heads["DIST"].rects  # a firewall not on the core
    # Collapsed, a branch keeps its frame; the plain tree comes back.
    view.toggle(heads["FLOOR-2"].head)
    assert any(g.title.startswith("FLOOR-2") for g in view.groups)
    view.set_grouped(False)
    assert not view.groups


def _floors():
    """A core, a switch on it with ten that have nothing under them, one
    with an access point, and an access point of its own."""
    links = [("CORE", "DIST"), ("CORE", "OTHER"), ("DIST", "BRANCH")]
    topo = _star(*links, *(("DIST", f"END-{i}") for i in range(10)), ("BRANCH", "AP-1"), ("DIST", "AP-2"))
    for node in topo.nodes.values():
        if node.name.startswith("AP-"):
            node.scanned, node.kind = False, "access-point"
    return topo


def test_switches_with_nothing_under_them_share_a_frame_of_their_level(qapp):
    view = tv.TopologyView()
    view.set_available_width(1400)
    view.set_topology(_floors())
    view.set_grouped(True)
    frames = {g.title.split(" · ")[0]: g for g in view.groups}
    ends, dist, branch = frames["On DIST"], frames["DIST"], frames["BRANCH"]
    names = [view.topology.nodes[n].name for n in ends.rects]
    assert sorted(names) == [f"END-{i}" for i in range(10)]
    assert ends.layer == branch.layer == 1 and ends in dist.inside
    assert dist.rect.contains(ends.rect) and not ends.rect.intersects(branch.rect)
    assert ends.title == "On DIST · 10 devices" and dist.title == "DIST · 13 devices"
    # What isn't a switch has no frame: it's right in its switch's.
    assert [view.topology.nodes[n].name for n in dist.items + branch.items] == ["AP-2", "AP-1"]
    drawn = {id(x[0]) for x in view.routes} | {id(s[0]) for b in view.buses for _, c in b[3] for s in c}
    assert drawn == {id(e) for e in view.topology.edges}
    view.drag_group(ends.key, QPointF(900, 700))  # its line follows
    assert next(g for g in view.groups if g.key == ends.key).rect.topLeft() == QPointF(900, 700)
    view.grab()


def test_dragging_a_group_by_its_title_takes_all_of_it_along(qapp):
    view = tv.TopologyView()
    view.set_available_width(1400)
    view.set_topology(_campus())
    view.set_grouped(True)
    ids = {n.name: n.id for n in view.topology.nodes.values()}

    def group(name):
        return next(g for g in view.groups if g.head == ids[name])

    dist = group("DIST")
    inside = set(dist.devices())
    assert {ids["BRANCH-3"], ids["LEAF-3"]} <= inside
    own = dist.items[0]  # one dragged by itself before goes along too
    view.drag_to(own, view.rects[own].topLeft() + QPointF(5, 7))
    before = {n: QRectF(r) for n, r in view.rects.items()}
    moved, background = [], []
    view.moved.connect(lambda: moved.append(1))
    view.background_clicked.connect(lambda: background.append(1))
    # On its title, over the line that goes in behind it.
    start = QPointF(before[dist.head].left() + view.NODE_W * 0.5, dist.rect.top() + 10)
    _mouse(view, "press", start)
    _mouse(view, "move", start + QPointF(2, 1))
    _mouse(view, "release", start + QPointF(2, 1))  # a click: nothing moves
    assert not view.group_shift and background == [1] and not moved
    by = QPointF(300, 900)
    _mouse(view, "press", start)
    _mouse(view, "move", start + by)
    _mouse(view, "release", start + by)
    assert moved == [1] and background == [1]
    for n, rect in view.rects.items():
        assert rect == (before[n].translated(by) if n in inside else before[n]), n
    assert group("DIST").rect.contains(group("BRANCH-3").rect)
    assert view.width() >= group("DIST").rect.right()
    assert view.height() >= group("DIST").rect.bottom()
    # One inside it, by itself, then kept through a new reading.
    view.drag_group(ids["LEAF-3"], QPointF(10, 10))
    view.set_topology(_campus())
    assert group("LEAF-3").rect.topLeft() == QPointF(10, 10)
    # Every line still goes straight up, down or across, and ends on its device.
    for edge, _, points, _ in view.routes:
        if edge.a not in view.pinned and edge.b not in view.pinned:
            assert all(abs(a.x() - b.x()) < .01 or abs(a.y() - b.y()) < .01
                       for a, b in zip(points, points[1:]))
        ends = [view.rects[n] for n in (edge.a, edge.b)]  # or on its frame
        ends += [g.rect for g in view.groups if g.head in (edge.a, edge.b)]
        assert any(r.adjusted(-1, -1, 1, 1).contains(points[-1]) for r in ends)
    # The devices right on the core, above it: the bus follows.
    view.drag_group("on:" + ids["CORE"], QPointF(0, -50))
    frame = next(g for g in view.groups if not g.head)
    assert frame.rect.topLeft() == QPointF(0, 0)
    view.grab()
    view.reset_layout()
    assert not view.group_shift and view.rects[own] == before[own].translated(-5, -7)


def test_fit_zooms_back_in_after_zooming_out(qapp):
    view = tv.TopologyView()
    view.set_available_width(1400)
    view.set_grouped(True)
    view.set_topology(_campus())
    fit = view.fit_zoom(1400, 5000)
    view.set_zoom(0.25)
    assert view.fit_zoom(1400, 5000) == pytest.approx(fit)


def test_window_groups_once_the_search_is_done(topology_window, monkeypatch):
    w = topology_window
    monkeypatch.setattr(_FakeRead, "start", lambda self: None)
    w.start()
    w._reading["10.0.0.1"].done.emit(_core())
    assert w.busy and not w.view.groups
    w._reading["10.0.0.2"].done.emit(_access())
    assert not w.busy and [g.title for g in w.view.groups] == ["On core · 1 device", "acc1 · 1 device"]
    w.group_button.click()
    assert not w.view.groups and len(w.view.rects) == len(w.view.topology.nodes)


def test_options_apply_at_once_to_the_windows_open(window, monkeypatch):
    from dataclasses import replace

    from PyQt6.QtWidgets import QDialog

    from NetInfoView.ping import snmp
    from NetInfoView.settings import Settings
    from NetInfoView.ui import main_window as mw

    saved = []
    monkeypatch.setattr(Settings, "save", lambda self: saved.append(replace(self)))
    monkeypatch.setattr(snmp, "_communities", [b"old"])
    settings = window.settings
    settings.snmp_community = "old"
    untouched, typed = window.topology(), window.switch_ports()
    typed.community.setText("typed-here")

    class Accepted:
        def __init__(self, settings, *_):
            self.settings = settings

        def exec(self):
            return QDialog.DialogCode.Accepted

        def result_settings(self):
            return replace(self.settings, snmp_community="new", ping_timeout_ms=1234)
    monkeypatch.setattr(mw, "OptionsDialog", Accepted)
    window.show_options()
    # Saved straight away, and the same object the open windows hold.
    assert [(s.snmp_community, s.ping_timeout_ms) for s in saved] == [("new", 1234)]
    assert window.settings is settings is untouched._settings
    assert untouched.community.text() == "new, public"
    assert typed.community.text() == "typed-here"
    untouched.close()
    typed.close()


@pytest.mark.parametrize("opener", ["topology", "switch_ports"])
def test_a_community_typed_and_used_goes_to_settings(window, monkeypatch, opener):
    from PyQt6.QtTest import QTest

    from NetInfoView.ping import snmp
    from NetInfoView.settings import Settings
    from NetInfoView.ui import switch_panel_window as spw
    from NetInfoView.ui import topology_window as tw

    saved = []
    monkeypatch.setattr(Settings, "save", lambda self: saved.append(self.snmp_community))
    monkeypatch.setattr(snmp, "_communities", [b"old"])
    monkeypatch.setattr(tw.TopologyWindow, "_pump", lambda self: None)
    monkeypatch.setattr(spw.SwitchPanelWindow, "_read", lambda self, section, changed=False: None)
    window.settings.snmp_community = "old"
    other = window.switch_ports() if opener == "topology" else window.topology()
    w = getattr(window, opener)()
    w.host.setText("127.0.0.1")
    w.start()
    assert saved == []  # used as it came from Settings: nothing to save
    w.community.setText("")
    QTest.keyClicks(w.community.edit, "public,new")
    assert saved == []  # not while typing
    w.host.setText("127.0.0.1")
    w.start()
    assert saved == ["public, new"] == [window.settings.snmp_community]
    assert snmp.communities() == [b"public", b"new"]
    assert other.community.text() == "public, new"  # the windows open follow
    w.host.setText("127.0.0.1")
    w.start()
    assert len(saved) == 1
    assert [chip.text() for chip in w.community._chips] == ["public", "new"]  # a chip each
    w.close()
    other.close()


def _star(*links):
    """Switches read, linked as given: ("CORE", "DIST"), ..."""
    names = list(dict.fromkeys(n for link in links for n in link))
    infos = {n: SwitchInfo(f"10.0.0.{i + 1}", name=n) for i, n in enumerate(names)}
    for a, b in links:
        for one, other in ((a, b), (b, a)):
            i = len(infos[one].neighbors) + 1
            infos[one].neighbors.append(Neighbor(i, f"Gi0/{i}", other, "", infos[other].ip,
                                                 "cisco WS-C2960X", "CDP"))
    return tv.build_topology(list(infos.values()), neighbor_kind)


def _core_names(topo):
    return sorted(topo.nodes[n].name for n in tv.core_group(topo))


def test_the_switch_named_core_is_the_root():
    """Even when a distribution switch has more switches on it."""
    floors = [("HQ-DISTRIBUTE", f"FLOOR-{i}") for i in range(6)]
    topo = _star(("HQ-CORE-SW01", "HQ-DISTRIBUTE"), ("HQ-CORE-SW01", "SERVER-SW"), *floors)
    assert _core_names(topo) == ["HQ-CORE-SW01"]
    level = {topo.nodes[n].name: row for n, row in tv.levels(topo).items()}
    assert (level["HQ-CORE-SW01"], level["HQ-DISTRIBUTE"], level["FLOOR-0"]) == (0, 1, 2)
    # Two named so and linked are the pair; with none, the most linked is it.
    assert _core_names(_star(("CORE-1", "CORE-2"), ("CORE-1", "A"), ("CORE-2", "B"))) == [
        "CORE-1", "CORE-2"]
    assert _core_names(_star(("SCORE-1", "DIST"), ("DIST", "A"), ("DIST", "B"))) == ["DIST"]


@pytest.mark.parametrize("name, core", [
    ("HQ-CoreSW", True), ("core", True), ("HQCore1", True), ("N1_CORE_A", True),
    ("SCORE-1", False), ("Encore", False), ("DIST-1", False),
])
def test_core_names(name, core):
    assert bool(tv._CORE_NAME.search(name)) == core


def test_hide_and_show_per_frame(qapp):
    view = tv.TopologyView()
    view.set_available_width(1400)
    view.set_grouped(True)
    view.set_topology(_campus())
    everything = set(view.rects)
    toggled = []
    view.toggled.connect(lambda: toggled.append(1))

    def head(name):
        return next(g for g in view.groups if g.head and view.topology.nodes[g.head].name == name)
    # A frame's own button, on its title: what's under it goes, rows below too.
    branch = head("BRANCH-0")
    button = view.toggle_rect(branch.head)
    assert branch.rect.contains(button) and not button.intersects(view.rects[branch.head])
    _mouse(view, "press", button.center())
    assert everything - set(view.rects) == {n for n in everything if n.startswith(("n:dev0", "n:lap0"))
                                            or view.topology.nodes[n].name == "LEAF-0"}
    assert view._toggle_text(branch.head) == "+11" and head("BRANCH-0").title == "BRANCH-0"
    view.expand_all()
    assert set(view.rects) == everything and toggled == [1]
    # The plain tree keeps its own small buttons.
    view.set_grouped(False)
    assert view._toggle_text(branch.head) == "−"


def test_each_level_has_its_own_frame_colour(qapp):
    view = tv.TopologyView()
    view.set_grouped(True)
    view.set_topology(_campus())
    image = view.grab().toImage()
    scale = image.devicePixelRatio()
    seen: dict[int, set[str]] = {}
    for g in view.groups:  # just in from the title's right end, below the button
        spot = QPointF(g.rect.left() + 5, g.rect.top() + 15) * scale
        seen.setdefault(g.layer, set()).add(image.pixelColor(spot.toPoint()).name())
    assert sorted(seen) == [0, 1, 2] and all(len(colours) == 1 for colours in seen.values())
    assert len(set.union(*seen.values())) == 3


def test_fewer_levels(qapp):
    view = tv.TopologyView()
    view.set_available_width(1400)
    view.set_grouped(True)
    view.set_topology(_campus())
    view.set_show_extra(True)
    everything = set(view.rects)
    names = {n.name: n.id for n in view.topology.nodes.values()}
    assert (view.level(), view.levels, view.anything_hidden()) == (4, 4, False)
    # The last level is whatever isn't a switch (but the core's own way out).
    view.set_level(3)
    left = {n for n in view.rects if view.topology.nodes[n].kind != "switch"}
    assert left == {"n:fw-0"} and len(view.rects) == 21
    dist, branch, leaf = names["DIST"], names["BRANCH-0"], names["LEAF-0"]
    # One with nothing of its own drawn is in a frame of its level.
    frames = {g.key: g for g in view.groups}
    assert frames["on:" + branch].layer == 2 and frames["on:" + branch] in frames[branch].inside
    assert frames["on:" + branch].items == [leaf] and leaf not in frames
    assert view._toggle_text(leaf) == "+2" and view._toggle_text(branch) == "+8"
    assert view._toggle_text(dist) == "+1"  # its firewall
    assert view.grab().width() > 0
    # One opened on its own, the others not.
    _mouse(view, "press", view.toggle_rect(branch).center())
    assert "n:dev0-0" in view.rects and "n:dev1-0" not in view.rects
    _mouse(view, "press", view.toggle_rect(leaf).center())
    assert "n:lap0-0" in view.rects and "n:lap1-0" not in view.rects
    # A level is a hop from the core: two of them, then one.
    view.set_level(2)
    def together():
        return {view.topology.nodes[n].name for g in view.groups if g.key == "on:" + dist for n in g.items}
    branches = {f"BRANCH-{i}" for i in range(4)}
    assert together() == branches  # with or without more under them, in one frame
    assert view._toggle_text(branch) == "+11" and leaf not in view.rects
    _mouse(view, "press", view.toggle_rect(branch).center())  # opened: its own frame
    assert together() == branches - {"BRANCH-0"} and view._toggle_text(branch) == "−"
    _mouse(view, "press", view.toggle_rect(branch).center())  # and back in with them
    assert together() == branches and leaf not in view.rects
    view.set_level(0)
    assert view.level() == 1 and view.anything_hidden()
    shown = {view.topology.nodes[n].name for n in view.rects}
    assert shown == {"CORE", "FW-0", "DIST"} | {f"FLOOR-{i}" for i in range(10)}
    _mouse(view, "press", view.toggle_rect(dist).center())  # opened: its own, no further
    assert branch in view.rects and "n:edge-fw-0" in view.rects and leaf not in view.rects
    view.set_level(99)
    assert set(view.rects) == everything and not view.anything_hidden()
    view.toggle(dist)  # opened before, at a lower level: Hide still hides it
    assert branch not in view.rects


def test_a_switch_with_nothing_under_it_is_a_hop_too(qapp):
    view = tv.TopologyView()
    view.set_grouped(True)
    topo = _star(("CORE", "A"), ("CORE", "B"), ("A", "A1"), ("B", "B1"))
    view.set_topology(topo)
    assert view.levels == 2  # switches only: no level for other devices
    view.set_level(1)
    assert {topo.nodes[n].name for n in view.rects} == {"CORE", "A", "B"}


def test_devices_on_the_core_are_the_last_level_too(qapp):
    view = tv.TopologyView()
    view.set_grouped(True)
    view.set_topology(tv.build_topology([_core(), _access()], neighbor_kind))
    core = "sw:10.0.0.1"
    assert view.levels == 2
    view.set_level(1)
    assert set(view.rects) == {core, "sw:10.0.0.2", "n:fw1"}
    assert view._toggle_text(core) == "+1"
    _mouse(view, "press", view.toggle_rect(core).center())
    assert "n:ap-x" in view.rects


def test_window_level_buttons(topology_window):
    w = topology_window
    w.start()
    assert w.expand_button.text() == "Level 2/2" and not w.level_more.isEnabled()
    w.view.set_topology(_campus())
    w._toggled()
    assert w.expand_button.text() == "Level 4/4" and not w.expand_button.isEnabled()
    for _ in range(3):
        w.level_less.click()
    assert w.expand_button.text() == "Level 1/4" and not w.level_less.isEnabled()
    w.level_more.click()
    assert w.expand_button.text() == "Level 2/4"
    w.expand_button.click()  # everything again
    assert w.expand_button.text() == "Level 4/4"
    w.group_button.click()
    assert w.expand_button.text() == "Show all" and not w.level_less.isVisibleTo(w)


def test_a_switch_on_two_goes_under_the_open_one(qapp):
    view = tv.TopologyView()
    view.set_grouped(True)
    topo = _star(("CORE", "A"), ("CORE", "B"), ("A", "BOTH"), ("B", "BOTH"), ("A", "A1"), ("B", "B1"))
    view.set_topology(topo)
    ids = {n.name: n.id for n in topo.nodes.values()}

    def frame_of(name):
        return next(g.head or g.above for g in view.groups if ids[name] in g.items)
    assert frame_of("BOTH") == ids["A"]
    view.toggle(ids["A"])
    assert frame_of("BOTH") == ids["B"] and ids["A1"] not in view.rects


def test_what_is_set_is_remembered(topology_window, monkeypatch):
    from PyQt6.QtTest import QTest

    from NetInfoView.settings import Settings
    from NetInfoView.ui import topology_window as tw
    saves = []
    monkeypatch.setattr(Settings, "save", lambda self: saves.append(1))
    settings = Settings()
    w = tw.TopologyWindow("", ["public"], settings=settings)
    typed = []
    w.community_typed.connect(typed.append)
    assert w.host.text() == "" and not w._remember_timer.isActive()
    QTest.keyClicks(w.host, "10.0.0.0/24")
    QTest.keyClicks(w.community.edit, "s3cret,")
    w.follow.click()
    w.extra_button.click()
    w.max_switches.setCurrentIndex(0)
    assert not saves and w._remember_timer.isActive()  # once it's quiet, or closed
    w.close()
    assert saves == [1] and typed == ["public, s3cret"]  # without Discover too
    again = tw.TopologyWindow("", ["public"], settings=settings)
    assert again.host.text() == "10.0.0.0/24" and again.max_switches.value() == 10
    assert not again.follow.isChecked() and again.extra_button.isChecked()
    assert again.group_button.isChecked()
    again.close()
    # From the grid: its hosts, which don't replace the ones remembered.
    grid = tw.TopologyWindow("10.9.9.9", ["public"], settings=settings)
    grid.follow.click()
    grid.close()
    assert grid.host.text() == "10.9.9.9" and settings.topology_hosts == "10.0.0.0/24"
    assert settings.topology_follow


def test_switch_panel_opens_with_the_community_that_worked(topology_window):
    w, opened = topology_window, []
    w._open_switch_panel = lambda *args: opened.append(args)
    w.community.setText("public, s3cret")
    _FakeRead.INFOS["10.0.0.2"].community = "s3cret"
    w.start()
    w._activated(w.view.topology.nodes["sw:10.0.0.2"])
    assert opened == [("10.0.0.2", ["s3cret", "public"], ["10.0.0.1"])]


def test_main_window_switch_panel_takes_the_topologys_communities(window, monkeypatch):  # noqa: F811
    from NetInfoView.ui import switch_panel_window as spw
    monkeypatch.setattr(spw.SwitchPanelWindow, "start", lambda self: None)
    panel = window._switch_panel_for("10.0.0.2", ["s3cret", "public"], ["10.0.0.1"])
    assert panel._arp_sources(["10.0.0.2"]) == ["10.0.0.1"]
    assert panel.community.names == ["s3cret", "public"]
    panel.close()


def test_neighbours_without_a_name_arent_one_device():
    core, access = _core(), _access()
    before = len(tv.build_topology([core, access], neighbor_kind).nodes)
    core.neighbors += [
        Neighbor(4, "Gi1/0/4", "?", "E8:CF:83:9A:C9:82", "", "", "LLDP"),  # only a MAC
        Neighbor(5, "Gi1/0/5", "?", "E8:CF:83:9A:C5:65", "192.168.107.200", "", "LLDP"),
        Neighbor(6, "Gi1/0/6", "?", "AC:B4:80:3A:69:B9", "", "Yealink W70B", "LLDP")]
    access.neighbors += [
        Neighbor(7, "Gi0/7", "?", "E8:CF:83:9A:D2:4A", "", "", "LLDP"),
        Neighbor(8, "Gi0/8", "?", "F0:4E:A4:42:56:D3", "", "Yealink W70B", "LLDP")]
    topo = tv.build_topology([core, access], neighbor_kind)
    assert len(topo.nodes) == before + 3 and "n:?" not in topo.nodes
    assert topo.nodes["n:192.168.107.200"].name == "192.168.107.200"
    phones = [n for n in topo.nodes.values() if n.platform == "Yealink W70B"]
    assert {n.name for n in phones} == {"AC:B4:80:3A:69:B9", "F0:4E:A4:42:56:D3"}
    assert all(len(topo.neighbors(n.id)) == 1 for n in phones)


def test_the_core_is_remembered_for_the_switch_panel(topology_window):
    from NetInfoView.settings import Settings
    saved = []

    class Saved(Settings):
        def save(self):
            saved.append(self.topology_core)
    topology_window._settings = Saved()
    topology_window.start()
    assert saved == ["10.0.0.1"]


def test_main_window_arp_sources(window):  # noqa: F811
    s = window.settings
    s.topology_core, s.snmp_arp_routers, s.snmp_arp_auto = "10.0.0.1", "10.0.9.1", True
    assert window._arp_sources(["10.0.5.2"]) == [
        "10.0.0.1", "10.0.9.1", "10.0.5.254", "10.0.5.1", "10.0.5.2"]


def test_devices_of_one_name_are_told_apart():
    """Four blade switches left with their default name, two links each."""
    core = _core()
    core.neighbors += [
        Neighbor(20 + 2 * blade + n, f"Gi2/{20 + 2 * blade + n}", "6125G Blade Switch", f"Gi1/1/{5 + n}",
                 "", "Comware HP 6125G Blade Switch", "LLDP", f"00:AA:BB:CC:DD:0{blade}")
        for blade in range(4) for n in range(2)]
    # A server: an ID from each card, but every port only once.
    core.neighbors += [Neighbor(40 + n, f"Gi2/{40 + n}", "esx1", f"vmnic{n}", "", "VMware ESX", "LLDP",
                                f"00:AA:BB:CC:EE:0{n}") for n in range(2)]
    topo = tv.build_topology([core], neighbor_kind)
    blades = [n for n in topo.nodes.values() if n.name == "6125G Blade Switch"]
    assert len(blades) == 4 and {n.chassis for n in blades} == {f"00:AA:BB:CC:DD:0{b}" for b in range(4)}
    for blade in blades:
        (edge,) = [e for e in topo.edges if blade.id in (e.a, e.b)]
        assert sorted(k.a_port if edge.a == blade.id else k.b_port for k in edge.links) == ["Gi1/1/5", "Gi1/1/6"]
    assert len([n for n in topo.nodes.values() if n.name == "esx1"]) == 1


def test_neighbor_rows_show_both_ports(topology_window):
    w = topology_window
    w.start()
    w._clicked(w.view.topology.nodes["sw:10.0.0.2"])
    row = next(r for r in w.neighbors._rows if r._name == "core")
    assert row.ports == [("Gi0/49", "Gi1/0/2")] and row.height() == 28
    assert row.own == "" and row.toolTip() == "acc1 Gi0/49 ↔ Gi1/0/2 core"
    w.neighbors.resize(250, w.neighbors.sizeHint().height())
    w.neighbors.grab()  # draws


def test_details_can_be_dragged_wider_in_a_small_window(topology_window, qapp):
    w = topology_window
    w.start()
    w.resize(1245, 780)
    w.show()
    w._picked(next(n for n in w.view.topology.nodes.values() if n.id == "sw:10.0.0.1"))
    qapp.processEvents()
    assert w.side.width() >= 340  # not squeezed to its least by the toolbar
    assert w.toolbar.wrapped
    before = w.side.width()
    w.splitter.moveSplitter(w.splitter.handle(2).x() - 60, 2)
    qapp.processEvents()
    assert w.side.width() >= before + 50
    w.grab()  # draws
    w.resize(1700, 780)
    qapp.processEvents()
    assert not w.toolbar.wrapped  # one row again when there's room


def test_neighbors_come_in_sets(topology_window):
    core = _FakeRead.INFOS["10.0.0.1"]
    access = _FakeRead.INFOS["10.0.0.2"]
    access.neighbors.append(Neighbor(50, "Gi0/50", "core", "Gi1/0/9", "10.0.0.1", "cisco WS-C2960X", "CDP"))
    for n in (1, 3):
        access.neighbors.append(Neighbor(n, f"Gi0/{n}", f"AP-{n}", "Gi0", "", "cisco AIR-AP2802I", "CDP"))
    assert core.ip == "10.0.0.1"
    w = topology_window
    w.start()
    node = w.view.topology.nodes["sw:10.0.0.2"]
    sets = w._link_sets(node, w._links_of(node))
    assert [[row[1] for row in rows] for _, rows in sets][0] == ["core", "core"]
    assert "2 links" in sets[0][0]
    assert ("Access points · 2", ["AP-1", "AP-3"]) in [(title, [r[1] for r in rows]) for title, rows in sets]
    w._clicked(node)
    # A title for each set, a frame for each neighbour in it.
    cards = [part for part in w.neighbors._parts if part.objectName() == "neighbors"]
    assert len(cards) == len({link[0] for link in w.neighbors.links}) == 4
    assert len(w.neighbors._parts) == len(sets) + len(cards)
    assert len(w.neighbors._rows) == 4  # each neighbour's name once, with all its ports
    row = w.neighbors._rows[0]
    assert row.ports == [("Gi0/49", "Gi1/0/2"), ("Gi0/50", "Gi1/0/9")]
    assert row.toolTip().splitlines() == ["acc1 Gi0/49 ↔ Gi1/0/2 core", "acc1 Gi0/50 ↔ Gi1/0/9 core"]
    w.resize(1245, 780)
    w.show()
    w.grab()  # draws


def test_a_link_clicked_shows_its_ports_in_a_card(topology_window, qapp):
    _FakeRead.INFOS["10.0.0.2"].neighbors.append(
        Neighbor(50, "Gi0/50", "core", "Gi1/0/9", "10.0.0.1", "cisco WS-C2960X", "CDP"))
    w = topology_window
    w.start()
    w.resize(1245, 780)
    w.show()
    edge = next(e for e in w.view.topology.edges if {e.a, e.b} == {"sw:10.0.0.1", "sw:10.0.0.2"})
    w._link_clicked(edge)
    (row,) = w.link_card._rows
    assert w.link_card.isVisible() and not w.neighbors.isVisible()
    assert (row.own, row._name) == ("core", "acc1")  # the upper one first, each name once
    assert row.ports == [("Gi1/0/2", "Gi0/49"), ("Gi1/0/9", "Gi0/50")]
    assert not w.detail.isVisible()
    qapp.processEvents()
    assert w.toolbar.wrapped
    w.grab()  # draws
    w._clicked(w.view.topology.nodes["sw:10.0.0.2"])
    assert not w.link_card.isVisible() and w.neighbors.isVisible() and w.detail.isVisible()


def test_devices_and_links_export_as_csv(topology_window, tmp_path, monkeypatch):
    import csv

    from NetInfoView.ui import topology_window as tw
    core, access = (_FakeRead.INFOS[ip] for ip in ("10.0.0.1", "10.0.0.2"))
    access.neighbors.append(Neighbor(50, "Gi0/50", "core", "Gi1/0/9", "10.0.0.1", "cisco WS-C2960X", "CDP"))
    access.neighbors.append(Neighbor(3, "Gi0/3", "=กล้อง", "eth0", "", "", "LLDP"))
    w = topology_window
    assert not w.save_button.isEnabled()
    w.start()
    assert w.save_button.isEnabled()
    assert [a.text() for a in w.save_button.menu().actions()] == [
        "Diagram (PNG)…", "Devices (CSV)…", "Links and ports (CSV)…"]

    def export(index, name):
        # The suffix is added when it's left out.
        monkeypatch.setattr(tw.QFileDialog, "getSaveFileName", lambda *a: (str(tmp_path / name), ""))
        w.save_button.menu().actions()[index].trigger()
        raw = (tmp_path / f"{name}.csv").read_bytes()
        assert raw.startswith(b"\xef\xbb\xbf")  # Excel reads Thai right
        return list(csv.DictReader(raw.decode("utf-8-sig").splitlines()))
    devices = export(1, "devices")
    assert len(devices) == len(w.view.topology.nodes) and "Exported" in w.status.text()
    acc1 = next(d for d in devices if d["Name"] == "acc1")
    assert (acc1["IP address"], acc1["Uplink to"], acc1["SNMP"]) == ("10.0.0.2", "core", "Read")
    assert (acc1["Port"], acc1["Uplink port"]) == ("Gi0/49, Gi0/50", "Gi1/0/2, Gi1/0/9")
    assert next(d for d in devices if d["Name"] == "core")["Type"] == "Core switch"
    assert "'=กล้อง" in {d["Name"] for d in devices}  # not a formula
    links = export(2, "links")
    assert len(links) == sum(len(e.links) for e in w.view.topology.edges)  # one for each cable
    between = [(k["Device"], k["Port"], k["Neighbor port"], k["Neighbor"]) for k in links
               if k["Neighbor"] == "acc1"]
    assert between == [("core", "Gi1/0/2", "Gi0/49", "acc1"), ("core", "Gi1/0/9", "Gi0/50", "acc1")]
    monkeypatch.setattr(tw.QFileDialog, "getSaveFileName", lambda *a: (str(tmp_path / "no" / "x.csv"), ""))
    w.save_button.menu().actions()[1].trigger()
    assert "Couldn't save" in w.status.text()
    monkeypatch.setattr(tw.QFileDialog, "getSaveFileName", lambda *a: ("", ""))
    w.save_button.menu().actions()[2].trigger()  # cancelled: nothing
    w.resize(1245, 780)
    w.show()
    w.grab()  # draws


@pytest.mark.parametrize("name", ["Ruijie", "AP"])
def test_placed_access_points_of_one_name_keep_their_own_ports(name):
    core = _switch("10.0.0.1", "core", [
        Neighbor(n, f"Gi0/{n}", name, "eth0", "10.44.77.254", "", "LLDP") for n in (1, 2)],
        ports=[(1, "Gi0/1"), (2, "Gi0/2")])
    aps = [SwitchInfo(f"10.0.0.7{n}", name="Ruijie", model="RG-RAP2200(E)") for n in (1, 2)]
    placed = {f"10.0.0.7{n}": tv.Placed("10.0.0.1", n, name) for n in (1, 2)}
    topo = tv.build_topology([core, *aps], neighbor_kind, placed)
    ports = {edge.b: [link.a_port for link in edge.links] for edge in topo.edges}
    assert ports == {"sw:10.0.0.71": ["Gi0/1"], "sw:10.0.0.72": ["Gi0/2"]}


def test_a_switch_that_didnt_answer_can_be_read_again(topology_window):
    w = topology_window
    access = _FakeRead.INFOS.pop("10.0.0.2")
    w.start()
    assert "1 didn't answer" in w.status.text()
    w._clicked(w.view.topology.nodes["n:acc1"])
    assert w.open_button.text() == "Read this switch"
    _FakeRead.INFOS["10.0.0.2"] = access  # it's back
    w.open_button.click()
    assert _FakeRead.started == ["10.0.0.1", "10.0.0.2", "10.0.0.2"]
    assert "10.0.0.2" in w.infos and not w.failed and "didn't answer" not in w.status.text()
    w.read_also("10.0.0.2")  # read: not again
    assert len(_FakeRead.started) == 3


def test_hosts_from_the_grid_dont_replace_the_ones_typed_before(topology_window, monkeypatch):
    from PyQt6.QtTest import QTest

    from NetInfoView.settings import Settings
    from NetInfoView.ui import topology_window as tw
    monkeypatch.setattr(Settings, "save", lambda self: None)
    settings = Settings()
    w = tw.TopologyWindow("", ["public"], settings=settings)
    QTest.keyClicks(w.host, "10.0.0.0/24")
    w.host.setText("10.9.9.9")  # opened again from the grid, as MainWindow.topology does
    w.group_button.click()
    w.close()
    assert settings.topology_hosts == "10.0.0.0/24"


def _ports_of(topo, node_id):
    """{what it's linked to: its own ports}"""
    return {e.b if e.a == node_id else e.a: sorted(k.a_port if e.a == node_id else k.b_port for k in e.links)
            for e in topo.edges if node_id in (e.a, e.b)}


@pytest.mark.parametrize("read", [2, 3])
def test_a_port_that_may_be_any_of_one_name_is_a_device_of_its_own(read):
    """Three access points of one name, two of them placed: the third port
    isn't theirs, whether the third was read or didn't answer."""
    core = _switch("10.0.0.1", "core", [
        Neighbor(n, f"Gi0/{n}", "Ruijie", "eth0", "10.44.77.254", "", "LLDP") for n in (1, 2, 3)],
        ports=[(n, f"Gi0/{n}") for n in (1, 2, 3)])
    aps = [SwitchInfo(f"10.0.0.7{n}", name="Ruijie", model="RG-RAP2200(E)") for n in range(1, read + 1)]
    placed = {f"10.0.0.7{n}": tv.Placed("10.0.0.1", n, "Ruijie") for n in (1, 2)}
    topo = tv.build_topology([core, *aps], neighbor_kind, placed)
    assert _ports_of(topo, "sw:10.0.0.1") == {
        "sw:10.0.0.71": ["Gi0/1"], "sw:10.0.0.72": ["Gi0/2"], "n:ruijie@10.0.0.1/3": ["Gi0/3"]}


def test_switches_of_one_name_are_told_apart_by_what_they_hear():
    core = _switch("10.0.0.1", "core", [
        Neighbor(n, f"Gi0/{n}", "Switch", "Gi0/1", "", "", "LLDP", f"c{n}") for n in (1, 2)],
        ports=[(1, "Gi0/1"), (2, "Gi0/2")])
    others = [_switch(f"10.0.0.{n + 1}", "Switch", [Neighbor(1, "Gi0/1", "core", f"Gi0/{n}", "", "", "LLDP", "c0")],
                      ports=[(1, "Gi0/1")]) for n in (1, 2)]
    topo = tv.build_topology([core, *others], neighbor_kind)
    assert _ports_of(topo, "sw:10.0.0.1") == {"sw:10.0.0.2": ["Gi0/1"], "sw:10.0.0.3": ["Gi0/2"]}
    assert len(topo.nodes) == 3


def test_a_name_only_one_switch_has_still_finds_it():
    """With its domain, another of its addresses, and two links."""
    core = _switch("10.0.0.1", "core", [
        Neighbor(n, f"Gi0/{n}", "acc1.corp.local", f"Gi0/{n}", "10.9.9.9", "", "LLDP", "c1") for n in (1, 2)],
        ports=[(1, "Gi0/1"), (2, "Gi0/2")])
    topo = tv.build_topology([core, _switch("10.0.0.2", "acc1", [])], neighbor_kind)
    assert _ports_of(topo, "sw:10.0.0.1") == {"sw:10.0.0.2": ["Gi0/1", "Gi0/2"]}


@pytest.mark.parametrize("back", [None, "Gi0/1", "to acc"])
def test_a_stack_sending_an_id_from_each_member_is_one_switch(back):
    """Read at another address, hearing the core on no link, one, or by a
    description that isn't the port's name."""
    core = _switch("10.0.0.1", "core", [
        Neighbor(n, f"Gi0/{n}", "acc1", f"Gi{n}/0/49", "10.9.9.9", "cisco WS-C2960X", "LLDP", f"c{n}")
        for n in (1, 2)], ports=[(1, "Gi0/1"), (2, "Gi0/2")])
    heard = [Neighbor(49, "Gi1/0/49", "core", back, "10.0.0.1", "", "LLDP", "c0")] if back else []
    topo = tv.build_topology([core, _switch("10.0.0.2", "acc1", heard)], neighbor_kind)
    assert set(topo.nodes) == {"sw:10.0.0.1", "sw:10.0.0.2"}
    assert {"Gi0/1", "Gi0/2"} <= set(_ports_of(topo, "sw:10.0.0.1")["sw:10.0.0.2"])


def test_a_stack_describing_its_uplinks_alike_is_one_switch():
    """Each port of it sends the same text over LLDP, its name over CDP."""
    core = _switch("10.0.0.1", "core", [
        neighbor for n in (1, 2) for neighbor in (
            Neighbor(n, f"Gi0/{n}", "acc1", "Uplink", "10.9.9.9", "cisco WS-C2960X", "LLDP", f"c{n}"),
            Neighbor(n, f"Gi0/{n}", "acc1", f"Gi{n}/0/49", "10.9.9.9", "cisco WS-C2960X", "CDP"))],
        ports=[(1, "Gi0/1"), (2, "Gi0/2")])
    topo = tv.build_topology([core, _switch("10.0.0.2", "acc1", [])], neighbor_kind)
    assert set(topo.nodes) == {"sw:10.0.0.1", "sw:10.0.0.2"}
    assert _ports_of(topo, "sw:10.0.0.1") == {"sw:10.0.0.2": ["Gi0/1", "Gi0/2"]}


@pytest.mark.parametrize("protocols", [("LLDP", "CDP"), ("CDP", "LLDP")])
@pytest.mark.parametrize("read", [0, 2])
def test_a_shared_name_heard_over_both_protocols_is_one_device_a_port(protocols, read):
    """Two rows, as each gives another address. CDP sends no LLDP ID, so the
    one heard on that port tells."""
    core = _switch("10.0.0.1", "core", [
        Neighbor(n, f"Gi0/{n}", "Switch", "Gi0/1", "10.9.9.9" if protocol == "LLDP" else f"10.9.8.{n}",
                 "cisco WS-C2960X", protocol, f"c{n}" * (protocol == "LLDP"))
        for n in (1, 2) for protocol in protocols], ports=[(1, "Gi0/1"), (2, "Gi0/2")])
    topo = tv.build_topology([core, *(_switch(f"10.0.0.{n + 2}", "Switch", []) for n in range(read))], neighbor_kind)
    assert _ports_of(topo, "sw:10.0.0.1") == {"n:switch@c1": ["Gi0/1"], "n:switch@c2": ["Gi0/2"]}
    assert topo.nodes["n:switch@c1"].protocol == "LLDP, CDP"


def _two_of_one_name(texts, back):
    """A core with a port described by each of `texts`, two to each of two
    switches named "Switch"; `back` are the core's ports they hear."""
    core = _switch("10.0.0.1", "core", [
        Neighbor(n, f"Gi0/{n}", "Switch", f"Gi0/{48 + n}", "", "cisco WS-C2960X", "LLDP", f"c{(n + 1) // 2}")
        for n in (1, 2, 3, 4)], ports=[(n, f"Gi0/{n}") for n in (1, 2, 3, 4)])
    for port, text in zip(core.ports, texts):
        port.alias = text
    return [core, *(_switch(f"10.0.0.{s + 1}", "Switch", [
        Neighbor(48 + n, f"Gi0/{48 + n}", "core", texts[n - 1] or f"Gi0/{n}", "10.0.0.1", "", "LLDP", "c0")
        for n in back if (n + 1) // 2 == s]) for s in (1, 2))]


@pytest.mark.parametrize("texts, back", [
    (("",) * 4, (1, 3)),  # a link each not heard back: its LLDP ID tells
    (("to SW1", "to SW1", "to SW2", "to SW2"), (1, 2, 3, 4)),  # a LAG's links described alike
])
def test_switches_of_one_name_with_two_links_each(texts, back):
    topo = tv.build_topology(_two_of_one_name(texts, back), neighbor_kind)
    assert len(topo.nodes) == 3
    assert _ports_of(topo, "sw:10.0.0.1") == {
        "sw:10.0.0.2": ["Gi0/1", "Gi0/2"], "sw:10.0.0.3": ["Gi0/3", "Gi0/4"]}


@pytest.mark.parametrize("back", [(1, 2, 3, 4), (1, 2)])
def test_a_description_every_port_has_doesnt_tell_whose_it_is(back):
    """Heard by both switches, or by one on fewer links than have it."""
    topo = tv.build_topology(_two_of_one_name(("Uplink",) * 4, back), neighbor_kind)
    ports = _ports_of(topo, "sw:10.0.0.1")
    assert ports["n:switch@c1"] == ["Gi0/1", "Gi0/2"] and ports["n:switch@c2"] == ["Gi0/3", "Gi0/4"]


def _hear(ap_rows, *read, classify=neighbor_kind):
    """A switch for each of `ap_rows`, (address, far port, LLDP ID), hearing
    AP-1 there; the unread devices as {address: how many links}."""
    switches = [_switch(f"10.0.0.{n}", f"sw{n}", [
        Neighbor(1, "Gi0/1", "AP-1", port, ip, "cisco AIR-CAP1602I", "LLDP" if chassis else "CDP", chassis)
        for ip, port, chassis in rows], ports=[(1, "Gi0/1")]) for n, rows in enumerate(ap_rows, 1)]
    topo = tv.build_topology([*switches, *read], classify)
    return topo, {n.ip: sum(len(e.links) for e in topo.edges if n.id in (e.a, e.b))
                  for n in topo.nodes.values() if n.kind == "ap"}


def test_access_points_of_one_name_are_told_apart_by_address():
    one, two, three = "10.1.0.8", "10.1.0.9", "10.1.0.10"
    assert _hear([[(one, "Gi0", "")], [(two, "eth1", "")], [(three, "Gi0", "")]])[1] == {one: 1, two: 1, three: 1}
    assert _hear([[(one, "Gi0", "")], [(two, "Gi0", "")], [(one, "Gi0", "")]])[1] == {one: 2, two: 1}
    assert _hear([[(one, "Gi0", "")], [(one, "Gi0", "")]])[1] == {one: 2}
    # Another address by LLDP than by CDP, on one port: one device.
    assert _hear([[(one, "Gi0", "c1"), (two, "Gi0", "")], [(two, "Gi0", "")]])[1] == {one: 2}
    # No address on a port: its LLDP ID tells, else it's one of its own.
    assert _hear([[(one, "Gi0", "c1")], [(two, "Gi0", "c2")], [("", "Gi1", "c2")]])[1] == {one: 1, two: 2}
    assert _hear([[(one, "Gi0", "")], [(two, "Gi0", "")], [("", "Gi0", "")]])[1] == {one: 1, two: 1, "": 1}
    # An address several give tells nothing: their IDs do.
    assert len([n for n in _hear([[(one, "Gi0", "c1")], [(one, "Gi0", "c2")], [(two, "Gi0", "c3")]])[0].nodes
                if n.startswith("n:")]) == 3


def test_a_read_access_point_keeps_only_the_ports_of_its_address():
    ap = SwitchInfo("10.1.0.8", name="AP-1", model="AIR-CAP1602I")
    rows = [[("10.1.0.8", "Gi0", "")], [("10.1.0.9", "Gi0", "")], [("10.1.0.8", "Gi0", "")]]
    assert _hear(rows, ap)[1] == {"10.1.0.8": 2, "10.1.0.9": 1}


def test_a_switch_giving_another_address_on_each_link_stays_one():
    rows = [[("10.1.0.8", "Gi0/1", "")], [("10.1.0.9", "Gi0/2", "")]]
    topo, _ = _hear(rows, classify=lambda name, platform: "switch")
    assert len(topo.nodes) == 3


@pytest.mark.parametrize("remote", ["eth0", "mac"])
def test_silent_access_points_of_a_read_ones_name_are_told_by_their_id(remote):
    core = _switch("10.0.0.1", "core", [
        Neighbor(n, f"Gi0/{n}", "Ruijie", remote if remote == "eth0" else f"m{n}", "10.44.77.254", "", "LLDP", f"c{n}")
        for n in (1, 2)], ports=[(1, "Gi0/1"), (2, "Gi0/2")])
    ap = SwitchInfo("10.0.0.71", name="Ruijie", model="RG-RAP2200(E)")
    topo = tv.build_topology([core, ap], neighbor_kind, {"10.0.0.71": tv.Placed("10.0.0.1", 1, "Ruijie")})
    assert _ports_of(topo, "sw:10.0.0.1") == {"sw:10.0.0.71": ["Gi0/1"], "n:ruijie@c2": ["Gi0/2"]}


@pytest.mark.parametrize("serials, nodes", [
    (("FOC1932X0AB", "FOC1932X0AB"), 3), (("FOC1932X0AB, FOC1932X0CD",) * 2, 3),
    (("FOC1932X0AB", "FOC1932X0CD"), 4),
    # What's there when none was set doesn't tell.
    *(((none, none), 4) for none in ("", "N/A", "Not Specified", "0000000000", "0123456789", "1234567890",
                                     "SN12345678", "N/A, N/A"))])
def test_a_switch_read_at_two_addresses_is_told_by_its_serial(serials, nodes):
    cores = [_switch(f"10.0.{n}.1", "core", []) for n in (0, 1)]
    for info, serial in zip(cores, serials):
        info.serial = serial
    acc = _switch("10.0.0.2", "acc1", [Neighbor(1, "Gi0/1", "core", "Gi0/1", "10.9.9.9", "", "LLDP")])
    topo = tv.build_topology([*cores, acc], neighbor_kind)
    assert len(topo.nodes) == nodes and topo.neighbors("sw:10.0.0.2") == [
        "sw:10.0.0.1" if nodes == 3 else "n:core@10.0.0.2/1"]


def test_a_switch_whose_read_was_stopped_is_followed_again(topology_window, monkeypatch):
    acc2 = Neighbor(4, "Gi1/0/4", "acc2", "Gi0/49", "10.0.0.3", "cisco WS-C2960X", "CDP")
    for ip in ("10.0.0.1", "10.0.0.2"):
        _FakeRead.INFOS[ip].neighbors.append(acc2)
    answer = _FakeRead.start
    monkeypatch.setattr(_FakeRead, "start", lambda self: answer(self) if self.ip == "10.0.0.1"
                        else _FakeRead.started.append(self.ip))
    w = topology_window
    w.start()
    assert list(w._reading) == ["10.0.0.2", "10.0.0.3"]
    w.stop()
    monkeypatch.setattr(_FakeRead, "start", answer)
    w.read_also("10.0.0.2")  # it hears acc2, which is to be read after all
    assert _FakeRead.started.count("10.0.0.3") == 2


def test_stopped_before_the_first_switch_answers(topology_window, monkeypatch):
    monkeypatch.setattr(_FakeRead, "start", lambda self: None)
    w = topology_window
    w.start()
    w.stop()
    assert w.status.text() == "Stopped before any switch answered"


@pytest.fixture
def silent_reads(topology_window, monkeypatch):
    """The window, with reads that don't end till the function given is called."""
    answer = _FakeRead.start
    monkeypatch.setattr(_FakeRead, "start", lambda self: _FakeRead.started.append(self.ip))
    return topology_window, lambda: monkeypatch.setattr(_FakeRead, "start", answer)


def test_switches_left_by_a_stop_keep_to_the_limit(silent_reads):
    w, answer = silent_reads
    w.host.setText("10.0.0.1, 10.0.0.2, 10.0.0.3")
    w.start()
    w.stop()
    w.max_switches.setValue(2)
    answer()
    w.read_also("10.0.0.1")
    assert set(w._asked) == {"10.0.0.1", "10.0.0.2"} and w.view.skipped == {"10.0.0.3"}


def test_switches_left_by_stops_are_read_once(silent_reads):
    w, answer = silent_reads
    w.host.setText("10.0.0.1, 10.0.0.2")
    w.start()
    w.stop()
    w.read_also("10.0.0.2")  # picked by hand, and stopped again
    w.stop()
    answer()
    _FakeRead.started = []
    w.read_also("10.0.0.2")
    assert sorted(_FakeRead.started) == ["10.0.0.1", "10.0.0.2"] and not w._stopped


def test_discover_forgets_the_switches_a_stop_left(silent_reads):
    w, answer = silent_reads
    w.host.setText("10.8.8.8")
    w.start()
    w.stop()
    answer()
    _FakeRead.started = []
    w.host.setText("10.0.0.1")
    w.start()
    assert _FakeRead.started == ["10.0.0.1", "10.0.0.2"]


def test_a_line_to_the_frames_inside_keeps_clear_of_the_devices_it_passes(qapp):
    """A switch with an access point, a last switch and one with more under
    it: the line to the switches ran along the access point's edge, and on
    down in line with its own."""
    def hears(number, name, ip, platform="cisco WS-C2960X"):
        return Neighbor(number, f"Gi1/0/{number}", name, "Gi0/1", ip, platform, "CDP")

    def ap(number):
        return hears(number, f"AP-{number}", f"10.1.0.{number}", "cisco AIR-CAP1602I")
    infos = [
        _switch("10.0.0.1", "core", [hears(1, "law1", "10.0.0.2"), hears(2, "shop", "10.0.0.5")]),
        _switch("10.0.0.2", "law1", [ap(3), hears(4, "last", "10.0.0.3"), hears(5, "law2", "10.0.0.4")]),
        _switch("10.0.0.3", "last", []),
        _switch("10.0.0.4", "law2", [ap(6), ap(7)]),
        _switch("10.0.0.5", "shop", [ap(8)])]
    view = tv.TopologyView()
    view.set_topology(tv.build_topology(infos, neighbor_kind))
    view.set_grouped(True)
    group = next(g for g in view.groups if g.head == "sw:10.0.0.2")
    device = view.rects["n:ap-3"]
    assert group.down.x() - device.right() >= 20 and group.down.y() - device.bottom() >= 20
    assert group.rect.right() > group.down.x()
    more, last = sorted(group.inside, key=lambda g: g.rect.left())
    assert more.head == "sw:10.0.0.4" and list(last.rects) == ["sw:10.0.0.3"]
    assert last.rect.left() + last.columns[0][0] > device.right()  # not under its line
