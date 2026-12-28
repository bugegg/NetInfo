"""Finding a client's switch port (ping/client_finder.py) and the Topology
window's search for it."""

from __future__ import annotations

import pytest
from PyQt6.QtCore import QObject, pyqtSignal
from test_main_window import qapp, window  # noqa: F401
from test_switch_ports import MAC_PC, _i, agent  # noqa: F401
from test_topology import _access, _core, _FakeRead, topology_window  # noqa: F401

from NetInfoView.ping import ber, client_finder as cf, snmp_arp, switch_ports as sp
from NetInfoView.ping.switch_ports import SwitchInfo
from NetInfoView.ui import topology_view as tv

PC = "3C:52:82:0A:10:2B"
OTHER = "00:11:22:33:44:55"
CORE, ACCESS = "10.0.0.1", "10.0.0.2"


@pytest.mark.parametrize("text, client", [
    ("10.0.0.5", ("10.0.0.5", "")), (" 10.0.0.5 ", ("10.0.0.5", "")),
    ("3c:52:82:0a:10:2b", ("", PC)), ("3C-52-82-0A-10-2B", ("", PC)),
    ("3c52.820a.102b", ("", PC)), ("3c52820a102b", ("", PC)), ("3c52-820a-102b", ("", PC)),
    ("10.0.0", None), ("10.0.0.500", None), ("3c:52:82", None), ("SW-01", None), ("", None),
])
def test_parse_client(text, client):
    assert cf.parse_client(text) == client


def _tables():
    return {
        CORE: cf.ClientTables({"10.0.5.5": PC}, {(PC, 30): 2, (OTHER, 30): 2}, {2: "Gi1/0/2"}),
        ACCESS: cf.ClientTables({}, {(PC, 30): 7, (OTHER, 30): 49}, {7: "Gi0/7", 49: "Gi0/49"}),
    }


TOWARDS = {(CORE, 2): ACCESS, (ACCESS, 49): CORE}


def test_the_port_that_leads_to_no_other_switch_is_the_clients():
    first, second = cf.locate(PC, _tables(), TOWARDS)
    assert (first.switch, first.port, first.vlan, first.macs, first.towards) == (
        ACCESS, "Gi0/7", 30, 1, "")
    assert second.towards == ACCESS


def test_only_seen_on_an_uplink_says_where_to():
    tables = _tables()
    del tables[ACCESS].fdb[PC, 30]
    (spot,) = cf.locate(PC, tables, TOWARDS)
    assert (spot.switch, spot.towards) == (CORE, ACCESS)


def test_an_ip_two_switches_disagree_on_is_the_mac_thats_on_a_port():
    tables = _tables()
    tables[CORE].arp["10.0.5.5"] = "AA:AA:AA:AA:AA:AA"  # an old entry
    tables[ACCESS].arp["10.0.5.5"] = PC
    result = cf._look_up("10.0.5.5", "", tables, TOWARDS)
    assert result.mac == PC and result.spots[0].port == "Gi0/7"


def test_find_reads_again_only_when_not_in_the_known_tables(monkeypatch):
    read = []
    monkeypatch.setattr(cf, "read_tables", lambda info, cancelled, **_: read.append(info.ip) or _tables()[info.ip])
    monkeypatch.setattr(cf, "_nudge", lambda ip: None)
    monkeypatch.setattr(cf.arp, "lookup", lambda ip, force_refresh=False: "")
    monkeypatch.setattr(cf.arp, "find_ip", lambda macs: "")
    asked = []
    monkeypatch.setattr(cf.snmp_arp, "lookup_many",
                        lambda ips, routers, community: asked.append(routers) or {"10.0.9.9": PC})
    switches = [SwitchInfo(CORE), SwitchInfo(ACCESS)]
    result = cf.find("", PC, switches, TOWARDS, known=_tables())
    assert not read and result.ip == "10.0.5.5" and result.spots[0].switch == ACCESS
    # Not in any switch's ARP table: the routers'.
    result = cf.find("10.0.9.9", "", switches, TOWARDS, known=_tables(), routers=["10.0.9.1"])
    assert sorted(read) == [CORE, ACCESS] and asked == [["10.0.9.1"]]
    assert result.mac == PC and result.spots[0].port == "Gi0/7"


def test_read_tables_over_snmp(agent):  # noqa: F811
    agent["mib"][snmp_arp.ARP_TABLE_OID + (100, 10, 0, 5, 5)] = (ber.OCTET_STRING, MAC_PC)
    info = sp.fetch("127.0.0.1", ["s3cret"], timeout=1, port=agent["port"], macs=False)
    tables = cf.read_tables(info, timeout=1, port=agent["port"])
    assert tables.arp == {"10.0.5.5": PC}
    assert tables.fdb[PC, 30] == 2 and tables.names[2] == "Gi1/0/2"


class _FakeFind(QObject):
    found = pyqtSignal(object)
    failed = pyqtSignal(str)
    finished = pyqtSignal()
    calls: list = []

    def __init__(self, ip, mac, switches, towards, **options):
        super().__init__()
        self.args = ip, mac, towards
        _FakeFind.calls.append(self)

    def start(self):
        ip, mac, towards = self.args
        self.found.emit(cf._look_up(ip, mac, _tables(), towards))

    def stop(self):
        pass

    def isRunning(self):
        return False


def test_window_finds_a_clients_port(topology_window, monkeypatch):  # noqa: F811
    from NetInfoView.ui import topology_window as tw
    monkeypatch.setattr(tw, "ClientFindThread", _FakeFind)
    _FakeFind.calls = []
    w = topology_window
    search, button = w.devices.search, w.devices.find_button
    search.setText("10.0.5.5")
    assert button.isHidden()  # nothing discovered to look on yet
    w.start()
    assert not button.isHidden()
    search.returnPressed.emit()
    assert _FakeFind.calls[0].args[2] == TOWARDS
    text = w.detail.text()
    assert w.detail_title.text() == "10.0.5.5"
    assert "acc1" in text and "Gi0/7" in text and PC in text
    assert w.view.current == "sw:10.0.0.2" == w.devices.current()
    w.open_button.click()
    assert w.opened == ["10.0.0.2"]
    # By MAC, however it's written; one that's nowhere says so.
    search.setText("3c52.820a.102b")
    button.click()
    assert "Gi0/7" in w.detail.text() and "10.0.5.5" in w.detail.text()
    search.setText("02:00:00:00:00:01")
    button.click()
    assert "The core hasn" in w.detail.text() and w.open_button.isHidden()
    # A device's own address picks it, as before; a name offers no search.
    search.setText("10.0.0.254")
    search.returnPressed.emit()
    assert w.detail_title.text() == "fw1" and len(_FakeFind.calls) == 3
    search.setText("acc")
    assert button.isHidden()


def test_find_many_reads_the_switches_once(monkeypatch):
    read = []
    monkeypatch.setattr(cf, "read_tables", lambda info, cancelled, **_: read.append(info.ip) or _tables()[info.ip])
    monkeypatch.setattr(cf, "_nudge", lambda ip: None)
    monkeypatch.setattr(cf.arp, "lookup", lambda ip, force_refresh=False: "")
    monkeypatch.setattr(cf.snmp_arp, "lookup_many", lambda ips, routers, community: {"10.0.9.9": OTHER})
    results = cf.find_many(["10.0.5.5", "10.0.9.9", "10.0.9.8"],
                           [SwitchInfo(CORE), SwitchInfo(ACCESS)], TOWARDS)
    assert sorted(read) == [CORE, ACCESS]
    assert results["10.0.5.5"].spots[0].port == "Gi0/7"
    assert results["10.0.9.9"].mac == OTHER and not results["10.0.9.8"].spots


AP_MACS = {f"10.0.0.7{n}": f"02:00:00:00:00:0{n}" for n in range(1, 6)}


class _FakeFindMany(_FakeFind):
    calls: list = []
    hold = False

    def __init__(self, ips, switches, towards, **options):
        QObject.__init__(self)
        self.args = ips, switches, towards
        _FakeFindMany.calls.append(self)

    def start(self):
        if _FakeFindMany.hold:
            return
        ips, _, towards = self.args
        m = AP_MACS
        tables = {
            CORE: cf.ClientTables(m | {"10.0.0.60": OTHER}, {(mac, 1): 2 for mac in m.values()}, {2: "Gi1/0/2"}),
            ACCESS: cf.ClientTables({}, {
                (m["10.0.0.71"], 1): 11, (m["10.0.0.72"], 1): 12,
                (m["10.0.0.73"], 1): 13, (OTHER, 1): 13,
                (m["10.0.0.74"], 1): 49}, {11: "Gi0/11", 12: "Gi0/12", 13: "Gi0/13", 49: "Gi0/49"})}
        self.found.emit({ip: cf._look_up(ip, "", tables, towards) for ip in ips})


@pytest.fixture
def ap_window(topology_window, monkeypatch):  # noqa: F811
    from NetInfoView.ui import topology_window as tw
    monkeypatch.setattr(tw, "ClientsFindThread", _FakeFindMany)
    _FakeFindMany.calls, _FakeFindMany.hold = [], False
    acc = _FakeRead.INFOS[ACCESS]
    acc.ports += [sp.PortInfo(i, f"Gi0/{i}", oper_up=True, number=i) for i in (11, 12, 13)]
    acc.neighbors += [
        sp.Neighbor(12, "GigabitEthernet0/12", "AP3-101", "", "10.44.77.254", "", "LLDP"),
        sp.Neighbor(13, "GigabitEthernet0/13", "AP1-101", "", "10.0.0.60", "", "LLDP")]
    for ip in AP_MACS:
        _FakeRead.INFOS[ip] = SwitchInfo(ip, name="Ruijie", model="RG-RAP2200(E)")
    w = topology_window
    w.follow.setChecked(False)
    w.host.setText(", ".join([CORE, ACCESS, *AP_MACS]))
    return w


def test_window_places_unheard_access_points_by_mac(ap_window):
    w = ap_window
    w.start()
    topo = w.view.topology
    assert not w.busy and len(_FakeFindMany.calls) == 1
    assert [info.ip for info in _FakeFindMany.calls[0].args[1]] == [CORE, ACCESS]
    acc = f"sw:{ACCESS}"

    def port(ip):
        return next(e.label(acc) for e in topo.edges if {e.a, e.b} == {acc, f"sw:{ip}"})
    assert port("10.0.0.71") == "Gi0/11"
    assert topo.nodes["sw:10.0.0.71"].protocol == tv.MAC_TABLE
    dashed = {e.a if e.b == acc else e.b for e in topo.edges if e.by_mac}
    assert dashed == {"sw:10.0.0.71", "sw:10.0.0.73"}  # the other's is LLDP's own
    # The one heard on the port with a made-up address is the same one.
    node = topo.nodes["sw:10.0.0.72"]
    assert port("10.0.0.72") == "Gi0/12" and (node.name, node.protocol) == ("AP3-101", "LLDP")
    assert "n:ap3-101" not in topo.nodes
    # One heard there that has an address of its own isn't.
    assert port("10.0.0.73") == "Gi0/13"
    assert topo.nodes["sw:10.0.0.73"].name == "Ruijie" and "n:ap1-101" in topo.nodes
    # Only learned towards another switch, or on none: left alone.
    assert not topo.neighbors("sw:10.0.0.74") and not topo.neighbors("sw:10.0.0.75")
    w._clicked(topo.nodes["sw:10.0.0.71"])
    assert "Gi0/11" in w.detail.text() and "MAC address table" in w.detail.text()


def test_window_placing_can_be_stopped(ap_window):
    w = ap_window
    _FakeFindMany.hold = True
    w.start()
    assert w.busy and "unlinked devices" in w.status.text()
    w.button.click()
    assert not w.busy and "Discovery complete" in w.status.text()


def test_port_towards():
    tables = cf.ClientTables({}, {("a", 1): 5, ("b", 1): 5, ("b", 2): 5, ("c", 1): 6, ("d", 1): 6, ("e", 1): 6})
    assert cf.port_towards({"a", "b", "c"}, tables) == 5
    assert cf.port_towards({"z"}, tables) == 0


def test_window_links_unheard_switches_by_mac_dashed(topology_window, monkeypatch):  # noqa: F811
    """core - s1 - s2, neither heard by any other, and an access point on s2."""
    from NetInfoView.ui import topology_window as tw
    s1, s2, ap = "10.0.0.51", "10.0.0.52", "10.0.0.71"
    mac = {CORE: "c", ACCESS: "a", s1: "s1", s2: "s2", ap: "ap"}
    tables = {
        CORE: cf.ClientTables(dict(mac), {("a", 1): 2, ("s1", 1): 3, ("s2", 1): 3, ("ap", 1): 3}, {3: "Gi1/0/3"}),
        ACCESS: cf.ClientTables({}, {(m, 1): 49 for m in ("c", "s1", "s2", "ap")}, {}),
        s1: cf.ClientTables({}, {("c", 1): 24, ("a", 1): 24, ("s2", 1): 1, ("ap", 1): 1}, {}),
        # Fewer on its uplink than the core has on its port: still not under it.
        s2: cf.ClientTables({}, {("c", 1): 24, ("s1", 1): 24, ("ap", 1): 5, ("s2", 1): 9}, {})}

    class Fake(_FakeFindMany):
        def start(self):
            ips, _, towards = self.args
            self.found.emit({ip: cf._look_up(ip, "", tables, towards) for ip in ips})
    monkeypatch.setattr(tw, "ClientsFindThread", Fake)
    for ip in (s1, s2):
        info = _FakeRead.INFOS[ip] = SwitchInfo(ip, name="Ruijie", model="RG-NBS3300-16MG4XS-HP")
        info.ports = [sp.PortInfo(i, f"Gi0/{i}", oper_up=True, number=i) for i in (1, 5, 24)]
    _FakeRead.INFOS[ap] = SwitchInfo(ap, name="Ruijie", model="RG-RAP2200(E)")
    w = topology_window
    w.follow.setChecked(False)
    w.host.setText(", ".join([CORE, ACCESS, s2, s1, ap]))
    options = []
    monkeypatch.setattr(Fake, "__init__", lambda self, *a, **o: options.append(o) or _FakeFindMany.__init__(self, *a, **o))
    w.start()
    assert options[0]["start"] == [CORE, s2, s1]  # not the linked one
    topo = w.view.topology
    dashed = {(e.a[3:], e.b[3:]): e for e in topo.edges if e.by_mac}
    assert set(dashed) == {(CORE, s1), (s1, s2), (s2, ap)}
    assert dashed[CORE, s1].label(f"sw:{CORE}") == "Gi1/0/3 ↔ Gi0/24"
    assert dashed[s1, s2].label(f"sw:{s1}") == "Gi0/1 ↔ Gi0/24"
    assert not next(e for e in topo.edges if {e.a, e.b} == {f"sw:{CORE}", f"sw:{ACCESS}"}).by_mac
    w._link_clicked(dashed[CORE, s1])
    assert "Dashed" in w.detail.text()
    w.view.grab()  # draws


def test_find_from_the_core_reads_only_the_way_down(monkeypatch):
    far = "10.0.0.3"  # another access switch: never asked
    read = []

    def read_tables(info, cancelled, with_arp=True):
        read.append((info.ip, with_arp))
        return _tables()[info.ip]
    monkeypatch.setattr(cf, "read_tables", read_tables)
    monkeypatch.setattr(cf, "_nudge", lambda ip: None)
    monkeypatch.setattr(cf.arp, "lookup", lambda ip, force_refresh=False: "")
    monkeypatch.setattr(cf.snmp_arp, "lookup_many", lambda ips, routers, community: {})
    switches = [SwitchInfo(CORE), SwitchInfo(ACCESS), SwitchInfo(far)]
    result = cf.find("10.0.5.5", "", switches, TOWARDS, start=[CORE])
    assert read == [(CORE, True), (ACCESS, False)]  # the ARP table only of the core
    assert (result.spots[0].switch, result.spots[0].port) == (ACCESS, "Gi0/7")
    # What was read a moment ago isn't again, where it had the client.
    read.clear()
    result = cf.find("10.0.5.5", "", switches, TOWARDS, known={CORE: _tables()[CORE]}, start=[CORE])
    assert read == [(ACCESS, False)] and set(result.tables) == {CORE, ACCESS}
    # Not known to the core: it stops there.
    read.clear()
    assert not cf.find("10.0.9.9", "", switches, TOWARDS, start=[CORE]).spots
    assert read == [(CORE, True)]


def test_window_traces_from_the_core_and_offers_every_switch(topology_window, monkeypatch):  # noqa: F811
    from NetInfoView.ui import topology_window as tw
    starts = []

    class Fake(_FakeFind):
        def __init__(self, *args, **options):
            super().__init__(*args, **options)
            starts.append(options["start"])
    monkeypatch.setattr(tw, "ClientFindThread", Fake)
    w = topology_window
    w.start()
    w.find_client("10.0.5.5", "")
    assert starts == [[CORE]] and "Gi0/7" in w.detail.text() and "Search every" not in w.detail.text()
    w.find_client("", "02:00:00:00:00:01")
    assert "The core hasn" in w.detail.text() and "Search every switch" in w.detail.text()
    w.detail.linkActivated.emit("all")
    assert starts[-1] == [] and "Not on any port" in w.detail.text()
    assert "Search every" not in w.detail.text()


def test_find_many_from_the_core_reads_only_the_ways_down(monkeypatch):
    far = "10.0.0.3"
    read = []

    def read_tables(info, cancelled, with_arp=True):
        read.append((info.ip, with_arp))
        return _tables()[info.ip]
    monkeypatch.setattr(cf, "read_tables", read_tables)
    monkeypatch.setattr(cf, "_nudge", lambda ip: None)
    monkeypatch.setattr(cf.arp, "lookup", lambda ip, force_refresh=False: "")
    monkeypatch.setattr(cf.snmp_arp, "lookup_many", lambda ips, routers, community: {"10.0.9.9": OTHER})
    results = cf.find_many(["10.0.5.5", "10.0.9.9"], [SwitchInfo(ip) for ip in (CORE, ACCESS, far)],
                           TOWARDS, start=[CORE])
    assert read == [(CORE, True), (ACCESS, False)]
    assert results["10.0.5.5"].spots[0].port == "Gi0/7" and results["10.0.9.9"].mac == OTHER
