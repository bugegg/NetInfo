"""Switch Panel: a switch's front panel over SNMP (ping/switch_ports.py) and
its window (ui/switch_panel_window.py)."""

import socket
import threading
import time

import pytest
from PyQt6.QtWidgets import QLabel

from NetInfoView.ping import ber, switch_ports as sp
from NetInfoView.ping.snmp_arp import decode_oid, encode_oid
from test_main_window import window, qapp, _entries_with_statuses  # noqa: F401

OCTET, INT = ber.OCTET_STRING, ber.INTEGER
GAUGE, TICKS, COUNTER = 0x42, 0x43, 0x41
MAC_PC = bytes.fromhex("3c52820a102b")
MAC_PHONE = bytes.fromhex("001122334455")


def _i(value: int, tag: int = INT) -> tuple[int, bytes]:
    raw = value.to_bytes(max(1, (value.bit_length() + 8) // 8), "big", signed=tag == INT)
    return tag, raw


def _s(text: str) -> tuple[int, bytes]:
    return OCTET, text.encode()


def switch_mib(cisco: bool = False) -> dict:
    """A 12-port switch, Gi1/0/1-12 plus uplinks Te1/1/1-2, and a Vlan1
    and a management port that aren't on the panel."""
    object_id = (1, 3, 6, 1, 4, 1, 9, 1, 2694) if cisco else (1, 3, 6, 1, 4, 1, 4881, 1)
    mib = {
        sp.SYS_DESCR: _s("Cisco IOS Software" if cisco else "Ruijie"),
        sp.SYS_OBJECT_ID: (ber.OID, encode_oid(object_id)),
        sp.SYS_UPTIME: _i(100 * 7200, TICKS),
        sp.SYS_NAME: _s("HQ-3F-SW02"),
        (1, 3, 6, 1, 2, 1, 47, 1, 1, 1, 1, 5, 1): _i(3),
        (1, 3, 6, 1, 2, 1, 47, 1, 1, 1, 1, 11, 1): _s("FOC1234X0AB"),
        (1, 3, 6, 1, 2, 1, 47, 1, 1, 1, 1, 13, 1): _s("C9200-48P"),
    }
    interfaces = {i: (f"GigabitEthernet1/0/{i}", f"Gi1/0/{i}", 6) for i in range(1, 13)}
    interfaces[49] = ("TenGigabitEthernet1/1/1", "Te1/1/1", 6)
    interfaces[50] = ("TenGigabitEthernet1/1/2", "Te1/1/2", 6)
    interfaces[100] = ("Vlan1", "Vl1", 53)
    interfaces[101] = ("GigabitEthernet0/0", "Gi0/0", 6)
    for index, (descr, name, kind) in interfaces.items():
        mib[sp.IF_DESCR + (index,)] = _s(descr)
        mib[sp.IF_NAME + (index,)] = _s(name)
        mib[sp.IF_TYPE + (index,)] = _i(kind)
        mib[sp.IF_ADMIN + (index,)] = _i(2 if index == 7 else 1)
        mib[sp.IF_OPER + (index,)] = _i(1 if index in (2, 3, 29, 49) else 2)
        mib[sp.IF_HIGH_SPEED + (index,)] = _i(10000 if index >= 49 else 1000, GAUGE)
        mib[sp.IF_LAST_CHANGE + (index,)] = _i(100 * 3600, TICKS)
        mib[sp.IF_ALIAS + (index,)] = _s("ACC desk" if index == 2 else "")
        mib[sp.BASE_PORT_IF_INDEX + (index,)] = _i(index)
        mib[sp.DUPLEX + (index,)] = _i(3)
    mib[sp.IF_IN_ERRORS + (3,)] = _i(5, COUNTER)
    if cisco:
        mib[sp.CISCO_VM_VLAN + (2,)] = _i(30)
        mib[sp.CISCO_TRUNKING + (49,)] = _i(1)
        mib[sp.CISCO_VTP_VLAN_STATE + (1, 30)] = _i(1)
        mib[sp.CDP_DEVICE_ID + (49, 1)] = _s("core-sw1")
        mib[sp.CDP_DEVICE_PORT + (49, 1)] = _s("Te1/0/48")
        mib[sp.CDP_ADDRESS + (49, 1)] = (OCTET, bytes([10, 0, 0, 1]))
    else:
        mib[sp.DOT1Q_PVID + (2,)] = _i(30)
        mib[sp.DOT1Q_FDB_PORT + (30, *MAC_PC)] = _i(2)
        mib[sp.DOT1Q_FDB_PORT + (30, *MAC_PHONE)] = _i(3)
        mib[sp.LLDP_LOC_PORT_DESC + (49,)] = _s("Te1/1/1")
        mib[sp.LLDP_REM_SYS_NAME + (0, 49, 1)] = _s("core-sw1")
        mib[sp.LLDP_REM_PORT_DESC + (0, 49, 1)] = _s("Te1/0/48")
        mib[sp.LLDP_REM_CHASSIS_ID + (0, 49, 1)] = (ber.OCTET_STRING, bytes.fromhex("00aabbccdd01"))
        mib[sp.LLDP_REM_MAN_ADDR + (0, 49, 1, 1, 4, 10, 0, 0, 1)] = _i(2)
        mib[sp.LLDP_REM_MAN_ADDR + (0, 49, 1, 2, 16) + (0,) * 16] = _i(2)  # IPv6: skipped
    return mib


@pytest.fixture
def agent():
    """A fake SNMP agent answering GET, GETNEXT and GETBULK from `mib`, to
    community "s3cret" (and "s3cret@<vlan>" from `contexts`)."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    state = {"mib": switch_mib(), "contexts": {}}

    def serve():
        while True:
            try:
                message, peer = sock.recvfrom(65535)
            except OSError:
                return
            _, start, end = ber.read(message)
            (_, v_start, v_end), (_, c_start, c_end), (pdu_tag, p_start, p_end) = list(
                ber.children(message, start, end))
            community = message[c_start:c_end].decode()
            mib = state["mib"] if community == "s3cret" else state["contexts"].get(community)
            if mib is None:
                continue
            ordered = sorted(mib)
            (_, id_start, id_end), _, (_, r_start, r_end), (_, b_start, b_end) = list(
                ber.children(message, p_start, p_end))
            repetitions = ber.decode_int(message, r_start, r_end)
            binds = b""
            for _, bind_start, bind_end in ber.children(message, b_start, b_end):
                (_, o_start, o_end), _ = ber.children(message, bind_start, bind_end)
                oid = decode_oid(message[o_start:o_end])
                if pdu_tag == 0xA0:
                    rows = [(oid, mib.get(oid, (0x81, b"")))]
                else:
                    after = [o for o in ordered if o > oid]
                    count = repetitions if pdu_tag == 0xA5 else 1
                    rows = [(o, mib[o]) for o in after[:count]] or [(oid, (0x82, b""))]
                for found, (tag, value) in rows:
                    binds += ber.encode(ber.SEQUENCE, ber.encode(ber.OID, encode_oid(found))
                                        + ber.encode(tag, value))
            pdu = ber.encode(0xA2, ber.encode_int(ber.decode_int(message, id_start, id_end))
                             + ber.encode_int(0) + ber.encode_int(0) + ber.encode(ber.SEQUENCE, binds))
            try:
                sock.sendto(ber.encode(ber.SEQUENCE, message[v_start - 2:v_end]
                                       + ber.encode(OCTET, community.encode()) + pdu), peer)
            except OSError:
                if sock.fileno() == -1:  # the test ended, and closed it, meanwhile
                    return
                raise

    threading.Thread(target=serve, daemon=True).start()
    state["port"] = sock.getsockname()[1]
    yield state
    sock.close()


def _fetch(agent, communities=("wrong", "s3cret")):
    return sp.fetch("127.0.0.1", list(communities), timeout=0.3, port=agent["port"])


def test_reads_the_front_panel(agent):
    info = _fetch(agent)
    assert not info.error and info.community == "s3cret" and info.version == sp.VERSION_2C
    assert (info.name, info.model, info.serial) == ("HQ-3F-SW02", "C9200-48P", "FOC1234X0AB")
    names = [p.name for p in info.ports]
    assert names[:12] == [f"Gi1/0/{i}" for i in range(1, 13)]
    assert names[12:] == ["Te1/1/1", "Te1/1/2"]  # Vlan1 and Gi0/0 aren't on the panel
    ports = {p.number if not p.uplink_group else 100 + p.number: p for p in info.ports}
    assert [p.uplink_group for p in info.ports] == [False] * 12 + [True, True]
    assert ports[2].state == sp.CONNECTED and ports[2].vlan == 30 and ports[2].alias == "ACC desk"
    assert ports[2].macs == ["3C:52:82:0A:10:2B"]
    assert ports[2].speed_mbps == 1000 and ports[2].duplex == "full"
    assert ports[2].changed_ago == 3600
    assert ports[3].in_errors == 5
    assert ports[1].state == sp.NOT_CONNECTED and ports[1].speed_mbps == 0
    assert ports[7].state == sp.DISABLED
    assert ports[101].neighbor == "core-sw1 (Te1/0/48)" and ports[101].state == sp.UPLINK
    assert ports[101].neighbor_ip == "10.0.0.1" and ports[2].neighbor_ip == ""


def test_mac_table_lists_every_mac_with_its_vlan(agent):
    agent["mib"][sp.DOT1Q_FDB_PORT + (1, 0, 0, 0, 0, 0, 9)] = _i(100)  # learned on Vlan1 (CPU)
    info = _fetch(agent)
    assert [(r.port, r.vlan, r.mac) for r in info.mac_table] == [
        ("Gi1/0/2", 30, "3C:52:82:0A:10:2B"),
        ("Gi1/0/3", 30, "00:11:22:33:44:55"),
        ("Vl1", 1, "00:00:00:00:00:09"),  # not a panel port: named from ifName
    ]


def test_falls_back_to_v1_getnext(agent, monkeypatch):
    monkeypatch.setattr(sp.Session, "walk", _v1_only(sp.Session.walk))
    info = _fetch(agent)
    assert len(info.ports) == 14


def _v1_only(walk):
    def wrapped(self, base, community=None):
        self.version = sp.VERSION_1
        return walk(self, base, community)
    return wrapped


def test_cisco_vlan_trunk_cdp_and_per_vlan_mac_table(agent):
    agent["mib"] = switch_mib(cisco=True)
    agent["contexts"]["s3cret@30"] = {
        sp.BASE_PORT_IF_INDEX + (5,): _i(2),
        sp.DOT1D_FDB_PORT + tuple(MAC_PC): _i(5),
    }
    agent["mib"][sp.DOT1D_FDB_PORT + tuple(MAC_PHONE)] = _i(3)  # VLAN 1's own table
    info = _fetch(agent)
    ports = {p.name: p for p in info.ports}
    assert ports["Gi1/0/2"].vlan == 30 and ports["Gi1/0/2"].macs == ["3C:52:82:0A:10:2B"]
    assert [(r.port, r.vlan, r.mac) for r in info.mac_table] == [
        ("Gi1/0/2", 30, "3C:52:82:0A:10:2B"), ("Gi1/0/3", 1, "00:11:22:33:44:55")]
    assert ports["Te1/1/1"].trunk and ports["Te1/1/1"].neighbor == "core-sw1 (Te1/0/48)"
    assert ports["Te1/1/1"].neighbor_ip == "10.0.0.1"  # from CDP


def test_no_answer_says_why(agent):
    info = _fetch(agent, ["wrong"])
    assert info.error.startswith("No SNMP answer") and not info.ports


@pytest.mark.parametrize("name, parts", [
    ("Gi1/0/29", ("gi", [1, 0, 29])),
    ("GigabitEthernet 0/1", ("gigabitethernet", [0, 1])),
    ("ge-0/0/3", ("ge-", [0, 0, 3])),
    ("5", ("", [5])),
    ("Vlan", None),
])
def test_split_name(name, parts):
    assert sp.split_name(name) == parts


def test_stack_members_and_hp_style_numbers():
    ports = [sp.PortInfo(if_index=i, name=n) for i, n in enumerate(
        ["Gi1/0/1", "Gi1/0/2", "Gi2/0/1", "Gi2/0/2", "Te2/1/1"], 1)]
    sp._place(ports)
    assert [(p.member, p.number, p.uplink_group) for p in ports] == [
        ("1", 1, False), ("1", 2, False), ("2", 1, False), ("2", 2, False), ("2", 1, True)]
    hp = [sp.PortInfo(if_index=i, name=str(i)) for i in range(1, 5)]
    sp._place(hp)
    assert {p.member for p in hp} == {""} and not any(p.uplink_group for p in hp)


def test_format_helpers():
    assert sp.format_speed(1000) == "1 Gbps" and sp.format_speed(100) == "100 Mbps"
    assert sp.format_speed(2500) == "2.5 Gbps" and sp.format_speed(0) == ""
    assert sp.format_ago(90) == "1 min ago" and sp.format_ago(3 * 3600 + 120) == "3 h 2 min ago"
    assert sp.format_ago(None) == ""


def test_window_draws_the_panel_and_shows_a_clicked_port(qapp, agent):
    from NetInfoView.ui.switch_panel_window import SwitchPanelWindow
    w = SwitchPanelWindow("127.0.0.1", device_lookup=lambda mac: "ACC-PC-1 · 10.0.1.40"
                          if mac == "3C:52:82:0A:10:2B" else "")
    w.show_info(_fetch(agent))
    assert w.title.text() == "HQ-3F-SW02" and w.active.model.text() == "C9200-48P"
    assert w.subtitle.text() == "127.0.0.1 · Serial FOC1234X0AB"
    counts = {state: card.count.text() for state, card in w.stats.items()}
    assert counts == {sp.CONNECTED: "2", sp.UPLINK: "1", sp.ERROR: "0", sp.STORM: "0",
                      sp.NOT_CONNECTED: "10", sp.DISABLED: "1"}  # Gi1/0/3's old errors don't make it red
    port = next(p for p in w.info.ports if p.name == "Gi1/0/2")
    rect = next(r for r, p in w.panel._rects if p is port)
    from PyQt6.QtCore import QPointF, Qt
    from PyQt6.QtTest import QTest
    QTest.mouseClick(w.panel, Qt.MouseButton.LeftButton, pos=rect.center().toPoint())
    assert w.panel.current is port
    rows = w.detail_rows()
    assert rows["Device"] == "ACC-PC-1 · 10.0.1.40"
    assert rows["VLAN"] == "30" and rows["Description"] == "ACC desk"
    # In the tiles, so not among the fields too.
    assert not {"Speed", "Errors (total)", "Broadcast", "Duplex"} & set(rows)
    assert w.counts["Speed"].text() == "1 Gbps" and w.counts["Speed"].toolTip() == "Full duplex"
    assert w.port_title.text() == "Gi1/0/2"
    assert w.port_pill.text() == "Connected"
    assert w.panel.kinds == {49: "switch"}  # core-sw1 behind Te1/1/1
    assert w._kind_legend.count() == 1 and w._legend_shown[1:] == ("switch",)  # named below
    assert "ACC-PC-1" in w._tooltip(port)
    assert w.panel.port_at(QPointF(-5, -5)) is None
    # A refresh keeps the port selected.
    w.show_info(_fetch(agent))
    assert w.panel.current is not None and w.panel.current.name == "Gi1/0/2"
    w.close()


def test_window_mac_table_search_and_click(qapp, agent):
    from NetInfoView.ui.switch_panel_window import SwitchPanelWindow
    w = SwitchPanelWindow("127.0.0.1", device_lookup=lambda mac: "ACC-PC-1 · 10.0.1.40"
                          if mac == "3C:52:82:0A:10:2B" else "",
                          vendor_lookup=lambda mac: "Cisco" if mac.startswith("00:11") else "")
    w.show_info(_fetch(agent))
    assert w.mac_model.rowCount() == 2 and w.mac_count.text() == "2"
    for query, rows in (("3c52.820a", 1), ("3C-52-82-0A-10-2B", 1), ("acc-pc", 1),
                        ("cisco", 1), ("gi1/0/3", 1), ("acc desk", 1), ("30", 2), ("zzz", 0)):
        w.mac_search.setText(query)
        assert w.mac_proxy.rowCount() == rows, query
    assert w.mac_count.text() == "0 / 2"
    w.mac_search.setText("acc-pc")
    w._mac_clicked(w.mac_proxy.index(0, 0))
    assert w.panel.current.name == "Gi1/0/2"
    # Refresh keeps the search.
    w.show_info(_fetch(agent))
    assert w.mac_proxy.rowCount() == 1
    w.close()


def test_window_reports_no_answer(qapp, agent):
    from NetInfoView.ui.switch_panel_window import SwitchPanelWindow
    w = SwitchPanelWindow("127.0.0.1")
    w.show_info(_fetch(agent, ["wrong"]))
    assert "No SNMP answer" in w.status.text()
    w.close()


def test_menu_opens_switch_ports_for_the_selected_host(window, monkeypatch):
    from NetInfoView.ui import switch_panel_window
    started = []
    monkeypatch.setattr(switch_panel_window.SwitchPanelWindow, "start",
                        lambda self: started.append(self.host.text()))
    entries = _entries_with_statuses(window, "10.0.1.12")
    entries[0].ip_address = "10.0.1.12"
    entries[0].mac_address = "3c-52-82-0a-10-2b"
    entries[0].hostname = "ACC-PC-1"
    window._table.selectRow(0)
    window.action_switch_ports.trigger()
    opened = window.findChildren(switch_panel_window.SwitchPanelWindow)[-1]
    assert started == ["10.0.1.12"] and opened.host.text() == "10.0.1.12"
    assert window.action_switch_ports in window._table.actions()
    assert window._device_for_mac("3C:52:82:0A:10:2B") == "ACC-PC-1 · 10.0.1.12"
    assert window._device_for_mac("00:00:00:00:00:01") == ""
    opened.close()


@pytest.mark.parametrize("model, count", [
    ("WS-C2960S-24PS-L", 24), ("C9200-48P", 48), ("RG-NBS3300-16MG4XS-HP", 16),
    ("C9200L-24T-4X", 24), ("Ruijie", None), ("", None),
])
def test_model_port_count(model, count):
    assert sp.model_port_count(model) == count


def test_sfp_ports_named_like_copper_ones_are_uplinks():
    ports = [sp.PortInfo(if_index=i, name=f"Gi1/0/{i}") for i in range(1, 29)]
    sp._place(ports)
    sp.split_uplinks_by_model(ports, "WS-C2960S-24PS-L")
    assert [p.number for p in ports if p.uplink_group] == [25, 26, 27, 28]


def test_panel_puts_odd_ports_on_top_like_the_hardware(qapp):
    from NetInfoView.ui.switch_panel_window import PanelView
    ports = [sp.PortInfo(if_index=i, name=f"Gi1/0/{i}") for i in range(1, 29)]
    sp._place(ports)
    sp.split_uplinks_by_model(ports, "WS-C2960S-24PS-L")
    view = PanelView()
    view.set_ports(sp.SwitchInfo(ip="x", ports=ports))
    rect = {p.number + (100 if p.uplink_group else 0): r for r, p in view._rects}
    assert rect[1].y() == rect[3].y() < rect[2].y() == rect[4].y()
    assert rect[1].x() == rect[2].x() < rect[3].x()
    assert rect[24].x() < rect[125].x() and rect[125].y() < rect[126].y()


def test_switch_without_base_port_table_numbers_bridge_ports_as_ifindex(agent):
    # Ruijie: no dot1dBasePortIfIndex; its bridge ports are its ifIndexes.
    agent["mib"] = {oid: cell for oid, cell in switch_mib().items()
                    if oid[:len(sp.BASE_PORT_IF_INDEX)] != sp.BASE_PORT_IF_INDEX}
    ports = {p.name: p for p in _fetch(agent).ports}
    assert ports["Gi1/0/2"].macs == ["3C:52:82:0A:10:2B"] and ports["Gi1/0/2"].vlan == 30


def test_a_slow_table_is_read_in_smaller_bulks(agent, monkeypatch):
    sent = []
    real = sp.build_get_bulk

    def build(request_id, oid, community, repetitions):
        sent.append(repetitions)
        if repetitions > 2:  # too big: the agent never answers in time
            return real(request_id, oid, b"nobody", repetitions)
        return real(request_id, oid, community, repetitions)
    monkeypatch.setattr(sp, "build_get_bulk", build)
    opened = sp.open_session("127.0.0.1", ["s3cret"], 0.3, agent["port"])
    sock, session = opened
    with sock:
        rows = session.walk(sp.IF_NAME)
    assert len(rows) == 16 and sent[:3] == [40, 10, 2]


def test_window_runs_with_the_communities_typed(qapp, monkeypatch):
    from NetInfoView.ui import switch_panel_window
    asked = []

    class Thread:
        def __init__(self, ip, communities):
            asked.append((ip, communities))
            self.done = self

        def connect(self, slot):
            pass

        def start(self):
            pass
    monkeypatch.setattr(switch_panel_window, "SwitchPanelThread", Thread)
    monkeypatch.setattr(switch_panel_window, "track", lambda thread: thread)
    w = switch_panel_window.SwitchPanelWindow("10.0.0.1", ["s3cret", "public"])
    assert w.community.text() == "s3cret, public" and w.button.text() == "Run scan"
    w.community.setText(" other ,hq_ro ")
    w.button.click()
    assert asked == [("10.0.0.1", ["other", "hq_ro"])]
    w.sections["10.0.0.1"].thread = None
    w.community.setText(" , ")
    w.start()
    assert "community" in w.status.text() and len(asked) == 1
    w.close()


def test_sidebar_opens_switch_panel(window, monkeypatch):
    from NetInfoView.ui import switch_panel_window
    monkeypatch.setattr(switch_panel_window.SwitchPanelWindow, "start", lambda self: None)
    button = window._dashboard.nav_switch_panel
    assert button.text() == "Switch Panel"
    button.click()
    opened = window.findChildren(switch_panel_window.SwitchPanelWindow)[-1]
    assert opened.windowTitle().startswith("Switch Panel")
    opened.close()


@pytest.mark.parametrize("alias, neighbor, vendor, state, kind", [
    ("Printer_Sale", "", "", sp.CONNECTED, "printer"),
    ("", "", "Brother Industries", sp.CONNECTED, "printer"),
    ("", "AP1-101 (eth1)", "", sp.UPLINK, "ap"),
    ("NVR-VIGI", "", "", sp.CONNECTED, "camera"),
    ("", "", "Yealink", sp.CONNECTED, "phone"),
    ("", "core-sw1 (Te1/0/48)", "", sp.UPLINK, "switch"),
    ("DOA-B1F3L-SW01", "", "Cisco Systems, Inc", sp.UPLINK, "switch"),
    ("ToLAW-FL2", "DOA-LAW-SW01 (Te1/1/1)", "", sp.UPLINK, "switch"),
    ("", "SW-164-CORE (Gi1/1/1)", "", sp.UPLINK, "switch"),
    ("DOA-DISTRIBUTE", "", "", sp.UPLINK, "switch"),
    ("Wireless-WLC-P1", "", "", sp.UPLINK, "wlc"),
    ("", "", "", sp.UPLINK, "uplink"),  # a trunk with nothing to tell
    ("FW-HQ-01", "", "", sp.CONNECTED, "firewall"),
    ("To-FortiGate", "", "", sp.UPLINK, "firewall"),
    ("", "ASA5516 (Gi1/1)", "", sp.UPLINK, "firewall"),
    ("Internet", "", "Fortinet, Inc.", sp.CONNECTED, "firewall"),
    ("", "", "Palo Alto Networks", sp.UPLINK, "firewall"),
    ("Software-Dev", "", "", sp.CONNECTED, ""),  # "sw" inside a word isn't a switch
    ("", "DOA-Firewall-HQ.192.168.103.102 (port36)", "", sp.UPLINK, "firewall"),
    ("Backup69", "Broadcom P225p Adapter fw_version:AFW_230.0.157.0 (NIC 1/10/25Gb)", "",
     sp.UPLINK, "server"),  # a server's NIC; its firmware version isn't a firewall
    ("ESXi-03", "", "", sp.UPLINK, "server"),
    ("To4500", "DOA-SERVER-SW4510 (TenGigabitEthernet1/1)", "", sp.UPLINK, "switch"),
    ("H3C-SERVER-SW", "H3C-Frontend (Ten-GigabitEthernet1/0/49)", "", sp.UPLINK, "switch"),
    ("", "", "VMware, Inc.", sp.CONNECTED, "server"),
    ("NAS-Finance", "", "", sp.CONNECTED, "nas"),
    ("", "", "Synology Incorporated", sp.CONNECTED, "nas"),
    ("To-ISP-TRUE", "", "", sp.CONNECTED, "router"),
    ("", "", "Routerboard.com", sp.CONNECTED, "router"),
    ("UPS-Rack1", "", "", sp.CONNECTED, "ups"),
    ("", "", "American Power Conversion Corp", sp.CONNECTED, "ups"),
    ("BMS-Chiller", "", "", sp.CONNECTED, "iot"),
    ("Access-Control-Door1", "", "", sp.CONNECTED, "iot"),
    ("Signage-Lobby", "", "", sp.CONNECTED, "display"),
    ("", "", "ZKTeco Co.", sp.CONNECTED, "timeclock"),
    ("Finger-Scan-HR", "", "", sp.CONNECTED, "timeclock"),
    ("Laptop desk", "", "Apple", sp.CONNECTED, "pc"),
    ("", "", "Dell Inc.", sp.CONNECTED, "pc"),
    ("", "", "Raspberry Pi", sp.CONNECTED, ""),  # nothing tells
    ("Printer", "", "", sp.NOT_CONNECTED, ""),  # nothing plugged in now
])
def test_device_kind(alias, neighbor, vendor, state, kind):
    from NetInfoView.ui.switch_panel_window import device_kind
    port = sp.PortInfo(if_index=1, name="Gi1/0/1", alias=alias, neighbor=neighbor,
                       oper_up=state != sp.NOT_CONNECTED, macs=["00:11:22:33:44:55"],
                       trunk=state == sp.UPLINK)
    assert device_kind(port, lambda mac: vendor) == kind


def test_each_community_is_a_chip(qapp):
    from PyQt6.QtCore import Qt
    from PyQt6.QtTest import QTest
    from NetInfoView.ui.switch_panel_window import SwitchPanelWindow
    w = SwitchPanelWindow("", ["s3cret", "public"])
    field = w.community

    def chips():
        return [chip.text() for chip in field._chips]
    assert chips() == ["s3cret", "public"] and field.edit.text() == ""
    QTest.keyClicks(field.edit, "hq_ro,public,bran")  # a comma makes one; no repeats
    assert chips() == ["s3cret", "public", "hq_ro"] and field.edit.text() == "bran"
    assert field.text() == "s3cret, public, hq_ro, bran" and w._community_changed
    w._remember("10.0.0.1", "public")  # it answered: first, what's being typed left alone
    assert chips() == ["public", "s3cret", "hq_ro"] and field.edit.text() == "bran"
    field.commit()
    assert field.names == ["public", "s3cret", "hq_ro", "bran"] and field.more.text() == "+1"
    w._community_changed = False
    field._chips[1].click()  # its ×
    assert chips() == ["public", "hq_ro", "bran"] and w._community_changed
    QTest.keyClick(field.edit, Qt.Key.Key_Backspace)
    assert chips() == ["public", "hq_ro"]
    w.close()


@pytest.mark.parametrize("name", ["Bluetooth0/4", "Bl0/4", "AppGigabitEthernet1/0/1", "Ap1/0/1"])
def test_management_interfaces_are_not_on_the_panel(name):
    assert sp.NOT_FRONT_PANEL.match(name)


def test_panel_shrinks_a_48_port_switch_to_fit(qapp):
    from NetInfoView.ui.switch_panel_window import PanelView
    ports = [sp.PortInfo(if_index=i, name=f"Gi1/0/{i}") for i in range(1, 49)]
    ports += [sp.PortInfo(if_index=100 + i, name=f"Te1/1/{i}") for i in range(1, 5)]
    sp._place(ports)
    view = PanelView()
    view.set_ports(sp.SwitchInfo(ip="x", ports=ports))
    natural = view.sizeHint().width()
    view.set_available_width(800)
    assert natural > 800 >= view.sizeHint().width()
    assert view.box_w < view.BOX_W
    view.set_available_width(1000)  # room again: they grow into it
    assert view.sizeHint().width() == 1000 and view.BOX_W < view.box_w < view.MAX_W
    assert max(r.right() for r, _ in view._rects) == pytest.approx(1000 - view.PAD, abs=1)
    assert all(r.width() == r.height() for r, _ in view._rects)  # squares
    view.set_available_width(4000)  # up to a size: the dark block ends where the ports do
    assert view.box_w == view.MAX_W and view.sizeHint().width() < 4000
    assert max(r.right() for r, _ in view._rects) == pytest.approx(view.width() - view.PAD, abs=1)


@pytest.mark.parametrize("width", [1280, 1512])
def test_a_24_port_stack_stays_compact_with_square_boxes(shown, width):
    from PyQt6.QtCore import QPoint, Qt
    from PyQt6.QtTest import QTest
    names = [f"Twe{m}/0/{n}" for m in (1, 2) for n in range(1, 29)]
    info = _switch(names, (1, 2, 20), model="C9500-24Y4C")
    sp.split_uplinks_by_model(info.ports, info.model)
    w = shown(info, width)
    view = w.panel
    assert view.box_w == view.MAX_W and view.width() < view.parent().width()
    assert max(r.right() for r, _ in view._rects) == pytest.approx(view.width() - view.PAD, abs=1)
    assert len({(r.width(), r.height()) for r, _ in view._rects}) == 1
    assert all(r.width() == r.height() for r, _ in view._rects)
    _click(w, w.info.ports[0])
    assert not w.detail_box.isHidden()
    viewport = w.active.scroll.viewport()  # a click beside the panel puts the detail away
    QTest.mouseClick(viewport, Qt.MouseButton.LeftButton, pos=QPoint(viewport.width() - 5, 20))
    assert w.detail_box.isHidden() and w.panel.current is w.info.ports[0]


def test_last_change_is_unknown_once_uptime_has_wrapped():
    ticks = lambda n: _i(n, TICKS)  # noqa: E731
    assert sp._changed_ago(ticks(100 * 3600), 100 * 7200) == 3600
    assert sp._changed_ago(ticks(0), 100 * 60) == 60  # changed at boot
    assert sp._changed_ago(ticks(100 * 9000), 100 * 60) is None  # sysUpTime wrapped
    assert sp._changed_ago(None, 100) is None and sp._changed_ago(ticks(5), 0) is None


def test_port_detail_is_a_field_to_a_row(qapp, agent):
    from NetInfoView.ui.switch_panel_window import SwitchPanelWindow
    w = SwitchPanelWindow("127.0.0.1")
    w.show_info(_fetch(agent))
    w.panel.select(next(p for p in w.info.ports if p.name == "Gi1/0/2"))
    positions = [w.details.getItemPosition(i)[:2] for i in range(w.details.count())]
    assert positions == [(row, 0) for row in range(w.details.count())]
    assert list(w.detail_rows())[:2] == ["Description", "VLAN"]
    w.close()


def test_port_channel_members_from_the_if_stack_table(agent):
    agent["mib"][sp.IF_DESCR + (200,)] = _s("Port-channel1")
    agent["mib"][sp.IF_NAME + (200,)] = _s("Po1")
    agent["mib"][sp.IF_TYPE + (200,)] = _i(161)
    for member in (11, 12):
        agent["mib"][sp.IF_STACK_STATUS + (200, member)] = _i(1)
    agent["mib"][sp.IF_STACK_STATUS + (0, 5)] = _i(1)  # not under anything
    ports = {p.name: p for p in _fetch(agent).ports}
    assert ports["Gi1/0/11"].lag == ports["Gi1/0/12"].lag == "Po1"
    assert ports["Gi1/0/5"].lag == "" and "Po1" not in ports  # the LAG isn't drawn


def test_lag_member_gets_the_link_icon_when_nothing_else_tells():
    from NetInfoView.ui.switch_panel_window import device_kind
    port = sp.PortInfo(if_index=1, name="Gi1/0/1", oper_up=True, trunk=True, lag="Po1")
    assert device_kind(port, lambda mac: "") == "lag"
    port.neighbor = "DOA-B1F3L-SW01 (Te1/1/1)"
    assert device_kind(port, lambda mac: "") == "switch"


def test_poll_status_reads_links_and_counters(agent):
    agent["mib"][sp.IF_HC_IN_OCTETS + (2,)] = _i(1000, 0x46)
    agent["mib"][sp.IF_HC_OUT_OCTETS + (2,)] = _i(5000, 0x46)
    statuses = sp.poll_status("127.0.0.1", "s3cret", sp.VERSION_2C, 0.3, agent["port"])
    assert statuses[2] == sp.PortStatus(admin_up=True, oper_up=True, in_octets=1000, out_octets=5000)
    assert statuses[7].admin_up is False and statuses[1].oper_up is False
    assert sp.poll_status("127.0.0.1", "wrong", sp.VERSION_2C, 0.2, agent["port"]) == {}


def test_poll_status_reads_broadcasts(agent):
    agent["mib"][sp.IF_HC_IN_BROADCAST + (2,)] = _i(4200, 0x46)
    statuses = sp.poll_status("127.0.0.1", "s3cret", sp.VERSION_2C, 0.3, agent["port"])
    assert statuses[2].in_broadcast == 4200 and statuses[3].in_broadcast is None
    assert sp.packet_rate(1000, 6000, 5) == 1000
    assert sp.packet_rate(6000, 1000, 5) is None and sp.packet_rate(None, 1, 5) is None


def test_a_broadcast_storm_turns_a_port_amber_for_a_while(qapp, agent, monkeypatch):
    from NetInfoView.ui import switch_panel_window as spw
    clock = [100.0]
    monkeypatch.setattr(spw.time, "monotonic", lambda: clock[0])
    w = spw.SwitchPanelWindow("127.0.0.1")
    w.show_info(_fetch(agent))

    def poll(broadcasts):
        w.apply_status({2: sp.PortStatus(True, True, 0, 0, 0, 0, broadcasts)})

    port = next(p for p in w.info.ports if p.if_index == 2)
    poll(0)
    clock[0] += 5
    poll(50)  # 10 a second: normal
    assert port.state == sp.CONNECTED
    w.panel.select(port)
    assert "Broadcast" not in w.detail_rows() and w.counts["Broadcast"].text() == "10 pkt/s"
    clock[0] += 5
    poll(50 + 5 * 3000)  # 3,000 a second: a storm
    assert port.state == sp.STORM and w.stats[sp.STORM].count.text() == "1"
    assert w.detail_rows()["Broadcast"].startswith("storm") and w.counts["Broadcast"].text() == "3K pkt/s"
    assert "Broadcast storm: 3,000 broadcasts/s" in w._tooltip(port)
    w.show_info(_fetch(agent))  # the minute's re-read keeps it marked
    port = next(p for p in w.info.ports if p.if_index == 2)
    assert port.state == sp.STORM
    clock[0] += 5
    poll(50 + 5 * 3000 + 50)  # calm again, but held a while
    assert port.state == sp.STORM
    clock[0] += spw.STORM_HOLD_SECONDS
    poll(50 + 5 * 3000 + 100)
    assert port.state == sp.CONNECTED
    w.close()


def test_errors_outrank_a_storm_and_a_down_port_is_no_storm():
    port = sp.PortInfo(if_index=1, name="Gi1/0/1", oper_up=True, broadcast_storm=True)
    assert port.state == sp.STORM
    port.errors_rising = True
    assert port.state == sp.ERROR
    port.errors_rising, port.oper_up = False, False
    assert port.state == sp.NOT_CONNECTED


def test_traffic_rate_and_format():
    assert sp.traffic_rate(1000, 2250, 5) == 2000
    assert sp.traffic_rate(2250, 1000, 5) is None  # wrapped / reset
    assert sp.traffic_rate(None, 1000, 5) is None
    assert sp.format_rate(2000) == "2.0 kbps" and sp.format_rate(2.5e9) == "2.5 Gbps"
    assert sp.format_rate(512) == "512 bps" and sp.format_rate(None) == ""


def test_live_poll_recolours_ports_and_measures_traffic(qapp, agent, monkeypatch):
    from NetInfoView.ui import switch_panel_window as spw
    w = spw.SwitchPanelWindow("127.0.0.1")
    w.show_info(_fetch(agent))
    assert w._poll_timer.isActive() and w._poll_timer.interval() == 5000
    clock = [100.0]
    monkeypatch.setattr(spw.time, "monotonic", lambda: clock[0])
    w._last_full = 100.0
    up = sp.PortStatus(admin_up=True, oper_up=True)
    w.apply_status({2: sp.PortStatus(True, True, 1000, 1000), 3: sp.PortStatus(True, True, 50, 50),
                    1: up})
    assert w.rates == {}  # one reading: no rate yet
    clock[0] += 5
    w.apply_status({2: sp.PortStatus(True, True, 1000 + 625_000, 1000),
                    3: sp.PortStatus(True, True, 50, 50), 1: up})
    assert w.rates[2] == (1_000_000.0, 0.0) and w.rates[3] == (0.0, 0.0)
    assert w.stats[sp.CONNECTED].count.text() == "3"  # Gi1/0/1 came up
    w.panel.select(next(p for p in w.info.ports if p.if_index == 2))
    assert [label.text() for label in w.traffic.values()] == ["1.0 Mbps", "0 bps", "0.1%"]
    w.apply_status({})  # no answer: the panel stays as it was
    assert w.rates[2] == (1_000_000.0, 0.0)
    w.close()
    assert not w._poll_timer.isActive()


def test_live_poll_rereads_everything_once_a_minute(qapp, agent, monkeypatch):
    from NetInfoView.ui import switch_panel_window as spw
    w = spw.SwitchPanelWindow("127.0.0.1")
    w.show_info(_fetch(agent))
    full, quick = [], []
    monkeypatch.setattr(w, "_read", lambda section: full.append(1))
    monkeypatch.setattr(spw, "track", lambda thread: quick.append(thread) or thread)
    monkeypatch.setattr(spw.StatusPollThread, "start", lambda self: None)
    w._poll()
    assert len(quick) == 1 and not full
    w.active.poll_thread = None
    w._last_full -= spw.FULL_REFRESH_SECONDS
    w._poll()
    assert full == [1] and len(quick) == 1
    w.active.poll_thread = None
    w.close()


@pytest.mark.parametrize("model, word", [
    ("WS-C4510R+E", "Slot"), ("WS-C6509-E", "Slot"), ("C9410R", "Slot"), ("C9606R", "Slot"),
    ("C9500-24Y4C", "Switch"), ("C9300-48P", "Switch"), ("WS-C2960S-24PS-L", "Switch"), ("", "Switch"),
])
def test_chassis_members_are_slots(model, word):
    from NetInfoView.ui.switch_panel_window import member_word
    assert member_word(model) == word


def test_fa1_management_port_is_not_on_the_panel():
    assert sp.NOT_FRONT_PANEL.match("Fa1") and sp.NOT_FRONT_PANEL.match("FastEthernet1")
    assert not sp.NOT_FRONT_PANEL.match("Fa1/0/1")


@pytest.mark.parametrize("value, top", [
    (0, 1000), (278_600, 500_000), (200_500, 250_000), (1_000_000, 1_000_000),
    (1_200_000, 2_000_000), (9_100_000_000, 10_000_000_000),
])
def test_traffic_axis_fits_its_peak(value, top):
    from NetInfoView.ui.switch_panel_window import nice_ceiling
    assert nice_ceiling(value) == top


def test_traffic_axis_labels():
    from NetInfoView.ui.switch_panel_window import axis_ago, axis_rate
    assert axis_rate(0) == "0" and axis_rate(500_000) == "500 kbps"
    assert axis_rate(62_500) == "62.5 kbps" and axis_rate(1_500_000) == "1.5 Mbps"
    assert axis_ago(150) == "2.5 min" and axis_ago(30) == "30 s"


def test_live_graph_follows_the_selected_port(qapp, agent, monkeypatch):
    from NetInfoView.ui import switch_panel_window as spw
    monkeypatch.setattr(spw.SwitchPanelWindow, "_sample_graph", lambda self: None)
    clock = [100.0]
    monkeypatch.setattr(spw.time, "monotonic", lambda: clock[0])
    w = spw.SwitchPanelWindow("127.0.0.1")
    w.show_info(_fetch(agent))
    port = next(p for p in w.info.ports if p.name == "Gi1/0/2")
    w.panel.select(port)
    assert not w.detail_box.isHidden() and w.detail_box.isAncestorOf(w.chart)
    assert w._graph_timer.isActive() and w._graph_timer.interval() == spw.GRAPH_SECONDS * 1000
    w.add_graph_sample(2, (1000, 2000))
    clock[0] += 2
    w.add_graph_sample(2, (1000, 2000))  # not refreshed by the switch yet: no false 0
    assert list(w.graph_in) == []
    clock[0] += 2
    w.add_graph_sample(2, (1000 + 500_000, 2000))  # 4 s since the last change
    assert w.graph_in[-1] == (104.0, 1_000_000.0) and w.graph_out[-1] == (104.0, 0.0)
    assert w.chart.points == [list(w.graph_in), list(w.graph_out)]
    assert w.traffic["In"].text() == sp.format_rate(1_000_000)  # the tiles say the same
    w.sections["127.0.0.1"].rates[2] = (0.0, 0.0)  # whatever the slower poll made of it
    w._show_port(w.panel.current)
    assert w.traffic["In"].text() == sp.format_rate(1_000_000)
    clock[0] += spw.GRAPH_STALE_SECONDS
    w.add_graph_sample(2, (1000 + 500_000, 2000))  # really idle: now it's 0
    assert w.graph_in[-1][1] == 0.0
    w.add_graph_sample(3, (1, 1))  # a late answer for another port is ignored
    assert len(w.graph_in) == 2
    # The same port refreshed (the minute re-read) keeps its history ...
    w.panel.select(next(p for p in w.info.ports if p.name == "Gi1/0/2"))
    assert len(w.graph_in) == 2
    # ... another port starts afresh.
    w.panel.select(next(p for p in w.info.ports if p.name == "Gi1/0/3"))
    assert list(w.graph_in) == []
    w.close()
    assert not w._graph_timer.isActive()


def test_live_graph_is_smooth_when_the_switch_counts_in_steps(qapp, agent, monkeypatch):
    """Steady 8 Mbit/s, seen through counters refreshed unevenly."""
    from NetInfoView.ui import switch_panel_window as spw
    monkeypatch.setattr(spw.SwitchPanelWindow, "_sample_graph", lambda self: None)
    clock = [100.0]
    monkeypatch.setattr(spw.time, "monotonic", lambda: clock[0])
    w = spw.SwitchPanelWindow("127.0.0.1")
    w.show_info(_fetch(agent))
    w.panel.select(next(p for p in w.info.ports if p.name == "Gi1/0/2"))
    steps = [0, 0, 6, 6.1, 6.2, 12, 12.1, 18, 18.1, 18.2, 24, 24.1, 30, 30.1, 30.2, 36]
    for n, counted in enumerate(steps):  # seconds' worth of traffic counted so far
        clock[0] = 100.0 + 2 * n
        w.add_graph_sample(2, (int(counted * 1_000_000), 0))
    settled = [rate for when, rate in w.graph_in if when >= 112]
    assert settled and all(4e6 < rate < 13e6 for rate in settled)  # 0.4 to 24 unsmoothed
    # The counters reset: no bogus point, then on from there.
    count = len(w.graph_in)
    clock[0] += 2
    w.add_graph_sample(2, (0, 0))
    assert len(w.graph_in) == count
    clock[0] += 2
    w.add_graph_sample(2, (2_000_000, 0))
    assert w.graph_in[-1][1] == 8_000_000
    w.close()


def test_poll_counters_reads_one_port(agent):
    agent["mib"][sp.IF_HC_IN_OCTETS + (2,)] = _i(1234, 0x46)
    agent["mib"][sp.IF_HC_OUT_OCTETS + (2,)] = _i(5678, 0x46)
    assert sp.poll_counters("127.0.0.1", "s3cret", sp.VERSION_2C, 2, 0.3, agent["port"]) == (1234, 5678)
    agent["mib"][sp.IF_IN_OCTETS + (3,)] = _i(11, 0x41)
    agent["mib"][sp.IF_OUT_OCTETS + (3,)] = _i(22, 0x41)
    assert sp.poll_counters("127.0.0.1", "s3cret", sp.VERSION_2C, 3, 0.3, agent["port"]) == (11, 22)
    assert sp.poll_counters("127.0.0.1", "s3cret", sp.VERSION_2C, 99, 0.3, agent["port"]) is None


def test_config_and_traffic_fold(shown):
    """Hidden at first; opened, they stay so for the next port."""
    info = _switch(FORTY_EIGHT)
    w = shown(info)
    w.panel.select(info.ports[0])
    shown.settle()
    assert not w.config_text.isVisible() and not w.chart.isVisible() and _docked(w)
    folded = w.detail_box.height()
    for button, body, name in w.folds:
        before = w.detail_box.height()
        assert button.isVisible() and button.toolTip() == f"Show {name}"
        button.click()
        shown.settle()
        assert body.isVisible() and button.toolTip() == f"Hide {name}"
        assert w.detail_box.height() > before and _docked(w)
    w.panel.select(info.ports[1])
    shown.settle()
    assert w.config_text.isVisible() and w.chart.isVisible()
    for button, _, _ in w.folds:
        button.click()
    shown.settle()
    assert w.detail_box.height() == folded and _docked(w)


def test_the_counts_under_the_traffic(shown, monkeypatch):
    from NetInfoView.ui import switch_panel_window as spw
    from NetInfoView.ui.switch_panel_window import short_count
    assert [short_count(n) for n in (0, 999, 1000, 12_390, 999_999, 4_500_000, 2 * 10**12)] == [
        "0", "999", "1K", "12.3K", "999.9K", "4.5M", "2T"]
    info = _switch(FORTY_EIGHT)
    port = info.ports[0]
    port.macs, port.speed_mbps = ["00:11:22:33:44:55", "00:11:22:33:44:56"], 10_000
    w = shown(info)
    w.panel.select(port)

    def counts():
        return [label.text() for label in w.counts.values()]
    assert counts() == ["2", "—", "0", "10 Gbps"]  # broadcasts come with the second poll
    clock = [100.0]
    monkeypatch.setattr(spw.time, "monotonic", lambda: clock[0])
    w.apply_status({port.if_index: sp.PortStatus(True, True, 0, 0, 7, 5, 12_150)})
    clock[0] += 5
    w.apply_status({port.if_index: sp.PortStatus(True, True, 0, 0, 7, 5, 12_390)})
    assert counts() == ["2", "48 pkt/s", "12", "10 Gbps"]
    table = w._port_tables["broadcast"]["model"]  # the same as in the tab
    assert "48 packets/s" in [table.item(row, 3).text() for row in range(table.rowCount())]
    assert "12,390" in w.counts["Broadcast"].toolTip() and "In 7 · out 5" in w.counts["Errors"].toolTip()
    w.apply_status({port.if_index: sp.PortStatus(True, False, 0, 0, 7, 5, 12_390)})
    assert counts()[3] == "—"


def test_a_port_channels_config_has_its_members(shown):
    info = _switch(FORTY_EIGHT, (1, 2))
    for port in info.ports[:2]:
        port.lag, port.lag_index = "Po1", 901
    w = shown(info)
    w.panel.select(info.lags[0])
    assert w.config_text.text() == (
        "interface Po1\n\ninterface Gi1/0/1\n channel-group 1\n\ninterface Gi1/0/2\n channel-group 1")
    w.panel.select(info.lags[1])  # none on the panel
    assert w.config_text.text() == "interface Po2"
    w.panel.select(info.ports[0])  # a member: its own only
    assert w.config_text.text() == "interface Gi1/0/1\n channel-group 1"


def test_an_unanswered_poll_does_not_fall_back_to_the_32_bit_counters(agent, monkeypatch):
    # 64-bit, 32-bit, 64-bit again: the last step read as thousands of Gbps.
    for hc, old in ((sp.IF_HC_IN_OCTETS, sp.IF_IN_OCTETS), (sp.IF_HC_OUT_OCTETS, sp.IF_OUT_OCTETS),
                    (sp.IF_HC_IN_BROADCAST, sp.IF_IN_BROADCAST)):
        agent["mib"][hc + (2,)] = _i(9 * 10**12, 0x46)
        agent["mib"][old + (2,)] = _i(77, 0x41)
    args = ("127.0.0.1", "s3cret", sp.VERSION_2C)
    status = sp.poll_status(*args, 0.3, agent["port"])[2]
    assert (status.in_octets, status.in_broadcast) == (9 * 10**12, 9 * 10**12)
    many, walk = sp.Session.get_many_oids, sp.Session.walk
    hcs = (sp.IF_HC_IN_OCTETS, sp.IF_HC_OUT_OCTETS, sp.IF_HC_IN_BROADCAST)
    monkeypatch.setattr(sp.Session, "get_many_oids", lambda self, oids:
                        None if oids[0][:-1] in hcs else many(self, oids))
    monkeypatch.setattr(sp.Session, "walk", lambda self, base, community=None:
                        {} if base in hcs else walk(self, base, community))
    assert sp.poll_counters(*args, 2, 0.3, agent["port"]) is None
    status = sp.poll_status(*args, 0.3, agent["port"])[2]
    assert status.oper_up is not None and status.in_octets is None and status.in_broadcast is None


def test_neighbor_ip_is_shown_plain(qapp, agent, monkeypatch):
    from NetInfoView.ui import switch_panel_window as spw
    monkeypatch.setattr(spw.SwitchPanelWindow, "_sample_graph", lambda self: None)
    w = spw.SwitchPanelWindow("127.0.0.1")
    w.show_info(_fetch(agent))
    w.panel.select(next(p for p in w.info.ports if p.name == "Te1/1/1"))
    assert w.detail_rows()["IP address"] == "10.0.0.1"
    assert "10.0.0.1" in w._tooltip(w.panel.current)
    w.close()

def test_cisco_err_disabled_port_is_an_error(agent):
    agent["mib"] = switch_mib(cisco=True)
    agent["mib"][sp.CISCO_ERR_DISABLE + (5, 1)] = _i(2)
    agent["mib"][sp.CISCO_ERR_DISABLE + (6, 1)] = _i(99)
    ports = {p.name: p for p in _fetch(agent).ports}
    assert ports["Gi1/0/5"].err_disabled == "BPDU guard" and ports["Gi1/0/5"].state == sp.ERROR
    assert ports["Gi1/0/6"].err_disabled == "cause 99"
    shut = sp.PortInfo(if_index=1, name="x", admin_up=False, err_disabled="UDLD")
    assert shut.state == sp.DISABLED  # shut by hand wins


def test_rising_errors_turn_a_port_red_for_a_while(qapp, agent, monkeypatch):
    from NetInfoView.ui import switch_panel_window as spw
    clock = [100.0]
    monkeypatch.setattr(spw.time, "monotonic", lambda: clock[0])
    w = spw.SwitchPanelWindow("127.0.0.1")
    w.show_info(_fetch(agent))

    def poll(errors_in):
        w.apply_status({2: sp.PortStatus(True, True, 0, 0, errors_in, 0),
                        3: sp.PortStatus(True, True, 0, 0, 5, 0)})

    poll(10)
    port = next(p for p in w.info.ports if p.if_index == 2)
    assert port.state == sp.CONNECTED  # a first reading: nothing to compare
    clock[0] += 5
    poll(17)
    assert port.state == sp.ERROR and w.stats[sp.ERROR].count.text() == "1"
    w.panel.select(port)
    assert w.detail_rows()["Error"] == "+7 errors in the last 5 min"
    assert w.counts["Errors"].text() == "17" and "In 17 · out 0" in w.counts["Errors"].toolTip()
    assert "+7 errors lately" in w._tooltip(port)
    w.show_info(_fetch(agent))  # the minute's re-read keeps it red
    assert next(p for p in w.info.ports if p.if_index == 2).state == sp.ERROR
    clock[0] += spw.ERROR_HOLD_SECONDS + 1
    poll(17)
    assert next(p for p in w.info.ports if p.if_index == 2).state == sp.CONNECTED
    assert 2 not in w.error_gain
    w.close()


def test_removing_the_graphed_switch_stops_the_graph(qapp, agent, monkeypatch):
    from NetInfoView.ui import switch_panel_window as spw
    monkeypatch.setattr(spw.SwitchPanelWindow, "_sample_graph", lambda self: None)
    w = spw.SwitchPanelWindow("127.0.0.1")
    w.show_info(_fetch(agent))
    w.panel.select(next(p for p in w.info.ports if p.name == "Gi1/0/2"))
    w.graph_in.append((1.0, 5.0))
    w.sections["127.0.0.1"].remove.click()
    assert w.detail_box.isHidden()
    assert list(w.graph_in) == [] and not w._graph_timer.isActive()
    assert w.sections == {} and w.info is None and not w.empty_title.isHidden()
    assert w.mac_model.rowCount() == 0 and w.stats[sp.CONNECTED].count.text() == "0"
    w.close()


def test_the_community_that_answered_is_remembered_and_tried_first(qapp, agent, monkeypatch):
    from NetInfoView.ui import switch_panel_window as spw
    monkeypatch.setattr(spw.SwitchPanelWindow, "_sample_graph", lambda self: None)

    class Settings:
        switch_communities = "10.9.9.9 other"
        dark_background = False
        saved = 0

        def save(self):
            self.saved += 1

    settings = Settings()
    w = spw.SwitchPanelWindow("127.0.0.1", ["wrong", "s3cret"], settings=settings)
    info = _fetch(agent)
    assert info.community == "s3cret"
    w.show_info(info)
    assert w.community.text() == "s3cret, wrong"  # the one that answered, first
    assert settings.switch_communities.splitlines() == ["10.9.9.9 other", "127.0.0.1 s3cret"]
    assert settings.saved == 1
    w.show_info(_fetch(agent))  # the same again: nothing to save
    assert settings.saved == 1
    assert w._communities_for("127.0.0.1", ["a", "s3cret", "b"]) == ["s3cret", "a", "b"]
    assert w._communities_for("10.9.9.9", ["a"]) == ["other", "a"]  # worked before
    assert w._communities_for("10.1.1.1", ["a", "b"]) == ["a", "b"]
    asked = []
    monkeypatch.setattr(spw, "SwitchPanelThread", lambda ip, names: asked.append(names) or
                        type("T", (), {"done": type("S", (), {"connect": lambda *a: None})(),
                                       "start": lambda self: None})())
    monkeypatch.setattr(spw, "track", lambda thread: thread)
    w.community.setText("wrong, s3cret")
    w.start()
    assert asked == [["s3cret", "wrong"]]
    w.active.thread = None
    w.close()


def test_refreshes_keep_the_page_where_it_was_scrolled(qapp, agent, monkeypatch):
    from NetInfoView.ui import switch_panel_window as spw
    monkeypatch.setattr(spw.SwitchPanelWindow, "_sample_graph", lambda self: None)
    w = spw.SwitchPanelWindow("127.0.0.1")
    w.resize(1000, 500)
    w.show()
    w.show_info(_fetch(agent))
    w.panel.select(next(p for p in w.info.ports if p.name == "Gi1/0/2"))
    qapp.processEvents()
    bar = w._page.verticalScrollBar()
    assert bar.maximum() > 0
    bar.setValue(bar.maximum())
    at = bar.value()
    status = {2: sp.PortStatus(True, True, 0, 0, 0, 0)}
    w.apply_status(status)
    w.apply_status(status)  # the first rate
    qapp.processEvents()
    assert bar.value() == at
    cells = [w.details.itemAt(i).widget() for i in range(w.details.count())]
    w.apply_status(status)
    w.apply_status({2: sp.PortStatus(True, True, 10**9, 0, 0, 0)})  # only a new rate
    qapp.processEvents()
    assert "bps" in w.traffic["In"].text()
    # Nothing in the detail changed: the very same widgets, not rebuilt.
    assert [w.details.itemAt(i).widget() for i in range(w.details.count())] == cells
    w.show_info(_fetch(agent))  # the minute's full re-read
    qapp.processEvents()
    assert bar.value() == at
    w.close()


def test_parse_hosts():
    from NetInfoView.ui.switch_panel_window import parse_hosts
    assert parse_hosts(" 10.0.0.1, 10.0.0.2 10.0.0.3;10.0.0.1 ") == ["10.0.0.1", "10.0.0.2", "10.0.0.3"]
    assert parse_hosts(" , ") == []


def test_several_switches_share_the_counts_and_mac_table(qapp, agent, monkeypatch):
    from NetInfoView.ui import switch_panel_window as spw
    monkeypatch.setattr(spw.SwitchPanelWindow, "_sample_graph", lambda self: None)
    w = spw.SwitchPanelWindow("127.0.0.1, 127.0.0.2")
    first, second = _fetch(agent), _fetch(agent)
    second.ip, second.name = "127.0.0.2", "HQ-3F-SW03"
    w.show_info(first)
    assert w.mac_view.isColumnHidden(spw.SWITCH_COLUMN)  # one switch: no Switch column
    w.show_info(second)
    assert list(w.sections) == ["127.0.0.1", "127.0.0.2"]
    assert w.windowTitle() == "Switch Panel — 2 switches"
    assert w.stats[sp.CONNECTED].count.text() == "4" and w.stats[sp.DISABLED].count.text() == "2"
    assert w.mac_model.rowCount() == 4 and not w.mac_view.isColumnHidden(spw.SWITCH_COLUMN)
    w.mac_search.setText("sw03")
    assert w.mac_proxy.rowCount() == 2
    w.mac_search.setText("sw03 ")  # no match: nothing clicked
    w.mac_search.setText("hq-3f-sw03")
    w._mac_clicked(w.mac_proxy.index(0, 0))
    assert w.active is w.sections["127.0.0.2"] and w.panel.current is not None
    assert w.detail_rows()["Switch"] == "HQ-3F-SW03"
    assert w._graph_ip == "127.0.0.2"
    # Picking a port on the other panel unselects this one.
    w.sections["127.0.0.1"].panel.select(w.sections["127.0.0.1"].info.ports[1])
    assert w.active is w.sections["127.0.0.1"] and w.sections["127.0.0.2"].panel.current is None
    # Taking a switch off drops its MACs and its address from the field.
    w.remove_switch("127.0.0.2")
    assert list(w.sections) == ["127.0.0.1"]
    w.mac_search.setText("")
    assert w.mac_model.rowCount() == 2 and w.stats[sp.CONNECTED].count.text() == "2"
    assert w.active is w.sections["127.0.0.1"]
    w.close()


def test_enter_adds_each_switch_under_the_others(qapp, monkeypatch):
    from NetInfoView.ui import switch_panel_window as spw
    asked = []

    class Thread:
        def __init__(self, ip, communities):
            asked.append(ip)
            self.done = self

        def connect(self, slot):
            pass

        def start(self):
            pass

        def disconnect(self):
            pass
    monkeypatch.setattr(spw, "SwitchPanelThread", Thread)
    monkeypatch.setattr(spw, "track", lambda thread: thread)
    monkeypatch.setattr(spw, "retire", lambda thread: None)
    w = spw.SwitchPanelWindow("10.0.0.1 10.0.0.2", ["s3cret"])
    w.start()
    assert asked == ["10.0.0.1", "10.0.0.2"] and not w.button.isEnabled()
    assert w.host.text() == ""  # ready for the next one
    w.host.setText("10.0.0.300")
    w.start()
    assert "not an IPv4 address" in w.status.text() and len(w.sections) == 2
    for section in w.sections.values():
        section.thread = None
    w.host.setText("10.0.0.3")
    w.host.returnPressed.emit()
    assert list(w.sections) == ["10.0.0.1", "10.0.0.2", "10.0.0.3"] and asked[2:] == ["10.0.0.3"]
    assert not w.sections["10.0.0.1"].remove.isHidden()  # each one can be taken off
    for section in w.sections.values():
        section.thread = None
    w.start()  # nothing typed: read them all again
    assert asked[3:] == ["10.0.0.1", "10.0.0.2", "10.0.0.3"]
    w.sections["10.0.0.2"].remove.click()
    assert list(w.sections) == ["10.0.0.1", "10.0.0.3"]
    w.close()


def test_cisco_trunk_native_allowed_and_voice_vlans(agent):
    agent["mib"] = mib = switch_mib(cisco=True)
    bitmap = bytearray(128)
    for vlan in (1, 10, 20, 21, 22):
        bitmap[vlan // 8] |= 0x80 >> (vlan % 8)
    mib[sp.CISCO_TRUNK_NATIVE + (49,)] = _i(99)
    mib[sp.CISCO_TRUNK_VLANS[0] + (49,)] = (OCTET, bytes(bitmap))
    mib[sp.CISCO_VOICE_VLAN + (2,)] = _i(100)
    mib[sp.CISCO_VOICE_VLAN + (3,)] = _i(4096)  # none
    ports = {p.name: p for p in _fetch(agent).ports}
    trunk = ports["Te1/1/1"]
    assert trunk.native_vlan == 99 and trunk.allowed_vlans == "1,10,20-22"
    assert ports["Gi1/0/2"].voice_vlan == 100 and ports["Gi1/0/3"].voice_vlan is None
    assert sp.port_config(trunk).splitlines()[:4] == [
        "interface TenGigabitEthernet1/1/1", " switchport mode trunk",
        " switchport trunk native vlan 99", " switchport trunk allowed vlan 1,10,20-22"]


def test_vlan_list_and_port_config():
    assert sp.vlan_ranges([30, 1, 2, 3, 10]) == "1-3,10,30"
    assert sp.vlan_list([b"\x7f" + b"\xff" * 127]) == "all"
    assert sp.vlan_list([b"\x40" + bytes(127)]) == "1"
    port = sp.PortInfo(if_index=2, name="Gi1/0/2", descr="GigabitEthernet1/0/2", alias="ACC desk",
                       vlan=30, voice_vlan=100, oper_up=True, speed_mbps=1000, duplex="full",
                       lag="Po3")
    assert sp.port_config(port) == (
        "interface GigabitEthernet1/0/2\n description ACC desk\n switchport mode access\n"
        " switchport access vlan 30\n switchport voice vlan 100\n channel-group 3")
    shut = sp.PortInfo(if_index=7, name="Gi1/0/7", admin_up=False)
    assert sp.port_config(shut) == "interface Gi1/0/7\n shutdown"


def test_the_detail_shows_the_selected_ports_config(qapp, agent, monkeypatch):
    from NetInfoView.ui import switch_panel_window as spw
    monkeypatch.setattr(spw.SwitchPanelWindow, "_sample_graph", lambda self: None)
    w = spw.SwitchPanelWindow("127.0.0.1")
    w.show_info(_fetch(agent))
    assert w.detail_box.isHidden()  # no port yet
    w.panel.select(next(p for p in w.info.ports if p.name == "Gi1/0/2"))
    assert not w.detail_box.isHidden() and not w.config_box.isHidden()  # nothing to click first
    fields, config, traffic = w.detail_cards  # a card each
    assert fields.isAncestorOf(w.port_title) and traffic.isAncestorOf(w.chart)
    assert config.isAncestorOf(w.config_text)
    assert fields.isAncestorOf(w.traffic["In"]) and fields.isAncestorOf(w.counts["MACs"])
    assert w.config_text.text().startswith("interface GigabitEthernet1/0/2\n description ACC desk")
    w.panel.select(next(p for p in w.info.ports if p.name == "Gi1/0/7"))
    assert " shutdown" in w.config_text.text().splitlines()  # follows the port
    w.close()


@pytest.mark.parametrize("macs, voice, trunk, neighbor, hub, alias, speed", [
    (3, None, False, "", True, "", 1000),        # a few devices on an access port
    (2, None, False, "", True, "", 1000),
    (8, None, False, "", True, "", 1000),
    (1, None, False, "", False, "", 1000),       # one device
    (9, None, False, "", False, "", 1000),       # many: an uplink, not a desk hub
    (2, 100, False, "", False, "", 1000),        # IP phone with a PC behind it
    (3, 100, False, "", True, "", 1000),
    (3, None, True, "", False, "", 1000),        # a trunk
    (3, None, False, "AP1 (eth0)", False, "", 1000),  # a neighbour tells what it is
    (2, None, False, "", False, "== Link To A10_1 ==", 1000),  # a link to other gear
    (2, None, False, "", False, "", 25000),  # a 25G port
    (3, None, False, "", True, "Room 3 desk", 1000),
])
def test_hub_behind_an_access_port(macs, voice, trunk, neighbor, hub, alias, speed):
    from NetInfoView.ui.switch_panel_window import device_kind, is_hub
    port = sp.PortInfo(if_index=1, name="Gi1/0/1", oper_up=True, trunk=trunk, neighbor=neighbor,
                       voice_vlan=voice, macs=[f"00:11:22:33:44:{n:02X}" for n in range(macs)],
                       alias=alias, speed_mbps=speed)
    assert is_hub(port) is hub
    if hub:
        assert device_kind(port, lambda mac: "") == "hub"


def test_hub_port_shows_it_in_the_detail(qapp, agent, monkeypatch):
    from NetInfoView.ui import switch_panel_window as spw
    monkeypatch.setattr(spw.SwitchPanelWindow, "_sample_graph", lambda self: None)
    agent["mib"][sp.DOT1Q_FDB_PORT + (30, *bytes.fromhex("3c52820a102c"))] = _i(2)
    w = spw.SwitchPanelWindow("127.0.0.1")
    w.show_info(_fetch(agent))
    port = next(p for p in w.info.ports if p.name == "Gi1/0/2")
    assert w.panel.kinds[port.if_index] == "hub"
    w.panel.select(port)
    assert w.detail_rows()["Behind it"] == "hub / unmanaged switch\n(2 devices)"
    assert "hub or unmanaged switch" in w._tooltip(port)
    w.close()


def test_clicking_a_port_shows_only_its_macs(qapp, agent, monkeypatch):
    from NetInfoView.ui import switch_panel_window as spw
    monkeypatch.setattr(spw.SwitchPanelWindow, "_sample_graph", lambda self: None)
    w = spw.SwitchPanelWindow("127.0.0.1")
    w.show_info(_fetch(agent))
    assert w.mac_proxy.rowCount() == 2 and w.port_chip.isHidden()
    w.tabs[1].click()  # the MAC table's tab: the chip is its
    w.panel.select(next(p for p in w.info.ports if p.name == "Gi1/0/2"))
    assert w.mac_proxy.rowCount() == 1 and w.mac_count.text() == "1 / 2"
    assert w.mac_proxy.index(0, spw.MAC_COLUMN).data() == "3C:52:82:0A:10:2B"
    assert not w.port_chip.isHidden() and w.port_chip.text() == "Port Gi1/0/2"
    w.mac_search.setText("zzz")  # the search narrows it further
    assert w.mac_proxy.rowCount() == 0
    w.mac_search.setText("")
    w.show_info(_fetch(agent))  # a refresh keeps it
    assert w.mac_proxy.rowCount() == 1
    w.port_chip.click()
    assert w.mac_proxy.rowCount() == 2 and w.port_chip.isHidden() and w.mac_count.text() == "2"
    w.panel.select(next(p for p in w.info.ports if p.name == "Gi1/0/5"))  # nothing learned
    assert w.mac_proxy.rowCount() == 0
    w.remove_switch("127.0.0.1")
    assert w.port_chip.isHidden() and w.mac_proxy.port is None
    w.close()


def test_clicking_the_selected_port_again_hides_its_detail_and_mac_filter(qapp, agent, monkeypatch):
    from PyQt6.QtCore import Qt
    from PyQt6.QtTest import QTest
    from NetInfoView.ui import switch_panel_window as spw
    monkeypatch.setattr(spw.SwitchPanelWindow, "_sample_graph", lambda self: None)
    w = spw.SwitchPanelWindow("127.0.0.1")
    w.show_info(_fetch(agent))
    w.tabs[1].click()
    port = next(p for p in w.info.ports if p.name == "Gi1/0/2")
    rect = next(r for r, p in w.panel._rects if p is port)

    def click():
        QTest.mouseClick(w.panel, Qt.MouseButton.LeftButton, pos=rect.center().toPoint())
    click()
    assert w.mac_proxy.rowCount() == 1 and not w.port_chip.isHidden()
    assert not w.detail_box.isHidden()
    click()  # the same port again: its detail away, every MAC of the switch
    assert w.detail_box.isHidden()
    assert w.mac_proxy.rowCount() == 2 and w.port_chip.isHidden()
    assert w.panel.current is port  # still selected
    click()  # and again: both back
    assert w.mac_proxy.rowCount() == 1 and not w.detail_box.isHidden()
    w.close()


def _with_port_channel(agent):
    mib = agent["mib"]
    mib[sp.IF_DESCR + (200,)] = _s("Port-channel1")
    mib[sp.IF_NAME + (200,)] = _s("Po1")
    mib[sp.IF_TYPE + (200,)] = _i(161)
    mib[sp.IF_ADMIN + (200,)] = _i(1)
    mib[sp.IF_OPER + (200,)] = _i(1)
    mib[sp.IF_HIGH_SPEED + (200,)] = _i(2000, GAUGE)
    mib[sp.IF_ALIAS + (200,)] = _s("To-Core")
    for member in (11, 12):
        mib[sp.IF_STACK_STATUS + (200, member)] = _i(1)
    mib[sp.BASE_PORT_IF_INDEX + (200,)] = _i(200)
    mib[sp.IF_NAME + (201,)] = _s("Po2")  # no members: not drawn
    mib[sp.IF_TYPE + (201,)] = _i(161)
    mib[sp.DOT1Q_FDB_PORT + (30, *bytes.fromhex("aabbccddeeff"))] = _i(200)


def test_port_channels_are_read_with_their_members(agent):
    _with_port_channel(agent)
    info = _fetch(agent)
    assert [p.name for p in info.lags] == ["Po1"] and "Po1" not in [p.name for p in info.ports]
    po = info.lags[0]
    assert po.is_lag and po.number == 1 and po.oper_up and po.alias == "To-Core"
    assert po.members == ["Gi1/0/11", "Gi1/0/12"] and po.macs == ["AA:BB:CC:DD:EE:FF"]
    ports = {p.name: p for p in info.ports}
    assert ports["Gi1/0/11"].lag_index == 200 and ports["Gi1/0/5"].lag_index == 0
    assert any(row.port == "Po1" for row in info.mac_table)
    config = "\n".join(map(sp.port_config, info.lags + info.ports))
    assert config.index("interface Port-channel1") < config.index("interface GigabitEthernet1/0/1\n")
    assert "interface GigabitEthernet1/0/11\n channel-group 1" in config


def test_port_channel_box_shows_and_highlights_its_members(qapp, agent, monkeypatch):
    from NetInfoView.ui import switch_panel_window as spw
    monkeypatch.setattr(spw.SwitchPanelWindow, "_sample_graph", lambda self: None)
    _with_port_channel(agent)
    w = spw.SwitchPanelWindow("127.0.0.1")
    w.show_info(_fetch(agent))
    po = w.info.lags[0]
    rect = next(r for r, p in w.panel._rects if p is po)
    lowest_port = max(r.bottom() for r, p in w.panel._rects if not p.is_lag)
    assert rect.top() > lowest_port  # a block of its own, under the ports
    assert w.panel.kinds[200] == "switch"  # "To-Core"
    w.panel.select(po)
    assert w.panel.related() == {11, 12}
    rows = w.detail_rows()
    assert rows["Members (2)"] == "Gi1/0/11 · down\nGi1/0/12 · down"
    assert "Members: Gi1/0/11, Gi1/0/12" in w._tooltip(po)
    assert w.mac_proxy.rowCount() == 1  # the Port-channel's own MACs
    member = next(p for p in w.info.ports if p.name == "Gi1/0/11")
    w.panel.select(member)
    assert w.panel.related() == {200, 12}  # its Port-channel and the other member
    assert w.detail_rows()["Port-channel"] == "Po1"
    w.panel.select(next(p for p in w.info.ports if p.name == "Gi1/0/2"))
    assert w.panel.related() == set()
    # The live poll updates a Port-channel too.
    w.apply_status({200: sp.PortStatus(True, False)})
    assert po.oper_up is False
    w.close()


def test_port_channel_members_from_traffic_counters(agent):
    # Ruijie Reyee: no ifStackTable or LAG-MIB; the LAG counts its members' sum.
    mib = agent["mib"]
    mib[sp.IF_DESCR + (1000,)] = mib[sp.IF_NAME + (1000,)] = _s("AggregatePort1")
    mib[sp.IF_TYPE + (1000,)] = _i(161)
    mib[sp.IF_OPER + (1000,)] = _i(1)
    traffic = {11: (5_000_000, 7_000_000), 12: (3_000_000, 1_000_000), 49: (900_000, 400_000)}
    for index, (octets_in, octets_out) in traffic.items():
        mib[sp.IF_OPER + (index,)] = _i(1)
        mib[sp.IF_HC_IN_OCTETS + (index,)] = _i(octets_in, COUNTER)
        mib[sp.IF_HC_OUT_OCTETS + (index,)] = _i(octets_out, COUNTER)
    mib[sp.IF_HC_IN_OCTETS + (1000,)] = _i(8_000_100, COUNTER)  # read a moment later
    mib[sp.IF_HC_OUT_OCTETS + (1000,)] = _i(8_000_000, COUNTER)
    info = _fetch(agent)
    ports = {p.name: p for p in info.ports}
    assert ports["Gi1/0/11"].lag == ports["Gi1/0/12"].lag == "AggregatePort1"
    assert ports["Te1/1/1"].lag == ""
    assert [(lag.name, lag.members) for lag in info.lags] == [("AggregatePort1", ["Gi1/0/11", "Gi1/0/12"])]


def test_neighbors_from_lldp(agent):
    agent["mib"][sp.LLDP_REM_SYS_DESC + (0, 49, 1)] = _s("Cisco IOS  Software, C9300")
    info = _fetch(agent)
    assert [(n.port, n.name, n.remote_port, n.ip, n.platform, n.protocol)
            for n in info.neighbors] == [
        ("Te1/1/1", "core-sw1", "Te1/0/48", "10.0.0.1", "Cisco IOS Software, C9300", "LLDP")]


def test_neighbors_from_cdp_and_lldp_merge(agent):
    agent["mib"] = switch_mib(cisco=True)
    agent["mib"][sp.CDP_PLATFORM + (49, 1)] = _s("cisco WS-C3850")
    agent["mib"][sp.CDP_DEVICE_ID + (49, 2)] = _s("ap-lobby")
    agent["mib"][sp.CDP_ADDRESS + (49, 2)] = (OCTET, bytes([10, 0, 0, 9]))
    agent["mib"][sp.LLDP_LOC_PORT_DESC + (49,)] = _s("Te1/1/1")
    agent["mib"][sp.LLDP_REM_SYS_NAME + (0, 49, 1)] = _s("core-sw1")
    info = _fetch(agent)
    assert [(n.name, n.ip, n.protocol) for n in info.neighbors] == [
        ("core-sw1", "10.0.0.1", "LLDP, CDP"), ("ap-lobby", "10.0.0.9", "CDP")]


def _entity(agent, rows):
    for index, (kind, name, descr, serial, model) in rows.items():
        for column, cell in ((5, _i(kind)), (7, _s(name)), (2, _s(descr)), (11, _s(serial)), (13, _s(model))):
            agent["mib"][(1, 3, 6, 1, 2, 1, 47, 1, 1, 1, 1, column, index)] = cell


def test_reads_the_inventory(agent):
    _entity(agent, {
        1: (3, "Switch 1", "Cisco Catalyst", "FOC1234X0AB", "C9200-48P"),
        2: (9, "Switch 1 Fixed Module 0", "C9200-48P", "FOC1234X0AB", "C9200-48P"),  # the same board
        3: (6, "Switch 1 - Power Supply A", "PSU", "LIT0001", "PWR-C6-1KWAC"),
        4: (8, "Switch 1 - Temp Sensor", "Sensor", "", ""),
        5: (9, "TenGigabitEthernet1/1/1", "SFP-10GBase-SR", "AVD0001 ", "SFP-10G-SR "),
        6: (7, "Switch 1 - Fan 1", "Fan", "N/A", "Unspecified"),
        7: (9, "Slot 2", "Line card", "", "C9400-LC-48T"),
        8: (10, "TenGigabitEthernet1/1/2", "GE SX", "OPM0001", "GLC-SX-MMD")})
    args = ("127.0.0.1", "s3cret", sp.VERSION_2C, 0.3)
    assert [(p.name, p.kind, p.model, p.serial) for p in sp.read_inventory(*args, agent["port"])] == [
        ("Switch 1", "Chassis", "C9200-48P", "FOC1234X0AB"),
        ("Switch 1 - Power Supply A", "Power supply", "PWR-C6-1KWAC", "LIT0001"),
        ("TenGigabitEthernet1/1/1", "Transceiver", "SFP-10G-SR", "AVD0001"),
        ("Slot 2", "Module", "C9400-LC-48T", ""),
        ("TenGigabitEthernet1/1/2", "Transceiver", "GLC-SX-MMD", "OPM0001")]
    for oid in [oid for oid in agent["mib"] if oid[:7] == (1, 3, 6, 1, 2, 1, 47)]:
        del agent["mib"][oid]
    assert sp.read_inventory(*args, agent["port"]) == []
    assert sp.read_inventory("127.0.0.1", "wrong", sp.VERSION_2C, 0.05, agent["port"]) is None


def test_the_traffic_errors_tab(shown):
    info = _switch(FORTY_EIGHT)
    info.ports[5].in_errors = 40  # from before
    info.ports[6].oper_up, info.ports[6].out_errors = False, 3  # down, but had some
    info.ports[7].oper_up = False
    w = shown(info)
    w.tabs[5].click()
    assert w._tables.currentWidget() is w._port_tables["errors"]["view"]

    def rows():
        return [(row[1], *row[3:]) for row in _table(w, "errors")]
    assert rows()[:2] == [("Gi1/0/6", "40 packets", "0 packets", "0 packets", "Past errors"),
                          ("Gi1/0/7", "0 packets", "3 packets", "0 packets", "Past errors")] and rows()[2][-1] == "Clean"
    assert "Gi1/0/8" not in [row[0] for row in rows()] and "No new errors" in w.shown.text()
    for errors in (0, 1200):
        w.apply_status({10: sp.PortStatus(True, True, 0, 0, errors, 0)})
    assert rows()[0] == ("Gi1/0/10", "1,200 packets", "0 packets", "+1,200 packets", "Rising")
    assert "1 port(s) with new errors" in w.shown.text()
    proxy = w._port_tables["errors"]["proxy"]
    w._port_row_clicked(proxy, proxy.index(0, 1))
    assert w.panel.current.name == "Gi1/0/10"


def test_the_inventory_tab(shown):
    info = _switch(FORTY_EIGHT)
    info.model, info.serial = "C9200-48P", "FOC1"
    w = shown(info)
    w.tabs[4].click()
    table = w._port_tables["inventory"]

    def rows():
        proxy = table["proxy"]
        return [tuple(proxy.index(r, c).data() for c in (1, 3, 4)) for r in range(proxy.rowCount())]
    assert w._tables.currentWidget() is table["view"] and "Reading" in w.shown.text()
    assert rows() == [("127.0.0.1", "C9200-48P", "FOC1")]  # known already
    parts = [sp.Part("Switch 1", "Chassis", "C9200-48P", "FOC1"),
             sp.Part("Switch 1 - Power Supply A", "Power supply", "PWR-C6-1KWAC", "LIT0001"),
             sp.Part("Te1/1/1", "Transceiver", "SFP-10G-SR", "AVD0001")]
    w._inventory_done("127.0.0.1", parts)
    assert [row[0] for row in rows()] == ["Switch 1", "Switch 1 - Power Supply A", "Te1/1/1"]
    assert w.tabs[4].badge.text() == "3" and w.shown.text() == "Showing 3 of 3 parts"
    w._inventory_done("127.0.0.1", None)  # no answer once: what's known stays
    assert len(rows()) == 3
    table["search"].setText("lit0001")
    assert rows() == [("Switch 1 - Power Supply A", "PWR-C6-1KWAC", "LIT0001")]
    w._port_row_clicked(table["proxy"], table["proxy"].index(0, 1))
    assert w.panel.current is None  # not a port
    table["search"].setText("sfp")
    w._port_row_clicked(table["proxy"], table["proxy"].index(0, 1))
    assert w.panel.current.name == "Te1/1/1"
    w.remove_switch("127.0.0.1")
    assert rows() == [] and w.tabs[4].badge.text() == "0"


def test_neighbor_table_in_the_panel(qapp, agent, monkeypatch):
    from NetInfoView.ui import switch_panel_window as spw
    monkeypatch.setattr(spw.SwitchPanelWindow, "_sample_graph", lambda self: None)
    w = spw.SwitchPanelWindow("127.0.0.1")
    w.show_info(_fetch(agent))
    model = w.neighbor_model
    assert model.rowCount() == 1
    assert [model.item(0, c).text() for c in range(1, 7)] == [
        "Te1/1/1", "core-sw1", "Te1/0/48", "10.0.0.1", "—", "LLDP"]
    w.neighbor_search.setText("nothing like it")
    assert w.neighbor_count.text() == "0 / 1"
    w.neighbor_search.setText("")
    w._neighbor_clicked(w.neighbor_proxy.index(0, 2))
    assert w.panel.current.name == "Te1/1/1"
    w.close()


def _neighbor_tables(lldp=(), cdp=()):
    """Tables for one port, Gi1/0/5, with LLDP (name, ip) and CDP (name, ip)
    neighbours on it."""
    t = sp.Tables()
    t.if_name = {(5,): _s("Gi1/0/5")}
    t.if_type = {(5,): (ber.INTEGER, b"\x06")}
    for remote, (name, ip) in enumerate(lldp, 1):
        t.lldp_rem_sys_name[(0, 5, remote)] = _s(name)
        t.lldp_rem_man_addr[(0, 5, remote, 1, 4, *map(int, ip.split(".")))] = _s("")
    for remote, (name, ip) in enumerate(cdp, 1):
        t.cdp_device_id[(5, remote)] = _s(name)
        t.cdp_device_port[(5, remote)] = _s("Gi0")
        t.cdp_address[(5, remote)] = (OCTET, bytes(map(int, ip.split("."))))
    sp.build_ports(t)
    return [(n.name, n.ip, n.protocol) for n in t.neighbors]


def test_two_cdp_neighbors_on_one_port_stay_two():
    assert _neighbor_tables(cdp=[("AP-Lobby.corp.local", "10.0.0.1"),
                                 ("AP-Lobby(FOC123)", "10.0.0.2")]) == [
        ("AP-Lobby.corp.local", "10.0.0.1", "CDP"), ("AP-Lobby(FOC123)", "10.0.0.2", "CDP")]


def test_cdp_merges_into_lldp_of_the_same_device():
    assert _neighbor_tables(lldp=[("sw1", "10.0.0.9")], cdp=[("sw1.corp(FOC1)", "10.0.0.9")]) == [
        ("sw1", "10.0.0.9", "LLDP, CDP")]


def test_names_alike_with_different_addresses_are_two_devices():
    assert _neighbor_tables(lldp=[("sw1", "10.0.0.9")], cdp=[("sw1.corp", "10.0.0.8")]) == [
        ("sw1", "10.0.0.9", "LLDP"), ("sw1.corp", "10.0.0.8", "CDP")]


def _svl_ports():
    """A C9400 pair in StackWise Virtual: per switch a 48-port card in slot
    5, a 24-port card in slot 6 whose ports go by Gi or Te with their speed,
    and the supervisor's uplinks in slot 3."""
    ports, index = [], 0
    for switch in (2, 1):
        for slot, count in ((6, 24), (5, 48), (3, 8)):
            for n in range(1, count + 1):
                index += 1
                prefix = "Te" if slot == 3 or (slot == 6 and n % 3 == 0) else "Gi"
                ports.append(sp.PortInfo(if_index=index, name=f"{prefix}{switch}/{slot}/0/{n}",
                                         oper_up=n % 4 == 0))
    return ports


def test_a_chassis_line_card_is_a_block_of_its_own():
    ports = _svl_ports()
    sp._place(ports)
    ports.sort(key=sp.panel_order)
    info = sp.SwitchInfo(ip="10.0.0.1", model="C9407R", ports=ports)
    assert info.units == [("1", "3"), ("1", "5"), ("1", "6"), ("2", "3"), ("2", "5"), ("2", "6")]
    card = [p for p in ports if (p.member, p.card) == ("2", "6")]
    # Gi and Te on one card stay one run of numbers, not main + uplinks.
    assert [p.number for p in card] == list(range(1, 25))
    assert not any(p.uplink_group for p in card)
    # A 3-part stack keeps splitting its uplinks off by name.
    stack = [sp.PortInfo(if_index=1, name="Gi1/0/1"), sp.PortInfo(if_index=2, name="Gi1/0/2"),
             sp.PortInfo(if_index=3, name="Te1/1/1")]
    sp._place(stack)
    assert [p.card for p in stack] == ["", "", ""] and [p.uplink_group for p in stack] == [False, False, True]


def test_the_panel_labels_each_line_card(qapp):
    from NetInfoView.ui.switch_panel_window import PanelView
    ports = _svl_ports()
    sp._place(ports)
    ports.sort(key=sp.panel_order)
    view = PanelView()
    view.set_ports(sp.SwitchInfo(ip="10.0.0.1", model="C9407R", ports=ports))
    # One panel per switch, titled, with a row per card.
    assert [text for _, text in view._titles] == ["Switch 1", "Switch 2"]
    assert [text for _, text in view._labels] == ["Slot 3", "Slot 5", "Slot 6"] * 2
    assert len(view._panels) == 2 and len(view._dividers) == 4
    # Each port is drawn once, and the card's numbers don't repeat in its block.
    assert len(view._rects) == len(ports)
    view.set_available_width(1300)
    assert view.width() <= 1300


def _table(w, key):
    table = w._port_tables[key]
    proxy = table["proxy"]
    return [[proxy.index(row, column).data() for column in range(proxy.columnCount())]
            for row in range(proxy.rowCount())]


def test_bandwidth_and_broadcast_tables(qapp, agent, monkeypatch):
    from NetInfoView.ui import switch_panel_window as spw
    clock = [100.0]
    monkeypatch.setattr(spw.time, "monotonic", lambda: clock[0])
    w = spw.SwitchPanelWindow("127.0.0.1")
    w.show_info(_fetch(agent))
    linked = [p for p in w.info.ports + w.info.lags if p.oper_up]
    assert len(_table(w, "bandwidth")) == len(linked)
    assert "two polls" in w._port_tables["broadcast"]["status"].text()

    port = next(p for p in w.info.ports if p.if_index == 2)  # 1 Gbps
    w.apply_status({2: sp.PortStatus(True, True, 0, 0, 0, 0, 0)})
    clock[0] += 5
    # 800 Mbit/s in over 5 s, and 3,000 broadcasts a second.
    w.apply_status({2: sp.PortStatus(True, True, 800_000_000 * 5 // 8, 0, 0, 0, 15_000)})
    rows = _table(w, "bandwidth")
    assert rows[0][1:] == [port.name, port.alias or "—", "1 Gbps", "800.0 Mbps", "0 bps", "80.0 %"]
    rows = _table(w, "broadcast")
    assert rows[0][1] == port.name and rows[0][3:] == ["3,000 packets/s", "Storm"]
    assert w._port_tables["broadcast"]["status"].text().startswith("1 port(s) in a broadcast storm")

    # A row click selects its port.
    other = next(p for p in linked if p.if_index != 2)
    proxy = w._port_tables["bandwidth"]["proxy"]
    row = next(r for r in range(proxy.rowCount()) if proxy.index(r, 1).data() == other.name)
    w._port_row_clicked(proxy, proxy.index(row, 1))
    assert w.panel.current.if_index == other.if_index

    # A search narrows the rows.
    w._port_tables["bandwidth"]["search"].setText(port.name)
    assert [r[1] for r in _table(w, "bandwidth")] == [port.name]
    w.close()


def test_a_new_community_and_run_scan_update_the_switch(qapp, monkeypatch):
    from NetInfoView.ui import switch_panel_window as spw
    from PyQt6.QtTest import QTest
    asked = []

    class FakeThread:
        def __init__(self, ip, names):
            asked.append((ip, names))
            self.done = type("S", (), {"connect": lambda *a: None, "disconnect": lambda *a: None})()

        def start(self):
            pass

    monkeypatch.setattr(spw, "SwitchPanelThread", FakeThread)
    monkeypatch.setattr(spw, "track", lambda thread: thread)
    monkeypatch.setattr(spw, "retire", lambda thread: None)
    w = spw.SwitchPanelWindow("")
    w.community.setText("public")
    w.host.setText("10.0.0.1")
    w.start()
    assert asked == [("10.0.0.1", ["public"])]
    w.show_info(sp.SwitchInfo(ip="10.0.0.1", error="No SNMP answer"))

    w._remember("10.0.0.1", "public")
    w._settings = type("S", (), {"switch_communities": "10.0.0.1 public"})()
    section = w.sections["10.0.0.1"]
    section.thread = None
    w.start()  # nothing new typed: the one it answered to
    assert asked[-1] == ("10.0.0.1", ["public"])

    # The notice follows the scan, not the error of the one before.
    assert "Reading the ports of 10.0.0.1" in w.notice.text() and "No SNMP answer" not in w.status.text()
    w.show_info(sp.SwitchInfo(ip="10.0.0.1", error="No SNMP answer"))
    assert "No SNMP answer" in w.notice.text() and not w.notice.isHidden()
    w.start()
    assert "Reading the ports of 10.0.0.1" in w.notice.text()
    w.show_info(_switch(FORTY_EIGHT, ip="10.0.0.1"))
    assert w.notice.isHidden()
    w.start()  # one already shown says so too ...
    assert "Reading the ports of 10.0.0.1" in w.notice.text() and not w.notice.isHidden()
    w.show_info(_switch(FORTY_EIGHT, ip="10.0.0.1"))
    w._read(section)  # ... but not for the minute's re-read
    w._update_status()
    assert w.notice.isHidden()
    section.info = None
    del asked[2:]

    # A new one typed: used first, even with the old read still under way.
    w.community._chips[0].click()
    QTest.keyClicks(w.community.edit, "s3cret")
    w.start()
    assert len(asked) == 3 and asked[-1] == ("10.0.0.1", ["s3cret", "public"])
    assert "reading" in section.subtitle.text()
    section.thread = None
    w._read(section)  # the minute's re-read: the one it answered to first again
    assert asked[-1] == ("10.0.0.1", ["public", "s3cret"])
    w.close()


def test_without_macs_no_mac_table_is_asked_for(agent, monkeypatch):
    """What Topology reads: neighbours and ports, no VLAN's MAC table."""
    agent["mib"] = switch_mib(cisco=True)
    walked = []
    walk = sp.Session.walk

    def spy(self, base, community=None):
        walked.append((base, community))
        return walk(self, base, community)
    monkeypatch.setattr(sp.Session, "walk", spy)
    info = sp.fetch("127.0.0.1", ["s3cret"], timeout=0.3, port=agent["port"], macs=False)
    assert [n.name for n in info.neighbors] == ["core-sw1"] and len(info.ports) == 14
    assert not info.mac_table
    assert all(base not in (sp.DOT1D_FDB_PORT, sp.DOT1Q_FDB_PORT) and community is None
               for base, community in walked)


def test_a_read_can_be_called_off(agent):
    asked = []

    def cancelled():
        asked.append(1)
        return len(asked) > 5
    with pytest.raises(sp.Cancelled):
        sp.fetch("127.0.0.1", ["s3cret"], timeout=0.3, port=agent["port"], cancelled=cancelled)
    assert len(asked) == 6  # at the next request, not at the end


def test_a_stopped_read_thread_ends_without_a_result(qapp, monkeypatch):
    """Closing the app mid-read must not leave the thread running: Qt aborts."""
    import time

    from NetInfoView.ui import switch_panel_window as spw

    def slow(ip, communities, macs=True, cancelled=None):
        while not cancelled():
            time.sleep(0.01)
        raise sp.Cancelled
    monkeypatch.setattr(sp, "fetch", slow)
    thread = spw.SwitchPanelThread("10.0.0.1", ["x"])
    got = []
    thread.done.connect(got.append)
    thread.start()
    thread.stop()
    assert thread.wait(2000)
    qapp.processEvents()
    assert not got


def test_the_tables_share_one_card_with_tabs(qapp, agent, monkeypatch):
    from NetInfoView.ui import switch_panel_window as spw
    monkeypatch.setattr(spw.SwitchPanelWindow, "_sample_graph", lambda self: None)
    w = spw.SwitchPanelWindow("127.0.0.1")
    w.show_info(_fetch(agent))
    assert w._tables.currentWidget() is w.neighbor_view
    assert w.shown.text() == "Showing 1 of 1 neighbor"
    port = next(p for p in w.info.ports if p.name == "Te1/1/1")
    w.panel.select(port)  # its neighbour's row is marked
    assert [i.row() for i in w.neighbor_view.selectionModel().selectedRows()] == [0]
    assert w.port_chip.isHidden()  # it narrows the MAC table only
    w.tabs[1].click()
    assert w._tables.currentWidget() is w.mac_view and not w.port_chip.isHidden()
    assert w._searches.currentWidget() is w.mac_search
    assert w.shown.text().startswith("Showing ") and w.shown.text().endswith("of 2 MACs")
    w.close()


def test_switches_are_chips_and_the_detail_follows_the_selected_one(qapp, agent, monkeypatch):
    from dataclasses import replace
    from NetInfoView.ui import switch_panel_window as spw
    monkeypatch.setattr(spw.SwitchPanelWindow, "_sample_graph", lambda self: None)
    monkeypatch.setattr(spw.SwitchPanelWindow, "_restart_live", lambda self: None)
    w = spw.SwitchPanelWindow()
    w.resize(1300, 500)
    w.show()
    assert w.detail_box.isHidden() and w.legend.isHidden()
    w.show_info(_fetch(agent))
    w.show_info(replace(_fetch(agent), ip="127.0.0.2", name="HQ-3F-SW03"))
    first, second = w.sections.values()
    assert [chip.text() for chip in w.hosts._chips] == ["127.0.0.1", "127.0.0.2"]
    first.panel.select(first.info.ports[1])
    for _ in range(6):
        qapp.processEvents()
    w._page.verticalScrollBar().setValue(700)  # room to scroll back as the first one shrinks
    assert w._page.verticalScrollBar().value() > 600
    top = second.mapTo(w._page.viewport(), spw.QPoint(0, 0)).y()
    second.panel.select(second.info.ports[1])
    for _ in range(3):
        qapp.processEvents()
    assert _docked(w)
    assert second.mapTo(w._page.viewport(), spw.QPoint(0, 0)).y() == top  # stays under the mouse
    w.hosts._chips[0].click()  # the other one taken off: the card stays with its port
    _until(qapp, lambda: _docked(w))
    assert list(w.sections) == ["127.0.0.2"] and not w.detail_box.isHidden() and _docked(w)
    w.hosts._chips[0].click()
    assert w.sections == {} and w.detail_box.isHidden() and w.hosts._chips == []
    assert w.detail_rows() == {} and w.legend.isHidden()
    w.show_info(_fetch(agent))
    assert w.detail_box.isHidden() and not w.legend.isHidden()  # until a port is picked
    w.close()


def test_port_channels_are_drawn_the_size_of_the_ports_in_their_columns(qapp):
    from NetInfoView.ui.switch_panel_window import PanelView
    ports = [sp.PortInfo(if_index=100 * m + i, name=f"Gi{m}/0/{i}")
             for m in (1, 2) for i in range(1, 49)]
    sp._place(ports)
    lags = [sp.PortInfo(if_index=900 + i, name=f"Po{i}", number=i, is_lag=True) for i in range(1, 31)]
    view = PanelView()
    view.set_ports(sp.SwitchInfo(ip="x", ports=ports, lags=lags))
    assert len({panel.width() for panel in view._panels}) == 1  # and their block as wide
    for available in (3000, 800):
        view.set_available_width(available)
        assert view.sizeHint().width() <= available
        assert len({(r.width(), r.height()) for r, _ in view._rects}) == 1
        columns = {round(r.x(), 3) for r, p in view._rects if not p.is_lag}
        assert {round(r.x(), 3) for r, p in view._rects if p.is_lag} <= columns


def _panel_of(names, lags=(), model=""):
    from NetInfoView.ui.switch_panel_window import PanelView
    ports = [sp.PortInfo(if_index=i, name=name) for i, name in enumerate(names, 1)]
    sp._place(ports)
    view = PanelView()
    view.set_ports(sp.SwitchInfo(ip="x", model=model, ports=ports, lags=[
        sp.PortInfo(if_index=900 + n, name=f"Po{n}", number=n, is_lag=True, oper_up=True, trunk=True)
        for n in lags]))
    return view


def _columns(view, wanted):
    return sorted({round(r.x(), 3) for r, p in view._rects if wanted(p)})


def test_a_one_row_line_card_lines_up_with_the_other_blocks(qapp):
    names = [f"Gi{slot}/{n}" for slot in (1, 2, 4) for n in range(1, 49)]
    names += [f"Te{slot}/{n}" for slot in (5, 6) for n in range(1, 9)]
    view = _panel_of(names, (1, 3, 5, 6, 7, 8, 12, 13, 14, 20), "WS-C4510R+E")
    for available in (3000, 800):
        view.set_available_width(available)
        columns = _columns(view, lambda p: p.member == "1" and not p.is_lag)
        assert len(columns) == 24
        assert _columns(view, lambda p: p.member == "5") == columns[:8]
        assert _columns(view, lambda p: p.is_lag) == columns[:10]


def test_a_single_switch_lines_up_with_its_port_channels(qapp):
    names = [f"Gi1/0/{n}" for n in range(1, 25)]
    view = _panel_of(names, (1, 2, 3))
    assert [text for _, text in view._labels] == ["Ports", "Port-\nchannel"]
    assert _columns(view, lambda p: p.is_lag) == _columns(view, lambda p: not p.is_lag)[:3]
    # Alone on the panel it needs no label, nor a gap to line up with.
    alone = _panel_of(names[:8])
    assert alone._labels == []
    xs = _columns(alone, lambda p: True)
    assert xs[0] == alone.PAD and len({round(b - a, 3) for a, b in zip(xs, xs[1:])}) == 1


def test_selecting_a_port_paints_only_inside_its_box(qapp):
    view = _panel_of([f"Gi1/0/{n}" for n in range(1, 49)], (1, 12, 20))
    view.kinds = {920: "lag"}
    for available in (3000, 800):
        view.set_available_width(available)
        view.select(None)
        before = view.grab().toImage()
        rect, lag = next((r, p) for r, p in view._rects if p.number == 20 and p.is_lag)
        view.select(lag)
        after = view.grab().toImage()
        scale = after.devicePixelRatio()
        box = rect.adjusted(-1, -1, 1, 1)  # its antialiased edge
        changed = [(x / scale, y / scale) for x in range(after.width()) for y in range(after.height())
                   if before.pixel(x, y) != after.pixel(x, y)]
        assert changed and all(box.contains(x, y) for x, y in changed)


@pytest.mark.parametrize("model, names, tag", [
    ("WS-C4510R+E", ["Gi1/1", "Gi2/1", "Gi4/1", "Te5/1", "Te6/1"], "5 slots"),
    ("C9300-48P", ["Gi1/0/1", "Gi2/0/1", "Gi3/0/1"], "Stack · 3 members"),
    ("C9407R", ["Gi1/5/0/1", "Gi1/6/0/1", "Gi2/5/0/1"], "Stack · 2 members"),  # StackWise Virtual
    ("C9300-48P", ["Gi1/0/1", "Gi1/0/2"], None),
])
def test_the_tag_tells_a_chassis_from_a_stack(qapp, model, names, tag):
    from NetInfoView.ui.switch_panel_window import SwitchSection
    ports = [sp.PortInfo(if_index=i, name=name) for i, name in enumerate(names, 1)]
    sp._place(ports)
    section = SwitchSection("x")
    section.show_model(sp.SwitchInfo(ip="x", model=model, ports=ports))
    assert section.stack.isHidden() == (tag is None)
    assert tag is None or section.stack.text() == tag


def _until(qapp, settled, seconds=3):
    """Run the event loop until `settled()`: Windows takes more rounds than
    macOS to lay a page out and fire the timers that follow."""
    deadline = time.monotonic() + seconds
    while not settled() and time.monotonic() < deadline:
        qapp.processEvents()
        time.sleep(0.005)


def _docked(w):
    """The detail is at the right of its switch's ports, off them, the
    legend and the cards under, all of it in its card."""
    from PyQt6.QtCore import QPoint, QRect
    content, section, card = w._page.widget(), w.active, w.detail_box.geometry()

    def place(widget):
        return QRect(widget.mapTo(content, QPoint(0, 0)), widget.size())
    ports, legend, whole = place(section.scroll), place(w.legend), place(w.panel_card)
    legend.setWidth(w.legend.sizeHint().width() - 20)
    others = [place(s) for s in w.sections.values() if s is not section]
    return (card.top() == ports.top() and 0 < card.left() - ports.right() <= 17
            and whole.contains(card) and card.right() <= w._page.viewport().width() - 8
            and not any(card.intersects(other) for other in [legend, *others]))


def _switch(names, lags=(), ip="127.0.0.1", model=""):
    ports = [sp.PortInfo(if_index=i, name=name, oper_up=True) for i, name in enumerate(names, 1)]
    sp._place(ports)
    return sp.SwitchInfo(ip=ip, model=model, ports=ports, lags=[
        sp.PortInfo(if_index=900 + n, name=f"Po{n}", number=n, is_lag=True, oper_up=True) for n in lags])


@pytest.fixture
def shown(qapp, monkeypatch):
    """Opens a window, at a size, on a switch, with nothing polled."""
    from types import SimpleNamespace
    from NetInfoView.ui import switch_panel_window as spw
    monkeypatch.setattr(spw.SwitchPanelWindow, "_sample_graph", lambda self: None)
    monkeypatch.setattr(spw.SwitchPanelWindow, "_restart_live", lambda self: None)
    windows = []

    def show(info, width=1300, height=800):
        w = spw.SwitchPanelWindow(settings=SimpleNamespace(dark_background=False))
        windows.append(w)
        w.resize(width, height)
        w.show()
        w.show_info(info)
        settle()
        return w

    def settle():
        for _ in range(5):
            qapp.processEvents()
    show.settle = settle
    yield show
    for w in windows:
        w.close()


def _click(w, port):
    from PyQt6.QtCore import Qt
    from PyQt6.QtTest import QTest
    QTest.mouseClick(w.panel, Qt.MouseButton.LeftButton, pos=w.panel.rect_of(port).center().toPoint())


FORTY_EIGHT = [f"Gi1/0/{n}" for n in range(1, 49)] + [f"Te1/1/{n}" for n in range(1, 5)]


@pytest.mark.parametrize("width", [1000, 1320, 1512])
def test_the_panel_fits_the_card_without_side_scrolling(shown, width):
    w = shown(_switch(FORTY_EIGHT, (1, 2, 100, 1000)), width)
    for size in (width, 1500, width):  # and again once narrowed back
        w.resize(size, 800)
        shown.settle()
        section = w.active
        assert section.panel.width() <= section.scroll.width() == section.width() - 40
        assert (section.panel.width() == section.scroll.width()
                or section.panel.box_w == section.panel.MAX_W)  # as large as it gets
        assert section.scroll.horizontalScrollBar().maximum() == 0
        assert section.scroll.viewport().height() >= section.panel.height()  # nothing cut
        assert w._page.widget().width() == w._page.viewport().width()


def test_the_pages_scroll_bar_does_not_resize_the_ports(shown):
    # Taller boxes could bring the bar, which narrows them, which takes it away...
    w = shown(_switch(FORTY_EIGHT), 1100, 400)
    w._tables_card.setMinimumHeight(100)  # a page that fits on the screen
    seen = set()
    for height in (400, 820):
        w.resize(1100, height)
        shown.settle()
        assert w.panel.width() == w.active.scroll.width()
        seen.add((w._page.verticalScrollBar().isVisible(), round(w.panel.box_w, 3)))
    assert {bar for bar, _ in seen} == {True, False} and len({box for _, box in seen}) == 1


def test_a_port_channels_name_is_never_cut_to_another_one(qapp, monkeypatch):
    from PyQt6.QtGui import QFontMetricsF
    from NetInfoView.ui import switch_panel_window as spw
    drawn = []

    class Painter(spw.QPainter):
        def drawText(self, rect, flags, text):
            drawn.append((text, QFontMetricsF(self.font()).horizontalAdvance(text), rect.width(),
                          self.font().pixelSize()))
            super().drawText(rect, flags, text)
    monkeypatch.setattr(spw, "QPainter", Painter)
    view = _panel_of([f"Gi1/0/{n}" for n in range(1, 49)], (1, 100, 1000))
    for width, names in ((600, ["1", "100", "1000"]), (1300, ["Po1", "Po100", "Po1000"])):
        view.set_available_width(width)
        drawn.clear()
        view.grab()
        lags = drawn[-3:]
        assert [text for text, *_ in lags] == names and len({size for *_, size in lags}) == 1
        assert all(wide <= room for _, wide, room, _ in lags)


def test_the_detail_shows_at_the_right_of_the_ports(shown, qapp):
    w = shown(_switch([f"Gi{s}/0/{n}" for s in (1, 2, 3) for n in range(1, 49)], (1, 2)))
    ports = {p.name: p for p in w.info.ports + w.info.lags}
    assert w.detail_box.isHidden()
    box, wide = w.panel.box_w, w.active.scroll.width()
    for name in ("Gi1/0/1", "Gi2/0/24", "Gi1/0/47", "Gi3/0/48", "Po2"):
        w.panel.select(ports[name])
        shown.settle()
        assert w.port_title.text() == name and not w.detail_box.isHidden() and _docked(w)
        assert w.panel.box_w == box  # the ports stay as large, and scroll sideways
        left = w.panel.mapTo(w.active.scroll, w.panel.rect_of(ports[name]).topLeft().toPoint()).x()
        assert 0 <= left <= w.active.scroll.width() - box  # the one picked in sight
        assert w.active.scroll.viewport().height() >= w.panel.height()
    assert w.active.scroll.horizontalScrollBar().maximum() > 0
    for size in ((1000, 600), (1500, 900), (1300, 800)):
        w.resize(*size)
        shown.settle()
        assert _docked(w)
    w.folds[0][0].click()  # the config, hidden at first
    shown.settle()
    short = w.detail_box.height()
    w.config_text.setText("\n".join(["interface Gi1/0/1"] * 20))  # longer: the detail grows
    _until(qapp, lambda: w.detail_box.height() > short)
    assert w.detail_box.height() > short and _docked(w)
    w.close_detail()  # the ports have the room back
    shown.settle()
    assert w.active.scroll.width() == wide and w.active.scroll.horizontalScrollBar().maximum() == 0


@pytest.mark.parametrize("names", [FORTY_EIGHT, [f"Gi1/0/{n}" for n in range(1, 9)]])
def test_the_ports_zoom(shown, names):
    from NetInfoView.ui import switch_panel_window as spw
    from PyQt6.QtCore import QPoint, QPointF, Qt
    from PyQt6.QtGui import QWheelEvent
    w = shown(_switch(names, (1,)), 1320)
    w.show_info(_switch(names, ip="127.0.0.2"))
    shown.settle()
    first, second = w.sections.values()
    fits = first.panel.box_w
    w.zoom_by(spw.ZOOM_STEP)
    for section in (first, second):  # every switch's
        assert section.panel.box_w == pytest.approx(fits * 1.25)
    for _ in range(9):
        w.zoom_by(spw.ZOOM_STEP)
    shown.settle()
    assert first.panel.box_w == pytest.approx(fits * 3)
    assert (first.scroll.horizontalScrollBar().maximum() > 0) == (names is FORTY_EIGHT)
    assert first.scroll.viewport().height() >= first.panel.height()
    for _ in range(9):
        w.zoom_by(1 / spw.ZOOM_STEP)
    assert first.panel.TINY_W <= first.panel.box_w < fits
    assert not first.panel.grab().isNull()
    w.set_zoom(1.0)
    shown.settle()
    assert first.panel.box_w == fits

    def wheel(modifier):
        event = QWheelEvent(QPointF(5, 5), QPointF(5, 5), QPoint(), QPoint(0, 120),
                            Qt.MouseButton.NoButton, modifier, Qt.ScrollPhase.NoScrollPhase, False)
        first.panel.wheelEvent(event)
        return event.isAccepted()
    assert not wheel(Qt.KeyboardModifier.NoModifier) and first.panel.box_w == fits  # scrolls the page
    assert wheel(Qt.KeyboardModifier.ControlModifier) and first.panel.box_w > fits
    first.panel.select(first.info.ports[5])
    shown.settle()
    assert _docked(w)


def test_zooming_keeps_the_port_under_the_mouse(shown):
    w = shown(_switch(FORTY_EIGHT), 1320)
    port = w.info.ports[30]
    w.set_zoom(1.6)  # wider than the card: there's somewhere to scroll
    w.active.scroll.horizontalScrollBar().setValue(200)
    shown.settle()

    def on_screen():
        return w.panel.mapTo(w, w.panel.rect_of(port).center().toPoint())
    for _ in range(3):
        before = on_screen()
        w.panel.zoom_requested.emit(1.2, w.panel.rect_of(port).center())
        shown.settle()
        assert abs(on_screen().x() - before.x()) < w.panel.box_w


def test_the_detail_closes_and_the_port_stays_picked(shown):
    from PyQt6.QtCore import QPoint, Qt
    from PyQt6.QtTest import QTest
    w = shown(_switch(FORTY_EIGHT))
    port = w.info.ports[9]

    def blank():
        QTest.mouseClick(w.panel, Qt.MouseButton.LeftButton, pos=QPoint(3, 3))

    def escape(widget):
        return lambda: QTest.keyClick(widget, Qt.Key.Key_Escape)
    for close in (w.detail_close.click, blank, escape(w), escape(w.community), escape(w.mac_view),
                  escape(w.config_text), escape(w.port_title)):
        _click(w, port)
        here = (w.active.ip, port.if_index)
        assert not w.detail_box.isHidden() and w.mac_proxy.port == here
        assert w._hover_text(port) == "" != w._hover_text(w.info.ports[0])
        close()
        assert w.detail_box.isHidden()
        assert w.panel.current is port and w.mac_proxy.port == here
        assert w._graph_port == port.if_index and w._hover_text(port)
        w.apply_status({port.if_index: sp.PortStatus(True, True, 0, 0, 0, 0)})
        assert w.detail_box.isHidden()  # a poll doesn't bring it back
    _click(w, port)  # a click on the port does
    assert not w.detail_box.isHidden() and w.mac_proxy.port is not None
    _click(w, port)  # and the next one puts it away
    assert w.detail_box.isHidden() and w.mac_proxy.port is None


def test_the_open_detail_stays_put_through_the_polls(shown, qapp):
    w = shown(_switch(FORTY_EIGHT), height=700)
    w.activateWindow()
    w.community.setFocus()
    port = w.info.ports[20]
    w.panel.select(port)
    shown.settle()
    focused = qapp.focusWidget()
    at = w.detail_box.pos()
    rows = len(w.detail_rows())
    for n in range(3):
        w.apply_status({port.if_index: sp.PortStatus(True, True, n * 10**6, 0, n * 5, 0)})
        shown.settle()
        assert w.detail_box.pos() == at and qapp.focusWidget() is focused and _docked(w)
    assert len(w.detail_rows()) > rows  # the errors' rows: taller, in the same place
    assert w.detail_box.height() >= w.detail_box.heightForWidth(w.detail_box.width())
    w.show_info(_switch(FORTY_EIGHT))  # the full re-read
    shown.settle()
    assert w.detail_box.pos() == at and not w.detail_box.isHidden()
    w.show_info(_switch(FORTY_EIGHT[:20]))  # its port gone
    assert w.panel.current is None and w.detail_box.isHidden() and w.detail_rows() == {}


@pytest.mark.parametrize("count", [8, 48])
def test_a_table_row_opens_the_detail_and_stays_under_the_mouse(shown, count):
    w = shown(_switch([f"Gi{s}/0/{n}" for s in (1, 2)[:count // 24 or 1] for n in range(1, count + 1)]),
              height=600)
    w.tabs[2].click()
    bar = w._page.verticalScrollBar()
    bar.setValue(bar.maximum())
    top = w._top_of(w._tables_card)
    table = w._port_tables["bandwidth"]
    w._port_row_clicked(table["proxy"], table["proxy"].index(0, 0))
    assert w._top_of(w._tables_card) == top
    shown.settle()
    assert w._top_of(w._tables_card) == top and not w.detail_box.isHidden() and _docked(w)


def test_a_long_switch_name_on_the_mac_tab_does_not_widen_the_page(shown):
    info = _switch(FORTY_EIGHT)
    info.name = "HQ1-BUILDING-A-CORE-SW01"
    w = shown(info, 1000)
    w.show_info(_switch(FORTY_EIGHT[:24], ip="127.0.0.2"))
    w.tabs[1].click()
    shown.settle()
    panel = w.sections["127.0.0.1"].panel
    box = panel.box_w
    for n in (26, 29, 47):
        panel.select(info.ports[n - 1])
        shown.settle()
        view = w._page.viewport().width()
        assert w._page.widget().width() == view and panel.box_w == box
        assert w.detail_box.geometry().right() < view
        name = f"{info.name} Gi1/0/{n}"  # elided on the screen only
        assert w.port_chip.text() == f"Port {name}" and name in w.port_chip.toolTip()


def test_the_detail_is_never_cut_by_a_window_narrower_than_the_page(shown):
    from PyQt6.QtCore import QPoint
    w = shown(_switch(FORTY_EIGHT), 940)
    view = w._page.viewport()
    # Wider than the window whatever the fonts, and by more than a column of
    # ports: some port's card then ends between the two edges.
    w.panel_card.setMinimumWidth(view.width() + 20)  # and the page's margins, 20 each
    shown.settle()
    assert w._page.widget().width() == view.width() + 60
    for port in w.info.ports:
        w.panel.select(port)
        shown.settle()
        for widget in (w.detail_box, w.detail_close):
            left = widget.mapTo(view, QPoint(0, 0)).x()
            assert left >= 0 and left + widget.width() <= view.width(), port.name
        assert _docked(w)


def test_few_ports_make_room_for_the_detail(shown):
    info = _switch([f"Gi1/0/{n}" for n in range(1, 9)])
    w = shown(info, 1320, 900)
    low = w.panel_card.height()
    for port in info.ports:
        _click(w, port)
        shown.settle()
        assert w.port_title.text() == port.name and _docked(w)
    w.apply_status({port.if_index: sp.PortStatus(True, True, 0, 0, 5, 0)})  # more rows
    shown.settle()
    assert _docked(w) and w.panel_card.height() > low
    w.close_detail()
    shown.settle()
    assert w.panel_card.height() == low


def test_long_text_without_spaces_wraps_in_the_detail(shown):
    from PyQt6.QtCore import QPoint, QPointF, Qt
    from PyQt6.QtGui import QWheelEvent
    from PyQt6.QtTest import QTest
    from NetInfoView.ui.switch_panel_widgets import WrapText
    info = _switch(FORTY_EIGHT)
    port = info.ports[4]
    port.alias = "ACCESS_LINK_TO_BUILDING_A_FLOOR_10_DISTRIBUTION_SWITCH"
    port.trunk = True
    port.allowed_vlans = ",".join(map(str, range(10, 900, 9)))
    w = shown(info)
    w.panel.select(port)
    shown.settle()
    tiles = w.traffic_box.sizeHint().height()
    assert w.traffic_box.height() == tiles and w.detail_rows()["Description"] == port.alias
    texts = w.detail_box.findChildren(WrapText)
    for text in texts:  # all of it in sight
        size, room = text.document().size(), text.viewport()
        assert size.width() <= room.width() and size.height() <= room.height()
    description = next(text for text in texts if text.text() == port.alias)
    assert description.document().size().height() > description.fontMetrics().height() * 1.5
    for text in (description, w.config_text):  # copied as it is, the wrapping left out
        text.selectAll()
        assert text.createMimeDataFromSelection().text() == text.text()
    assert w.config_text.text() == sp.port_config(port)
    wheel = QWheelEvent(QPointF(5, 5), QPointF(5, 5), QPoint(), QPoint(0, 120), Qt.MouseButton.NoButton,
                        Qt.KeyboardModifier.ControlModifier, Qt.ScrollPhase.NoScrollPhase, False)
    font = description.font()
    description.wheelEvent(wheel)
    assert not wheel.isAccepted() and description.font() == font  # scrolls the page, no zoom
    QTest.keyClick(description, Qt.Key.Key_Escape)
    assert w.detail_box.isHidden()


def test_a_port_gone_takes_its_mac_filter_and_graph_along(shown):
    w = shown(_switch(FORTY_EIGHT))
    w.panel.select(w.info.ports[46])
    assert w.mac_proxy.port is not None and w._graph_port is not None
    w.show_info(_switch(FORTY_EIGHT[:20]))
    assert w.mac_proxy.port is None and w.port_chip.isHidden() and w._graph_port is None


def test_mac_table_shows_the_cores_ip_addresses(qapp, agent, monkeypatch):
    from NetInfoView.ui import switch_panel_window as spw
    asked = []

    def table(router, community):
        asked.append((router, community))
        return {} if community != "s3cret" else {
            "10.0.1.40": "3C:52:82:0A:10:2B", "10.0.1.9": "3C:52:82:0A:10:2B",
            "10.0.1.100": "3C:52:82:0A:10:2B"}
    monkeypatch.setattr(spw.snmp_arp, "table", table)
    w = spw.SwitchPanelWindow("127.0.0.1", ["public", "s3cret"], arp_sources=lambda switches: ["10.0.0.1"])
    w.show_info(_fetch(agent))
    assert w._arp_thread.wait(5000)
    qapp.processEvents()
    assert asked == [("10.0.0.1", "public"), ("10.0.0.1", "s3cret")] and w._arp_thread is None

    def ip_of(row):
        return w.mac_proxy.index(row, spw.IP_COLUMN).data()
    rows = {w.mac_proxy.index(r, spw.MAC_COLUMN).data(): ip_of(r) for r in range(w.mac_proxy.rowCount())}
    assert rows.pop("3C:52:82:0A:10:2B") == "10.0.1.9, 10.0.1.40 +1" and set(rows.values()) == {"—"}
    w.mac_search.setText("10.0.1.100")  # the one there's no room for
    assert w.mac_proxy.rowCount() == 1
    w.mac_search.setText("")
    w.mac_view.sortByColumn(spw.IP_COLUMN, spw.Qt.SortOrder.AscendingOrder)
    assert ip_of(0).startswith("10.0.1.9")
    w.show_info(_fetch(agent))  # not read again so soon, but still shown
    assert w._arp_thread is None and ip_of(0).startswith("10.0.1.9")
    w.close()


def test_arp_thread_stops_between_routers(qapp, monkeypatch):
    from NetInfoView.ui import switch_panel_window as spw
    asked, done = [], []
    thread = spw.ArpThread([("10.0.0.1", ["a", "b"]), ("10.0.0.2", ["a"])])
    monkeypatch.setattr(spw.snmp_arp, "table",
                        lambda router, community: asked.append((router, community)) or thread.stop() or {})
    thread.done.connect(done.append)
    thread.run()
    assert asked == [("10.0.0.1", "a")] and not done


def test_neighbours_lldp_id(agent):
    assert next(n for n in _fetch(agent).neighbors if n.name == "core-sw1").chassis == "00:AA:BB:CC:DD:01"


def test_the_fake_agent_only_hides_its_own_closing(agent, monkeypatch):
    """An answer too big to send is a mistake in a test: it must be seen."""
    errors, seen = [], threading.Event()
    monkeypatch.setattr(threading, "excepthook", lambda args: (errors.append(args.exc_type), seen.set()))
    agent["mib"][sp.SYS_NAME] = _s("x" * 70000)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.sendto(sp.snmp_test.build_get(1, [sp.SYS_NAME], b"s3cret", sp.VERSION_2C),
                    ("127.0.0.1", agent["port"]))
        assert seen.wait(5)
    assert errors == [OSError]


@pytest.mark.parametrize("tag, uptime", [(0x43, b"\x7f" * 200), (OCTET, b"up 200 days, " * 12)])
def test_an_uptime_that_isnt_one_leaves_the_last_change_unknown(agent, tag, uptime):
    agent["mib"][sp.SYS_UPTIME] = (tag, uptime)
    info = _fetch(agent)
    assert len(info.ports) == 14 and not info.error
    assert all(port.changed_ago is None for port in info.ports)


@pytest.mark.parametrize("refresh", ["show_info", "apply_status"])
def test_a_window_deleted_before_its_scroll_is_put_back(shown, monkeypatch, refresh):
    """The scroll bars are Qt's own: held on to, they'd be used after they're
    freed. Only noted here, with setValue replaced, so a failure can't crash."""
    from PyQt6 import sip
    from PyQt6.QtWidgets import QScrollBar

    from NetInfoView.ui import switch_panel_window as spw
    w = shown(_switch(FORTY_EIGHT, ip="10.0.0.1"))
    later, touched = [], []
    monkeypatch.setattr(spw.QTimer, "singleShot", lambda ms, call: later.append(call))
    if refresh == "show_info":
        w.show_info(_switch(FORTY_EIGHT, ip="10.0.0.1"))
    else:
        w.apply_status({})
    assert later
    monkeypatch.setattr(w, "close", lambda: None)  # the fixture's, on what's gone
    sip.delete(w)
    monkeypatch.setattr(QScrollBar, "setValue", lambda self, value: touched.append(value), raising=False)
    for call in later:
        call()
    assert not touched
