"""A switch's front panel over SNMP: each physical port with its link state,
speed, VLAN, the MACs learned on it and the LLDP/CDP neighbour behind it,
for the Switch Panel window (ui/switch_panel_window.py) to draw. Read-only, standard MIBs:

- IF-MIB (ifTable/ifXTable): name, description, alias, admin/oper status,
  speed, last change, errors
- EtherLike-MIB dot3StatsDuplexStatus: duplex
- BRIDGE-MIB / Q-BRIDGE-MIB: bridge port -> ifIndex, PVID, the MAC table
  (on Cisco, whose MAC table is per VLAN, through community@vlan)
- CISCO-VLAN-MEMBERSHIP / CISCO-VTP-MIB: access and voice VLAN, trunking,
  a trunk's native and allowed VLANs on Cisco
- LLDP-MIB, CISCO-CDP-MIB: the neighbour on each port

SNMPv2c GETBULK, else v1 GETNEXT, built by hand with ping/ber.py.
"""

from __future__ import annotations

import ipaddress
import random
import re
import socket
import time
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field

from . import ber, snmp_arp, snmp_test

SNMP_PORT = 161
DEFAULT_TIMEOUT = 1.0
#: Tries per request: one lost datagram mustn't cut a table walk short.
ATTEMPTS = 3
#: Rows asked for per GETBULK, at first.
BULK_ROWS = 40
#: Requests one table walk may make before it gives up.
MAX_REQUESTS = 400
#: Cisco VLANs whose MAC table is read (community@vlan), at most.
MAX_CISCO_VLANS = 64
#: Up with more MACs than this behind it: a switch or AP, not one device.
UPLINK_MACS = 8
#: Broadcast packets a second coming in on one port that make a broadcast
#: storm (a loop, or a NIC gone wrong): an office LAN sees tens a second
#: at most; a loop drives thousands.
BROADCAST_STORM_PPS = 1000

VERSION_1, VERSION_2C = snmp_test.VERSION_1, snmp_test.VERSION_2C

SYS_DESCR = (1, 3, 6, 1, 2, 1, 1, 1, 0)
SYS_OBJECT_ID = (1, 3, 6, 1, 2, 1, 1, 2, 0)
SYS_UPTIME = (1, 3, 6, 1, 2, 1, 1, 3, 0)
SYS_NAME = (1, 3, 6, 1, 2, 1, 1, 5, 0)
#: ipAdEntNetMask, indexed by the address: 4 bytes.
IP_NET_MASK = (1, 3, 6, 1, 2, 1, 4, 20, 1, 3)

IF_DESCR = (1, 3, 6, 1, 2, 1, 2, 2, 1, 2)
IF_TYPE = (1, 3, 6, 1, 2, 1, 2, 2, 1, 3)
IF_SPEED = (1, 3, 6, 1, 2, 1, 2, 2, 1, 5)
IF_ADMIN = (1, 3, 6, 1, 2, 1, 2, 2, 1, 7)
IF_OPER = (1, 3, 6, 1, 2, 1, 2, 2, 1, 8)
IF_LAST_CHANGE = (1, 3, 6, 1, 2, 1, 2, 2, 1, 9)
IF_IN_ERRORS = (1, 3, 6, 1, 2, 1, 2, 2, 1, 14)
IF_OUT_ERRORS = (1, 3, 6, 1, 2, 1, 2, 2, 1, 20)
IF_NAME = (1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 1)
IF_HIGH_SPEED = (1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 15)
IF_ALIAS = (1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 18)
#: Traffic counters: 64-bit (v2c), else the 32-bit ones (v1 has no Counter64).
IF_HC_IN_OCTETS = (1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 6)
IF_HC_OUT_OCTETS = (1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 10)
IF_IN_OCTETS = (1, 3, 6, 1, 2, 1, 2, 2, 1, 10)
IF_OUT_OCTETS = (1, 3, 6, 1, 2, 1, 2, 2, 1, 16)
#: Broadcast packets received: ifHCInBroadcastPkts (64-bit, v2c) and
#: ifInBroadcastPkts (32-bit).
IF_HC_IN_BROADCAST = (1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 9)
IF_IN_BROADCAST = (1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 3)
DUPLEX = (1, 3, 6, 1, 2, 1, 10, 7, 2, 1, 19)

BASE_PORT_IF_INDEX = (1, 3, 6, 1, 2, 1, 17, 1, 4, 1, 2)
DOT1D_FDB_PORT = (1, 3, 6, 1, 2, 1, 17, 4, 3, 1, 2)
DOT1Q_FDB_PORT = (1, 3, 6, 1, 2, 1, 17, 7, 1, 2, 2, 1, 2)
DOT1Q_PVID = (1, 3, 6, 1, 2, 1, 17, 7, 1, 4, 5, 1, 1)

CISCO_VM_VLAN = (1, 3, 6, 1, 4, 1, 9, 9, 68, 1, 2, 2, 1, 2)
CISCO_TRUNKING = (1, 3, 6, 1, 4, 1, 9, 9, 46, 1, 6, 1, 1, 14)
#: vlanTrunkPortNativeVlan, and vlanTrunkPortVlansEnabled: a bitmap of the
#: VLANs a trunk carries, 0-1023, then 1024-2047, 2048-3071, 3072-4095.
CISCO_TRUNK_NATIVE = (1, 3, 6, 1, 4, 1, 9, 9, 46, 1, 6, 1, 1, 5)
CISCO_TRUNK_VLANS = tuple((1, 3, 6, 1, 4, 1, 9, 9, 46, 1, 6, 1, 1, column)
                          for column in (4, 17, 18, 19))
#: vmVoiceVlanId: an access port's voice VLAN (1-4094; other values: none).
CISCO_VOICE_VLAN = (1, 3, 6, 1, 4, 1, 9, 9, 68, 1, 5, 1, 1, 1)
CISCO_VTP_VLAN_STATE = (1, 3, 6, 1, 4, 1, 9, 9, 46, 1, 3, 1, 1, 2)
CDP_DEVICE_ID = (1, 3, 6, 1, 4, 1, 9, 9, 23, 1, 2, 1, 1, 6)
CDP_DEVICE_PORT = (1, 3, 6, 1, 4, 1, 9, 9, 23, 1, 2, 1, 1, 7)
#: CISCO-ERR-DISABLE-MIB cErrDisableIfStatusCause, indexed <ifIndex>.<vlan>:
#: a port the switch shut down itself, and why.
CISCO_ERR_DISABLE = (1, 3, 6, 1, 4, 1, 9, 9, 548, 1, 3, 1, 1, 2)
ERR_DISABLE_CAUSES = {
    1: "UDLD", 2: "BPDU guard", 3: "channel misconfig", 4: "PAgP flap", 5: "DTP flap",
    6: "link flap", 7: "L2PT guard", 8: "802.1X violation", 9: "port-security violation",
    10: "GBIC invalid", 11: "DHCP rate limit", 12: "unicast flood", 13: "VMPS",
    14: "storm control", 15: "inline power", 16: "ARP inspection", 17: "loopback",
    18: "packet buffer", 19: "MAC limit", 20: "link monitor", 24: "SFP config mismatch",
    35: "transceiver incompatible", 37: "port reinit limit",
}
#: cdpCacheAddress: the neighbour's address, 4 bytes for IPv4.
CDP_ADDRESS = (1, 3, 6, 1, 4, 1, 9, 9, 23, 1, 2, 1, 1, 4)
#: cdpCachePlatform: the neighbour's model ("cisco WS-C2960X-48FPD-L").
CDP_PLATFORM = (1, 3, 6, 1, 4, 1, 9, 9, 23, 1, 2, 1, 1, 8)

#: IF-MIB ifStackStatus, indexed <higher ifIndex>.<lower ifIndex>: a
#: Port-channel over its member ports (Cisco, most others).
IF_STACK_STATUS = (1, 3, 6, 1, 2, 1, 31, 1, 2, 1, 3)
#: ifType of a Port-channel / LAG.
LAG_TYPE = 161
_LAG_NAME = re.compile(r"^(po|port-channel|ag|aggregateport|bridge-aggregation|trk|lag|"
                       r"eth-trunk|bond)", re.IGNORECASE)
#: IEEE8023-LAG-MIB dot3adAggPortAttachedAggID: the Port-channel / LAG
#: (its ifIndex) each port is a member of, 0 for none.
LAG_ATTACHED = (1, 2, 840, 10006, 300, 43, 1, 2, 1, 1, 13)

LLDP_LOC_PORT_ID = (1, 0, 8802, 1, 1, 2, 1, 3, 7, 1, 3)
LLDP_LOC_PORT_DESC = (1, 0, 8802, 1, 1, 2, 1, 3, 7, 1, 4)
LLDP_REM_CHASSIS_ID = (1, 0, 8802, 1, 1, 2, 1, 4, 1, 1, 5)
LLDP_REM_PORT_ID = (1, 0, 8802, 1, 1, 2, 1, 4, 1, 1, 7)
LLDP_REM_PORT_DESC = (1, 0, 8802, 1, 1, 2, 1, 4, 1, 1, 8)
LLDP_REM_SYS_NAME = (1, 0, 8802, 1, 1, 2, 1, 4, 1, 1, 9)
#: lldpRemSysDesc: the neighbour's own description (model, OS version).
LLDP_REM_SYS_DESC = (1, 0, 8802, 1, 1, 2, 1, 4, 1, 1, 10)
#: lldpRemManAddrIfSubtype: the neighbour's management address is in the
#: index: <time>.<local port>.<remote index>.<family 1=IPv4>.<length 4>.<a.b.c.d>.
LLDP_REM_MAN_ADDR = (1, 0, 8802, 1, 1, 2, 1, 4, 2, 1, 3)

#: ifType of a physical Ethernet port: ethernetCsmacd, iso88023,
#: fastEther, gigabitEthernet (the last three are old/vendor uses).
ETHERNET_TYPES = {6, 7, 62, 117}
#: Names of ports that aren't on the front panel (management, stacking).
NOT_FRONT_PANEL = re.compile(
    r"^(mgmt|management|me\d|stack|cpu|null|vlan|loopback|tunnel|port-channel|po\d|ag\d|"
    r"bridge-aggregation|trk|lag|eth-trunk|fastethernet0$|gigabitethernet0/0$|fa0$|gi0/0$|"
    r"bluetooth|bl\d|appgigabitethernet|ap\d+/\d+/\d+$|fastethernet1$|fa1$)",
    re.IGNORECASE,
)

#: Port states, in the legend's order.
CONNECTED, UPLINK, ERROR, STORM, NOT_CONNECTED, DISABLED = (
    "connected", "uplink", "error", "storm", "notconnect", "disabled")
STATE_LABELS = {
    CONNECTED: "Connected",
    UPLINK: "Uplink / trunk",
    ERROR: "Errors",
    STORM: "Broadcast storm",
    NOT_CONNECTED: "Not connected",
    DISABLED: "Admin down",
}

_GET_BULK = 0xA5
_GET_NEXT = 0xA1
_GET = 0xA0
_END = (0x80, 0x81, 0x82)  # noSuchObject, noSuchInstance, endOfMibView

Rows = dict[tuple[int, ...], tuple[int, bytes]]


@dataclass
class PortInfo:
    if_index: int
    #: ifName, else ifDescr: "Gi1/0/29".
    name: str
    descr: str = ""
    #: The port's description as configured ("description ..." on Cisco).
    alias: str = ""
    admin_up: bool = True
    oper_up: bool = False
    speed_mbps: int = 0
    duplex: str = ""
    vlan: int | None = None
    trunk: bool = False
    #: A trunk's native VLAN and the VLANs it carries ("1,10,20-30", "all";
    #: "" when the switch doesn't say); an access port's voice VLAN.
    native_vlan: int | None = None
    allowed_vlans: str = ""
    voice_vlan: int | None = None
    macs: list[str] = field(default_factory=list)
    #: "core-sw1 (Gi1/0/48)" from LLDP or CDP; "" when nothing is heard.
    neighbor: str = ""
    #: The neighbour's management IPv4 address, from LLDP or CDP.
    neighbor_ip: str = ""
    #: The Port-channel / LAG it's a member of ("Po1") and its ifIndex; ""/0 for none.
    lag: str = ""
    lag_index: int = 0
    #: A Port-channel / LAG itself (not a front-panel port), and its members' names.
    is_lag: bool = False
    members: list[str] = field(default_factory=list)
    #: Seconds since the link last changed; None when the switch doesn't say.
    changed_ago: float | None = None
    in_errors: int = 0
    out_errors: int = 0
    #: Shut down by the switch itself (Cisco err-disabled): the cause.
    err_disabled: str = ""
    #: Its error counters went up lately (set by the live poll): a fault
    #: now, unlike errors counted up long before.
    errors_rising: bool = False
    #: Broadcasts coming in at BROADCAST_STORM_PPS or more lately (set by
    #: the live poll).
    broadcast_storm: bool = False
    #: Where it sits: the stack member / slot ("1"), its number on the
    #: panel (29), and whether it's in the uplink (SFP) group.
    member: str = ""
    number: int = 0
    uplink_group: bool = False
    #: The line card within the member, for a chassis whose ports are named
    #: switch/slot/subslot/port (Gi2/6/0/9 on a C9400 in StackWise Virtual):
    #: "6". "" when the names don't say.
    card: str = ""

    @property
    def state(self) -> str:
        if not self.admin_up:
            return DISABLED
        if self.err_disabled or self.errors_rising:
            return ERROR
        if self.broadcast_storm and self.oper_up:
            return STORM
        if not self.oper_up:
            return NOT_CONNECTED
        if self.trunk or self.neighbor or len(self.macs) > UPLINK_MACS:
            return UPLINK
        return CONNECTED


@dataclass
class MacEntry:
    """One row of the switch's MAC address table."""
    mac: str
    vlan: int | None
    if_index: int
    #: The port's name ("Gi1/0/29"); the ifIndex as text when it isn't a
    #: front-panel port (a port-channel, the CPU).
    port: str = ""


@dataclass
class Neighbor:
    """A device heard over LLDP or CDP on one of the switch's ports."""
    if_index: int
    #: This switch's port ("GigabitEthernet1/0/48").
    port: str
    name: str
    #: The port on the neighbour it's heard from.
    remote_port: str = ""
    ip: str = ""
    #: Its model or description, as it gives it.
    platform: str = ""
    #: "LLDP", "CDP", or "LLDP, CDP" when both name it.
    protocol: str = ""
    #: LLDP's ID of the device, mostly a MAC: tells apart those of one name.
    chassis: str = ""


@dataclass
class Part:
    """A piece of the switch's hardware with a model or serial of its own."""
    #: What the switch calls it: "Switch 1", "TenGigabitEthernet1/1/1".
    name: str
    #: "Chassis", "Module", "Power supply", "Transceiver"...
    kind: str
    model: str = ""
    serial: str = ""
    descr: str = ""


@dataclass
class SwitchInfo:
    ip: str
    community: str = ""
    version: int = VERSION_2C
    name: str = ""
    descr: str = ""
    model: str = ""
    #: The chassis serial; each member's, comma-separated, for a stack.
    serial: str = ""
    ports: list[PortInfo] = field(default_factory=list)
    #: The Port-channels / LAGs, drawn apart from the front-panel ports.
    lags: list[PortInfo] = field(default_factory=list)
    mac_table: list[MacEntry] = field(default_factory=list)
    #: Every LLDP / CDP neighbour, port by port.
    neighbors: list[Neighbor] = field(default_factory=list)
    #: The networks it has an address in: "10.0.0.0/24".
    networks: list[str] = field(default_factory=list)
    #: Why there's no answer; "" when the switch answered.
    error: str = ""

    @property
    def members(self) -> list[str]:
        """The stack members / slots, in order ("" for a single switch)."""
        seen: list[str] = []
        for port in self.ports:
            if port.member not in seen:
                seen.append(port.member)
        return seen

    @property
    def units(self) -> list[tuple[str, str]]:
        """Each (member, line card) the panel draws a block for, in order;
        the card is "" when the names don't name one."""
        return list(dict.fromkeys((port.member, port.card) for port in self.ports))


# --- SNMP --------------------------------------------------------------------

class Cancelled(Exception):
    """The read was called off part-way."""


class Session:
    """One switch's SNMP, with the community and version that answered."""

    #: Asked before every request: True calls the read off (Cancelled).
    cancelled: Callable[[], bool] = staticmethod(lambda: False)

    def __init__(self, sock: socket.socket, community: str, version: int) -> None:
        self.sock = sock
        self.community = community
        self.version = version

    def _send(self, message_for: Callable[[int], bytes], parse,
              attempts: int = ATTEMPTS) -> list | None:
        for _ in range(attempts):
            if self.cancelled():
                raise Cancelled
            request_id = random.randrange(1, 1 << 31)
            self.sock.send(message_for(request_id))
            try:
                while True:
                    try:
                        answer = parse(self.sock.recv(65535), request_id)
                    except (ValueError, IndexError):
                        continue
                    if answer is not None:
                        return answer
            except socket.timeout:
                continue
        return None

    def get(self, oid: tuple[int, ...]) -> tuple[int, bytes] | None:
        answer = self._send(
            lambda rid: snmp_test.build_get(rid, [oid], self.community.encode(), self.version),
            snmp_test.parse_response)
        if not answer or answer[0] or not answer[1]:
            return None
        _, tag, raw = answer[1][0]
        return None if tag in _END else (tag, raw)

    def get_many(self, base: tuple[int, ...], indexes: list[int], batch: int = 4) -> Rows:
        """{(index,): (tag, raw)} of base.<index> for each of `indexes`, a few
        per GET; a batch that doesn't answer is left out."""
        rows: Rows = {}
        for start in range(0, len(indexes), batch):
            oids = [base + (index,) for index in indexes[start:start + batch]]
            answer = self._send(
                lambda rid: snmp_test.build_get(rid, oids, self.community.encode(), self.version),
                snmp_test.parse_response, 2)
            if not answer or answer[0]:
                continue
            for found, tag, raw in answer[1]:
                if found[:len(base)] == base and tag not in _END:
                    rows[found[len(base):]] = (tag, raw)
        return rows

    def get_many_oids(self, oids: list[tuple[int, ...]]) -> list[tuple[int, bytes]] | None:
        """The values of `oids` from one GET, in order; [] when any is
        missing, None when nothing answers."""
        answer = self._send(
            lambda rid: snmp_test.build_get(rid, oids, self.community.encode(), self.version),
            snmp_test.parse_response, 2)
        if not answer:
            return None
        if answer[0] or len(answer[1]) != len(oids):
            return []
        cells = [(tag, raw) for _, tag, raw in answer[1]]
        return [] if any(tag in _END for tag, _ in cells) else cells

    def walk(self, base: tuple[int, ...], community: str | None = None) -> Rows:
        """{index after `base`: (tag, raw)} for every row under `base`."""
        community = community if community is not None else self.community
        rows: Rows = {}
        oid = base
        repetitions = BULK_ROWS
        for _ in range(MAX_REQUESTS):
            if self.version == VERSION_2C:
                # A slow table (Ruijie's ifAlias: ~0.15 s a row) can't fill a
                # big GETBULK before the timeout: ask for fewer rows, rather
                # than resending one the agent is still working through.
                binds = self._send(
                    lambda rid: build_get_bulk(rid, oid, community.encode(), repetitions),
                    snmp_arp.parse_response, 1 if repetitions > 1 else ATTEMPTS)
                if binds is None and repetitions > 1:
                    repetitions = max(1, repetitions // 4)
                    continue
            else:
                answer = self._send(
                    lambda rid: snmp_test.build_get(rid, [oid], community.encode(),
                                                    self.version, _GET_NEXT),
                    snmp_test.parse_response)
                binds = answer[1] if answer and not answer[0] else None
            if not binds:
                return rows
            for found, tag, raw in binds:
                if found[:len(base)] != base or tag in _END or found <= oid:
                    return rows
                oid = found
                rows[found[len(base):]] = (tag, raw)
        return rows


def build_get_bulk(request_id: int, oid: tuple[int, ...], community: bytes,
                   repetitions: int) -> bytes:
    varbind = ber.encode(ber.SEQUENCE, ber.encode(ber.OID, snmp_arp.encode_oid(oid))
                         + ber.encode(ber.NULL, b""))
    pdu = ber.encode(_GET_BULK, ber.encode_int(request_id) + ber.encode_int(0)
                     + ber.encode_int(repetitions) + ber.encode(ber.SEQUENCE, varbind))
    return ber.encode(ber.SEQUENCE, ber.encode_int(VERSION_2C)
                      + ber.encode(ber.OCTET_STRING, community) + pdu)


def open_session(ip: str, communities: list[str], timeout: float = DEFAULT_TIMEOUT,
                 port: int = SNMP_PORT) -> tuple[socket.socket, Session] | None:
    """A socket and Session for the first community and version (v2c, then
    v1) that answers; None when none does. The caller closes the socket.
    Every pair is asked at once, so a wrong community first in the list
    costs no wait."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    choices = [(community, version) for community in communities
               for version in (VERSION_2C, VERSION_1)]
    try:
        sock.connect((ip, port))
        for _ in range(2):
            ids = {}
            for order, (community, version) in enumerate(choices):
                request_id = random.randrange(1, 1 << 31)
                ids[request_id] = order
                sock.send(snmp_test.build_get(request_id, [SYS_OBJECT_ID],
                                              community.encode(), version))
            best = None
            deadline = time.monotonic() + timeout
            while best != 0:
                left = deadline - time.monotonic()
                if left <= 0:
                    break
                sock.settimeout(left)
                try:
                    message = sock.recv(65535)
                except socket.timeout:
                    break
                for request_id, order in ids.items():
                    try:
                        answer = snmp_test.parse_response(message, request_id)
                    except (ValueError, IndexError):
                        break
                    if answer is not None:
                        if not answer[0] and (best is None or order < best):
                            best = order
                            # A choice earlier in the list may still answer.
                            deadline = min(deadline, time.monotonic() + 0.3)
                        break
            if best is not None:
                sock.settimeout(timeout)
                return sock, Session(sock, *choices[best])
    except OSError:
        pass
    sock.close()
    return None


# --- values ------------------------------------------------------------------

def _int(cell: tuple[int, bytes] | None) -> int:
    if cell is None:
        return 0
    tag, raw = cell
    return int.from_bytes(raw, "big", signed=tag == ber.INTEGER) if raw else 0


def _text(cell: tuple[int, bytes] | None) -> str:
    if cell is None or cell[0] != ber.OCTET_STRING:
        return ""
    return snmp_test.format_value(*cell)


def _mac(raw: bytes) -> str:
    return ":".join(f"{b:02X}" for b in raw)


def _port_text(cell: tuple[int, bytes] | None) -> str:
    """A port ID or name: text, or a MAC when it's six raw bytes."""
    if cell is None:
        return ""
    tag, raw = cell
    if tag == ber.OCTET_STRING and len(raw) == 6 and not raw.isascii():
        return _mac(raw)
    return _text(cell)


_NAME_PARTS = re.compile(r"^\s*([A-Za-z][A-Za-z\-_ ]*?)?\s*([\d]+(?:[/:.][\d]+)*)\s*$")


def split_name(name: str) -> tuple[str, list[int]] | None:
    """("gi", [1, 0, 29]) for "Gi1/0/29"; ("", [5]) for "5"; None when the
    name has no port number."""
    match = _NAME_PARTS.match(name)
    if not match:
        return None
    prefix = (match.group(1) or "").strip().lower()
    return prefix, [int(part) for part in re.split(r"[/:.]", match.group(2))]


def vlan_ranges(vlans: list[int]) -> str:
    """"1,10,20-30" for [1, 10, 20, 21, ..., 30]."""
    runs: list[list[int]] = []
    for vlan in sorted(set(vlans)):
        if runs and vlan == runs[-1][1] + 1:
            runs[-1][1] = vlan
        else:
            runs.append([vlan, vlan])
    return ",".join(str(a) if a == b else f"{a}-{b}" for a, b in runs)


def vlan_list(bitmaps: list[bytes]) -> str:
    """The VLANs set in Cisco's vlanTrunkPortVlansEnabled bitmaps (VLAN 0 the
    first byte's top bit; each next bitmap 1024 VLANs on), as ranges; "all"
    when every VLAN they cover (1-4094, or 1-1023 from the first alone) is."""
    vlans = [base * 1024 + byte * 8 + bit
             for base, raw in enumerate(bitmaps[:4])
             for byte, value in enumerate(raw[:128])
             for bit in range(8) if value & (0x80 >> bit)]
    vlans = [vlan for vlan in vlans if 1 <= vlan <= 4094]
    top = 4094 if len(bitmaps) >= 4 else 1023
    if len(vlans) >= top and set(range(1, top + 1)) <= set(vlans):
        return "all"
    return vlan_ranges(vlans)


def port_config(port: PortInfo) -> str:
    """The port's interface configuration, as far as SNMP tells, in Cisco
    IOS style: what "show running-config interface" would mostly show. Not
    the real running-config."""
    lines = [f"interface {port.descr or port.name}"]
    if port.alias:
        lines.append(f" description {port.alias}")
    if port.trunk:
        lines.append(" switchport mode trunk")
        if port.native_vlan and port.native_vlan != 1:
            lines.append(f" switchport trunk native vlan {port.native_vlan}")
        if port.allowed_vlans and port.allowed_vlans != "all":
            lines.append(f" switchport trunk allowed vlan {port.allowed_vlans}")
    elif port.vlan:
        lines.append(" switchport mode access")
        if port.vlan != 1:
            lines.append(f" switchport access vlan {port.vlan}")
    if port.voice_vlan:
        lines.append(f" switchport voice vlan {port.voice_vlan}")
    if port.lag:
        number = re.search(r"(\d+)$", port.lag)
        lines.append(f" channel-group {number.group(1)}" if number
                     else f" ! member of {port.lag}")
    if not port.admin_up:
        lines.append(" shutdown")
    return "\n".join(lines)


def format_ago(seconds: float | None) -> str:
    if seconds is None:
        return ""
    seconds = int(seconds)
    days, rest = divmod(seconds, 86400)
    hours, rest = divmod(rest, 3600)
    minutes = rest // 60
    if days:
        return f"{days} d {hours} h ago"
    if hours:
        return f"{hours} h {minutes} min ago"
    if minutes:
        return f"{minutes} min ago"
    return f"{seconds} s ago"


def format_speed(mbps: int) -> str:
    if not mbps:
        return ""
    if mbps >= 1000:
        gbps = mbps / 1000
        return f"{gbps:g} Gbps"
    return f"{mbps} Mbps"


# --- building the panel ------------------------------------------------------

@dataclass
class Tables:
    """Everything read from the switch, before it's made into ports."""
    if_descr: Rows = field(default_factory=dict)
    if_name: Rows = field(default_factory=dict)
    if_type: Rows = field(default_factory=dict)
    if_alias: Rows = field(default_factory=dict)
    if_admin: Rows = field(default_factory=dict)
    if_oper: Rows = field(default_factory=dict)
    if_speed: Rows = field(default_factory=dict)
    if_high_speed: Rows = field(default_factory=dict)
    if_last_change: Rows = field(default_factory=dict)
    if_in_errors: Rows = field(default_factory=dict)
    if_out_errors: Rows = field(default_factory=dict)
    duplex: Rows = field(default_factory=dict)
    base_port_if_index: Rows = field(default_factory=dict)
    pvid: Rows = field(default_factory=dict)
    cisco_vlan: Rows = field(default_factory=dict)
    cisco_trunking: Rows = field(default_factory=dict)
    cisco_native: Rows = field(default_factory=dict)
    cisco_voice: Rows = field(default_factory=dict)
    #: {ifIndex: [bitmap of 0-1023, of 1024-2047, ...]} of each trunk.
    cisco_trunk_vlans: dict[int, list[bytes]] = field(default_factory=dict)
    #: {(MAC, VLAN or None): ifIndex}, from whichever MAC table the switch has.
    fdb: dict[tuple[str, int | None], int] = field(default_factory=dict)
    lldp_loc_port_id: Rows = field(default_factory=dict)
    lldp_loc_port_desc: Rows = field(default_factory=dict)
    lldp_rem_sys_name: Rows = field(default_factory=dict)
    lldp_rem_chassis_id: Rows = field(default_factory=dict)
    lldp_rem_port_id: Rows = field(default_factory=dict)
    lldp_rem_port_desc: Rows = field(default_factory=dict)
    cdp_device_id: Rows = field(default_factory=dict)
    cdp_device_port: Rows = field(default_factory=dict)
    cdp_address: Rows = field(default_factory=dict)
    cdp_platform: Rows = field(default_factory=dict)
    lldp_rem_sys_desc: Rows = field(default_factory=dict)
    #: Built from the tables above by build_ports.
    neighbors: list = field(default_factory=list)
    err_disable: Rows = field(default_factory=dict)
    lldp_rem_man_addr: Rows = field(default_factory=dict)
    lag_attached: Rows = field(default_factory=dict)
    if_stack: Rows = field(default_factory=dict)
    #: Octets in / out of the up ports and LAGs, read only when the switch
    #: has neither table above (Ruijie Reyee): to tell a LAG's members.
    in_octets: Rows = field(default_factory=dict)
    out_octets: Rows = field(default_factory=dict)
    uptime_ticks: int = 0


class _SameNumber(dict):
    """A bridge port -> ifIndex map for a switch without dot1dBasePortIfIndex
    (Ruijie): its bridge ports are numbered as its ifIndexes."""

    def get(self, key, default=None):
        return key


def _bridge_to_if(base_port_if_index: Rows) -> dict[int, int]:
    mapping = {index[0]: _int(cell) for index, cell in base_port_if_index.items() if index}
    return mapping or _SameNumber()


def read_fdb(session: Session, bridge_to_if: dict[int, int],
             cisco: bool) -> dict[tuple[str, int | None], int]:
    """{(MAC, VLAN): ifIndex} from Q-BRIDGE (indexed by VLAN), else
    BRIDGE-MIB (no VLAN), else (Cisco) the BRIDGE-MIB of each VLAN through
    community@vlan."""
    fdb: dict[tuple[str, int | None], int] = {}

    def add(rows: Rows, mapping: dict[int, int], vlan: int | None) -> None:
        for index, cell in rows.items():
            if len(index) < 6 or any(part > 255 for part in index[-6:]):
                continue
            if_index = mapping.get(_int(cell))
            if if_index:
                row_vlan = index[0] if vlan is None and len(index) == 7 else vlan
                fdb.setdefault((_mac(bytes(index[-6:])), row_vlan), if_index)

    if cisco:
        # Cisco keeps a MAC table per VLAN: the plain community reads
        # VLAN 1's, community@<vlan> each other one's.
        add(session.walk(DOT1D_FDB_PORT), bridge_to_if, 1)
        vlans = [index[-1] for index, cell in session.walk(CISCO_VTP_VLAN_STATE).items()
                 if index and _int(cell) == 1 and index[-1] != 1
                 and not 1002 <= index[-1] <= 1005]
        for vlan in vlans[:MAX_CISCO_VLANS]:
            context = f"{session.community}@{vlan}"
            mapping = _bridge_to_if(session.walk(BASE_PORT_IF_INDEX, context))
            add(session.walk(DOT1D_FDB_PORT, context), mapping, vlan)
        if fdb:
            return fdb
    add(session.walk(DOT1Q_FDB_PORT), bridge_to_if, None)
    if not fdb:
        add(session.walk(DOT1D_FDB_PORT), bridge_to_if, None)
    return fdb


def read_tables(session: Session, macs: bool = True) -> Tables:
    """Without `macs`, the MAC table is left out: the slowest part by far on
    a Cisco with many VLANs, which keeps one for each."""
    t = Tables()
    t.uptime_ticks = _int(session.get(SYS_UPTIME))
    for name, oid in (
        ("if_descr", IF_DESCR), ("if_name", IF_NAME), ("if_type", IF_TYPE),
        ("if_admin", IF_ADMIN), ("if_oper", IF_OPER),
        ("if_speed", IF_SPEED), ("if_high_speed", IF_HIGH_SPEED),
        ("if_last_change", IF_LAST_CHANGE), ("if_in_errors", IF_IN_ERRORS),
        ("if_out_errors", IF_OUT_ERRORS), ("duplex", DUPLEX),
        ("base_port_if_index", BASE_PORT_IF_INDEX), ("pvid", DOT1Q_PVID),
        ("lldp_loc_port_id", LLDP_LOC_PORT_ID), ("lldp_loc_port_desc", LLDP_LOC_PORT_DESC),
        ("lldp_rem_sys_name", LLDP_REM_SYS_NAME), ("lldp_rem_port_id", LLDP_REM_PORT_ID),
        ("lldp_rem_chassis_id", LLDP_REM_CHASSIS_ID),
        ("lldp_rem_port_desc", LLDP_REM_PORT_DESC), ("lag_attached", LAG_ATTACHED),
        ("lldp_rem_man_addr", LLDP_REM_MAN_ADDR), ("lldp_rem_sys_desc", LLDP_REM_SYS_DESC),
        ("if_stack", IF_STACK_STATUS),
    ):
        setattr(t, name, session.walk(oid))
    # ifAlias only for the front-panel ports: some agents (Ruijie) take
    # ~0.15 s a row over it, and have dozens of virtual interfaces.
    lag_indexes = {index[0] for index in t.if_descr.keys() | t.if_name.keys()
                   if index and _is_lag(t, index[0])}
    t.if_alias = session.get_many(IF_ALIAS, sorted({p.if_index for p in build_ports(t)} | lag_indexes))
    if not t.if_stack and not t.lag_attached:
        up = [index[0] for index, cell in t.if_oper.items() if index and _int(cell) == 1]
        if any(index in lag_indexes for index in up):
            for in_oid, out_oid in ((IF_HC_IN_OCTETS, IF_HC_OUT_OCTETS), (IF_IN_OCTETS, IF_OUT_OCTETS)):
                t.in_octets = session.get_many(in_oid, sorted(up))
                t.out_octets = session.get_many(out_oid, sorted(up))
                if t.in_octets and t.out_octets:
                    break
    object_id = session.get(SYS_OBJECT_ID)
    cisco = bool(object_id) and snmp_arp.decode_oid(object_id[1])[:7] == (1, 3, 6, 1, 4, 1, 9)
    if cisco:
        t.cisco_vlan = session.walk(CISCO_VM_VLAN)
        t.cisco_trunking = session.walk(CISCO_TRUNKING)
        trunks = sorted(index[0] for index, cell in t.cisco_trunking.items()
                        if index and _int(cell) == 1)
        if trunks:
            t.cisco_native = session.get_many(CISCO_TRUNK_NATIVE, trunks)
            for column in CISCO_TRUNK_VLANS:
                for index, (tag, raw) in session.get_many(column, trunks).items():
                    if tag == ber.OCTET_STRING:
                        t.cisco_trunk_vlans.setdefault(index[0], []).append(raw)
        t.cisco_voice = session.walk(CISCO_VOICE_VLAN)
        t.cdp_device_id = session.walk(CDP_DEVICE_ID)
        t.cdp_device_port = session.walk(CDP_DEVICE_PORT)
        t.cdp_address = session.walk(CDP_ADDRESS)
        if t.cdp_device_id:
            t.cdp_platform = session.walk(CDP_PLATFORM)
        t.err_disable = session.walk(CISCO_ERR_DISABLE)
    if macs or t.in_octets:  # telling a LAG's members by octets needs them
        t.fdb = read_fdb(session, _bridge_to_if(t.base_port_if_index), cisco)
    return t


def _changed_ago(changed: tuple[int, bytes] | None, uptime_ticks: int) -> float | None:
    """Seconds since ifLastChange; None when it can't be told: no value, or
    a change "after" sysUpTime (the 32-bit uptime wraps after 497 days), or
    an uptime past those 32 bits, which isn't one."""
    if changed is None or not 0 < uptime_ticks < 1 << 32 or _int(changed) > uptime_ticks:
        return None
    return (uptime_ticks - _int(changed)) / 100


def build_ports(t: Tables) -> list[PortInfo]:
    """The front-panel ports in `t`, numbered and grouped for the panel."""
    bridge_to_if = _bridge_to_if(t.base_port_if_index)
    ports: dict[int, PortInfo] = {}
    for index, cell in t.if_descr.items() | t.if_name.items():
        if not index or index[0] in ports:
            continue
        if_index = index[0]
        if_type = _int(t.if_type.get(index))
        name = _text(t.if_name.get(index)) or _text(t.if_descr.get(index))
        if t.if_type and if_type not in ETHERNET_TYPES:
            continue
        if not name or NOT_FRONT_PANEL.match(name.replace(" ", "")) or NOT_FRONT_PANEL.match(name):
            continue
        if split_name(name) is None:
            continue
        high = _int(t.if_high_speed.get(index))
        changed = t.if_last_change.get(index)
        ports[if_index] = PortInfo(
            if_index=if_index,
            name=name,
            descr=_text(t.if_descr.get(index)),
            alias=_text(t.if_alias.get(index)),
            admin_up=_int(t.if_admin.get(index)) != 2,
            oper_up=_int(t.if_oper.get(index)) == 1,
            speed_mbps=high or _int(t.if_speed.get(index)) // 1_000_000,
            duplex={2: "half", 3: "full"}.get(_int(t.duplex.get(index)), ""),
            changed_ago=_changed_ago(changed, t.uptime_ticks),
            in_errors=_int(t.if_in_errors.get(index)),
            out_errors=_int(t.if_out_errors.get(index)),
        )
    # Down ports report a nominal or zero speed: only show a live one.
    for port in ports.values():
        if not port.oper_up:
            port.speed_mbps = 0
            port.duplex = ""
    _add_vlans_and_macs(t, ports, bridge_to_if)
    _add_lags(t, ports)
    for index, cell in t.err_disable.items():
        if index and index[0] in ports:
            cause = _int(cell)
            ports[index[0]].err_disabled = ERR_DISABLE_CAUSES.get(cause, f"cause {cause}")
    t.neighbors = _add_neighbors(t, ports, bridge_to_if)
    _place(list(ports.values()))
    return sorted(ports.values(), key=panel_order)


def _port_from_row(t: Tables, index: tuple[int, ...], name: str) -> PortInfo:
    high = _int(t.if_high_speed.get(index))
    port = PortInfo(
        if_index=index[0],
        name=name,
        descr=_text(t.if_descr.get(index)),
        alias=_text(t.if_alias.get(index)),
        admin_up=_int(t.if_admin.get(index)) != 2,
        oper_up=_int(t.if_oper.get(index)) == 1,
        speed_mbps=high or _int(t.if_speed.get(index)) // 1_000_000,
        duplex={2: "half", 3: "full"}.get(_int(t.duplex.get(index)), ""),
        changed_ago=_changed_ago(t.if_last_change.get(index), t.uptime_ticks),
        in_errors=_int(t.if_in_errors.get(index)),
        out_errors=_int(t.if_out_errors.get(index)),
    )
    if not port.oper_up:
        port.speed_mbps = 0
        port.duplex = ""
    return port


def _lag_name(t: Tables, if_index: int) -> str:
    return _text(t.if_name.get((if_index,))) or _text(t.if_descr.get((if_index,)))


def _is_lag(t: Tables, if_index: int) -> bool:
    return (_int(t.if_type.get((if_index,))) == LAG_TYPE
            or bool(_LAG_NAME.match(_lag_name(t, if_index).replace(" ", ""))))


def build_lags(t: Tables, ports: list[PortInfo]) -> list[PortInfo]:
    """The Port-channels / LAGs, each with its member ports' names (those
    on the panel: build_ports sets each member's lag). Numbered for the
    panel by their own number (Po12 -> 12)."""
    bridge_to_if = _bridge_to_if(t.base_port_if_index)
    lags: dict[int, PortInfo] = {}
    for index in t.if_descr.keys() | t.if_name.keys():
        if not index or index[0] in lags or not _is_lag(t, index[0]):
            continue
        name = _lag_name(t, index[0])
        parts = split_name(name)
        if not name or parts is None:
            continue
        lag = _port_from_row(t, index, name)
        lag.is_lag = True
        lag.number = parts[1][-1]
        lags[index[0]] = lag
    _add_vlans_and_macs(t, lags, bridge_to_if)
    for port in ports:
        if port.lag_index in lags:
            lags[port.lag_index].members.append(port.name)
    return sorted(lags.values(), key=lambda p: (p.number, p.if_index))


def _add_vlans_and_macs(t: Tables, ports: dict[int, PortInfo], bridge_to_if: dict[int, int]) -> None:
    """VLAN, trunking (native, allowed, voice VLANs) and learned MACs."""
    for index, cell in t.pvid.items():
        port = ports.get(bridge_to_if.get(index[0], -1)) if index else None
        if port is not None:
            port.vlan = _int(cell)
    for index, cell in t.cisco_vlan.items():
        if index and index[0] in ports and _int(cell):
            ports[index[0]].vlan = _int(cell)
    for index, cell in t.cisco_trunking.items():
        if index and index[0] in ports and _int(cell) == 1:
            ports[index[0]].trunk = True
    for index, cell in t.cisco_native.items():
        if index and index[0] in ports and _int(cell):
            ports[index[0]].native_vlan = _int(cell)
    for if_index, bitmaps in t.cisco_trunk_vlans.items():
        if if_index in ports:
            ports[if_index].allowed_vlans = vlan_list(bitmaps)
    for index, cell in t.cisco_voice.items():
        if index and index[0] in ports and 1 <= _int(cell) <= 4094:
            ports[index[0]].voice_vlan = _int(cell)
    for (mac, _), if_index in sorted(t.fdb.items(), key=lambda item: (item[0][0], item[0][1] or 0)):
        port = ports.get(if_index)
        if port is not None and mac not in port.macs:
            port.macs.append(mac)


def _add_lags(t: Tables, ports: dict[int, PortInfo]) -> None:
    """Each port's Port-channel: from ifStackTable (a LAG interface over the
    port), else IEEE8023-LAG-MIB."""
    for index in t.if_stack:
        if len(index) == 2 and index[1] in ports and index[0] and _is_lag(t, index[0]):
            ports[index[1]].lag = _lag_name(t, index[0])
            ports[index[1]].lag_index = index[0]
    for index, cell in t.lag_attached.items():
        aggregate = _int(cell)
        if (index and index[0] in ports and not ports[index[0]].lag
                and aggregate and aggregate != index[0]):
            ports[index[0]].lag = _lag_name(t, aggregate)
            ports[index[0]].lag_index = aggregate
    if not t.if_stack and not t.lag_attached:
        _add_lags_from_counters(t, ports)


def _add_lags_from_counters(t: Tables, ports: dict[int, PortInfo]) -> None:
    """A switch that tells no LAG's members (Ruijie Reyee: no ifStackTable,
    no LAG-MIB) still counts a LAG's traffic as the sum of its members'.
    Members learn no MAC of their own (the LAG does), so: the up ports
    without MACs whose octets in and out add up to a LAG's, when only one
    set of them does."""
    def octets(if_index: int) -> tuple[int, int]:
        return _int(t.in_octets.get((if_index,))), _int(t.out_octets.get((if_index,)))

    candidates = sorted(
        (port for port in ports.values()
         if port.oper_up and not port.macs and not port.lag and all(octets(port.if_index))),
        key=lambda port: octets(port.if_index), reverse=True)
    lags = [(index, octets(index)) for (index,) in t.in_octets
            if index not in ports and _is_lag(t, index) and all(octets(index))]
    for lag_index, (lag_in, lag_out) in sorted(lags):
        slack_in = lag_in // 1000 + 65536
        slack_out = lag_out // 1000 + 65536
        found: list[list[PortInfo]] = []

        def search(start: int, chosen: list[PortInfo], got_in: int, got_out: int) -> None:
            if len(found) > 1:
                return
            if chosen and abs(got_in - lag_in) <= slack_in and abs(got_out - lag_out) <= slack_out:
                found.append(list(chosen))
            for i in range(start, len(candidates)):
                port_in, port_out = octets(candidates[i].if_index)
                if got_in + port_in <= lag_in + slack_in and got_out + port_out <= lag_out + slack_out:
                    search(i + 1, chosen + [candidates[i]], got_in + port_in, got_out + port_out)

        search(0, [], 0, 0)
        if len(found) != 1:
            continue
        for port in found[0]:
            port.lag = _lag_name(t, lag_index)
            port.lag_index = lag_index
        candidates = [port for port in candidates if not port.lag]


#: The name of an LLDP neighbour that sends none: not one device's.
NO_NAME = "?"


def _add_neighbors(t: Tables, ports: dict[int, PortInfo],
                   bridge_to_if: dict[int, int]) -> list[Neighbor]:
    """Sets each port's neighbor (the first heard) and returns every
    neighbour, LLDP's first; one CDP names too is merged into it."""
    by_name: dict[str, PortInfo] = {}
    for port in ports.values():
        for text in (port.name, port.descr):
            if text:
                by_name.setdefault(text.lower(), port)

    def local_port(number: int) -> PortInfo | None:
        for table in (t.lldp_loc_port_desc, t.lldp_loc_port_id):
            text = _port_text(table.get((number,))).lower()
            if text in by_name:
                return by_name[text]
        return ports.get(number) or ports.get(bridge_to_if.get(number, -1))

    found: list[Neighbor] = []
    #: (local port, remote index) -> its LLDP neighbour, for the addresses.
    lldp: dict[tuple[int, int], Neighbor] = {}
    for index, cell in t.lldp_rem_sys_name.items():
        if len(index) < 3:
            continue
        port = local_port(index[1])
        if port is None:
            continue
        remote = (_port_text(t.lldp_rem_port_desc.get(index))
                  or _port_text(t.lldp_rem_port_id.get(index)))
        name = _text(cell) or NO_NAME
        if not port.neighbor:
            port.neighbor = f"{name} ({remote})" if remote else name
        neighbor = Neighbor(port.if_index, port.name, name, remote,
                            platform=" ".join(_text(t.lldp_rem_sys_desc.get(index)).split()),
                            protocol="LLDP", chassis=_port_text(t.lldp_rem_chassis_id.get(index)))
        lldp[(index[1], index[2])] = neighbor
        found.append(neighbor)
    for index in t.lldp_rem_man_addr:
        # <time>.<local port>.<remote index>.1.4.<a.b.c.d>: an IPv4 address.
        if len(index) == 9 and index[3] == 1 and index[4] == 4:
            address = ".".join(str(part) for part in index[5:])
            port = local_port(index[1])
            if port is not None and not port.neighbor_ip:
                port.neighbor_ip = address
            neighbor = lldp.get((index[1], index[2]))
            if neighbor is not None and not neighbor.ip:
                neighbor.ip = address
    for index, cell in t.cdp_device_id.items():
        if len(index) < 2 or index[0] not in ports:
            continue
        port = ports[index[0]]
        address = t.cdp_address.get(index)
        ip = ".".join(str(b) for b in address[1]) if address and len(address[1]) == 4 else ""
        if not port.neighbor_ip and ip:
            port.neighbor_ip = ip
        remote = _text(t.cdp_device_port.get(index))
        name = _text(cell)
        if not port.neighbor:
            port.neighbor = f"{name} ({remote})" if remote else name
        # Only an LLDP row can be the same device: two CDP rows on one port
        # are two devices (behind a hub), and names alike with different
        # addresses are too.
        same = next((n for n in found if n.protocol == "LLDP" and n.if_index == port.if_index and (
            (ip and n.ip == ip)
            or (_same_device(n.name, name) and not (ip and n.ip and n.ip != ip)))), None)
        if same is not None:
            same.protocol = "LLDP, CDP"
            same.ip = same.ip or ip
            same.remote_port = same.remote_port or remote
            continue
        found.append(Neighbor(port.if_index, port.name, name, remote, ip,
                              _text(t.cdp_platform.get(index)), "CDP"))
    return found


def _same_device(a: str, b: str) -> bool:
    """LLDP's system name and CDP's device ID for one device: CDP's often
    has the domain or a serial in brackets after it."""
    def short(name: str) -> str:
        return re.split(r"[.(]", name.lower(), maxsplit=1)[0].strip()
    return bool(short(a)) and short(a) == short(b)


def _number(text: str) -> tuple[int, str]:
    """Sorts "2" before "10", and "" first."""
    return (int(text), "") if text.isdigit() else (-1, text)


def panel_order(port: PortInfo) -> tuple:
    """Member, line card, main block before uplinks, then port number."""
    return (_number(port.member), _number(port.card), port.uplink_group, port.number, port.if_index)


def _place(ports: list[PortInfo]) -> None:
    """Number each port and put it on its stack member / slot (and line
    card); within each the most common kind of name (Gi1/0/x) is the main
    block and the rest (Te1/1/x) the uplinks."""
    keys: dict[int, tuple] = {}
    for port in ports:
        prefix, numbers = split_name(port.name) or ("", [port.if_index])
        member = str(numbers[0]) if len(numbers) >= 3 else ""
        if len(numbers) == 2 and numbers[0] > 0:
            member = str(numbers[0])  # "1/24" (HP, Juniper-like slot/port)
        port.member = member
        port.number = numbers[-1]
        port.card = ""
        if len(numbers) >= 4:
            # switch/slot/subslot/port: a card's ports change name with
            # their speed (Gi2/6/0/1, Te2/6/0/2), so the name's kind
            # doesn't split the card.
            port.card = str(numbers[1])
            keys[port.if_index] = (member, port.card, tuple(numbers[2:-1]))
        else:
            keys[port.if_index] = (member, prefix,
                                   tuple(numbers[1:-1]) if member else tuple(numbers[:-1]))
    for unit in {(p.member, p.card) for p in ports}:
        group = [p for p in ports if (p.member, p.card) == unit]
        main = Counter(keys[p.if_index] for p in group).most_common(1)[0][0]
        for port in group:
            port.uplink_group = keys[port.if_index] != main


def build_mac_table(t: Tables, ports: list[PortInfo]) -> list[MacEntry]:
    """Every MAC the switch has learned, by port then MAC; a row with no
    VLAN in the table takes its port's."""
    by_index = {port.if_index: port for port in ports}
    names = {index[0]: _text(cell) for index, cell in t.if_name.items() if index}
    names.update({index[0]: _text(cell) for index, cell in t.if_descr.items()
                  if index and not names.get(index[0])})
    rows = []
    for (mac, vlan), if_index in t.fdb.items():
        port = by_index.get(if_index)
        if vlan is None and port is not None:
            vlan = port.vlan
        rows.append(MacEntry(mac=mac, vlan=vlan, if_index=if_index,
                             port=port.name if port else names.get(if_index) or str(if_index)))
    order = {port.if_index: n for n, port in enumerate(ports)}
    rows.sort(key=lambda row: (order.get(row.if_index, len(order)), row.if_index,
                               row.vlan or 0, row.mac))
    return rows


#: The copper port count in a model name: WS-C2960S-24PS-L, C9200-48P,
#: RG-NBS3300-16MG4XS-HP.
_MODEL_PORTS = re.compile(r"-(8|10|12|16|24|48)(?=[A-Z]|-|$)", re.IGNORECASE)


def model_port_count(model: str) -> int | None:
    match = _MODEL_PORTS.search(model)
    return int(match.group(1)) if match else None


def split_uplinks_by_model(ports: list[PortInfo], model: str) -> None:
    """A switch whose SFP uplinks are named like its copper ports
    (Gi1/0/25-28 on a 24-port 2960S): the ports numbered past the model's
    port count go in the uplink group."""
    count = model_port_count(model)
    if not count:
        return
    for member in {p.member for p in ports}:
        main = [p for p in ports if p.member == member and not p.uplink_group]
        if len(main) > count:
            for port in main:
                if port.number > count:
                    port.uplink_group = True


@dataclass
class PortStatus:
    """A port's link state and traffic counters, from a quick poll."""
    admin_up: bool
    oper_up: bool
    in_octets: int | None = None
    out_octets: int | None = None
    in_errors: int | None = None
    out_errors: int | None = None
    #: Broadcast packets received so far.
    in_broadcast: int | None = None


def packet_rate(before: int | None, after: int | None, seconds: float) -> float | None:
    """Packets a second between two counter readings; None when either is
    missing or the counter wrapped or was reset."""
    if before is None or after is None or seconds <= 0 or after < before:
        return None
    return (after - before) / seconds


#: entPhysicalName, and the kinds of part by their entPhysicalClass.
ENT_NAME = (1, 3, 6, 1, 2, 1, 47, 1, 1, 1, 1, 7)
PART_KINDS = {3: "Chassis", 6: "Power supply", 7: "Fan", 9: "Module", 10: "Transceiver", 11: "Stack", 12: "CPU"}
#: What agents answer for "none".
_NO_PART = {"", "n/a", "na", "none", "unknown", "unspecified", "not available", "not specified", "0"}
_TRANSCEIVER = re.compile(r"\b(?:Q?SFP|XFP|GBIC|CFP|transceiver)|\d+G?base", re.I)


def read_inventory(ip: str, community: str, version: int, timeout: float = DEFAULT_TIMEOUT,
                   port: int = SNMP_PORT) -> list[Part] | None:
    """The parts of `ip` with a model or serial, from ENTITY-MIB, in its
    order; None when the switch doesn't answer. Apart from fetch(): a
    chassis lists thousands of parts, and they hardly ever change."""
    def known(cell) -> str:
        text = _text(cell).strip()
        return "" if text.lower() in _NO_PART else text
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.connect((ip, port))
            session = Session(sock, community, version)
            if session.get(SYS_OBJECT_ID) is None:
                return None
            serials = {index: text for index, cell in session.walk(snmp_test.ENT_SERIAL).items()
                       if (text := known(cell))}
            models = {index: text for index, cell in session.walk(snmp_test.ENT_MODEL).items()
                      if (text := known(cell))}
            indexes = sorted(index for index in serials.keys() | models.keys() if len(index) == 1)
            kinds, names, descrs = (
                session.get_many(oid, [index[0] for index in indexes])
                for oid in (snmp_test.ENT_CLASS, ENT_NAME, snmp_test.ENT_DESCR))
    except OSError:
        return None
    parts, seen = [], {}
    for index in indexes:
        name, descr = _text(names.get(index)).strip(), _text(descrs.get(index)).strip()
        kind = PART_KINDS.get(_int(kinds.get(index)), "Other")
        model, serial = models.get(index, ""), serials.get(index, "")
        if kind in ("Module", "Other") and _TRANSCEIVER.search(f"{model} {descr}"):
            kind = "Transceiver"
        part = Part(name or descr or f"Part {index[0]}", kind, model, serial, descr)
        # A stack, its member and the board inside it may all give the same
        # serial: one row, the chassis'.
        twin = seen.get((model, serial)) if serial else None
        if twin is None:
            seen[model, serial] = len(parts)
            parts.append(part)
        elif kind == "Chassis" and parts[twin].kind != "Chassis":
            parts[twin] = part
    return parts


def poll_status(ip: str, community: str, version: int, timeout: float = DEFAULT_TIMEOUT,
                port: int = SNMP_PORT) -> dict[int, PortStatus]:
    """{ifIndex: PortStatus} for every interface: the six small tables a
    live panel re-reads every few seconds (well under a second even on a
    chassis), not the MAC table and neighbours fetch() reads. {} when the
    switch doesn't answer."""
    statuses: dict[int, PortStatus] = {}
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.connect((ip, port))
            session = Session(sock, community, version)
            admin = session.walk(IF_ADMIN)
            oper = session.walk(IF_OPER)
            if version == VERSION_2C:
                counters_in, counters_out = session.walk(IF_HC_IN_OCTETS), session.walk(IF_HC_OUT_OCTETS)
            else:
                counters_in, counters_out = {}, {}
            first = next(iter(oper), None)

            def lacks(base: tuple[int, ...]) -> bool:
                """The switch says it has no such counters. Not when it just
                didn't answer: the 32-bit ones once, then the 64-bit ones
                again, would read as a huge burst."""
                return version != VERSION_2C or (
                    first is not None and session.get_many_oids([base + first]) == [])
            if not counters_in and lacks(IF_HC_IN_OCTETS):
                counters_in, counters_out = session.walk(IF_IN_OCTETS), session.walk(IF_OUT_OCTETS)
            errors_in, errors_out = session.walk(IF_IN_ERRORS), session.walk(IF_OUT_ERRORS)
            broadcast = session.walk(IF_HC_IN_BROADCAST) if version == VERSION_2C else {}
            if not broadcast and lacks(IF_HC_IN_BROADCAST):
                broadcast = session.walk(IF_IN_BROADCAST)
    except OSError:
        return {}
    for index, cell in oper.items():
        if not index:
            continue
        statuses[index[0]] = PortStatus(
            admin_up=_int(admin.get(index)) != 2,
            oper_up=_int(cell) == 1,
            in_octets=_int(counters_in[index]) if index in counters_in else None,
            out_octets=_int(counters_out[index]) if index in counters_out else None,
            in_errors=_int(errors_in[index]) if index in errors_in else None,
            out_errors=_int(errors_out[index]) if index in errors_out else None,
            in_broadcast=_int(broadcast[index]) if index in broadcast else None,
        )
    return statuses


def poll_counters(ip: str, community: str, version: int, if_index: int,
                  timeout: float = DEFAULT_TIMEOUT,
                  port: int = SNMP_PORT) -> tuple[int, int] | None:
    """(octets in, octets out) of one port: a single GET, light enough for
    the live traffic graph to ask every couple of seconds. None when the
    switch doesn't answer."""
    if version == VERSION_2C:
        tables = [(IF_HC_IN_OCTETS, IF_HC_OUT_OCTETS), (IF_IN_OCTETS, IF_OUT_OCTETS)]
    else:
        tables = [(IF_IN_OCTETS, IF_OUT_OCTETS)]
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.connect((ip, port))
            session = Session(sock, community, version)
            for in_oid, out_oid in tables:
                values = session.get_many_oids([in_oid + (if_index,), out_oid + (if_index,)])
                if values is None:
                    # Not the 32-bit ones instead: next to a 64-bit reading
                    # they'd make a huge burst.
                    return None
                if len(values) == 2:
                    return _int(values[0]), _int(values[1])
    except OSError:
        pass
    return None


def traffic_rate(before: int | None, after: int | None, seconds: float) -> float | None:
    """Bits per second between two counter readings; None when either is
    missing or the counter went back (wrapped, or the port was reset)."""
    if before is None or after is None or seconds <= 0 or after < before:
        return None
    return (after - before) * 8 / seconds


def format_rate(bps: float | None) -> str:
    if bps is None:
        return ""
    for unit, size in (("Gbps", 1e9), ("Mbps", 1e6), ("kbps", 1e3)):
        if bps >= size:
            return f"{bps / size:.1f} {unit}"
    return f"{bps:.0f} bps"


def _networks(masks: Rows) -> list[str]:
    networks = []
    for index, (_, raw) in masks.items():
        if len(index) == 4 and len(raw) == 4:
            try:
                network = ipaddress.IPv4Network(
                    (".".join(map(str, index)), ".".join(map(str, raw))), strict=False)
            except ValueError:
                continue
            networks.append(str(network))
    return list(dict.fromkeys(networks))


def fetch(ip: str, communities: list[str], timeout: float = DEFAULT_TIMEOUT,
          port: int = SNMP_PORT, macs: bool = True,
          cancelled: Callable[[], bool] | None = None) -> SwitchInfo:
    """Read `ip`'s ports, with the first of `communities` that answers;
    without `macs`, not the MACs learned on them (much quicker). Raises
    Cancelled soon after `cancelled()` turns True."""
    info = SwitchInfo(ip=ip)
    opened = open_session(ip, communities, timeout, port)
    if opened is None:
        info.error = ("No SNMP answer: SNMP is off, the community is wrong, "
                      "or an ACL doesn't allow this computer")
        return info
    sock, session = opened
    if cancelled is not None:
        session.cancelled = cancelled
    with sock:
        info.community, info.version = session.community, session.version
        info.name = _text(session.get(SYS_NAME))
        info.descr = _text(session.get(SYS_DESCR))
        found = snmp_test.lookup_serial(ip, [session.community], timeout, port)
        info.serial, info.model = found if found else ("", "")
        info.networks = _networks(session.walk(IP_NET_MASK))
        tables = read_tables(session, macs)
        info.ports = build_ports(tables)
        split_uplinks_by_model(info.ports, info.model)
        info.ports.sort(key=panel_order)
        lags = build_lags(tables, info.ports)
        # Only the Port-channels with members on the panel are drawn; the
        # MAC table still names the others' MACs.
        info.lags = [lag for lag in lags if lag.members]
        info.mac_table = build_mac_table(tables, info.ports + lags)
        info.neighbors = tables.neighbors
    if not info.ports:
        info.error = "The switch answered but listed no Ethernet ports"
    return info
