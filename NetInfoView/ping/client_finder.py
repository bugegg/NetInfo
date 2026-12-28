"""Which switch port a client is on, from its IP or MAC address.

Every switch read knows the MACs behind each of its ports (its MAC address
table), and the routing ones know which MAC an IP has (their ARP table).
A client's MAC is learned by every switch its traffic crosses, on the port
towards it, so the port it's really on is the one that doesn't lead to
another of the switches. Read-only SNMP, like ping/switch_ports.py.
"""

from __future__ import annotations

import ipaddress
import re
import socket
from collections import Counter
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

from . import arp, ber, snmp_arp
from .switch_ports import (
    BASE_PORT_IF_INDEX,
    DEFAULT_TIMEOUT,
    IF_NAME,
    SNMP_PORT,
    SYS_OBJECT_ID,
    Cancelled,
    Session,
    SwitchInfo,
    _bridge_to_if,
    _mac,
    _text,
    read_fdb,
)

#: How many switches are read at once.
PARALLEL_READS = 8
_MAC_FORMS = re.compile(
    r"[0-9a-f]{12}|[0-9a-f]{2}([:-])[0-9a-f]{2}(?:\1[0-9a-f]{2}){4}|"
    r"[0-9a-f]{4}([.-])[0-9a-f]{4}\2[0-9a-f]{4}", re.IGNORECASE)


def parse_client(text: str) -> tuple[str, str] | None:
    """("10.0.0.5", "") or ("", "3C:52:82:0A:10:2B") for a whole IPv4 or
    MAC address (any usual way of writing it); None for anything else."""
    text = text.strip()
    if _MAC_FORMS.fullmatch(text):
        return "", _mac(bytes.fromhex(re.sub(r"[:.-]", "", text)))
    try:
        return str(ipaddress.IPv4Address(text)), ""
    except ValueError:
        return None


@dataclass
class ClientTables:
    """What one switch knows of the clients."""
    arp: dict[str, str] = field(default_factory=dict)  # IP -> MAC
    #: {(MAC, VLAN or None): ifIndex}
    fdb: dict[tuple[str, int | None], int] = field(default_factory=dict)
    names: dict[int, str] = field(default_factory=dict)  # ifIndex -> name


@dataclass
class Spot:
    """A port a switch has learned the client's MAC on."""
    switch: str
    if_index: int
    port: str
    vlan: int | None
    #: How many MACs are on the port, this one included.
    macs: int
    #: The read switch (its address) the port leads to; "" when it's none,
    #: so the client is on this port.
    towards: str = ""


@dataclass
class ClientResult:
    ip: str = ""
    mac: str = ""
    #: The likeliest first; one with `towards` only when no switch has the
    #: client on a port of its own.
    spots: list[Spot] = field(default_factory=list)
    #: Each switch's tables, to look the next client up in.
    tables: dict[str, ClientTables] = field(default_factory=dict)
    #: The switches that didn't answer, or gave no MAC table.
    unread: list[str] = field(default_factory=list)


def read_tables(info: SwitchInfo, cancelled: Callable[[], bool] = lambda: False,
                timeout: float = DEFAULT_TIMEOUT, port: int = SNMP_PORT,
                with_arp: bool = True) -> ClientTables | None:
    """The ARP (unless not `with_arp`) and MAC tables of a switch read
    before; None when it doesn't answer."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.connect((info.ip, port))
            session = Session(sock, info.community, info.version)
            session.cancelled = cancelled
            object_id = session.get(SYS_OBJECT_ID)
            if object_id is None:
                return None
            cisco = snmp_arp.decode_oid(object_id[1])[:7] == (1, 3, 6, 1, 4, 1, 9)
            tables = ClientTables()
            rows = session.walk(snmp_arp.ARP_TABLE_OID) if with_arp else {}
            for index, (tag, raw) in rows.items():
                if tag == ber.OCTET_STRING and len(raw) == 6 and len(index) >= 4:
                    tables.arp[".".join(map(str, index[-4:]))] = _mac(raw)
            tables.fdb = read_fdb(session, _bridge_to_if(session.walk(BASE_PORT_IF_INDEX)), cisco)
            tables.names = {p.if_index: p.name for p in info.ports + info.lags}
            others = sorted(set(tables.fdb.values()) - tables.names.keys())
            tables.names.update((index[0], _text(cell))
                                for index, cell in session.get_many(IF_NAME, others).items())
            return tables
    except OSError:
        return None


def locate(mac: str, tables: dict[str, ClientTables],
           towards: dict[tuple[str, int], str]) -> list[Spot]:
    """Every port `mac` is learned on, the likeliest to be its own first.
    `towards` gives the read switch each (switch, ifIndex) leads to."""
    spots = []
    for switch, t in tables.items():
        found: dict[int, int | None] = {}
        for (learned, vlan), if_index in t.fdb.items():
            if learned == mac and found.get(if_index) is None:
                found[if_index] = vlan
        if not found:
            continue
        counts = Counter(if_index for _, if_index in {(m, i) for (m, _), i in t.fdb.items()})
        spots += [Spot(switch, i, t.names.get(i) or f"ifIndex {i}", vlan, counts[i],
                       towards.get((switch, i), "")) for i, vlan in found.items()]
    having = {spot.switch for spot in spots}
    # Failing a port of its own, the switch nearest it: the one whose next
    # switch hasn't learned it. Then the port with the fewest others on it.
    return sorted(spots, key=lambda s: (bool(s.towards), s.towards in having, s.macs))


def port_towards(macs: set[str], tables: ClientTables) -> int:
    """The ifIndex of the port most of `macs` are learned on: a switch's
    uplink, given those of the switches above it. 0 when none is learned."""
    ports = Counter(i for m, i in {(m, i) for (m, _), i in tables.fdb.items() if m in macs})
    return max(ports, key=lambda i: (ports[i], -i), default=0)


def _nudge(ip: str) -> None:
    """A datagram to the client, so an idle one says something and the
    switches learn its MAC (again)."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.sendto(b"", (ip, 9))  # discard
    except OSError:
        pass


def find(ip: str, mac: str, switches: list[SwitchInfo], towards: dict[tuple[str, int], str],
         known: dict[str, ClientTables] | None = None, routers: list[str] | None = None,
         guess_routers: bool = False, community: str = "public",
         start: list[str] | None = None,
         cancelled: Callable[[], bool] = lambda: False) -> ClientResult:
    """Find the client with `ip` or `mac` on `switches`: from those in
    `start` (the core) down, reading only the switch each port it's learned
    on leads to; every one of them at once without `start`. `known` is tables
    read a moment ago: they're only read again if it isn't found in them.
    An IP none of the switches has in its ARP table is looked up in this
    computer's, then in the `routers`' (and the usual gateways', with
    `guess_routers`). Raises Cancelled."""
    if known:
        result = _look_up(ip, mac, known, towards)
        if result.spots and not result.spots[0].towards:
            return result
    if ip:
        _nudge(ip)

    by_ip = {info.ip: info for info in switches}
    todo = [switch for switch in start or [] if switch in by_ip] or list(by_ip)
    first = True
    tables: dict[str, ClientTables] = {}
    unread: list[str] = []
    asked: set[str] = set()
    extra = ""
    while todo:
        if cancelled():
            raise Cancelled
        asked.update(todo)
        # One read a moment ago will do, if it had the client then.
        kept = {switch: known[switch] for switch in todo if known and switch in known
                and _look_up(ip, mac, {switch: known[switch]}, {}, extra).spots}
        read, silent = _read_all([by_ip[s] for s in todo if s not in kept], cancelled, with_arp=first)
        tables |= kept | read
        unread += silent
        if first and ip and not any(ip in t.arp for t in tables.values()):
            extra = arp.lookup(ip, force_refresh=True)
            if not extra:
                if cancelled():
                    raise Cancelled
                gateways = snmp_arp.guess_gateways([ip]) if guess_routers else []
                extra = snmp_arp.lookup_many([ip], list(routers or []) + gateways, community,
                                             cancelled=cancelled).get(ip, "")
                if cancelled():
                    raise Cancelled
        first = False
        result = _look_up(ip, mac, tables, towards, extra)
        extra = extra or result.mac
        todo = sorted({s.towards for s in result.spots} & by_ip.keys() - asked)
    if mac and not result.ip:
        result.ip = arp.find_ip([mac])
    result.unread = unread
    result.tables = (known or {}) | tables
    return result


def find_many(ips: list[str], switches: list[SwitchInfo], towards: dict[tuple[str, int], str],
              routers: list[str] | None = None, guess_routers: bool = False,
              community: str = "public", start: list[str] | None = None,
              cancelled: Callable[[], bool] = lambda: False) -> dict[str, ClientResult]:
    """find() for several IPs, no switch read more than once: from those in
    `start` down the ports that lead to any of `ips`, or all at once."""
    for ip in ips:
        _nudge(ip)
    by_ip = {info.ip: info for info in switches}
    todo = [switch for switch in start or [] if switch in by_ip] or list(by_ip)
    tables: dict[str, ClientTables] = {}
    unread: list[str] = []
    asked: set[str] = set()
    macs: dict[str, str] | None = None  # of those in no switch's ARP table
    results: dict[str, ClientResult] = {}
    while todo:
        if cancelled():
            raise Cancelled
        asked.update(todo)
        read, silent = _read_all([by_ip[s] for s in todo], cancelled, with_arp=macs is None)
        tables |= read
        unread += silent
        if macs is None:
            missing = [ip for ip in ips if not any(ip in t.arp for t in tables.values())]
            macs = {ip: mac for ip in missing if (mac := arp.lookup(ip, force_refresh=True))}
            missing = [ip for ip in missing if ip not in macs]
            if cancelled():
                raise Cancelled
            if missing:
                gateways = snmp_arp.guess_gateways(missing) if guess_routers else []
                macs.update(snmp_arp.lookup_many(missing, list(routers or []) + gateways, community,
                                                 cancelled=cancelled))
                if cancelled():
                    raise Cancelled
        results = {ip: _look_up(ip, "", tables, towards, macs.get(ip, "")) for ip in ips}
        todo = sorted({s.towards for r in results.values() for s in r.spots} & by_ip.keys() - asked)
    for result in results.values():
        result.unread = unread
    return results


def _read_all(switches: list[SwitchInfo], cancelled: Callable[[], bool],
              with_arp: bool = True) -> tuple[dict[str, ClientTables], list[str]]:
    """Each switch's tables, and those that didn't answer or gave no MAC table."""
    def read(info: SwitchInfo) -> ClientTables | None:
        return read_tables(info, cancelled, with_arp=with_arp)

    with ThreadPoolExecutor(PARALLEL_READS) as pool:
        answers = dict(zip((info.ip for info in switches), pool.map(read, switches)))
    return ({switch: t for switch, t in answers.items() if t is not None},
            [switch for switch, t in answers.items() if t is None or not t.fdb])


def _look_up(ip: str, mac: str, tables: dict[str, ClientTables],
             towards: dict[tuple[str, int], str], extra: str = "") -> ClientResult:
    if mac:
        ips = {i for t in tables.values() for i, m in t.arp.items() if m == mac}
        ip = ", ".join(sorted(ips, key=ipaddress.IPv4Address))
        return ClientResult(ip, mac, locate(mac, tables, towards), tables)
    # Switches may differ on an IP's MAC (an old entry): the one that's on
    # a port, and rather one of its own.
    macs = dict.fromkeys([t.arp[ip] for t in tables.values() if ip in t.arp] + [extra] * bool(extra))
    results = [ClientResult(ip, m, locate(m, tables, towards), tables) for m in macs]
    return min(results, key=lambda r: (not r.spots, bool(r.spots and r.spots[0].towards)),
               default=ClientResult(ip, "", [], tables))
