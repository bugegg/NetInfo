"""The Switch Panel's topology diagram: every switch read and the devices
its LLDP / CDP neighbour tables name, joined by the links between them.

Two parts: build_topology() turns the SwitchInfos into nodes and links
(plain data, no Qt), and TopologyView lays them out as a tree and draws it.
The tree hangs off the core switch (see core_group): firewalls and routers
above it, switches below it by how many hops away they are, and the other
devices (access points, phones, servers) under the switch they're heard on.
"""

from __future__ import annotations

import math
import re
from collections.abc import Callable
from dataclasses import dataclass, field

from PyQt6.QtCore import QEvent, QPointF, QRectF, QSize, Qt, pyqtSignal
from PyQt6.QtGui import QColor, QFont, QFontMetricsF, QPainter, QPainterPath, QPen
from PyQt6.QtWidgets import QSizePolicy, QToolTip, QWidget

from . import fonts, glyphs
from ..ping.switch_ports import DISABLED, ERROR, NOT_CONNECTED, NO_NAME, STORM, Neighbor, SwitchInfo

#: Where a kind of device goes: above the switches (the way out), among
#: them, or under them.
UPSTREAM = {"firewall", "router"}
SWITCHES = {"switch"}

#: The frames' colours, by how many hops their switch is from the core (over
#: again after the last). No red or amber: those are links in trouble.
LEVEL_COLORS = ("#64748b", "#0f9d76", "#8b5cf6", "#d9468f", "#0891b2", "#7c8a2e")

#: A device's own colour, by kind: its tile here, its mark in the list.
KIND_COLORS = {"switch": "#2563eb", "ap": "#10b981", "firewall": "#dc2626", "router": "#ea580c",
               "wlc": "#0d9488", "server": "#8b5cf6", "nas": "#8b5cf6"}
OTHER_COLOR = "#94a3b8"
#: What's drawn with till the window gives its theme's.
DEFAULT_COLORS = {"surface": "#ffffff", "ink": "#0f172a", "muted": "#64748b", "border": "#e2e8f0",
                  "fill": "#eff4ff", "bg": "#fafbfd", "accent": "#2563eb", "core": "#0f172a",
                  "line": "#94a3b8", "dots": "#d8dee8"}

#: How bad a link's state is, worst last: the link takes its worst port's.
_STATE_RANK = {ERROR: 4, STORM: 3, DISABLED: 2, NOT_CONNECTED: 1}

#: Long interface names, shortened the way the CLI does ("Gi1/0/48").
_ABBREVIATIONS = (
    ("twentyfivegigabitethernet", "Twe"), ("twentyfivegige", "Twe"),
    ("hundredgigabitethernet", "Hu"), ("hundredgige", "Hu"),
    ("fortygigabitethernet", "Fo"), ("fortygige", "Fo"),
    ("ten-gigabitethernet", "XGE"), ("tengigabitethernet", "Te"), ("tengige", "Te"),
    ("fivegigabitethernet", "Fi"), ("twogigabitethernet", "Tw"), ("twentyfivegige", "Twe"),
    ("gigabitethernet", "Gi"), ("fastethernet", "Fa"), ("port-channel", "Po"),
    ("bridge-aggregation", "BAGG"), ("ethernet", "Eth"),
)


def short_port(name: str) -> str:
    """ "GigabitEthernet1/0/48" -> "Gi1/0/48", "FastEthernet 0/1" -> "Fa0/1";
    another long name before a number to its first two letters
    ("FooEthernet 0/1" -> "Fo0/1"); anything else as it is. Comware's own
    description, "GigabitEthernet1/1/5 Interface", is the port's name."""
    text = re.sub(r"(?<=\d) Interface$", "", name.strip())
    lower = text.lower()
    for long, short in _ABBREVIATIONS:
        if lower.startswith(long):
            return short + text[len(long):].lstrip()
    match = re.fullmatch(r"([A-Za-z][A-Za-z-]{5,})\s*(\d[\d/.:]*)", text)
    if match:
        return match.group(1)[:2].capitalize() + match.group(2)
    return text


def display_name(name: str) -> str:
    """A device's name as drawn: without CDP's bracketed serial or the
    domain ("SW-AP01.corp.local(FOC1)" -> "SW-AP01"); an address as it is."""
    name = name.split("(")[0].strip()
    if re.fullmatch(r"[\d.]+", name):
        return name
    return name.split(".")[0] or name


def short_name(name: str) -> str:
    """A device's name without its domain or the serial CDP adds in
    brackets: "core-sw1.corp.local(FOC123)" -> "core-sw1"."""
    return re.split(r"[.(]", name.strip().lower(), maxsplit=1)[0].strip()


@dataclass
class Link:
    """One cable: the port at each end ("" when that end doesn't say)."""
    a_port: str
    b_port: str
    #: The port's state on the switch that reported it (a PortInfo.state).
    state: str = ""
    #: The Port-channel it's a member of on the reporting switch ("Po2").
    lag: str = ""
    #: Each end's ifIndex on its switch, when that switch was read (else 0).
    a_if: int = 0
    b_if: int = 0
    #: Only known from a MAC address table, not heard over LLDP / CDP.
    by_mac: bool = False


MAC_TABLE = "MAC address table"


@dataclass
class Node:
    id: str
    name: str
    ip: str = ""
    platform: str = ""
    #: A key of the window's KINDS ("switch", "ap", ...), "" if unknown.
    kind: str = ""
    #: One of the switches read (its panel is shown).
    scanned: bool = False
    #: Which switch read it, and on which port, for the first neighbour
    #: entry naming it: a click selects that port.
    via_ip: str = ""
    via_if_index: int = 0
    #: What it was heard over: "LLDP", "CDP", "LLDP, CDP", "" if not heard;
    #: MAC_TABLE when its port is only known from that.
    protocol: str = ""
    #: Its LLDP ID, when others have the same name ("" else).
    chassis: str = ""


@dataclass
class Edge:
    a: str
    b: str
    links: list[Link] = field(default_factory=list)

    @property
    def state(self) -> str:
        return max((link.state for link in self.links),
                   key=lambda s: _STATE_RANK.get(s, 0), default="")

    @property
    def by_mac(self) -> bool:
        """Only known from a MAC address table: drawn dashed."""
        return bool(self.links) and all(link.by_mac for link in self.links)

    def label(self, first: str = "") -> str:
        """What's written on the line: the two ports, `first`'s end first
        (else a's), or how many links."""
        if len(self.links) == 1:
            link = self.links[0]
            ports = (link.b_port, link.a_port) if first == self.b else (link.a_port, link.b_port)
            return " ↔ ".join(p for p in ports if p)
        lags = sorted({link.lag for link in self.links if link.lag})
        count = f"{len(self.links)} links"
        return f"{lags[0]} · {count}" if len(lags) == 1 else count


@dataclass
class Topology:
    nodes: dict[str, Node] = field(default_factory=dict)
    edges: list[Edge] = field(default_factory=list)

    def neighbors(self, node_id: str) -> list[str]:
        return [e.b if e.a == node_id else e.a for e in self.edges if node_id in (e.a, e.b)]


@dataclass
class Group:
    """A frame in the grouped layout: a switch and all that's under it, the
    switches with more under them in frames of their own inside it."""
    #: The switch it's named after, in the frame; "" for what's directly
    #: on a core switch (which is above the frames), and for the switches
    #: on another one with nothing drawn under them.
    head: str
    #: The switch it hangs off ("" when nothing above it is known).
    above: str
    #: What hangs off `head` (or off `above`, without one) and has no frame.
    items: list[str]
    #: How deep: 0 next to the core, 1 in one of those, ...
    layer: int = 0
    #: The frames in this one, in a row under its devices.
    inside: list[Group] = field(default_factory=list)
    title: str = ""
    rect: QRectF = field(default_factory=QRectF)
    #: Each device's place in the frame, and its columns: the x of the bus
    #: down it and the devices on that.
    rects: dict[str, QRectF] = field(default_factory=dict)
    columns: list[tuple[float, list[str]]] = field(default_factory=list)
    #: The line to the frames inside: down at this x, along at this y.
    down: QPointF = field(default_factory=QPointF)
    #: Its corner where the layout puts it, before any drag.
    home: QPointF = field(default_factory=QPointF)

    @property
    def key(self) -> str:
        """The same from one layout to the next."""
        return self.head or f"on:{self.above}"

    def devices(self) -> list[str]:
        """Every device in it, those in the frames inside included."""
        return list(self.rects) + [n for g in self.inside for n in g.devices()]

    def count(self) -> int:
        """How many devices are drawn under its switch."""
        return len(self.items) + sum(bool(g.head) + g.count() for g in self.inside)


@dataclass
class Placed:
    """The port a device nobody hears is on, by the switch's MAC table."""
    switch: str
    if_index: int
    #: The name of the neighbour heard on that port when it's this very
    #: device (one that sends a made-up address over LLDP); else "".
    heard_as: str = ""
    #: A switch's own port towards that one; 0 when it isn't known.
    uplink: int = 0


def _shared_names(infos: list[SwitchInfo]) -> set[str]:
    """The (short) names several devices have, like blade switches left with
    their model's: those with more than one LLDP ID that are heard sending
    from one port on two links. An ID alone doesn't tell: a server may send
    another from each of its network cards."""
    ids: dict[str, set[str]] = {}
    heard: dict[tuple[str, str], set[tuple[str, int]]] = {}
    for info in infos:
        for n in info.neighbors:
            name = short_name(n.name)
            if n.chassis:
                ids.setdefault(name, set()).add(n.chassis)
                if n.remote_port:
                    heard.setdefault((name, n.remote_port), set()).add((info.ip, n.if_index))
    return {name for (name, _), at in heard.items() if len(at) > 1 and len(ids[name]) > 1}


def _told_by(info: SwitchInfo) -> str:
    """What says two addresses read are one device: its serial number, else
    (none, or what's there when none was set: "N/A", "0000000000",
    "1234567890") only the address."""
    for serial in info.serial.split(","):
        text = re.sub(r"[^0-9a-z]", "", serial.lower())
        if (len(text) >= 6 and any(ch.isdigit() for ch in text) and len(set(text)) > 3
                and text.removeprefix("sn") not in "0123456789" * 3):
            return info.serial
    return info.ip


def _access_points_by_address(infos: list[SwitchInfo], classify: Callable[[str, str], str]
                              ) -> dict[tuple[str, int, str], str]:
    """For the names that access points at different addresses send: (switch,
    ifIndex, name) -> an address that stands for the one there. Two on one
    port are the same one's, by LLDP and by CDP. Only access points: a switch
    may well give another of its addresses on each link."""
    at: dict[str, dict[tuple[str, int], set[str]]] = {}
    for info in infos:
        for n in info.neighbors:
            if n.ip and n.name != NO_NAME and short_name(n.name) and classify(n.name, n.platform) == "ap":
                at.setdefault(short_name(n.name), {}).setdefault((info.ip, n.if_index), set()).add(n.ip)
    found: dict[tuple[str, int, str], str] = {}
    for name, spots in at.items():
        devices: list[set[str]] = []
        for ips in spots.values():
            same = [d for d in devices if d & ips]
            devices = [d for d in devices if not d & ips] + [ips.union(*same)]
        if len(devices) > 1:
            found.update(((*spot, name), min(next(d for d in devices if d & ips)))
                         for spot, ips in spots.items())
    return found


def build_topology(infos: list[SwitchInfo], classify: Callable[[str, str], str],
                   placed: dict[str, Placed] | None = None) -> Topology:
    """Nodes for the switches in `infos` and every neighbour they hear, one
    per device (a device two switches hear is one node; a switch heard by
    another one read is that one), and an edge per pair that's linked. A name
    that several devices have doesn't tell which of them is heard: without
    another sign, it's a device of its own.
    `classify(name, platform)` tells a device's kind. `placed` gives the
    port of those of `infos` (by address) that LLDP / CDP doesn't link.
    A neighbour that gives no name, address or description (a PC's network
    card, only a MAC) is left out: the Switch Panel lists those."""
    topo = Topology()
    scanned: dict[str, str] = {}  # ip -> scanned node id
    #: Short name, its own or the one it's heard by -> the read devices that
    #: have it: {what tells it (_told_by): node id}.
    owners: dict[str, dict[str, str]] = {}
    for info in infos:
        node_id = f"sw:{info.ip}"
        # An access point bridges too, so it's read like a switch; only its
        # model tells (a Reyee one's name and description are just "Ruijie").
        kind = "ap" if classify("", info.model or info.descr) == "ap" else "switch"
        topo.nodes[node_id] = Node(node_id, display_name(info.name) or info.ip, info.ip, info.model,
                                   kind, scanned=kind == "switch")
        scanned[info.ip] = node_id
        spot = (placed or {}).get(info.ip)
        for name in {short_name(info.name), short_name(spot.heard_as) if spot else ""} - {""}:
            owners.setdefault(name, {}).setdefault(_told_by(info), node_id)
    ids: dict[str, set[str]] = {}
    #: (switch, ifIndex, name) -> the LLDP IDs heard there: CDP sends none.
    ids_at: dict[tuple[str, int, str], set[str]] = {}
    for info in infos:
        for n in info.neighbors:
            if n.chassis:
                name = short_name(n.name)
                ids.setdefault(name, set()).add(n.chassis)
                ids_at.setdefault((info.ip, n.if_index, name), set()).add(n.chassis)
    ap_at = _access_points_by_address(infos, classify)
    apart = {name for _, _, name in ap_at}
    #: Names that don't tell which device it is: several read have it, or ones
    #: that weren't do too. A switch may send more than one LLDP ID (a stack),
    #: and one description ("Uplink") from several ports, so neither tells;
    #: an access point doesn't, so another ID (or address) is another one.
    several = {name for name, nodes in owners.items() if len(nodes) > 1
               or (len(ids.get(name, ())) > 1 or name in apart) and all(topo.nodes[n].kind == "ap" for n in nodes.values())}
    by_name = {name: next(iter(nodes.values())) for name, nodes in owners.items() if name not in several}

    by_mac: dict[str, list[Neighbor]] = {}  # switch -> what its MAC table places
    #: (switch, ifIndex, name heard there) -> the read device that is: several
    #: access points may send the same name.
    heard_at: dict[tuple[str, int, str], str] = {}
    for ip, spot in (placed or {}).items():
        node = topo.nodes.get(f"sw:{ip}")
        if node is None or f"sw:{spot.switch}" not in topo.nodes:
            continue
        if spot.heard_as:  # the neighbour of that name is this node
            node.name = display_name(spot.heard_as)
            heard_at[spot.switch, spot.if_index, short_name(spot.heard_as)] = node.id
            continue
        node.protocol = MAC_TABLE
        port, uplink = (next((p.name for i in infos if i.ip == switch for p in i.ports + i.lags
                              if p.if_index == if_index), "")
                        for switch, if_index in ((spot.switch, spot.if_index), (ip, spot.uplink)))
        by_mac.setdefault(spot.switch, []).append(
            Neighbor(spot.if_index, port, "", uplink, ip, protocol=MAC_TABLE))

    # A read switch's ports by every name a neighbour may give one: LLDP
    # often sends the port's description ("to CORE Port Twe 1/0/1") rather
    # than its name, which is what the far end must be matched on.
    named: dict[str, dict[str, object]] = {}
    #: And the texts several of its ports have, like a description given to
    #: both links of a LAG.
    alike: dict[str, dict[str, list]] = {}
    for info in infos:
        names: dict[str, list] = {}
        for port in info.ports + info.lags:
            for text in {port.name, port.descr, port.alias, short_port(port.name)}:
                key = text.strip().lower()
                if not key:
                    continue
                same_text = names.setdefault(key, [])
                if not any(other is port for other in same_text):
                    same_text.append(port)
        named[f"sw:{info.ip}"] = {k: v[0] for k, v in names.items() if len(v) == 1}
        alike[f"sw:{info.ip}"] = {k: v for k, v in names.items() if len(v) > 1}

    # A switch that hears this one back says which port it's on.
    #: (far switch, text of several of its ports, name) -> the read devices
    #: of that name that hear the text, and on which of their ports.
    told: dict[tuple[str, str, str], dict[str, set[int]]] = {}
    for info in infos:
        for n in info.neighbors:
            far_id = scanned.get(n.ip) or by_name.get(short_name(n.name), "")
            text = n.remote_port.strip().lower()
            far = named.get(far_id, {}).get(text)
            if far is not None:
                heard_at.setdefault((topo.nodes[far_id].ip, far.if_index, short_name(info.name)), f"sw:{info.ip}")
            elif text in alike.get(far_id, {}):
                told.setdefault((far_id, text, short_name(info.name)), {}).setdefault(
                    f"sw:{info.ip}", set()).add(n.if_index)
    # Those ports are all its own when no other device of its name hears the
    # text, and it does on as many links.
    names_at = {(info.ip, n.if_index, short_name(n.name)) for info in infos for n in info.neighbors}
    for (far_id, text, name), by in told.items():
        ip = topo.nodes[far_id].ip
        spots = [at for port in alike[far_id][text] if (at := (ip, port.if_index, name)) in names_at]
        if len(by) == 1:
            (node_id, links), = by.items()
            if len(spots) <= len(links):
                for at in spots:
                    heard_at.setdefault(at, node_id)

    #: (name, LLDP ID) -> the read devices told by a port or address that
    #: sent it: the same ID on another port is the same device.
    by_id: dict[tuple[str, str], set[str]] = {}
    for info in infos:
        for n in info.neighbors:
            name = short_name(n.name)
            known = scanned.get(n.ip) or heard_at.get((info.ip, n.if_index, name))
            if known and n.chassis and len(ids_at[info.ip, n.if_index, name]) == 1:
                by_id.setdefault((name, n.chassis), set()).add(known)

    #: (name, address of ap_at) -> the LLDP IDs heard from it, and the read
    #: device it is; and back from an ID to the addresses.
    ap_ids: dict[tuple[str, str], set[str]] = {}
    ap_read: dict[tuple[str, str], str] = {}
    id_aps: dict[tuple[str, str], set[str]] = {}
    for info in infos:
        for n in info.neighbors:
            spot = (info.ip, n.if_index, short_name(n.name))
            if (address := ap_at.get(spot)) is not None:
                if node_id := scanned.get(n.ip) or heard_at.get(spot):
                    ap_read[spot[2], address] = node_id
                for chassis in ids_at.get(spot, ()):
                    ap_ids.setdefault((spot[2], address), set()).add(chassis)
                    id_aps.setdefault((spot[2], chassis), set()).add(address)
    shared = _shared_names(infos) | several | apart
    edges: dict[tuple[str, str], Edge] = {}
    for info in infos:
        here = f"sw:{info.ip}"
        ports = {port.if_index: port for port in info.ports + info.lags}
        for neighbor in info.neighbors + by_mac.get(info.ip, []):
            named_so = "" if neighbor.name == NO_NAME else neighbor.name
            name = short_name(named_so)
            other = (scanned.get(neighbor.ip) or heard_at.get((info.ip, neighbor.if_index, name))
                     or by_name.get(name))
            chassis = neighbor.chassis
            if not chassis:  # heard over LLDP there too?
                at = ids_at.get((info.ip, neighbor.if_index, name), set())
                chassis = next(iter(at)) if len(at) == 1 else ""
            if other is None and len(known := by_id.get((name, chassis), ())) == 1:
                other = next(iter(known))
            address = ap_at.get((info.ip, neighbor.if_index, name), "")
            if not address and len(known := id_aps.get((name, chassis), ())) == 1:
                address = next(iter(known))
            if len(ap_ids.get((name, address), ())) > 1:
                address = ""  # several send it (a made-up one): only the ID tells
            if other is None and address:
                other = ap_read.get((name, address))
            if other is None:
                if not (name or neighbor.ip or neighbor.platform):
                    continue
                # Without a name or address, one device per port heard on.
                other = "n:" + (name or neighbor.ip
                                or f"{info.ip}/{neighbor.if_index}/{neighbor.remote_port}")
                chassis = chassis if name in shared else ""
                if address or chassis:
                    other += f"@{address or chassis}"
                elif name in several or name in apart:  # no telling: one per port
                    other += f"@{info.ip}/{neighbor.if_index}"
                node = topo.nodes.get(other)
                if node is None:
                    node = topo.nodes[other] = Node(
                        other, display_name(named_so) or neighbor.ip or neighbor.remote_port or "?",
                        neighbor.ip, neighbor.platform,
                        classify(named_so, neighbor.platform),
                        via_ip=info.ip, via_if_index=neighbor.if_index, chassis=chassis)
                node.ip = node.ip or neighbor.ip
                node.platform = node.platform or neighbor.platform
            if other == here:
                continue  # its own ports looped together
            node = topo.nodes[other]
            node.protocol = ", ".join(p for p in ("LLDP", "CDP")
                                      if p in node.protocol or p in neighbor.protocol) or node.protocol
            port = ports.get(neighbor.if_index)
            local, remote = short_port(neighbor.port), short_port(neighbor.remote_port)
            far = named.get(other, {}).get(neighbor.remote_port.strip().lower())
            far_if = 0
            if far is not None:  # the far switch was read: its own name for the port
                remote, far_if = short_port(far.name), far.if_index
            key = (here, other) if here < other else (other, here)
            edge = edges.get(key)
            if edge is None:
                edge = edges[key] = Edge(*key)
            a_port, b_port = (local, remote) if here == key[0] else (remote, local)
            state = port.state if port is not None else ""
            lag = port.lag if port is not None else ""
            # Both ends read: the link is heard from each side once.
            same = next((link for link in edge.links
                         if (here == key[0] and link.a_port == local)
                         or (here == key[1] and link.b_port == local)), None)
            if same is not None:
                same.by_mac = same.by_mac and neighbor.protocol == MAC_TABLE
                same.a_port = same.a_port or a_port
                same.b_port = same.b_port or b_port
                if _STATE_RANK.get(state, 0) > _STATE_RANK.get(same.state, 0):
                    same.state = state
                same.lag = same.lag or lag
                if here == key[0]:
                    same.a_if = same.a_if or neighbor.if_index
                    same.b_if = same.b_if or far_if
                else:
                    same.b_if = same.b_if or neighbor.if_index
                    same.a_if = same.a_if or far_if
            else:
                edge.links.append(Link(a_port, b_port, state, lag,
                                       neighbor.if_index if here == key[0] else far_if,
                                       neighbor.if_index if here == key[1] else far_if,
                                       neighbor.protocol == MAC_TABLE))
    topo.edges = list(edges.values())
    return topo


def _switch_ids(topo: Topology) -> list[str]:
    return [n.id for n in topo.nodes.values() if n.scanned or n.kind in SWITCHES]


#: A switch named as the core: "HQ-CORE-SW01", "HQ-CoreSW", "HQCore1"; not
#: "SCORE-1".
_CORE_NAME = re.compile(r"(?<![A-Za-z])(?i:core)|(?<=[A-Za-z])Core(?![a-z])")


def core_group(topo: Topology) -> list[str]:
    """The root switch and any switch that's its pair. The root is the
    switch read that's named as the core, else (or of several) the one with
    the most switches next to it: a distribution switch often has more than
    the core. Its pair is next to it and named as a core too, or linked to
    most of the same switches. They share the top row, side by side over
    everything both hang onto."""
    switch_ids = set(_switch_ids(topo))
    scanned = [n for n in switch_ids if topo.nodes[n].scanned]
    if not scanned:
        return []

    def near(node_id: str) -> set[str]:
        return {n for n in topo.neighbors(node_id) if n in switch_ids}

    def named(node_id: str) -> bool:
        return bool(_CORE_NAME.search(topo.nodes[node_id].name))

    root = max(scanned, key=lambda n: (named(n), len(near(n)), len(topo.neighbors(n)), n))
    group = [root]
    for other in sorted(near(root)):
        others = near(other) - {root}
        common = others & (near(root) - {other})
        # A pair shares most of what the root has under it, not just a
        # neighbour or two (a switch linked across to the next one).
        if (named(root) and named(other) and topo.nodes[other].scanned
                or len(common) >= 2 and len(common) * 2 >= len(near(root) - {other})):
            group.append(other)
    return group


def levels(topo: Topology) -> dict[str, int]:
    """Each node's row, 0 at the top: the core (core_group) is the root;
    switches go by hops from it,
    firewalls and routers a row above the switch they're on, everything
    else a row under theirs."""
    switch_ids = [n.id for n in topo.nodes.values() if n.scanned or n.kind in SWITCHES]

    def switch_degree(node_id: str) -> tuple[int, int]:
        near = topo.neighbors(node_id)
        return (sum(1 for n in near if n in switch_ids), len(near))

    depth: dict[str, int] = {}
    roots = sorted((n for n in switch_ids if topo.nodes[n].scanned),
                   key=switch_degree, reverse=True)
    core = core_group(topo)
    for root in [core] + [[n] for n in roots + switch_ids]:
        if not root or root[0] in depth:
            continue
        for n in root:  # a core pair starts together
            depth[n] = 0
        queue = list(root)
        while queue:
            current = queue.pop(0)
            for nxt in topo.neighbors(current):
                if nxt in switch_ids and nxt not in depth:
                    depth[nxt] = depth[current] + 1
                    queue.append(nxt)
    level: dict[str, int] = {n: d + 1 for n, d in depth.items()}  # room above for upstream
    for node in topo.nodes.values():
        if node.id in level:
            continue
        near = [depth[n] for n in topo.neighbors(node.id) if n in depth]
        if node.kind in UPSTREAM:
            level[node.id] = min(near, default=0)
        else:
            level[node.id] = max(near, default=0) + 2
    top = min(level.values(), default=0)
    return {n: lv - top for n, lv in level.items()}


def _blend(color: str, ground: str, amount: float) -> QColor:
    """`color` over `ground`, as solid as `amount` (0 to 1)."""
    a, b = QColor(color), QColor(ground)
    return QColor(*(round(y + (x - y) * amount) for x, y in
                    zip(a.getRgb()[:3], b.getRgb()[:3])))


def level_color(group: Group) -> str:
    return LEVEL_COLORS[group.layer % len(LEVEL_COLORS)]


def _rounded(points: list[QPointF], radius: float) -> QPainterPath:
    """A line through `points` with its corners rounded off."""
    path = QPainterPath(points[0])
    for prev, corner, nxt in zip(points, points[1:], points[2:]):
        def toward(a: QPointF, b: QPointF) -> QPointF:
            length = max(abs(b.x() - a.x()), abs(b.y() - a.y()))
            r = min(radius, length / 2)
            return a + (b - a) * (r / length) if length else a
        path.lineTo(toward(corner, prev))
        path.quadTo(corner, toward(corner, nxt))
    path.lineTo(points[-1])
    return path


class TopologyView(QWidget):
    """Draws a Topology as a tree. A click on a node is `clicked`, a
    double click `activated` (the window reads a switch double-clicked)."""

    clicked = pyqtSignal(object)  # Node
    activated = pyqtSignal(object)  # Node
    #: A node's devices hidden or shown again.
    toggled = pyqtSignal()
    #: A line (or its label) clicked.
    link_clicked = pyqtSignal(object)  # Edge
    #: A node or a frame dragged somewhere (or every one put back).
    moved = pyqtSignal()
    #: ⌘ / Ctrl + wheel or a pinch: zoom by this factor about this point
    #: (in the widget, as shown).
    zoom_requested = pyqtSignal(float, QPointF)
    #: A click on nothing: what was picked isn't any more.
    background_clicked = pyqtSignal()
    #: Empty space pressed and dragged: move what's shown by this much.
    panned = pyqtSignal(QPointF)

    ZOOM_MIN, ZOOM_MAX = 0.25, 2.0

    NODE_W, NODE_H, H_GAP, V_GAP, PAD = 190, 52, 22, 64, 24
    #: Down a gap: the first lane, one lane to the next, a label's height.
    LANE_TOP, LANE, LABEL_H = 14, 7, 18
    #: Devices stacked under their switch: from how many, how many to a
    #: column, the room left of them for the bus, and between two.
    STACK_MIN, STACK_MAX, INDENT, STACK_GAP = 3, 8, 26, 24
    #: Grouped: a frame's title bar and padding.
    GROUP_TITLE, GROUP_PAD = 34, 10
    #: Over a frame: the room for its line's label. Between two devices in
    #: one that have no label of their own.
    GROUP_TOP, CLOSE_GAP = 34, 8
    #: Between the devices in a frame and the line that runs past them to the
    #: frames inside it: closer, it looks like one of theirs.
    PASS_GAP = 24
    #: The dots the diagram is drawn on, one to the next (as shown).
    DOTS = 20

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setMouseTracking(True)
        self.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)
        self.topology = Topology()
        #: kind -> glyph name (the window's KINDS).
        self.glyph_of: Callable[[str], str] = lambda kind: "devices"
        self.state_colors: dict[str, str] = {}
        self.colors: dict[str, str] = {}
        #: The core switches: drawn darker than the others.
        self._core: set[str] = set()
        #: Room kept under the drawing (as shown) for what floats over it.
        self.bottom_room = 0
        self.rects: dict[str, QRectF] = {}
        #: (edge, its upper / left end, the corners it goes through, which
        #: of the labels by its lower end it is), from the last layout.
        self.routes: list[tuple[Edge, str, list[QPointF], int]] = []
        #: Stacked devices' buses: (their switch, the line down to the bus
        #: run, its height, per column: the bus's foot and each device's stub).
        self.buses: list = []
        #: Nodes whose devices under them are hidden.
        self.collapsed: set[str] = set()
        self._level: dict[str, int] = {}
        self._shown: set[str] = set()
        self.current: str | None = None
        #: The line selected (highlighted), if any.
        self.current_edge: Edge | None = None
        #: Draw the links that aren't the tree's (faint), not just count them.
        self.show_extra = False
        #: Switches heard but not read, the limit on how many being reached.
        self.skipped: set[str] = set()
        #: Drawn as a frame per branch (set_grouped), and the frames.
        self.grouped = False
        self.groups: list[Group] = []
        self.groups_drawn = False
        #: The levels there are: switches by how many hops they're from the
        #: core, then (the last one) whatever isn't a switch. How many to draw (None: all), the
        #: switches with something under them left out by that (`cut`), and
        #: the ones opened all the same.
        self.levels = 0
        self.max_level: int | None = None
        self.opened: set[str] = set()
        #: What each device hangs off, as laid out.
        self._parent: dict[str, str | None] = {}
        self.cut: set[str] = set()
        #: Those with something under them only because they were opened.
        self._only_opened: set[str] = set()
        #: How many devices each of those would show, or has under it.
        self._cut_count: dict[str, int] = {}
        self._content_width = 0.0
        self.extra: set[int] = set()
        self.extra_hidden = 0
        self._pan: QPointF | None = None
        self._panned = False
        #: Drawn at this scale; the layout itself is at 1.
        self.zoom = 1.0
        self._logical = QSize(0, 0)
        #: Nodes dragged by hand: their top left corners, kept until reset.
        self.pinned: dict[str, QPointF] = {}
        #: Frames dragged by hand (by Group.key): how far from where the
        #: layout (or the frame around it) puts them, kept until reset.
        self.group_shift: dict[str, QPointF] = {}
        #: The frame being dragged: (key, where the press was, its corner then).
        self._group_drag: tuple[str, QPointF, QPointF] | None = None
        #: The node being dragged: (id, where the press was, its corner then),
        #: and whether it (or the frame) has moved yet.
        self._drag: tuple[str, QPointF, QPointF] | None = None
        self._dragging = False
        #: Where each port label was drawn, to click it.
        self._label_hits: list[tuple[QRectF, Edge]] = []
        self._available = 0
        self._available_height = 0
        self._size = QSize(0, 0)

    # --- content ---

    def set_topology(self, topology: Topology) -> None:
        self.topology = topology
        if self.current not in topology.nodes:
            self.current = None
        if self.current_edge is not None:  # the same pair in the new reading
            pair = {self.current_edge.a, self.current_edge.b}
            self.current_edge = next((e for e in topology.edges if {e.a, e.b} == pair), None)
        self._layout()

    def set_available_width(self, width: int) -> None:
        if width != self._available:
            self._available = width
            self._layout()

    def set_available_height(self, height: int) -> None:
        """The room there is down: the widget fills it, so the empty space
        under a drawing less tall drags and zooms it too."""
        if height != self._available_height:
            self._available_height = height
            self._fill_room()

    def _fill_room(self) -> None:
        height = (max(self._size.height() + self.bottom_room, self._available_height)
                  if self.topology.nodes else 0)
        self.resize(self._size.width(), height)

    def children(self, node_id: str) -> list[str]:
        """What hangs under a node: its neighbours a row lower."""
        level = self._level
        return [n for n in self.topology.neighbors(node_id)
                if level.get(n, 0) > level.get(node_id, 0)]

    def _visible(self) -> set[str]:
        """The nodes shown: those under a collapsed node are hidden, unless
        something else they hang off is shown and open."""
        level = self._level
        shown: set[str] = set()
        for node_id in sorted(level, key=level.get):
            parents = [n for n in self.topology.neighbors(node_id)
                       if level.get(n, 0) < level[node_id]]
            if not parents or any(p in shown and p not in self.collapsed for p in parents):
                shown.add(node_id)
        return shown

    def hidden_under(self, node_id: str) -> int:
        """How many nodes collapsing `node_id` hides."""
        seen, todo = set(), list(self.children(node_id))
        while todo:
            n = todo.pop()
            if n not in seen:
                seen.add(n)
                todo.extend(self.children(n))
        return len(seen - self._shown)

    def toggle(self, node_id: str) -> None:
        """Collapse what hangs under `node_id`, or show it again."""
        if node_id in self.cut:  # past the levels drawn: this one all the same
            self.opened.add(node_id)
            self.collapsed.discard(node_id)
        elif node_id in self._only_opened:  # back in with the others
            self.opened.discard(node_id)
        else:
            self.collapsed ^= {node_id}
        self._layout()
        self.toggled.emit()

    def level(self) -> int:
        """How many levels are drawn."""
        return self.levels if self.max_level is None else min(self.max_level, self.levels)

    def set_level(self, level: int) -> None:
        """Draw this many levels (at least one, at most all)."""
        self.max_level = None if level >= self.levels else max(1, level)
        self.opened.clear()
        self._layout()
        self.toggled.emit()

    def anything_hidden(self) -> bool:
        return bool(self.collapsed or self.cut)

    def expand_all(self) -> None:
        self.collapsed.clear()
        self.opened.clear()
        self.max_level = None
        self._layout()

    def uplink_of(self, node_id: str) -> str | None:
        """What a device hangs off, drawn or not."""
        if self._parent.get(node_id):
            return self._parent[node_id]
        level = self._level
        above = [m for m in self.topology.neighbors(node_id)
                 if level.get(m, 0) < level.get(node_id, 0)]
        return min(above, key=lambda m: level[m], default=None)

    def reveal(self, node_id: str) -> None:
        """Select a device, opening what it's hidden under if it is."""
        if node_id not in self.topology.nodes:
            return
        self.current, self.current_edge = node_id, None
        if node_id in self.rects:
            self.update()
            return
        level, n = self._level, node_id
        while above := [m for m in self.topology.neighbors(n) if level[m] < level[n]]:
            n = min(above, key=lambda m: (m in self.collapsed, level[m]))
            self.collapsed.discard(n)
        self._layout()
        if node_id not in self.rects:  # past the levels drawn
            n = self._parent.get(node_id)
            while n is not None:
                self.opened.add(n)
                n = self._parent.get(n)
            self._layout()
        if node_id not in self.rects:
            self.expand_all()
        self.toggled.emit()

    def _layout(self) -> None:
        topo = self.topology
        self.rects, self.routes, self.buses, self.groups = {}, [], [], []
        self.groups_drawn = False
        self.levels, self.cut, self._only_opened = 0, set(), set()
        if not topo.nodes:
            self._resize(QSize(0, 0))
            return
        level = self._level = levels(topo)
        self._core = set(core_group(topo))
        self.collapsed &= set(topo.nodes)
        shown = self._shown = self._visible()
        near = {n: [m for m in topo.neighbors(n) if m in shown] for n in shown}

        def order(n: str) -> tuple:
            node = topo.nodes[n]
            return (not node.scanned, node.name.lower())

        # The tree: firewalls and routers with nothing above them go in a
        # row of their own on top; everything else hangs off the neighbour
        # above it that's highest up (a switch read, given the choice).
        upstream = [n for n in shown if topo.nodes[n].kind in UPSTREAM
                    and all(level[m] >= level[n] for m in near[n])]
        parent: dict[str, str | None] = {}
        for n in shown:
            if n in upstream:
                continue
            above = [m for m in near[n] if m not in upstream and level[m] < level[n]]
            # Under an open one, when one it also hangs off is collapsed.
            parent[n] = min(above, key=lambda m: (m in self.collapsed, level[m], order(m)),
                            default=None)
        self._parent = parent
        kids: dict[str, list[str]] = {n: [] for n in parent}
        for n, p in parent.items():
            if p is not None:
                kids[p].append(n)
        for n in kids:
            kids[n].sort(key=order)
        if self.grouped and self._layout_groups(shown, near, upstream, parent, kids, order):
            return
        # A device with nothing else linked to it is stacked with the others
        # like it under their switch, when there are a few.
        stackable = {n for n in parent if not kids[n] and len(near[n]) == 1}
        width_of: dict[str, float] = {}
        plan: dict[str, list[tuple[str, object, float]]] = {}
        step_x = self.NODE_W + self.H_GAP

        def stack_width(count: int) -> float:
            columns = -(-count // self.STACK_MAX)
            return columns * (self.INDENT + self.NODE_W) + (columns - 1) * self.H_GAP

        def measure(n: str) -> float:
            stack = [k for k in kids[n] if k in stackable]
            if len(stack) < self.STACK_MIN:
                stack = []
            blocks: list[tuple[str, object, float]] = [
                ("node", k, measure(k)) for k in kids[n] if k not in stack]
            if stack:
                blocks.append(("stack", stack, stack_width(len(stack))))
            plan[n] = blocks
            total = sum(w for _, _, w in blocks) + self.H_GAP * max(0, len(blocks) - 1)
            width_of[n] = max(self.NODE_W, total)
            return width_of[n]

        left: dict[str, float] = {}
        row_of: dict[str, int] = {}
        stacked: dict[str, tuple[str, int, int]] = {}  # leaf -> (parent, column, place)
        stacks: list[tuple[str, list[str], list[float]]] = []  # parent, leaves, bus xs

        def place(n: str, x: float, row: int) -> None:
            span = width_of[n]
            left[n] = x + span / 2 - self.NODE_W / 2
            row_of[n] = row
            blocks = plan[n]
            total = sum(w for _, _, w in blocks) + self.H_GAP * max(0, len(blocks) - 1)
            cx = x + (span - total) / 2
            for kind, item, w in blocks:
                if kind == "node":
                    place(item, cx, row + 1)
                else:
                    buses = []
                    for i, leaf in enumerate(item):
                        column, at = divmod(i, self.STACK_MAX)
                        column_left = cx + column * (self.INDENT + self.NODE_W + self.H_GAP)
                        left[leaf] = column_left + self.INDENT
                        row_of[leaf] = row + 1
                        stacked[leaf] = (n, column, at)
                        if at == 0:
                            buses.append(column_left + self.INDENT / 2)
                    stacks.append((n, item, buses))
                cx += w + self.H_GAP

        roots = sorted((n for n in parent if parent[n] is None),
                       key=lambda n: (order(n)[0], -len(kids[n]), order(n)[1]))
        first_row = 1 if upstream else 0
        # A core pair: side by side in one block, over everything either
        # has under it, so the lines from both come down into one span.
        pair = [n for n in core_group(topo) if n in roots]
        pair_kids: list[str] = []
        if len(pair) > 1:
            pair_kids = sorted({k for n in pair for k in kids[n]}, key=order)
        x = 0.0
        if pair_kids or len(pair) > 1:
            for k in pair_kids:
                measure(k)
            total = sum(width_of[k] for k in pair_kids) + self.H_GAP * max(0, len(pair_kids) - 1)
            span = max(total, len(pair) * step_x - self.H_GAP)
            cx = x + (span - total) / 2
            for k in pair_kids:
                place(k, cx, first_row + 1)
                cx += width_of[k] + self.H_GAP
            pair.sort(key=order)
            gaps = self._pair_gaps(pair)
            row_w = len(pair) * self.NODE_W + sum(gaps)
            span = max(span, row_w)
            start = x + span / 2 - row_w / 2
            for i, n in enumerate(pair):
                left[n] = start + i * self.NODE_W + sum(gaps[:i])
                row_of[n] = first_row
            x += span + 2 * self.H_GAP
            roots = [r for r in roots if r not in pair]
        for root in roots:
            measure(root)
            place(root, x, first_row)
            x += width_of[root] + 2 * self.H_GAP
        trees_width = max(0.0, x - 2 * self.H_GAP)
        self._content_width = max(trees_width, len(upstream) * step_x - self.H_GAP) + 2 * self.PAD
        width = max(self._content_width, self._available / self.zoom)
        offset = (width - trees_width) / 2
        for n in left:
            left[n] += offset
        for _, _, buses in stacks:
            buses[:] = [x + offset for x in buses]
        if upstream:
            center = {n: left[n] + self.NODE_W / 2 for n in left}

            def wanted(n: str) -> float | None:
                below = [center[m] for m in near[n] if m in center]
                return sum(below) / len(below) if below else None

            row = sorted(upstream, key=lambda n: (wanted(n) or width / 2, order(n)))
            for n, x in zip(row, self._place(row, wanted, width)):
                left[n] = x
                row_of[n] = 0
        center = {n: left[n] + self.NODE_W / 2 for n in left}
        rows = max(row_of.values()) + 1

        # The lines. Each leaves its upper end from the bottom and enters
        # its lower end from the top (both ends from the top when they're in
        # one row), at points spread along the edge in the order of where
        # they go, so no two share one; all that go down from a node leave
        # as one line. A stack's devices hang off one bus, off that line.
        # The tree's own lines, and the extra ones (a second uplink, a link
        # across to another switch) only when asked for: those are what
        # tangle a network's diagram, and each device's details list them.
        pair_set = set(pair)

        def in_tree(e: Edge) -> bool:
            return (parent.get(e.a) == e.b or parent.get(e.b) == e.a
                    or e.a in upstream or e.b in upstream or {e.a, e.b} <= pair_set)

        edges = [e for e in topo.edges if e.a in shown and e.b in shown]
        self.extra = {id(e) for e in edges if not in_tree(e)}
        self.extra_hidden = 0 if self.show_extra else len(self.extra)
        if not self.show_extra:
            edges = [e for e in edges if id(e) not in self.extra]
        stack_edge = {}
        for k, edge in enumerate(edges):
            for leaf, other in ((edge.a, edge.b), (edge.b, edge.a)):
                if leaf in stacked and stacked[leaf][0] == other:
                    stack_edge[leaf] = k
        down: dict[str, list[tuple[float, object]]] = {}
        up: dict[str, list[tuple[float, object]]] = {}
        oriented: dict[int, tuple[str, str]] = {}
        beside: set[int] = set()
        for k, edge in enumerate(edges):
            if k in stack_edge.values():
                continue
            u, v = edge.a, edge.b
            if (row_of[u], center[u]) > (row_of[v], center[v]):
                u, v = v, u
            oriented[k] = (u, v)
            if row_of[u] == row_of[v] and not any(
                    row_of[m] == row_of[u] and left[u] < left[m] < left[v] for m in left):
                beside.add(k)  # side by side: straight across, face to face
                continue
            if row_of[u] != row_of[v]:
                # Every line down from one node shares one trunk.
                if not any(key == ("trunk", u) for _, key in down.get(u, [])):
                    down.setdefault(u, []).append((center[v], ("trunk", u)))
            else:
                up.setdefault(u, []).append((center[v], k))
            up.setdefault(v, []).append((center[u], k))
        for n, leaves, buses in stacks:
            if not any(key == ("trunk", n) for _, key in down.get(n, [])):
                down.setdefault(n, []).append((buses[0], ("trunk", n)))
        anchor: dict[tuple[str, object], float] = {}
        for side in (down, up):
            for n, ends in side.items():
                ends.sort(key=lambda e: e[0])
                inner = self.NODE_W - 28
                for i, (_, key) in enumerate(ends):
                    anchor[(n, key)] = left[n] + 14 + inner * (i + 1) / (len(ends) + 1)
        label_slot: dict[int, int] = {}
        for n, ends in up.items():  # the labels over a node's top, stacked
            for i, (_, k) in enumerate(e for e in ends if oriented[e[1]][1] == n):
                label_slot[k] = i

        # Horizontal runs, per gap (gap g is the one over row g); a line
        # that skips rows goes down a gap between the blocks.
        obstacles: list[tuple[int, int, float]] = []  # first row, last row, left
        for n in left:
            last = rows if n in stacked else row_of[n]
            obstacles.append((row_of[n], last, left[n]))
        runs: dict[int, list[list]] = {}
        plans = []
        columns_used: dict[int, int] = {}
        trunks: dict[str, list] = {}  # node -> its trunk's run along the gap under it

        def trunk(u: str, ax: float, reach: float) -> list:
            run = trunks.get(u)
            if run is None:
                run = trunks[u] = [ax, ax, None]
                runs.setdefault(row_of[u] + 1, []).append(run)
            run[0], run[1] = min(run[0], reach), max(run[1], reach)
            return run

        for k, (u, v) in oriented.items():
            if k in beside:
                if left[u] > left[v]:
                    u, v = v, u
                plans.append(("side", k, u, v, 0, 0, None, None, None))
                continue
            bx = anchor[(v, k)]
            lu, lv = row_of[u], row_of[v]
            if lu == lv:
                ax = anchor[(u, k)]
                run = [min(ax, bx), max(ax, bx), None]
                runs.setdefault(lu, []).append(run)
                plans.append(("over", k, u, v, ax, bx, run, None, None))
                continue
            ax = anchor[(u, ("trunk", u))]
            if lv == lu + 1:
                plans.append(("down", k, u, v, ax, bx, trunk(u, ax, bx), None, None))
            else:
                blocking = [x for first, last, x in obstacles
                            if first < lv and last > lu and x not in (left[u], left[v])]
                gx = self._free_column(blocking, (ax + bx) / 2, width, columns_used)
                last = [min(gx, bx), max(gx, bx), None]
                runs.setdefault(lv, []).append(last)
                plans.append(("skip", k, u, v, ax, bx, trunk(u, ax, gx), last, gx))
        bus_runs = []
        for n, leaves, buses in stacks:
            ax = anchor[(n, ("trunk", n))]
            for x in buses:  # along with its other lines down, in one lane
                run = trunk(n, ax, x)
            bus_runs.append((n, leaves, buses, ax, run))
        lanes: dict[int, int] = {}
        for gap, gap_runs in runs.items():  # runs that don't overlap share a lane
            ends: list[float] = []
            for run in sorted(gap_runs, key=lambda r: r[0]):
                lane = next((i for i, end in enumerate(ends) if end + 10 < run[0]), len(ends))
                if lane == len(ends):
                    ends.append(run[1])
                else:
                    ends[lane] = run[1]
                run[2] = lane
            lanes[gap] = len(ends)
        labels_over: dict[int, int] = {}
        for k, slot in label_slot.items():
            gap = row_of[oriented[k][1]]
            labels_over[gap] = max(labels_over.get(gap, 0), slot + 1)
        for leaf in stacked:  # a stacked device's label sits on its top edge
            labels_over[row_of[leaf]] = max(labels_over.get(row_of[leaf], 0), 1)

        # Down: each gap as tall as its lanes and labels need.
        tops: list[float] = []
        y = 0.0
        for i in range(rows):
            need = self.LANE_TOP + lanes.get(i, 0) * self.LANE + labels_over.get(i, 0) * self.LABEL_H + 8
            y += max(self.PAD if i == 0 else self.V_GAP, need)
            tops.append(y)
            y += self.NODE_H
        bottom = 0.0
        for n in left:
            top = tops[row_of[n]]
            if n in stacked:
                top += stacked[n][2] * (self.NODE_H + self.STACK_GAP)
            self.rects[n] = QRectF(left[n], top, self.NODE_W, self.NODE_H)
            bottom = max(bottom, top + self.NODE_H)

        def lane_y(gap: int, lane: int) -> float:
            above = tops[gap - 1] + self.NODE_H if gap else 0.0
            return above + self.LANE_TOP + lane * self.LANE

        for kind, k, u, v, ax, bx, run, last, gx in plans:
            ru, rv = self.rects[u], self.rects[v]
            if kind == "side":
                y = ru.center().y()
                self.routes.append((edges[k], u, [QPointF(ru.right(), y), QPointF(rv.left(), y)],
                                    -1))
                continue
            if kind == "over":
                y0 = lane_y(row_of[u], run[2])
                points = [QPointF(ax, ru.top()), QPointF(ax, y0), QPointF(bx, y0), QPointF(bx, rv.top())]
            elif kind == "down":
                y0 = lane_y(row_of[v], run[2])
                points = [QPointF(ax, ru.bottom()), QPointF(ax, y0), QPointF(bx, y0),
                          QPointF(bx, rv.top())]
            else:
                y1, y2 = lane_y(row_of[u] + 1, run[2]), lane_y(row_of[v], last[2])
                points = [QPointF(ax, ru.bottom()), QPointF(ax, y1), QPointF(gx, y1),
                          QPointF(gx, y2), QPointF(bx, y2), QPointF(bx, rv.top())]
            self.routes.append((edges[k], u, points, label_slot.get(k, 0)))
        for n, leaves, buses, ax, run in bus_runs:
            y0 = lane_y(row_of[n] + 1, run[2])
            trunk = [QPointF(ax, self.rects[n].bottom()), QPointF(ax, y0)]
            columns = []
            for column, bus_x in enumerate(buses):
                members = [leaf for leaf in leaves if stacked[leaf][1] == column]
                end_y = self.rects[members[-1]].center().y()
                stubs = [(edges[stack_edge[leaf]], leaf,
                          [QPointF(bus_x, self.rects[leaf].center().y()),
                           QPointF(self.rects[leaf].left(), self.rects[leaf].center().y())])
                         for leaf in members if leaf in stack_edge]
                columns.append((QPointF(bus_x, end_y), stubs))
            self.buses.append((n, trunk, y0, columns))
        self._apply_pins(width, bottom + self.PAD)

    # --- grouped: a frame per branch ---

    def _pair_gaps(self, pair: list[str]) -> list[float]:
        """The room between the core switches side by side: their link's label's."""
        metrics = QFontMetricsF(fonts.mono(QFont(self.font())))
        gaps = []
        for a, b in zip(pair, pair[1:]):
            between = next((e for e in self.topology.edges if {e.a, e.b} == {a, b}), None)
            text = between.label(a) if between else ""
            gaps.append(min(max(self.H_GAP * 2, metrics.horizontalAdvance(text) + 28), 220)
                        if text else self.H_GAP)
        return gaps

    def _split_groups(self, pair: list[str], roots: list[str],
                      kids: dict[str, list[str]]) -> list[Group]:
        """The groups, layer by layer: what's directly on each core switch
        and a group per switch next to it that has more under it; the
        switches in those that have more again are the next layer's. The
        switches with nothing drawn under them (there's nothing, or it's
        past the level shown) share one, a layer down from the switch they're on; devices that
        aren't switches are right in their switch's."""
        nodes = self.topology.nodes

        def branch(n: str) -> bool:  # collapsed, it stays a group
            return bool(kids[n]) or n in self.collapsed

        groups = [Group("", core, leaves) for core in pair
                  if (leaves := [k for k in kids[core] if not branch(k)])]
        heads = [(k, core, 0) for core in pair for k in kids[core] if branch(k)]
        heads += [(r, "", 0) for r in roots]
        while heads:
            head, above, layer = heads.pop(0)
            below = [k for k in kids[head] if branch(k)]
            ends = [k for k in kids[head] if k not in below
                    and (nodes[k].scanned or nodes[k].kind in SWITCHES)]
            group = Group(head, above, [k for k in kids[head] if k not in below + ends], layer)
            if layer:
                next(g for g in groups if g.head == above).inside.append(group)
            groups.append(group)
            if ends:
                group.inside.append(Group("", head, ends, layer + 1))
                groups.append(group.inside[0])
            heads += [(k, head, layer + 1) for k in below]
        return groups

    def labelled(self, leaf: str) -> bool:
        """If a stacked device has its ports on it. In a frame only a
        switch does: an access point's are in its details."""
        node = self.topology.nodes[leaf]
        return not self.groups_drawn or node.scanned or node.kind in SWITCHES

    def _fill_group(self, group: Group) -> None:
        """Place a group's devices in its frame (from 0, 0): the switch on
        top, the others in columns under it, then the frames inside it (laid
        out already) in a row."""
        pad, gap, rects = self.GROUP_PAD, self.H_GAP, group.rects
        labelled = any(self.labelled(n) for n in group.items)
        between = self.STACK_GAP if labelled else self.CLOSE_GAP
        y = self.GROUP_TITLE + (10 if labelled and not group.head else 0)
        if group.head:
            rects[group.head] = QRectF(pad, y, self.NODE_W, self.NODE_H)
            y += self.NODE_H + (30 if labelled else 18)
        row = sum(g.rect.width() + gap for g in group.inside) - gap
        # As many columns as the row of frames is wide; STACK_MAX to one at most.
        count, step = len(group.items), self.INDENT + self.NODE_W + gap
        columns = min(max(int((row + gap) // step), -(-count // self.STACK_MAX)), count)
        most = -(-count // columns) if columns else 0
        for i in range(0, count, most or 1):
            members = group.items[i:i + most]
            left = pad + len(group.columns) * step
            group.columns.append((left + self.INDENT / 2, members))
            for k, n in enumerate(members):
                rects[n] = QRectF(left + self.INDENT, y + k * (self.NODE_H + between),
                                  self.NODE_W, self.NODE_H)
        right = max(r.right() for r in rects.values()) + pad
        bottom = max(r.bottom() for r in rects.values()) + pad
        if group.inside:
            right += self.PASS_GAP - pad
            bottom += self.PASS_GAP - pad
            group.down = QPointF(right, bottom)
            right += pad
            bottom += self.GROUP_TOP
            x = float(pad)
            # The one for the last switches on it at the right: the line into
            # it is at its left, right under the line to the devices above.
            for g in sorted(group.inside, key=lambda g: not g.head):
                g.rect.moveTo(x, bottom)
                x += g.rect.width() + gap
            right = max(right, x - gap + pad)
            bottom += max(g.rect.height() for g in group.inside) + pad
        group.rect = QRectF(0, 0, right, bottom)

    def _layout_groups(self, shown: set[str], near: dict[str, list[str]], upstream: list[str],
                       parent: dict[str, str | None], kids: dict[str, list[str]],
                       order: Callable[[str], tuple]) -> bool:
        """Lay it out as the core on top and a row of frames under it, one
        for each switch on it with all that's under that. False (nothing
        done) when it comes to a single group: the plain tree says as much."""
        topo = self.topology
        pair = sorted((n for n in core_group(topo) if n in parent and parent[n] is None), key=order)
        # A firewall or router on the core stays above it; one on another
        # switch goes in that switch's group.
        above = sorted((n for n in upstream if any(m in pair for m in near[n])), key=order)
        parent, kids = dict(parent), {n: list(k) for n, k in kids.items()}
        for n in upstream:
            if n not in above:
                on = [m for m in near[n] if m not in upstream]
                parent[n] = min(on, key=order) if on else None
                kids[n] = []
                if on:
                    kids[parent[n]].append(n)
        self._parent = parent
        roots = sorted((n for n in parent if parent[n] is None and n not in pair), key=order)
        groups = self._split_groups(pair, roots, kids)
        if sum(not g.layer for g in groups) < 2 and not any(g.head and g.layer for g in groups):
            return False

        def device(n: str) -> bool:  # an access point, a firewall, ...: the last level
            node = topo.nodes[n]
            return not node.scanned and node.kind not in SWITCHES and not kids[n]

        hops = {n: 0 for n in pair} | {n: 1 for n in roots}  # roots: not seen linked to the core
        todo = list(hops)
        while todo:
            n = todo.pop()
            hops.update((k, hops[n] + 1) for k in kids[n])
            todo += kids[n]
        self.levels = (max((h for n, h in hops.items() if not device(n)), default=0)
                       + any(device(n) for n in hops))
        if self.max_level is not None and self.max_level < self.levels:
            without = {n: [k for k in own if n in self.opened
                           or (hops[k] <= self.max_level and not device(k))]
                       for n, own in kids.items()}
            groups = self._split_groups(pair, roots, without)
            there = pair + [n for g in groups for n in [g.head, *g.items] if n]
            self.cut = {n for n in there if len(without[n]) < len(kids[n])}
            self._only_opened = {n for n in self.opened & kids.keys() if all(
                hops[k] > self.max_level or device(k) for k in kids[n])}

            def under(n: str) -> int:
                return sum(1 + under(k) for k in kids[n])

            # One with some of its own drawn: the others. Else all under it.
            self._cut_count = {n: len(kids[n]) - len(without[n]) if without[n] or n in pair
                               else under(n) for n in self.cut}
        self.groups_drawn = True
        for group in reversed(groups):  # the ones inside first
            self._fill_group(group)
            name, count = topo.nodes[group.head or group.above].name, group.count()
            group.title = name if group.head else f"On {name}"
            if count and group.head not in self.collapsed:  # else its button says how many
                group.title += f" · {count} device{'s' if count != 1 else ''}"
        top_row = [g for g in groups if not g.layer]
        row_w = sum(g.rect.width() + self.H_GAP for g in top_row) - self.H_GAP

        gaps = self._pair_gaps(pair)
        pair_w = len(pair) * self.NODE_W + sum(gaps)
        top_w = max(pair_w, len(above) * (self.NODE_W + self.H_GAP) - self.H_GAP)
        content = max(row_w, top_w)
        self._content_width = content + 2 * self.PAD
        total_w = max(self._content_width, self._available / self.zoom)
        middle = total_w / 2

        # Down: what's above the core, the core, then the frames, with a lane
        # over them for each core switch.
        edge_of = {frozenset((e.a, e.b)): e for e in topo.edges}
        rects = self.rects
        y = float(self.PAD)
        if above:
            for n, x in zip(above, self._place(above, lambda n: middle, total_w)):
                rects[n] = QRectF(x, y, self.NODE_W, self.NODE_H)
            most = max(sum(1 for n in above if core in near[n]) for core in pair)
            y += self.NODE_H + self.LANE_TOP + len(above) * self.LANE + most * self.LABEL_H + 8
        if pair:
            x = middle - pair_w / 2
            for i, n in enumerate(pair):
                rects[n] = QRectF(x, y, self.NODE_W, self.NODE_H)
                x += self.NODE_W + (gaps[i] if i < len(gaps) else 0)
            y += self.NODE_H
        else:
            y = 0.0
        lane_y: dict[str, float] = {}  # core switch -> its lane
        for core in pair:
            if any(g.above == core for g in top_row):
                lane_y[core] = y + self.LANE_TOP + len(lane_y) * self.LANE
        y += self.LANE_TOP + self.GROUP_TOP + len(lane_y) * self.LANE
        x = middle - row_w / 2
        for g in top_row:
            g.rect.moveTo(x, y)
            x += g.rect.width() + self.H_GAP
        for g in groups:  # the outer ones first
            g.home = g.rect.topLeft()
            if g.key in self.group_shift:
                at = g.home + self.group_shift[g.key]
                g.rect.moveTo(max(0.0, at.x()), max(0.0, at.y()))
            at = g.rect.topLeft()
            for n, rect in g.rects.items():
                rects[n] = rect.translated(at)
            g.down += at
            for inner in g.inside:
                inner.rect.translate(at)
        y += max(g.rect.height() for g in top_row)
        self.groups = groups

        # The lines. Into a frame from above, over its switch; out of it, to the
        # frames inside, from its side and down past its devices.
        drawn: set[int] = set()

        def edge_between(a: str, b: str) -> Edge:
            edge = edge_of[frozenset((a, b))]
            drawn.add(id(edge))
            return edge

        out: dict[str, list[QPointF]] = {}  # switch -> its line down to its lane
        into = {g.head: rects[g.head].center().x() for g in groups if g.head}
        for g in groups:
            if g.inside:
                mid = rects[g.head].center().y()
                lane_y[g.head] = g.down.y()
                out[g.head] = [QPointF(rects[g.head].right(), mid), QPointF(g.down.x(), mid), g.down]
        taken = [into[g.head] for g in top_row if g.head]
        taken += [g.rect.left() + x for g in top_row if not g.head for x, _ in g.columns]
        for core in pair:
            if core in lane_y:
                x = rects[core].center().x()
                while any(abs(x - t) < 4 for t in taken) and x < rects[core].right() - 14:
                    x += 5
                taken.append(x)
                out[core] = [QPointF(x, rects[core].bottom()), QPointF(x, lane_y[core])]

        def line_to(g: Group) -> list[QPointF]:
            """The line from the switch above a dragged frame to over the
            frame, wherever that is now."""
            *start, lane = out[g.above]
            run = g.rect.top() - self.GROUP_TOP
            if len(start) == 1:  # a core switch: out of the side facing it
                core = rects[g.above]
                start = [QPointF(lane.x(), min(max(run, core.top()), core.bottom()))]
            return start + [QPointF(lane.x(), run)]

        for g in groups:
            if g.head and g.above and g.key in self.group_shift:
                line = line_to(g)
                self.routes.append((edge_between(g.above, g.head), g.above, line + [
                    QPointF(into[g.head], line[-1].y()),
                    QPointF(into[g.head], g.rect.top())], 0))
            elif g.head and g.above:
                self.routes.append((edge_between(g.above, g.head), g.above, out[g.above] + [
                    QPointF(into[g.head], lane_y[g.above]),
                    QPointF(into[g.head], g.rect.top())], 0))
            if not g.columns:
                continue
            owner = g.head or g.above
            if g.head:
                x = g.rect.left() + g.columns[0][0]
                trunk = [QPointF(x, rects[owner].bottom()), QPointF(x, rects[owner].bottom() + 10)]
            else:  # down from the lane of the switch they're on
                trunk = line_to(g) if g.key in self.group_shift else out[owner]
            columns = []
            for x, members in g.columns:
                x += g.rect.left()
                stubs = [(edge_between(owner, n), n,
                          [QPointF(x, rects[n].center().y()),
                           QPointF(rects[n].left(), rects[n].center().y())]) for n in members]
                columns.append((QPointF(x, rects[members[-1]].center().y()), stubs))
            self.buses.append((owner, trunk, trunk[-1].y(), columns))
        for a, b in zip(pair, pair[1:]):
            if frozenset((a, b)) in edge_of:
                mid = rects[a].center().y()
                self.routes.append((edge_between(a, b), a, [QPointF(rects[a].right(), mid),
                                                            QPointF(rects[b].left(), mid)], -1))
        for core in pair:
            over = sorted((n for n in above if core in near[n]), key=lambda n: rects[n].left())
            for i, n in enumerate(over):
                x = rects[core].left() + 14 + (self.NODE_W - 28) * (i + 1) / (len(over) + 1)
                down_x = rects[n].center().x() + 5
                if len(above) == len(pair) == 1:  # one over the other: straight down
                    down_x = x
                run = rects[n].bottom() + self.LANE_TOP + above.index(n) * self.LANE
                self.routes.append((edge_between(n, core), n, [
                    QPointF(down_x, rects[n].bottom()), QPointF(down_x, run), QPointF(x, run),
                    QPointF(x, rects[core].top())], i))
        self._shown = set(rects)  # less than `shown`, when not every level is
        rest = [e for e in topo.edges if e.a in rects and e.b in rects and id(e) not in drawn]
        self.extra = {id(e) for e in rest}
        self.extra_hidden = 0 if self.show_extra else len(rest)
        if self.show_extra:
            self.routes = self._straight_routes(rest) + self.routes
        self._apply_pins(total_w, y + self.PAD)
        return True

    def set_grouped(self, on: bool) -> None:
        """A frame per branch, or the plain tree. What was dragged goes
        back: it was dragged to a place in the other."""
        if on != self.grouped:
            self.grouped = on
            self.pinned.clear()
            self.group_shift.clear()
            self._layout()

    # --- devices dragged by hand ---

    def _apply_pins(self, width: float, height: float) -> None:
        """Put the nodes dragged by hand where they were left, and re-run
        every line that touches one (and a stack's bus, when its switch or
        one of its devices moved) straight between the two."""
        pinned = {n: p for n, p in self.pinned.items() if n in self.rects}
        if pinned:
            for n, top_left in pinned.items():
                self.rects[n] = QRectF(top_left, self.rects[n].size())
            free: list[Edge] = []
            routes = []
            for route in self.routes:
                edge = route[0]
                if edge.a in pinned or edge.b in pinned:
                    free.append(edge)
                else:
                    routes.append(route)
            buses = []
            for n, trunk, y0, columns in self.buses:
                kept = []
                for foot, stubs in columns:
                    stay = []
                    for stub in stubs:
                        edge, leaf, _ = stub
                        if n in pinned or leaf in pinned:
                            free.append(edge)
                        else:
                            stay.append(stub)
                    if stay:
                        bottom = max(self.rects[leaf].center().y() for _, leaf, _ in stay)
                        kept.append((QPointF(foot.x(), bottom), stay))
                if kept:
                    buses.append((n, trunk, y0, kept))
            self.routes, self.buses = routes, buses
            self.routes += self._straight_routes(free)
        if pinned or self.group_shift:  # room for what's past the edge now
            drawn = list(self.rects.values()) + [g.rect for g in self.groups]
            right = max(r.right() for r in drawn) + self.PAD
            self._content_width = max(self._content_width, right)
            width = max(width, right)
            height = max(height, max(r.bottom() for r in drawn) + self.PAD)
        self._resize(QSize(int(width), int(height)))

    def _straight_routes(self, edges: list[Edge]) -> list[tuple[Edge, str, list[QPointF], int]]:
        """Elbow lines for `edges`, ignoring the rows: from the higher end's
        bottom to the lower one's top, or over the top of two side by side;
        a node's ends spread along its edge in the order of where they go."""
        plans = []
        sides: dict[tuple[str, str], list[tuple[float, int]]] = {}
        for k, edge in enumerate(edges):
            ra, rb = self.rects[edge.a], self.rects[edge.b]
            if rb.top() >= ra.bottom() + 12 or ra.top() >= rb.bottom() + 12:
                upper, lower = (edge.a, edge.b) if ra.top() < rb.top() else (edge.b, edge.a)
                kind = "down"
                sides.setdefault((upper, "bottom"), []).append((self.rects[lower].center().x(), k))
            else:
                upper, lower = (edge.a, edge.b) if ra.left() <= rb.left() else (edge.b, edge.a)
                kind = "over"
                sides.setdefault((upper, "top"), []).append((self.rects[lower].center().x(), k))
            sides.setdefault((lower, "top"), []).append((self.rects[upper].center().x(), k))
            plans.append((edge, upper, lower, kind))
        anchor: dict[tuple[str, str, int], float] = {}
        for (n, side), ends in sides.items():
            ends.sort()
            rect = self.rects[n]
            for i, (_, k) in enumerate(ends):
                anchor[(n, side, k)] = rect.left() + 14 + (rect.width() - 28) * (i + 1) / (len(ends) + 1)
        # The labels over a node's top, one above the other.
        slot: dict[int, int] = {}
        for (n, side), ends in sides.items():
            if side == "top":
                for i, (_, k) in enumerate(e for e in ends if plans[e[1]][2] == n):
                    slot[k] = i
        routes = []
        for k, (edge, upper, lower, kind) in enumerate(plans):
            ru, rl = self.rects[upper], self.rects[lower]
            bx = anchor[(lower, "top", k)]
            if kind == "down":
                ax = anchor[(upper, "bottom", k)]
                mid = (ru.bottom() + rl.top()) / 2
                points = [QPointF(ax, ru.bottom()), QPointF(ax, mid), QPointF(bx, mid),
                          QPointF(bx, rl.top())]
            else:
                ax = anchor[(upper, "top", k)]
                lift = min(ru.top(), rl.top()) - 18 - (k % 4) * 6
                points = [QPointF(ax, ru.top()), QPointF(ax, lift), QPointF(bx, lift),
                          QPointF(bx, rl.top())]
            routes.append((edge, upper, points, slot.get(k, 0)))
        return routes

    def set_show_extra(self, on: bool) -> None:
        if on != self.show_extra:
            self.show_extra = on
            self._layout()

    def reset_layout(self) -> None:
        """Every node and frame back where the layout puts it."""
        self.pinned.clear()
        self.group_shift.clear()
        self._layout()
        self.moved.emit()

    def _free_column(self, blocking: list[float], near: float, width: float,
                     used: dict[int, int]) -> float:
        """An x that goes down past the nodes whose left edges are
        `blocking` without crossing one: in the free gap nearest `near` that
        has room, 4 px from the last line down it."""
        free = [(3.0, width - 3.0)]
        for x in blocking:
            lo, hi = x - 3, x + self.NODE_W + 3
            free = [part for a, b in free
                    for part in ((a, min(b, lo)), (max(a, hi), b)) if part[1] - part[0] > 2]

        def distance(ab: tuple[float, float]) -> float:
            a, b = ab
            return 0.0 if a <= near <= b else min(abs(a - near), abs(b - near))

        widest = max(free, key=lambda ab: ab[1] - ab[0])
        for a, b in sorted(free, key=distance):
            key = int(a)
            n = used.get(key, 0)
            if n < int((b - a - 4) // 4) + 1 or (a, b) == widest:
                used[key] = n + 1
                middle = min(max(near, a + 4), b - 4) if b - a > 40 else (a + b) / 2
                return min(max(middle + (n + 1) // 2 * 4 * (1 if n % 2 else -1), a + 2), b - 2)
        return 3.0

    def _place(self, chunk: list[str], wanted: Callable[[str], float | None],
               width: float) -> list[float]:
        """Left edges for one row's nodes, in order: each centred over where
        it's wanted where there's room, never overlapping or off the edge."""
        step = self.NODE_W + self.H_GAP
        targets = [wanted(n) for n in chunk]
        for n, target in enumerate(targets):  # nothing below it: by the one before
            if target is None:
                targets[n] = (targets[n - 1] + step) if n else width / 2
        # Blocks of side-by-side nodes, each centred on its nodes' targets;
        # two that would overlap become one, centred on all of them.
        blocks: list[tuple[float, int]] = []  # (left edge, how many nodes)
        for target in targets:
            left, count = target - self.NODE_W / 2, 1
            while blocks and blocks[-1][0] + blocks[-1][1] * step > left:
                prev_left, prev_count = blocks.pop()
                total = prev_count + count
                left = (prev_left * prev_count + (left - prev_count * step) * count) / total
                count = total
            blocks.append((left, count))
        xs = [left + n * step for left, count in blocks for n in range(count)]
        shift = max(0.0, self.PAD - xs[0]) or min(0.0, width - self.PAD - self.NODE_W - xs[-1])
        return [x + shift for x in xs]

    def set_zoom(self, zoom: float) -> None:
        zoom = min(max(zoom, self.ZOOM_MIN), self.ZOOM_MAX)
        if abs(zoom - self.zoom) > 1e-6:
            self.zoom = zoom
            self._layout()

    def fit_zoom(self, width: int, height: int) -> float:
        """The zoom that shows all of it in `width` × `height` (at most 1)."""
        if not self._logical.width() or not self._logical.height():
            return 1.0
        # What's drawn, not the empty sides a zoomed-out view has.
        return max(self.ZOOM_MIN, min(1.0, width / (self._content_width or self._logical.width()),
                                      height / self._logical.height()))

    def _logical_pos(self, event) -> QPointF:
        return event.position() / self.zoom

    def wheelEvent(self, event) -> None:
        """A mouse wheel zooms; a trackpad's two-finger swipe (it comes in
        phases) scrolls, with ⌘ / Ctrl held it zooms too."""
        from_trackpad = event.phase() != Qt.ScrollPhase.NoScrollPhase
        if from_trackpad and not event.modifiers() & Qt.KeyboardModifier.ControlModifier:
            event.ignore()  # the scroll area scrolls
            return
        steps = event.angleDelta().y() / 120
        if steps:
            self.zoom_requested.emit(1.15 ** steps, event.position())
        event.accept()

    def event(self, event) -> bool:
        if (event.type() == QEvent.Type.NativeGesture
                and event.gestureType() == Qt.NativeGestureType.ZoomNativeGesture):
            self.zoom_requested.emit(1.0 + event.value(), event.position())
            return True
        return super().event(event)

    def _resize(self, size: QSize) -> None:
        self._logical = size
        size = QSize(int(size.width() * self.zoom), int(size.height() * self.zoom))
        self._size = size
        self._fill_room()
        self.updateGeometry()
        self.update()

    def sizeHint(self) -> QSize:
        return self._size

    def minimumSizeHint(self) -> QSize:
        return self._size

    # --- mouse ---

    def edge_at(self, pos: QPointF, slack: float = 5.0) -> Edge | None:
        """The line (or port label) at `pos`: within `slack` px of it."""
        for rect, edge in reversed(self._label_hits):
            if rect.contains(pos):
                return edge
        best, best_distance = None, slack
        pieces = [(edge, points) for edge, _, points, _ in self.routes]
        for _, _, _, columns in self.buses:
            pieces += [(edge, points) for _, stubs in columns for edge, _, points in stubs]
        for edge, points in pieces:
            for a, b in zip(points, points[1:]):
                x = min(max(pos.x(), min(a.x(), b.x())), max(a.x(), b.x()))
                y = min(max(pos.y(), min(a.y(), b.y())), max(a.y(), b.y()))
                distance = math.hypot(pos.x() - x, pos.y() - y)
                if distance < best_distance:
                    best, best_distance = edge, distance
        return best

    def select_edge(self, edge: Edge | None) -> None:
        self.current_edge = edge
        if edge is not None:
            self.current = None
        self.update()

    def node_at(self, pos: QPointF) -> Node | None:
        node_id = next((n for n, rect in self.rects.items() if rect.contains(pos)), None)
        return self.topology.nodes.get(node_id) if node_id else None

    def group_at(self, pos: QPointF) -> Group | None:
        """The frame whose title bar is at `pos`: what it's dragged by."""
        for group in reversed(self.groups):  # the one drawn last, on top
            r = group.rect
            if QRectF(r.left(), r.top(), r.width(), self.GROUP_TITLE).contains(pos):
                return group
        return None

    def describe(self, node: Node) -> str:
        """The tooltip: the device itself (its links are in the details)."""
        lines = [node.name]
        if node.ip:
            lines.append(node.ip)
        if node.platform:
            platform = " ".join(node.platform.split())
            lines.append(platform if len(platform) <= 60 else platform[:59] + "…")
        if node.protocol:
            lines.append(f"Found in the {MAC_TABLE}" if node.protocol == MAC_TABLE else
                         f"Heard over {node.protocol.replace(', ', ' and ')}")
        if node.scanned:
            lines.append("Double-click to open its Switch Panel")
        elif node.ip and node.kind in SWITCHES:
            lines.append("Not read: past the switch limit — double-click to read it"
                         if node.ip in self.skipped else
                         "Not read: double-click to read it too")
        return "\n".join(lines)

    def _button_font(self) -> QFont:
        font = QFont(self.font())
        font.setPixelSize(11)
        font.setWeight(QFont.Weight.Bold)
        return font

    def _toggle_text(self, node_id: str) -> str:
        if node_id not in self.collapsed | self.cut:
            return "−"
        count = (self.hidden_under(node_id) if node_id in self.collapsed
                 else self._cut_count[node_id])
        return f"+{count}"

    def toggle_rect(self, node_id: str) -> QRectF | None:
        """The −/+ at a node's top right, when something hangs under it: on
        the title of the frame it heads, when grouped."""
        rect = self.rects.get(node_id)
        if rect is None or not (self.children(node_id) or node_id in self.cut):
            return None
        for group in self.groups:
            if group.head == node_id:
                width = QFontMetricsF(self._button_font()).horizontalAdvance(
                    self._toggle_text(node_id)) + 14
                return QRectF(group.rect.right() - 8 - width, group.rect.top() + 8, width, 18)
            if node_id in group.items and node_id not in self.cut:
                return None  # a firewall: what it leads to isn't under it here
        width = 18.0
        if node_id in self.collapsed | self.cut:
            width = 14.0 + 7 * len(self._toggle_text(node_id)[1:]) + 8
        return QRectF(rect.right() - 6 - width, rect.top() + 6, width, 16)

    def _button_at(self, pos: QPointF) -> str | None:
        """The switch whose Hide / Show is at `pos`."""
        for node_id in self.rects:
            toggle = self.toggle_rect(node_id)
            if toggle is not None and toggle.adjusted(-3, -3, 3, 3).contains(pos):
                return node_id
        return None

    def mousePressEvent(self, event) -> None:
        pos = self._logical_pos(event)
        if event.button() == Qt.MouseButton.LeftButton:
            button = self._button_at(pos)
            if button is not None:
                self.toggle(button)
                return
        if event.button() != Qt.MouseButton.LeftButton:
            return
        node = self.node_at(pos)
        if node is not None:
            self.current = node.id
            self.current_edge = None
            self._drag = (node.id, pos, self.rects[node.id].topLeft())
            self._dragging = False
            self.update()
            self.clicked.emit(node)
            return
        group = self.group_at(pos)  # before the line that goes in behind its title
        if group is not None:
            self._group_drag = (group.key, pos, group.rect.topLeft())
            self._dragging = False
            return
        edge = self.edge_at(pos)
        if edge is not None:
            self.select_edge(edge)
            self.link_clicked.emit(edge)
        else:  # nothing here: pan on a drag, let go of what's picked on a click
            self._pan = event.globalPosition()
            self._panned = False

    def clear_selection(self) -> None:
        self.current = None
        self.current_edge = None
        self.update()

    def mouseDoubleClickEvent(self, event) -> None:
        node = self.node_at(self._logical_pos(event))
        if node is not None and event.button() == Qt.MouseButton.LeftButton:
            self.activated.emit(node)

    def mouseReleaseEvent(self, event) -> None:
        if self._pan is not None and event.button() == Qt.MouseButton.LeftButton:
            if not self._panned:
                self.clear_selection()
                self.background_clicked.emit()
            self._pan, self._panned = None, False
            self.setCursor(Qt.CursorShape.ArrowCursor)
            return
        dragged = self._drag is not None or self._group_drag is not None
        if dragged and event.button() == Qt.MouseButton.LeftButton:
            if self._dragging:
                self.moved.emit()
            elif self._group_drag is not None:  # just a click: as on nothing
                self.clear_selection()
                self.background_clicked.emit()
            self._drag, self._group_drag, self._dragging = None, None, False
            self.setCursor(Qt.CursorShape.OpenHandCursor)

    def drag_to(self, node_id: str, top_left: QPointF) -> None:
        """Leave `node_id` with its top left corner at `top_left` (kept off
        the top and left edges), and run its lines to it."""
        self.pinned[node_id] = QPointF(max(0.0, top_left.x()), max(0.0, top_left.y()))
        self._layout()

    def drag_group(self, key: str, top_left: QPointF) -> None:
        """Leave a frame with its top left corner at `top_left` (kept off
        the top and left edges), all that's in it going along."""
        group = next((g for g in self.groups if g.key == key), None)
        if group is None:
            return
        corner = QPointF(max(0.0, top_left.x()), max(0.0, top_left.y()))
        by = corner - group.rect.topLeft()
        for n in group.devices():
            if n in self.pinned:  # dragged by itself before: along too
                at = self.pinned[n] + by
                self.pinned[n] = QPointF(max(0.0, at.x()), max(0.0, at.y()))
        self.group_shift[key] = corner - group.home
        self._layout()

    def mouseMoveEvent(self, event) -> None:
        if self._pan is not None and event.buttons() & Qt.MouseButton.LeftButton:
            shift = event.globalPosition() - self._pan
            if self._panned or abs(shift.x()) + abs(shift.y()) > 4:
                self._panned = True
                self._pan = event.globalPosition()
                QToolTip.hideText()
                self.setCursor(Qt.CursorShape.ClosedHandCursor)
                self.panned.emit(shift)
            return
        drag = self._drag or self._group_drag
        if drag is not None and event.buttons() & Qt.MouseButton.LeftButton:
            what, start, corner = drag
            shift = self._logical_pos(event) - start
            if self._dragging or abs(shift.x()) + abs(shift.y()) > 4:
                self._dragging = True
                QToolTip.hideText()
                self.setCursor(Qt.CursorShape.ClosedHandCursor)
                (self.drag_to if self._drag else self.drag_group)(what, corner + shift)
            return
        pos = self._logical_pos(event)
        button = self._button_at(pos)
        if button is not None:
            self.setCursor(Qt.CursorShape.PointingHandCursor)
            verb = "Show" if button in self.collapsed | self.cut else "Hide"
            QToolTip.showText(event.globalPosition().toPoint(),
                              f"{verb} what's under {self.topology.nodes[button].name}", self)
            return
        node = self.node_at(pos)
        group = None if node else self.group_at(pos)
        edge = None if node or group else self.edge_at(pos)
        self.setCursor(Qt.CursorShape.OpenHandCursor if node or group
                       else Qt.CursorShape.PointingHandCursor if edge
                       else Qt.CursorShape.ArrowCursor)
        if node is not None:
            QToolTip.showText(event.globalPosition().toPoint(), self.describe(node), self)
        elif edge is not None:
            QToolTip.showText(event.globalPosition().toPoint(),
                              f"{edge.label()}\nClick for the ports' details", self)
        else:
            QToolTip.hideText()

    # --- drawing ---

    def _edge_color(self, edge: Edge) -> QColor:
        state = edge.state
        if state in (ERROR, STORM):
            return QColor(self.state_colors.get(state, "#e5484d"))
        if state in (NOT_CONNECTED, DISABLED):
            return QColor(self.color("muted"))
        return QColor(self.color("line"))

    def color(self, name: str) -> str:
        return self.colors.get(name) or DEFAULT_COLORS[name]

    def caption(self, group: Group) -> str:
        """What a frame's title bar says: its switch, right under that,
        has the name on it."""
        count = group.count()
        counted = f"{count} DEVICE{'S' if count != 1 else ''}"
        if not group.head:
            return f"{counted} ON {self.topology.nodes[group.above].name}"
        return counted if count and group.head not in self.collapsed else "COLLAPSED"

    def paintEvent(self, event) -> None:
        if not self.rects:
            return
        c = {**DEFAULT_COLORS, **self.colors}
        accent = c["accent"]
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        area, step = event.rect(), self.DOTS
        painter.setPen(QPen(QColor(c["dots"]), 1.6, cap=Qt.PenCapStyle.RoundCap))
        painter.drawPoints([QPointF(x, y)
                            for x in range(area.left() // step * step + step // 2, area.right() + 1, step)
                            for y in range(area.top() // step * step + step // 2, area.bottom() + 1, step)])
        painter.scale(self.zoom, self.zoom)
        label_font = fonts.mono(QFont(self.font()))
        label_font.setPixelSize(10)
        metrics = QFontMetricsF(label_font)
        labels: list[tuple[QRectF, str, QColor, Edge]] = []
        # Solid, so a frame in another keeps its own level's colour; the one
        # whose switch is selected stands out.
        for group in self.groups:
            if group.head and group.head == self.current:
                painter.setPen(QPen(QColor(accent), 2))
                painter.setBrush(QColor(c["fill"]))
            else:
                painter.setPen(QPen(_blend(level_color(group), c["bg"], 0.3), 1.2))
                painter.setBrush(_blend(level_color(group), c["bg"], 0.07))
            painter.drawRoundedRect(group.rect, 12, 12)
        halo = QColor(accent)
        halo.setAlpha(70)
        if self.current_edge is not None:  # the selected line, glowing under
            painter.setPen(QPen(halo, 9, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap,
                                Qt.PenJoinStyle.RoundJoin))
            painter.setBrush(Qt.BrushStyle.NoBrush)
            for edge, _, points, _ in self.routes:
                if edge is self.current_edge:
                    painter.drawPath(_rounded(points, 4))
            for _, _, _, columns in self.buses:
                for _, stubs in columns:
                    for edge, _, points in stubs:
                        if edge is self.current_edge:
                            painter.drawLine(points[0], points[1])
        for edge, upper, points, slot in self.routes:
            color = self._edge_color(edge)
            extra = id(edge) in self.extra and edge is not self.current_edge
            if extra:  # not the tree's: there, but in the background
                color = QColor(color)
                color.setAlphaF(0.5)
            pen = QPen(color, 1.2 if extra else min(1.6 + 0.8 * (len(edge.links) - 1), 4.0))
            if edge.by_mac or edge.state in (NOT_CONNECTED, DISABLED):
                pen.setStyle(Qt.PenStyle.DashLine)
            painter.setPen(pen)
            painter.setBrush(Qt.BrushStyle.NoBrush)
            painter.drawPath(_rounded(points, 4))
            text = edge.label(upper)
            if text:
                text = metrics.elidedText(text, Qt.TextElideMode.ElideMiddle, self.NODE_W - 8)
                w = metrics.horizontalAdvance(text) + 14
                end = points[-1]
                lower = self.rects[edge.b if upper == edge.a else edge.a]
                if slot < 0:  # side by side: on the line, between them
                    x, y = (points[0].x() + end.x() - w) / 2, end.y()
                else:
                    x = min(max(end.x() - w / 2, lower.left()), lower.right() - w)
                    y = end.y() - 14 - slot * self.LABEL_H
                labels.append((QRectF(x, y - 8, w, 16), text, color, edge))
        for _, trunk, y0, columns in self.buses:
            # The switch's line down, along to each column, down the column,
            # then a stub into each device in its own link's colour.
            most = max((len(edge.links) for _, stubs in columns for edge, _, _ in stubs), default=1)
            bus = QPen(QColor(c["line"]), min(1.6 + 0.8 * (most - 1), 4.0))  # as its widest stub
            painter.setBrush(Qt.BrushStyle.NoBrush)
            for foot, stubs in columns:
                painter.setPen(bus)
                painter.drawPath(_rounded([*trunk, QPointF(foot.x(), y0), foot], 4))
                for edge, leaf, points in stubs:
                    color = self._edge_color(edge)
                    pen = QPen(color, min(1.6 + 0.8 * (len(edge.links) - 1), 4.0))
                    if edge.by_mac or edge.state in (NOT_CONNECTED, DISABLED):
                        pen.setStyle(Qt.PenStyle.DashLine)
                    painter.setPen(pen)
                    painter.drawLine(points[0], points[1])
                    text = edge.label(next(n for n in (edge.a, edge.b) if n != leaf))
                    if text and self.labelled(leaf):
                        rect = self.rects[leaf]
                        text = metrics.elidedText(text, Qt.TextElideMode.ElideMiddle,
                                                  self.NODE_W - 20)
                        w = metrics.horizontalAdvance(text) + 14
                        labels.append((QRectF(rect.left() + 10, rect.top() - 11, w, 16), text, color, edge))

        name_font = QFont(self.font())
        name_font.setPixelSize(12)
        name_font.setWeight(QFont.Weight.DemiBold)
        ip_font = QFont(fonts.mono(QFont(self.font())))
        ip_font.setPixelSize(11)
        title_font = QFont(name_font)
        title_font.setPixelSize(11)
        name_metrics, ip_metrics = QFontMetricsF(name_font), QFontMetricsF(ip_font)
        painter.setFont(title_font)
        painter.setPen(QColor(c["muted"]))
        for group in self.groups:
            title = QRectF(group.rect.left(), group.rect.top(), group.rect.width(), self.GROUP_TITLE)
            button = self.toggle_rect(group.head) if group.head else None
            title.setLeft(title.left() + self.GROUP_PAD + (0 if group.head else self.INDENT / 2 + 8))
            title.setRight(button.left() - 6 if button else title.right() - self.GROUP_PAD)
            painter.drawText(title, Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter,
                             QFontMetricsF(title_font).elidedText(
                                 self.caption(group), Qt.TextElideMode.ElideRight, title.width()))
        heads = {g.head for g in self.groups}
        # The one dragged (or picked) last, over any it's dropped on.
        on_top = self._drag[0] if self._drag else self.current
        for node_id, rect in sorted(self.rects.items(), key=lambda item: item[0] == on_top):
            node = self.topology.nodes[node_id]
            selected = node_id == self.current and node_id not in heads
            tint = KIND_COLORS.get(node.kind, OTHER_COLOR)
            if node.scanned:
                fill = c["core"] if node_id in self._core else accent
                painter.setBrush(QColor(fill))
                painter.setPen(QPen(_blend(accent, c["ink"], 0.45), 2.5) if selected
                               else Qt.PenStyle.NoPen)
                ink, sub, icon_color = QColor("#ffffff"), QColor("#dbe4f5"), "#ffffff"
                tile = _blend("#ffffff", fill, 0.12)
            else:
                painter.setBrush(QColor(c["surface"]))
                painter.setPen(QPen(QColor(accent if selected else c["border"]),
                                    2 if selected else 1.2))
                ink, sub, icon_color = QColor(c["ink"]), QColor(c["muted"]), tint
                tile = _blend(tint, c["surface"], 0.1)
            painter.drawRoundedRect(rect, 9, 9)
            square = QRectF(rect.left() + 10, rect.center().y() - 14, 28, 28)
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(tile)
            painter.drawRoundedRect(square, 7, 7)
            painter.drawPixmap(square.topLeft() + QPointF(6, 6),
                               glyphs.pixmap(self.glyph_of(node.kind), icon_color, 16))
            text_rect = rect.adjusted(47, 7, -8, -7)
            painter.setFont(name_font)
            painter.setPen(ink)
            toggle = self.toggle_rect(node_id)
            if toggle is not None and not rect.contains(toggle):
                toggle = None  # on its frame's title
            name_width = (toggle.left() - 4 - text_rect.left()) if toggle else text_rect.width()
            name = name_metrics.elidedText(node.name, Qt.TextElideMode.ElideRight, name_width)
            painter.drawText(QRectF(text_rect.left(), text_rect.top(), text_rect.width(), 20),
                             Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter, name)
            sub_text = node.ip or node.chassis or node.platform
            if sub_text:
                painter.setFont(ip_font)
                painter.setPen(sub)
                sub_text = ip_metrics.elidedText(sub_text, Qt.TextElideMode.ElideRight,
                                                 text_rect.width())
                painter.drawText(QRectF(text_rect.left(), text_rect.top() + 19,
                                        text_rect.width(), 18),
                                 Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter,
                                 sub_text)
        # The port labels last: a stacked device's sits on its top edge.
        painter.setFont(label_font)
        self._label_hits = [(rect, edge) for rect, _, _, edge in labels]
        for rect, text, color, edge in labels:
            selected = edge is self.current_edge
            trouble = edge.state in (ERROR, STORM)
            painter.setPen(QPen(QColor(accent) if selected else color if trouble
                                else QColor(c["border"]), 2 if selected else 1.2))
            painter.setBrush(QColor(c["fill"]) if selected else QColor(c["surface"]))
            painter.drawRoundedRect(rect, 8, 8)
            painter.setPen(QColor(c["ink"]))
            painter.drawText(rect, Qt.AlignmentFlag.AlignCenter, text)
        painter.setFont(self._button_font())
        for node_id in self.rects:
            toggle = self.toggle_rect(node_id)
            if toggle is None:
                continue
            painter.setPen(Qt.PenStyle.NoPen)
            on_color = self.topology.nodes[node_id].scanned and node_id not in heads
            if node_id in self.collapsed | self.cut:  # how many it would show
                painter.setBrush(QColor("#ffffff" if on_color else accent))
                painter.drawRoundedRect(toggle, 8, 8)
                ink = QColor(accent if on_color else "#ffffff")
            else:
                ink = QColor("#ffffff" if on_color else c["muted"])
            painter.setPen(ink)
            painter.drawText(toggle, Qt.AlignmentFlag.AlignCenter, self._toggle_text(node_id))
        painter.end()
