"""The topology's devices and links as CSV tables."""

from __future__ import annotations

import csv
from collections.abc import Callable, Iterable

DEVICE_COLUMNS = ("Name", "IP address", "Type", "Model", "Discovered", "SNMP", "Port-channel",
                  "Port", "Uplink port", "Uplink to", "Uplink IP address")
LINK_COLUMNS = ("Device", "IP address", "Port", "Neighbor port", "Neighbor", "Neighbor IP address",
                "Neighbor type", "Port-channel", "Discovered")


def _line(text: str) -> str:
    return " ".join(text.split())


def _joined(values: Iterable[str]) -> str:
    return ", ".join(dict.fromkeys(value for value in values if value))


def _ends(edge, first: str):
    """Each link's port at `first`, and at the other end."""
    return [(k.a_port, k.b_port) if first == edge.a else (k.b_port, k.a_port) for k in edge.links]


def device_rows(topo, uplink_of: Callable[[str], str | None],
                type_of: Callable[[object], str]) -> list[tuple[str, ...]]:
    """A row for each device, with the ports of what it hangs off."""
    rows = []
    for node in topo.nodes.values():
        up = topo.nodes.get(uplink_of(node.id) or "")
        edge = next((e for e in topo.edges if up and {e.a, e.b} == {up.id, node.id}), None)
        ends = _ends(edge, node.id) if edge else []
        rows.append((node.name, node.ip, type_of(node), _line(node.platform), node.protocol,
                     "Read" if node.scanned or node.id.startswith("sw:") else "Not read",
                     _joined(k.lag for k in edge.links) if edge else "",
                     _joined(mine for mine, _ in ends), _joined(theirs for _, theirs in ends),
                     up.name if up else "", up.ip if up else ""))
    return sorted(rows, key=lambda row: (row[2], row[0].lower(), row[1]))


def link_rows(topo, uplink_of: Callable[[str], str | None],
              type_of: Callable[[object], str]) -> list[tuple[str, ...]]:
    """A row for each cable, the end nearer the core first."""
    rows = []
    for edge in topo.edges:
        first, second = (edge.b, edge.a) if uplink_of(edge.a) == edge.b else (edge.a, edge.b)
        one, other = topo.nodes[first], topo.nodes[second]
        for link, (mine, theirs) in zip(edge.links, _ends(edge, first)):
            rows.append((one.name, one.ip, mine, theirs, other.name, other.ip, type_of(other), link.lag,
                         "MAC address table" if link.by_mac else "LLDP / CDP"))
    return rows


def _cell(text: str) -> str:
    """The names come from the devices: one that starts like a formula
    mustn't be run as one by a spreadsheet."""
    return f"'{text}" if text[:1] in ("=", "+", "-", "@") and len(text) > 1 else text


def save_csv(path: str, columns: Iterable[str], rows: Iterable[Iterable[str]]) -> None:
    # With a BOM, or Excel garbles Thai and other non-ASCII names.
    with open(path, "w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.writer(handle, lineterminator="\r\n")
        writer.writerow(columns)
        writer.writerows([_cell(value) for value in row] for row in rows)
