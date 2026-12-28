"""The switches in a subnet: every address is asked over SNMP who it is, all
at once from one socket, and those that bridge (sysServices) or are known
as switches by name or model are what's returned. Read-only."""

from __future__ import annotations

import ipaddress
import math
import random
import socket
import time
from collections.abc import Callable
from dataclasses import dataclass

from . import ber, snmp_test
from .switch_ports import (
    SNMP_PORT,
    SYS_DESCR,
    SYS_NAME,
    SYS_OBJECT_ID,
    SYS_UPTIME,
    VERSION_1,
    VERSION_2C,
    Cancelled,
    _int,
    _text,
)

SYS_SERVICES = (1, 3, 6, 1, 2, 1, 1, 7, 0)
_OIDS = [SYS_DESCR, SYS_OBJECT_ID, SYS_UPTIME, SYS_NAME, SYS_SERVICES]
#: sysServices' bit for layer 2: a bridge.
_BRIDGES = 2
#: Sent in bursts this big, listening between them, so neither the network
#: nor the socket's buffer is flooded.
_BURST = 32
_PAUSE = 0.02
ROUNDS = 2
_PRIVATE = [ipaddress.IPv4Network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
WAIT_SECONDS = 1.5
#: Two addresses of one name that started this close together are one switch.
_SAME_START_SECONDS = 1.0


@dataclass
class Found:
    ip: str
    name: str
    descr: str
    object_id: bytes
    services: int
    started: float  # by time.monotonic(), from its uptime; NaN if that's no uptime


def network_of(ip: str, networks: list[str], most: int) -> ipaddress.IPv4Network | None:
    """The network to scan for `ip`: the one of `networks` it's in (the
    switches' own, with their masks), else its /24, as for one of more than
    `most` addresses. None for an address that isn't on a private network:
    whoever runs those isn't to be sent the communities."""
    try:
        address = ipaddress.IPv4Address(ip)
    except ValueError:
        return None
    if not any(address in block for block in _PRIVATE):
        return None
    known = [n for n in map(ipaddress.IPv4Network, networks)
             if address in n and 24 > n.prefixlen and n.num_addresses <= most
             or address in n and 24 <= n.prefixlen <= 30]
    return max(known, key=lambda n: n.prefixlen, default=ipaddress.IPv4Network(f"{ip}/24", strict=False))


def is_switch(found: Found, classify: Callable[[str, str], str]) -> bool:
    """By `classify(name, description)` when it can tell, else by whether
    the device says it bridges."""
    kind = classify(found.name, found.descr)
    return kind == "switch" if kind else bool(found.services & _BRIDGES)


def one_address_each(found: list[Found], prefer: set[str]) -> list[Found]:
    """A switch has an address in each of its VLANs: only one of them, one
    of `prefer` if it's there."""
    kept: list[Found] = []
    for device in sorted(found, key=lambda f: (f.ip not in prefer, socket.inet_aton(f.ip))):
        if not any(device.name and device.name == other.name and device.object_id == other.object_id
                   and abs(device.started - other.started) < _SAME_START_SECONDS for other in kept):
            kept.append(device)
    return kept


def scan(addresses: list[str], communities: list[str],
         cancelled: Callable[[], bool] = lambda: False,
         port: int = SNMP_PORT, wait: float = WAIT_SECONDS) -> list[Found]:
    """Whoever of `addresses` answers SNMP. Raises Cancelled."""
    found: dict[str, Found] = {}
    asked: dict[int, str] = {}  # request ID -> the address it went to

    def listen(seconds: float) -> None:
        deadline = time.monotonic() + seconds
        while (left := deadline - time.monotonic()) > 0:
            if cancelled():
                raise Cancelled
            sock.settimeout(min(left, 0.2))
            try:
                message = sock.recv(65535)
            except OSError:  # nothing yet; on Windows, also a closed port's refusal
                continue
            try:
                request_id = _request_id(message)
                ip = asked.get(request_id)
                answer = snmp_test.parse_response(message, request_id) if ip else None
                if answer is None or answer[0] or ip in found:
                    continue
                cells = {oid: (tag, raw) for oid, tag, raw in answer[1]}
                uptime = _int(cells.get(SYS_UPTIME))
                found[ip] = Found(ip, _text(cells.get(SYS_NAME)), _text(cells.get(SYS_DESCR)),
                                  cells.get(SYS_OBJECT_ID, (0, b""))[1], _int(cells.get(SYS_SERVICES)),
                                  time.monotonic() - uptime / 100 if 0 <= uptime < 1 << 32 else math.nan)
            except (ValueError, IndexError):  # garbled: the others still count
                continue

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        for _ in range(ROUNDS):
            sent = 0
            for ip in addresses:
                if ip in found:
                    continue
                for community in communities:
                    for version in (VERSION_2C, VERSION_1):
                        request_id = random.randrange(1, 1 << 31)
                        asked[request_id] = ip
                        try:
                            sock.sendto(snmp_test.build_get(request_id, _OIDS, community.encode(),
                                                            version), (ip, port))
                        except OSError:
                            pass  # no route, or no room to send: the next round
                        sent += 1
                        if sent % _BURST == 0:
                            listen(_PAUSE)
            if sent:
                listen(wait)
    return sorted(found.values(), key=lambda f: socket.inet_aton(f.ip))


def _request_id(message: bytes) -> int:
    _, start, end = ber.read(message)
    _, _, (_, pdu_start, pdu_end) = list(ber.children(message, start, end))[:3]
    _, id_start, id_end = list(ber.children(message, pdu_start, pdu_end))[0]
    return ber.decode_int(message, id_start, id_end)
