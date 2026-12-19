"""How busy a device is, over SNMP: CPU, memory and disk in use, in percent,
and how long it has been up.

Most things that aren't network gear (Linux, Windows, NAS, printers,
MikroTik, Palo Alto) answer HOST-RESOURCES-MIB; switches, routers and
firewalls mostly keep these in their vendor's own MIB, picked by the
enterprise number in sysObjectID and asked first. A figure a device doesn't
give is None.
"""

from __future__ import annotations

from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass

from .snmp_arp import decode_oid
from .switch_ports import SNMP_PORT, SYS_OBJECT_ID, Cancelled, Session, _int, open_session

DEFAULT_TIMEOUT = 1.0
MAX_WORKERS = 16

_ENTERPRISES = (1, 3, 6, 1, 4, 1)
CISCO, HP, HUAWEI, JUNIPER, RUIJIE, FORTINET, H3C = 9, 11, 2011, 2636, 4881, 12356, 25506

#: How long it has been up, each at most the truth: sysUpTime and
#: hrSystemUptime (1/100 s) start over after 497 days, and net-snmp's
#: sysUpTime is only its own; snmpEngineTime (s) goes on for 68 years.
UPTIMES = [((1, 3, 6, 1, 2, 1, 1, 3, 0), 100), ((1, 3, 6, 1, 2, 1, 25, 1, 1, 0), 100),
           ((1, 3, 6, 1, 6, 3, 10, 2, 1, 3, 0), 1)]

# HOST-RESOURCES-MIB
HR_PROCESSOR_LOAD = (1, 3, 6, 1, 2, 1, 25, 3, 3, 1, 2)
_HR_STORAGE = (1, 3, 6, 1, 2, 1, 25, 2, 3, 1)
HR_TYPE, HR_DESCR, HR_SIZE, HR_USED = (_HR_STORAGE + (c,) for c in (2, 3, 5, 6))
HR_RAM = (1, 3, 6, 1, 2, 1, 25, 2, 1, 2)
HR_FIXED_DISK = (1, 3, 6, 1, 2, 1, 25, 2, 1, 4)
#: Mounts that aren't a disk filling up: kernel and memory file systems,
#: and read-only images, which are always 100 % full.
NOT_DISKS = ("/dev", "/proc", "/run", "/sys", "/snap", "/boot", "/var/lib/docker", "/var/snap")

# UCD-SNMP-MIB (net-snmp): idle CPU; real memory's total, free, buffers, cached
UCD_CPU_IDLE = (1, 3, 6, 1, 4, 1, 2021, 11, 11, 0)
UCD_MEMORY = [(1, 3, 6, 1, 4, 1, 2021, 4, n, 0) for n in (5, 6, 14, 15)]

# CISCO-PROCESS-MIB: 5 second average, its older object, memory used / free
CISCO_CPU = (1, 3, 6, 1, 4, 1, 9, 9, 109, 1, 1, 1, 1, 6)
CISCO_CPU_OLD = (1, 3, 6, 1, 4, 1, 9, 2, 1, 56, 0)
CISCO_CPU_MEMORY = [(1, 3, 6, 1, 4, 1, 9, 9, 109, 1, 1, 1, 1, n) for n in (12, 13)]
#: CISCO-MEMORY-POOL-MIB: the Processor pool's used and free bytes.
CISCO_POOL = [(1, 3, 6, 1, 4, 1, 9, 9, 48, 1, 1, 1, n, 1) for n in (5, 6)]
_CISCO_FLASH = (1, 3, 6, 1, 4, 1, 9, 9, 10, 1, 1, 4, 1, 1)
#: CISCO-FLASH-MIB partitions' size and free space: the 64-bit ones, then
#: the 32-bit ones, which stop at 4 GB.
CISCO_FLASH = [(_CISCO_FLASH + (13,), _CISCO_FLASH + (14,)),
               (_CISCO_FLASH + (4,), _CISCO_FLASH + (5,))]

# FORTINET-FORTIGATE-MIB: CPU %, memory %, disk used and its size in MB
FORTI = [(1, 3, 6, 1, 4, 1, 12356, 101, 4, 1, n, 0) for n in (3, 4, 6, 7)]

HP_CPU = (1, 3, 6, 1, 4, 1, 11, 2, 14, 11, 5, 1, 9, 6, 1, 0)
_HP_MEMORY = (1, 3, 6, 1, 4, 1, 11, 2, 14, 11, 5, 1, 1, 2, 1, 1, 1)
HP_MEMORY_TOTAL, HP_MEMORY_USED = _HP_MEMORY + (5,), _HP_MEMORY + (7,)

#: Vendors with a table of percentages, one row per part: (CPU, memory).
PERCENT_TABLES = {
    HUAWEI: ((1, 3, 6, 1, 4, 1, 2011, 5, 25, 31, 1, 1, 1, 1, 5),
             (1, 3, 6, 1, 4, 1, 2011, 5, 25, 31, 1, 1, 1, 1, 7)),
    H3C: ((1, 3, 6, 1, 4, 1, 25506, 2, 6, 1, 1, 1, 1, 6),
          (1, 3, 6, 1, 4, 1, 25506, 2, 6, 1, 1, 1, 1, 8)),
    JUNIPER: ((1, 3, 6, 1, 4, 1, 2636, 3, 1, 13, 1, 8),
              (1, 3, 6, 1, 4, 1, 2636, 3, 1, 13, 1, 11)),
    RUIJIE: ((1, 3, 6, 1, 4, 1, 4881, 1, 1, 10, 2, 36, 1, 1, 1),
             (1, 3, 6, 1, 4, 1, 4881, 1, 1, 10, 2, 35, 1, 1, 1, 3)),
}


@dataclass
class Usage:
    """Percent in use; None for what the device doesn't say."""
    cpu: float | None = None
    memory: float | None = None
    disk: float | None = None
    #: The community that answered.
    community: str = ""
    #: Seconds since it started.
    uptime: float | None = None


def _percent(used: float, total: float) -> float | None:
    return min(max(100.0 * used / total, 0.0), 100.0) if total > 0 else None


def _number(session: Session, oid: tuple[int, ...]) -> int | None:
    cell = session.get(oid)
    return None if cell is None else _int(cell)


def _busiest(session: Session, table: tuple[int, ...]) -> float | None:
    """The highest percentage in a table: a stack's busiest member (parts
    without a CPU of their own say 0)."""
    values = [v for v in map(_int, session.walk(table).values()) if 0 <= v <= 100]
    return float(max(values)) if values else None


def _cisco(session: Session, disk: bool) -> Usage:
    usage = Usage(cpu=_busiest(session, CISCO_CPU))
    if usage.cpu is None:
        usage.cpu = _number(session, CISCO_CPU_OLD)
    used, free = (_number(session, oid) for oid in CISCO_POOL)
    if used is None or free is None:  # NX-OS
        used, free = (max(map(_int, session.walk(oid).values()), default=0)
                      for oid in CISCO_CPU_MEMORY)
    usage.memory = _percent(used, used + free)
    for size_oid, free_oid in CISCO_FLASH if disk else ():
        sizes, left = session.walk(size_oid), session.walk(free_oid)
        # The flash itself is the largest; crashinfo and the like are small.
        size, index = max(((_int(cell), i) for i, cell in sizes.items() if i in left),
                          default=(0, ()))
        if size > 0:
            usage.disk = _percent(size - _int(left[index]), size)
            break
    return usage


def _fortinet(session: Session) -> Usage:
    cpu, memory, disk, size = (_number(session, oid) for oid in FORTI)
    return Usage(cpu, memory, _percent(disk or 0, size or 0))  # size 0: no disk


def _hp(session: Session) -> Usage:
    total = sum(map(_int, session.walk(HP_MEMORY_TOTAL).values()))
    used = sum(map(_int, session.walk(HP_MEMORY_USED).values()))
    return Usage(_number(session, HP_CPU), _percent(used, total))


def _vendor(session: Session, enterprise: int, disk: bool) -> Usage:
    if enterprise == CISCO:
        return _cisco(session, disk)
    if enterprise == FORTINET:
        return _fortinet(session)
    if enterprise == HP:
        return _hp(session)
    if enterprise in PERCENT_TABLES:
        cpu, memory = PERCENT_TABLES[enterprise]
        return Usage(_busiest(session, cpu), _busiest(session, memory))
    return Usage()


def _storage(session: Session) -> tuple[float | None, float | None]:
    """(memory, disk) from hrStorageTable; the disk is the fullest one."""
    types = {i: decode_oid(raw) for i, (_, raw) in session.walk(HR_TYPE).items()}
    if not {HR_RAM, HR_FIXED_DISK} & set(types.values()):
        return None, None
    names = {i: raw.decode("utf-8", "replace").strip().casefold()
             for i, (_, raw) in session.walk(HR_DESCR).items()}
    # Unsigned: a disk past 2^31 blocks comes as a negative Integer32.
    sizes = {i: _int(cell) & 0xFFFFFFFF for i, cell in session.walk(HR_SIZE).items()}
    used = {i: _int(cell) & 0xFFFFFFFF for i, cell in session.walk(HR_USED).items()}
    memory = None
    ram = [i for i, kind in types.items() if kind == HR_RAM and sizes.get(i)]
    if ram:
        # net-snmp has more RAM rows than the real one; that one is whole.
        row = next((i for i in ram if names.get(i) in ("physical memory", "main memory")),
                   max(ram, key=lambda i: sizes[i]))
        # Linux counts what it caches as used, though it gives it up on demand.
        spare = sum(used.get(i, 0) for i, name in names.items()
                    if name in ("memory buffers", "cached memory"))
        memory = _percent(used.get(row, 0) - spare, sizes[row])
    disks = [_percent(used.get(i, 0), sizes[i]) for i, kind in types.items()
             if kind == HR_FIXED_DISK and sizes.get(i)
             and not any(names.get(i, "") == mount or names.get(i, "").startswith(mount + "/")
                         for mount in NOT_DISKS)]
    return memory, max(disks, default=None)


def read(session: Session, disk: bool = True) -> Usage:
    """Everything the device on `session` says about its usage; without
    `disk`, that and the uptime aren't asked for (they change slowly)."""
    cell = session.get(SYS_OBJECT_ID)
    object_id = decode_oid(cell[1]) if cell else ()
    enterprise = object_id[6] if object_id[:6] == _ENTERPRISES and len(object_id) > 6 else 0
    usage = _vendor(session, enterprise, disk)
    if disk:
        usage.uptime = max((value / per_second for oid, per_second in UPTIMES
                            if (value := _number(session, oid)) is not None), default=None)
    if usage.cpu is None:
        loads = [_int(load) for load in session.walk(HR_PROCESSOR_LOAD).values()]
        usage.cpu = sum(loads) / len(loads) if loads else None
    if usage.cpu is None:
        idle = _number(session, UCD_CPU_IDLE)
        usage.cpu = None if idle is None else _percent(100 - idle, 100)
    if usage.memory is None or (disk and usage.disk is None):
        memory, fullest = _storage(session)
        usage.memory = memory if usage.memory is None else usage.memory
        usage.disk = fullest if usage.disk is None else usage.disk
    if usage.memory is None:
        total, free, buffers, cached = (_number(session, oid) for oid in UCD_MEMORY)
        if total and free is not None:
            usage.memory = _percent(total - free - (buffers or 0) - (cached or 0), total)
    return usage


def lookup(ip: str, communities: list[str], timeout: float = DEFAULT_TIMEOUT,
           port: int = SNMP_PORT, disk: bool = True,
           cancelled: Callable[[], bool] = lambda: False) -> Usage | None:
    """The usage of `ip`, None when SNMP doesn't answer."""
    if cancelled():
        return None
    opened = open_session(ip, communities, timeout, port)
    if opened is None:
        return None
    sock, session = opened
    session.cancelled = cancelled
    with sock:
        try:
            usage = read(session, disk)
            usage.community = session.community
            return usage
        except (OSError, Cancelled, ValueError, IndexError):
            return None


def lookup_many(targets: list[tuple[int, str, list[str], bool]],
                report: Callable[[int, Usage | None], None],
                cancelled: Callable[[], bool] = lambda: False,
                workers: int = MAX_WORKERS) -> None:
    """`report`(key, usage) for each (key, ip, communities to
    try, whether to read the disk too), as each is known."""
    with ThreadPoolExecutor(max_workers=max(1, min(workers, len(targets)))) as pool:
        jobs = {pool.submit(lookup, ip, communities, disk=disk, cancelled=cancelled): key
                for key, ip, communities, disk in targets}
        for job in as_completed(jobs):
            if not cancelled():
                report(jobs[job], job.result())
