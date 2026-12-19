"""CPU, memory and disk usage over SNMP (ping/usage.py) and its columns."""

import pytest

from NetInfoView.model.columns import COLUMN_BY_KEY
from NetInfoView.ping import ber, usage
from NetInfoView.ping.result import PingResult, PingStatus
from NetInfoView.ping.snmp_arp import encode_oid
from test_main_window import window, qapp, _entries_with_statuses  # noqa: F401
from test_switch_ports import _i, _s, agent  # noqa: F401


def _device(enterprise: int, values: dict) -> dict:
    object_id = (1, 3, 6, 1, 4, 1, enterprise, 1)
    return {usage.SYS_OBJECT_ID: (ber.OID, encode_oid(object_id)), **values}


def _storage(rows) -> dict:
    mib = {}
    for i, (kind, name, size, used) in enumerate(rows, 1):
        mib[usage.HR_TYPE + (i,)] = (ber.OID, encode_oid(kind))
        mib[usage.HR_DESCR + (i,)] = _s(name)
        mib[usage.HR_SIZE + (i,)] = _i(size)
        mib[usage.HR_USED + (i,)] = _i(used)
    return mib


def _read(agent, mib):
    agent["mib"] = mib
    found = usage.lookup("127.0.0.1", ["wrong", "s3cret"], timeout=0.3, port=agent["port"])
    return (found.cpu, found.memory, found.disk)


OTHER = (1, 3, 6, 1, 2, 1, 25, 2, 1, 1)


def test_linux_leaves_out_its_cache_and_mounts_that_are_no_disk(agent):
    mib = _device(8072, _storage([
        (usage.HR_RAM, "Physical memory", 1000, 900),
        (OTHER, "Memory buffers", 1000, 100),
        (OTHER, "Cached memory", 400, 400),
        (usage.HR_FIXED_DISK, "/", 1000, 250),
        (usage.HR_FIXED_DISK, "/data", 1000, 700),
        (usage.HR_FIXED_DISK, "/snap/core/1", 10, 10),
        (usage.HR_FIXED_DISK, "/run", 10, 9),
    ]))
    mib[usage.HR_PROCESSOR_LOAD + (1,)] = _i(10)
    mib[usage.HR_PROCESSOR_LOAD + (2,)] = _i(30)
    assert _read(agent, mib) == (20, 40, 70)


def test_windows_and_a_disk_past_2_31_blocks(agent):
    mib = _device(311, _storage([
        (usage.HR_FIXED_DISK, "C:\\ Label:  Serial Number 1", 1000, 100),
        (usage.HR_FIXED_DISK, "D:\\", -(1 << 31), 1 << 30),
        (usage.HR_RAM, "Physical Memory", 200, 100),
    ]))
    assert _read(agent, mib) == (None, 50, 50)


def test_cisco_processor_pool_and_its_flash(agent):
    size, free = usage.CISCO_FLASH[0]
    mib = _device(usage.CISCO, {
        usage.CISCO_CPU + (1,): _i(12, 0x42), usage.CISCO_CPU + (2,): _i(35, 0x42),
        usage.CISCO_POOL[0]: _i(250, 0x42), usage.CISCO_POOL[1]: _i(750, 0x42),
        size + (1, 1): _i(100, 0x46), free + (1, 1): _i(1, 0x46),  # crashinfo
        size + (2, 1): _i(8 << 30, 0x46), free + (2, 1): _i(6 << 30, 0x46),
    })
    assert _read(agent, mib) == (35, 25, 25)


def test_fortigate_without_a_disk(agent):
    cpu, memory, disk, size = usage.FORTI
    values = {cpu: _i(3, 0x42), memory: _i(61, 0x42), disk: _i(0, 0x42), size: _i(0, 0x42)}
    assert _read(agent, _device(usage.FORTINET, values)) == (3, 61, None)
    values.update({disk: _i(30, 0x42), size: _i(120, 0x42)})
    assert _read(agent, _device(usage.FORTINET, values)) == (3, 61, 25)


@pytest.mark.parametrize("vendor", usage.PERCENT_TABLES)
def test_vendors_with_a_table_of_percentages(agent, vendor):
    cpu, memory = usage.PERCENT_TABLES[vendor]
    assert _read(agent, _device(vendor, {
        cpu + (1,): _i(0), cpu + (2,): _i(17), memory + (1,): _i(0), memory + (2,): _i(44),
    })) == (17, 44, None)


def test_net_snmp_without_host_resources(agent):
    total, free, buffers, cached = usage.UCD_MEMORY
    assert _read(agent, _device(8072, {
        usage.UCD_CPU_IDLE: _i(93), total: _i(1000), free: _i(100), buffers: _i(100),
        cached: _i(300)})) == (7, 50, None)


def test_nothing_to_say_or_no_answer(agent):
    assert _read(agent, _device(99999, {})) == (None, None, None)
    assert usage.lookup("127.0.0.1", ["wrong"], timeout=0.1, port=agent["port"]) is None


def test_uptime_past_where_sysuptime_starts_over(agent):
    (sys_up, _), (hr_up, _), (engine, _) = usage.UPTIMES
    days = 86400
    agent["mib"] = _device(usage.CISCO, {sys_up: _i(3 * days * 100, 0x43), engine: _i(500 * days)})

    def uptime(**options):
        return usage.lookup("127.0.0.1", ["s3cret"], 0.3, agent["port"], **options).uptime

    assert uptime() == 500 * days and uptime(disk=False) is None
    agent["mib"] = _device(8072, {sys_up: _i(100, 0x43), hr_up: _i(9 * days * 100, 0x43)})
    assert uptime() == 9 * days  # not the agent's own
    agent["mib"] = _device(8072, {})
    assert uptime() is None


def test_uptime_column():
    from NetInfoView.model.columns import format_uptime
    assert [format_uptime(s) for s in (None, 59, 60, 18720, 35614800)] == [
        "", "0 minutes", "1 minute", "5 hours, 12 minutes", "1 year, 6 weeks, 5 days, 5 hours"]


def test_columns_show_whole_percent_and_sort_by_number(window):
    entry = _entries_with_statuses(window, "10.0.0.1")[0]
    column = COLUMN_BY_KEY["cpu_usage"]
    assert column.display(entry) == "" and column.sort_key(entry) is None
    entry.cpu_usage = 9.6
    assert column.display(entry) == "10%" and column.sort_key(entry) == 9.6


def test_without_the_disk_only_the_rest_is_read(agent):
    agent["mib"] = _device(8072, _storage([(usage.HR_FIXED_DISK, "/", 10, 5)]))
    agent["mib"][usage.HR_PROCESSOR_LOAD + (1,)] = _i(10)
    found = usage.lookup("127.0.0.1", ["wrong", "s3cret"], 0.3, agent["port"])
    assert (found.cpu, found.disk, found.community) == (10, 50, "s3cret")
    size, free = usage.CISCO_FLASH[0]
    agent["mib"] = _device(usage.CISCO, {
        usage.CISCO_CPU + (1,): _i(12), usage.CISCO_POOL[0]: _i(1), usage.CISCO_POOL[1]: _i(3),
        size + (1, 1): _i(100), free + (1, 1): _i(50)})
    found = usage.lookup("127.0.0.1", ["s3cret"], 0.3, agent["port"], disk=False)
    assert (found.cpu, found.memory, found.disk) == (12, 25, None)


def test_hosts_that_answer_snmp_are_polled_the_disk_less_often(window, monkeypatch):
    from NetInfoView.ui import main_window
    asked, answer = [], {"now": usage.Usage(12.0, 34.0, 56.0, "s3cret", 7200.0)}

    class FakeThread(main_window.UsageThread):
        def start(self):
            asked.append(self._targets)
            if answer["now"] != "slow":
                for key, *_ in self._targets:
                    self.result_ready.emit(key, answer["now"])
                self.finished.emit()

    monkeypatch.setattr(main_window, "UsageThread", FakeThread)
    a, b = _entries_with_statuses(window, "10.0.0.1\n10.0.0.2")
    for entry in (a, b):
        entry.ip_address = entry.host
        entry.apply(PingResult(PingStatus.SUCCEEDED, 4))
    a.serial_looked_up = True
    window._refresh_usage()
    assert not asked  # not pinging
    monkeypatch.setattr(window, "_engine", object())
    window._refresh_usage()
    ((key, ip, communities, disk),) = asked[-1]
    assert (key, ip, disk) == (a.key, "10.0.0.1", True) and "public" in communities
    assert (a.cpu_usage, a.memory_usage, a.disk_usage) == (12.0, 34.0, 56.0)
    # Next: only the community that answered, no disk (the last one stays).
    answer["now"] = usage.Usage(13.0, 35.0, None, "s3cret")
    window._refresh_usage()
    assert asked[-1] == [(a.key, "10.0.0.1", ["s3cret"], False)]
    assert (a.cpu_usage, a.memory_usage, a.disk_usage) == (13.0, 35.0, 56.0)
    assert a.uptime == 7200.0
    # One answer missed is forgiven, a second isn't.
    answer["now"] = None
    window._refresh_usage()
    assert a.cpu_usage == 13.0
    window._refresh_usage()
    assert len(asked[-1][0][2]) > 0 and a.cpu_usage is None and a.disk_usage is None
    # One still being read isn't asked again; the others are.
    answer["now"] = "slow"
    window._refresh_usage()
    count = len(asked)
    b.serial_looked_up = True
    window._refresh_usage()
    assert len(asked) == count + 1 and [t[0] for t in asked[-1]] == [b.key]
    a.cpu_usage = 5.0
    a.apply(PingResult(PingStatus.TIMEOUT))  # down: no old figures
    window._refresh_usage()
    assert a.cpu_usage is None
    window._usage_threads.clear()
    monkeypatch.setattr(window, "_engine", None)


def test_a_real_round_reports_and_goes_away(window, monkeypatch, qapp):
    import time
    monkeypatch.setattr(usage, "lookup", lambda ip, communities, **_: usage.Usage(1.0, 2.0, 3.0, "c"))
    (a,) = _entries_with_statuses(window, "10.0.0.1")
    a.ip_address, a.serial_looked_up = a.host, True
    a.apply(PingResult(PingStatus.SUCCEEDED, 4))
    monkeypatch.setattr(window, "_engine", object())
    window._refresh_usage()
    deadline = time.monotonic() + 5
    while window._usage_threads and time.monotonic() < deadline:
        qapp.processEvents()
        time.sleep(0.01)
    assert not window._usage_threads and a.disk_usage == 3.0
    monkeypatch.setattr(window, "_engine", None)
