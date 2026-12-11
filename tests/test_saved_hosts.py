import itertools

from NetInfoView.fileio import saved_hosts
from NetInfoView.model.host import HostEntry
from NetInfoView.ping.result import PingStatus


def test_hosts_survive_a_save_and_load(tmp_path):
    path = tmp_path / "hosts.json"
    entry = HostEntry(key=7, host="10.0.0.1", group="Lab", hostname="nvr", mac_address="aa:bb",
                      vendor="TP-Link", succeed_count=5, failed_count=1,
                      last_status=PingStatus.SUCCEEDED, last_rtt_ms=2.5, open_ports=[80])
    saved_hosts.save([entry, HostEntry(key=8, host="ภาษาไทย", enabled=False)], path)
    keys = itertools.count(100)
    first, second = saved_hosts.load(lambda: next(keys), path)
    assert first.key == 100 and first.host == "10.0.0.1" and first.group == "Lab"
    assert (first.hostname, first.mac_address, first.vendor) == ("nvr", "aa:bb", "TP-Link")
    assert (first.succeed_count, first.failed_count, first.last_rtt_ms) == (5, 1, 2.5)
    assert first.last_status is PingStatus.SUCCEEDED and first.open_ports == [80]
    assert second.host == "ภาษาไทย" and not second.enabled


def test_a_missing_or_broken_file_loads_nothing(tmp_path):
    assert saved_hosts.load(lambda: 1, tmp_path / "none.json") == []
    broken = tmp_path / "hosts.json"
    broken.write_text("{not json", encoding="utf-8")
    assert saved_hosts.load(lambda: 1, broken) == []


def test_unknown_fields_and_bad_rows_are_skipped(tmp_path):
    path = tmp_path / "hosts.json"
    path.write_text('{"version": 9, "hosts": [{"host": "a", "new_field": 1, '
                    '"last_status": "Nope"}, {"no_host": 1}, 5]}', encoding="utf-8")
    (entry,) = saved_hosts.load(lambda: 1, path)
    assert entry.host == "a" and entry.last_status is None

