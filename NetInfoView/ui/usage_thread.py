"""Runs ping.usage.lookup_many off the GUI thread: one round over the hosts
whose CPU, memory and disk usage is due, then done."""

from __future__ import annotations

from PyQt6.QtCore import QThread, pyqtSignal

from ..ping import usage


class UsageThread(QThread):
    TASK = "CPU / memory usage"
    #: (host key, usage.Usage or None when SNMP didn't answer), per host.
    result_ready = pyqtSignal(int, object)

    def __init__(self, targets: list[tuple[int, str, list[str], bool]]) -> None:
        super().__init__()
        self._targets = targets
        self._stopped = False

    def stop(self) -> None:
        self._stopped = True

    def run(self) -> None:  # noqa: D102 - QThread entry point
        usage.lookup_many(self._targets, self.result_ready.emit, cancelled=lambda: self._stopped)
