"""Runs the Topology window's searches off the GUI thread: a client's port
(ping/client_finder.py), and the switches in a subnet (ping/switch_scan.py)."""

from __future__ import annotations

from PyQt6.QtCore import QThread, pyqtSignal

from ..ping import client_finder, switch_scan
from ..ping.switch_ports import Cancelled


class ClientFindThread(QThread):
    TASK = "Finding a client"
    found = pyqtSignal(object)  # ClientResult
    failed = pyqtSignal(str)

    def _search(self, *args, **options) -> object:
        return client_finder.find(*args, **options)

    def __init__(self, *args, **options) -> None:
        """What client_finder.find takes, but `cancelled`."""
        super().__init__()
        self._args, self._options = args, options
        self._stopped = False

    def stop(self) -> None:
        """Call it off: it ends at its next request, without a signal."""
        self._stopped = True

    def run(self) -> None:
        try:
            result = self._search(*self._args, **self._options, cancelled=lambda: self._stopped)
        except Cancelled:
            return
        except Exception as error:  # noqa: BLE001 - escaping run() aborts the app
            self.failed.emit(str(error))
            return
        self.found.emit(result)


class ClientsFindThread(ClientFindThread):
    """Several at once: takes what client_finder.find_many does, and `found`
    is {IP: ClientResult}."""

    TASK = "Placing devices by MAC table"

    def _search(self, *args, **options) -> object:
        return client_finder.find_many(*args, **options)


class SwitchScanThread(QThread):
    TASK = "Topology scan"
    found = pyqtSignal(list)  # switch_scan.Found, whatever answered
    failed = pyqtSignal(str)

    def __init__(self, addresses: list[str], communities: list[str]) -> None:
        super().__init__()
        self._addresses, self._communities = addresses, communities
        self._stopped = False

    def stop(self) -> None:
        self._stopped = True

    def run(self) -> None:
        try:
            found = switch_scan.scan(self._addresses, self._communities, lambda: self._stopped)
        except Cancelled:
            return
        except Exception as error:  # noqa: BLE001 - escaping run() aborts the app
            self.failed.emit(str(error))
            return
        self.found.emit(found)
