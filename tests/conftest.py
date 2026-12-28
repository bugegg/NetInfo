"""On Windows, skip the tests of macOS-only code paths: they parse or drive
macOS tools (ifconfig, dscacheutil, route, ditto) or read /dev/bpf through
pipes and select(). tests/test_windows_support.py covers what Windows uses
in their place."""

import itertools
import sys
import tempfile

import pytest
from PyQt6 import QtCore

_REAL_SETTINGS = QtCore.QSettings
_settings_dir = tempfile.TemporaryDirectory(prefix="netinfoview-tests-")
_settings_number = itertools.count()
_settings_file = ""


class _TestSettings(_REAL_SETTINGS):
    """QSettings that keeps the app's store, QSettings(organisation,
    application), in a file of the tests' own. A main window saves its
    settings as it closes: the tests' defaults went over the user's."""

    def __init__(self, *args) -> None:
        if len(args) >= 2 and all(isinstance(arg, str) for arg in args[:2]):
            args = _settings_file, _REAL_SETTINGS.Format.IniFormat
        super().__init__(*args)


# For good, rather than by a fixture: a window may close after its test.
QtCore.QSettings = _TestSettings


def _new_settings_file() -> None:
    global _settings_file
    _settings_file = f"{_settings_dir.name}/{next(_settings_number)}.ini"


_new_settings_file()

MACOS_ONLY = (
    "tests/test_network_interfaces.py::",
    "tests/test_hostname.py::test_dscacheutil",
    "tests/test_hostname.py::test_falls_back_to_reverse_dns",
    "tests/test_hostname.py::test_subprocess_failure_falls_through",
    "tests/test_hostname.py::test_trailing_dot",
    "tests/test_hostname.py::test_empty_string_when_neither",
    "tests/test_mtu.py::test_route_mtu_reads_the_loopback_interface",
    "tests/test_lldp_cdp.py::test_listen_reports_each_switch_port_once",
    "tests/test_lldp_cdp.py::test_listen_stops_when_asked",
    "tests/test_lldp_cdp.py::test_ethernet_interfaces_order",
    "tests/test_app_update.py::test_running_app_bundle_when_frozen",
    "tests/test_app_update.py::test_extract_app_finds_the_bundle",
    "tests/test_app_update.py::test_installer_script_",
)


def pytest_collection_modifyitems(config, items):
    if sys.platform != "win32":
        return
    skip = pytest.mark.skip(reason="macOS-only code path")
    for item in items:
        nodeid = item.nodeid.replace("\\", "/")
        if any(nodeid.startswith(prefix) for prefix in MACOS_ONLY):
            item.add_marker(skip)


@pytest.fixture(autouse=True)
def own_settings():
    """Each test starts with no settings saved."""
    _new_settings_file()


@pytest.fixture(autouse=True)
def no_snmp_serial_lookups(monkeypatch):
    """Device-info sweeps don't ask real hosts for serials over SNMP (each
    one waits out timeouts); tests that need it patch it themselves."""
    from NetInfoView.ping import device_info
    monkeypatch.setattr(device_info, "lookup_serial", lambda ip, communities: None)


@pytest.fixture(autouse=True)
def close_leftover_main_windows():
    """Close any main window a test left open, so its EngineThread is
    stopped and waited for here. Left to the garbage collector, a window
    went at some arbitrary later moment with its QThread still running,
    which aborts the whole run (a bus error on macOS, an access violation
    on Windows)."""
    yield
    if "NetInfoView.ui.main_window" not in sys.modules:
        return  # no Qt in this test
    from PyQt6.QtWidgets import QApplication

    from NetInfoView.ui.main_window import MainWindow
    if QApplication.instance() is None:
        return
    for widget in QApplication.topLevelWidgets():
        if isinstance(widget, MainWindow):
            widget.close()
