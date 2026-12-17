"""Entry point: ``python -m NetInfoView``."""

from __future__ import annotations

import os
import sys

from PyQt6.QtWidgets import QApplication

from .fileio.hostfile import HostListError, decode_host_list, parse_host_list
from .fileio.vendor_db import migrate_legacy_db
from .settings import APPLICATION, ORGANISATION, Settings, migrate_legacy_settings

#: launchd starts GUI apps (anything opened via Finder or `open`, as the
#: packaged .app is) with a soft file-descriptor limit of just 256 — far
#: below what a big device-info sweep needs (ping.port_scan.MAX_WORKERS
#: alone can have 300 sockets in flight). A plain `python -m NetInfoView`
#: from Terminal already inherits a much higher shell limit, so this only
#: actually matters for the packaged app, but it's harmless either way.
FILE_DESCRIPTOR_LIMIT = 4096


def _raise_file_descriptor_limit() -> None:
    """Best-effort: raise our own soft RLIMIT_NOFILE toward the hard limit.

    Every process is free to raise its own soft limit up to the hard one
    without special privilege; macOS's hard limit is effectively unlimited,
    so this just undoes launchd's unusually low default. Never fatal if it
    fails (a locked-down environment, say) — the app still runs, just with
    less headroom for a large concurrent sweep.
    """
    try:
        import resource
    except ImportError:
        return  # not on a POSIX platform
    try:
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        # hard is RLIM_INFINITY (a huge sentinel) when there's no real
        # ceiling, so min() alone is enough — no need to special-case it.
        target = min(FILE_DESCRIPTOR_LIMIT, hard)
        if target > soft:
            resource.setrlimit(resource.RLIMIT_NOFILE, (target, hard))
    except (OSError, ValueError):
        pass


def _report_uncaught(kind, value, tb) -> None:
    """Print an uncaught exception and carry on. With the default
    sys.excepthook PyQt6 calls qFatal() on one raised in a slot or a
    QThread's run(), which aborts the whole app over one failed task."""
    import traceback

    traceback.print_exception(kind, value, tb, file=sys.stderr)


def use_western_digits() -> None:
    """Spin boxes and other number widgets show 0-9 whatever the system's
    region: a Thai Windows locale otherwise turns port 443 into ๔๔๓. The
    app's text is English, so its numbers follow English (US)."""
    from PyQt6.QtCore import QLocale

    QLocale.setDefault(QLocale(QLocale.Language.English, QLocale.Country.UnitedStates))


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv if argv is None else argv)
    _raise_file_descriptor_limit()
    sys.excepthook = _report_uncaught

    app = QApplication(argv)
    use_western_digits()
    app.setApplicationName(APPLICATION)
    app.setOrganizationName(ORGANISATION)

    from .ui import fonts

    fonts.load()  # the same Inter / JetBrains Mono on macOS and Windows

    from .ui import win_titlebar

    win_titlebar.install(app)  # Windows: no icon at the left of the caption

    from .ui.main_window import MainWindow

    # Releases up to 1.4 stored these under the old PingInfoView name.
    migrate_legacy_settings()
    migrate_legacy_db()

    settings = Settings.load()
    window = MainWindow(settings)

    # A host-list file may be passed on the command line, as /loadfile does.
    for path in argv[1:]:
        if path.startswith("-"):
            continue
        try:
            with open(path, "rb") as handle:
                window._model.set_entries(
                    window._entries_from_parsed(parse_host_list(
                        decode_host_list(handle.read()),
                        max_addresses=settings.max_range_addresses,
                    ), join_tab=False)
                )
        except (OSError, HostListError):
            continue
        window._adopt_groups()
        window._current_file = path
        window._update_status_bar()
        break

    # Last run's hosts, kept until they're deleted (unless a file was given).
    from .fileio import saved_hosts

    window.restore_saved_hosts(saved_hosts.default_path())

    window.show()
    if settings.start_ping_immediately and window._model.rowCount():
        window.start_pinging()
    code = app.exec()
    from .ui import threads

    if threads.any_running():
        # One that wouldn't stop in time (threads.stop_all waited): Qt would
        # abort, as a crash, on destroying it. Everything is saved by now.
        sys.stdout and sys.stdout.flush()
        sys.stderr and sys.stderr.flush()
        os._exit(code)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
