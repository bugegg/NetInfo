"""Waiting on sockets and descriptors without select()'s ceiling.

select.select() refuses any descriptor numbered 1024 or above (FD_SETSIZE)
with a ValueError. The app raises its own descriptor limit to 4096
(__main__), so while a port scan holds a few hundred sockets, a socket opened
elsewhere can be numbered past 1024; select() then fails, and in a QThread
the uncaught ValueError aborts the whole app. poll() has no such ceiling.
Windows has no poll(), but its select() limits how many descriptors are
passed, not their numbers, so it is used there.
"""

from __future__ import annotations

import select

_READ = select.POLLIN | select.POLLPRI if hasattr(select, "poll") else 0
_FAILED = select.POLLERR | select.POLLHUP | select.POLLNVAL if hasattr(select, "poll") else 0


def _fileno(item) -> int:
    return item if isinstance(item, int) else item.fileno()


def ready(read=(), write=(), timeout: float = 0.0) -> tuple[list, list]:
    """(those of `read` ready to read, those of `write` ready to write or
    failed) within `timeout` seconds; items are sockets or descriptor
    numbers, and are returned as given."""
    read, write = list(read), list(write)
    timeout = max(0.0, timeout)
    if not hasattr(select, "poll"):
        readable, writable, failed = select.select(read, write, write, timeout)
        return readable, list(dict.fromkeys(writable + failed))
    poller = select.poll()
    masks: dict[int, int] = {}
    for item in read:
        masks[_fileno(item)] = masks.get(_fileno(item), 0) | _READ
    for item in write:
        masks[_fileno(item)] = masks.get(_fileno(item), 0) | select.POLLOUT
    for fd, mask in masks.items():
        poller.register(fd, mask)
    events = dict(poller.poll(int(timeout * 1000 + 0.999)))
    readable = [item for item in read if events.get(_fileno(item), 0) & (_READ | _FAILED)]
    writable = [item for item in write
                if events.get(_fileno(item), 0) & (select.POLLOUT | _FAILED)]
    return readable, writable
