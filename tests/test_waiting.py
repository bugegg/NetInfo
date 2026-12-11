import os
import socket
import sys

import pytest

from NetInfoView.ping.waiting import ready


def test_ready_reports_readable_and_writable():
    a, b = socket.socketpair()
    with a, b:
        assert ready([a], (), 0) == ([], [])
        b.send(b"x")
        readable, writable = ready([a], [b], 1)
        assert readable == [a] and writable == [b]


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX descriptor numbers")
def test_ready_accepts_descriptors_past_select_limit():
    import resource  # POSIX only

    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    if hard != resource.RLIM_INFINITY and hard < 1100:
        pytest.skip("descriptor limit too low")
    resource.setrlimit(resource.RLIMIT_NOFILE, (max(soft, 1100), hard))
    held = []
    try:
        while True:
            fd = os.open(os.devnull, os.O_RDONLY)
            held.append(fd)
            if fd >= 1030:
                break
        a, b = socket.socketpair()
        with a, b:
            assert a.fileno() > 1024
            b.send(b"x")
            assert ready([a], (), 1)[0] == [a]
    finally:
        for fd in held:
            os.close(fd)
        resource.setrlimit(resource.RLIMIT_NOFILE, (soft, hard))
