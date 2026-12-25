"""Which ports are open: a TCP connect to each one, closed at once, nothing sent."""

from __future__ import annotations

import errno
import ipaddress
import socket
from collections.abc import Iterable
from concurrent.futures import ThreadPoolExecutor

from .line import NotAsked, Pace
from .ports import CALM, INDUSTRIAL

_OUR_OWN_FAULT = {errno.EMFILE, errno.ENFILE, errno.ENOBUFS, errno.ENOMEM, errno.EADDRNOTAVAIL, errno.EPERM}


def connect_scan(address: str, ports: Iterable[int], *, per_second: float, at_once: int, timeout: float) -> list[dict]:
    """`[{port, state}]` with the state open, closed (refused) or silent.

    Industrial ports come first, one after the other. When one of them is open, the address gets nothing more: all other
    ports are reported as "not asked".
    """
    return scan(address, ports, Pace(per_second), at_once=at_once, timeout=timeout)


def scan(address: str, ports: Iterable[int], pace: Pace, *, at_once: int, timeout: float) -> list[dict]:
    """The same at a pace that is shared with others."""
    ipaddress.ip_address(address)
    wanted = sorted(set(ports))
    states = dict.fromkeys(wanted, "not asked")
    for port in wanted:
        if CALM.get(port) == INDUSTRIAL:
            states[port] = _state(address, port, pace, timeout)
            if states[port] == "open":
                break
    else:
        others = [port for port in wanted if CALM.get(port) != INDUSTRIAL]
        with ThreadPoolExecutor(max(1, at_once)) as pool:
            states.update(zip(others, pool.map(lambda port: _state(address, port, pace, timeout), others)))
    return [{"port": port, "state": state} for port, state in states.items()]


def _state(address: str, port: int, pace: Pace, timeout: float) -> str:
    try:
        pace.wait()
    except NotAsked:
        return "not asked"
    with socket.socket(socket.AF_INET6 if ":" in address else socket.AF_INET) as line:
        line.settimeout(timeout)
        code = line.connect_ex((address, port))
    if code in _OUR_OWN_FAULT:
        raise OSError(code, "this computer cannot open more connections, so the scan would be wrong")
    return "open" if code == 0 else "closed" if code in (errno.ECONNREFUSED, errno.ECONNRESET) else "silent"
