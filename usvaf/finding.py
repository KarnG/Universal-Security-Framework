"""Systems that nobody listed: a connect to a few ports of each address in an approved network. Nothing is sent and nobody signs in."""

from __future__ import annotations

import ipaddress
import socket
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from . import policy
from .asking.connect import scan
from .asking.line import Pace
from .asking.ports import CALM
from .config import Config
from .util import UsvafError

# A refused connect shows a system just as well as an open port, so a few ports find almost everything.
FIRST, SECOND = (22, 443, 445), (80, 111, 135, 389, 2049, 3389, 5985, 6443, 8443)
HINTS = {6443: "Kubernetes", 2049: "NFS file server", 5985: "Windows", 3389: "Windows", 445: "Windows or a file server", 389: "directory", 22: "Linux, Unix or a network device", 443: "something with a web page", 80: "something with a web page"}
PER_SECOND, AT_ONCE, WAIT = 50, 100, 1.5
NEIGHBOURS = Path("/proc/net/arp")


def addresses(network: Any) -> list[str]:
    """Every address that can be a computer. An IPv6 network is too large to try, so there we only know our neighbours."""
    if network.version == 6 and network.num_addresses > 2 ** 16:
        raise UsvafError("too_large", f"{network} has too many addresses to try one after the other. List IPv6 systems by their names")
    return [str(ip) for ip in (network.hosts() if network.num_addresses > 2 else network) if not policy.never(str(ip))]


def seconds_for(count: int) -> int:
    return count * (len(FIRST) + len(SECOND)) // PER_SECOND + 5


def look(settings: Config, network: Any, leave_out: Iterable[Any] = (), say: Callable[[str], None] = lambda text: None) -> list[dict]:
    """`[{at, ports, name, listed, looks_like}]` for every address that showed a sign of life."""
    policy.network_for(settings, network)
    listed = where_listed(settings)
    machines = {at for at, name in listed.items() if settings.targets[name].connect_only}
    wanted = [at for at in addresses(network) if at not in machines and not any(ipaddress.ip_address(at) in out for out in leave_out if out.version == network.version)]
    pace, found = Pace(PER_SECOND, 24 * 3600), {}
    for ports in (FIRST, SECOND):
        assert not set(ports) & set(CALM), "ports of machines are not for this"
        with ThreadPoolExecutor(AT_ONCE) as pool:
            rows = pool.map(lambda at, ports=ports: _knock(settings, network, at, ports, pace), wanted)
            for number, (at, seen) in enumerate(zip(wanted, rows), 1):
                if any(state in ("open", "closed") for state in seen.values()):
                    found.setdefault(at, {}).update(seen)
                if number % 500 == 0:
                    say(f"{network}: {number} of {len(wanted)} addresses, round {1 if ports is FIRST else 2} of 2")
    for at in _neighbours() & set(wanted):
        found.setdefault(at, {})        # it answers nobody, but the network card said that it is there
    return [_row(at, found[at], listed) for at in sorted(found, key=ipaddress.ip_address)]


def _knock(settings: Config, network: Any, at: str, ports: Iterable[int], pace: Pace) -> dict[int, str]:
    policy.network_for(settings, network)       # the stop switch and the end of an approval count in the middle of a look too
    return {row["port"]: row["state"] for row in scan(at, ports, pace, at_once=1, timeout=WAIT)}


def _row(at: str, seen: dict[int, str], listed: dict[str, str]) -> dict:
    ports = sorted(port for port, state in seen.items() if state == "open")
    try:
        name = socket.gethostbyaddr(at)[0]
    except OSError:
        name = ""
    kind = next((text for port, text in HINTS.items() if port in ports), "" if seen else "answers nobody, but it is in our own network")
    return {"at": at, "name": name, "ports": ports, "listed": listed.get(at, ""), "looks_like": "this computer" if _is_own(at) else kind}


def _is_own(at: str) -> bool:
    with socket.socket(socket.AF_INET6 if ":" in at else socket.AF_INET) as line:
        try:
            line.bind((at, 0))
        except OSError:
            return False
    return True


def where_listed(settings: Config) -> dict[str, str]:
    """The address of every target, with its name."""
    out = {}
    for target in settings.targets.values():
        if target.at:
            try:
                out[str(ipaddress.ip_address(target.at))] = target.name
            except ValueError:
                out.update(dict.fromkeys(policy.look_up(target.at), target.name))
    return out


def _neighbours() -> set[str]:
    """Who answered with the address of its network card, which a firewall on the system itself does not hide."""
    try:
        lines = NEIGHBOURS.read_text().splitlines()[1:]
    except OSError:
        return set()
    return {fields[0] for line in lines if len(fields := line.split()) >= 4 and int(fields[2], 16) & 2 and fields[3] != "00:00:00:00:00:00"}
