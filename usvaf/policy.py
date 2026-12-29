"""Who allowed what. Everything that is not allowed in writing, for this moment and this address, is refused."""

from __future__ import annotations

import datetime as dt
import ipaddress
import socket
import os
from collections.abc import Callable
from typing import Any

from .config import DEPTHS, Approval, Config, Target, approvals_of, mark_of
from .util import Denied, UsvafError, now

STOP = "STOP"


def stopped(config: Config) -> bool:
    """The stop file wins over everything, and works with a broken configuration and a full disk that has a free name."""
    return (config.folder / STOP).exists()


_LATER: dict[tuple[str, tuple], tuple[Approval, ...]] = {}       # the file as it was read again: folder and state of the file -> approvals


def current(config: Config) -> tuple[Approval, ...]:
    """The approvals as they are written down now. Somebody may end one while a run goes on, and then it has to stop."""
    if config.mark is None:         # made by hand, not read from a folder
        return config.approvals
    try:
        mark = mark_of(config.folder)
        if mark == config.mark:
            return config.approvals
        key = os.fspath(config.folder), mark
        if key not in _LATER:
            _LATER[key] = approvals_of(config.folder)
        return _LATER[key]
    except UsvafError as error:
        raise Denied("approvals_unclear", f"the approvals were changed and cannot be read any more, so nothing is allowed. {error.message}") from None


def holds(config: Config, approval: Approval) -> bool:
    """Is this approval still there, and is nothing stopped? For work that takes minutes."""
    try:
        return not stopped(config) and any(a.id == approval.id and a.starts <= now() < a.ends for a in current(config))
    except Denied:
        return False


def permit(config: Config, target: Target, action: str, depth: str = "fast", moment: dt.datetime | None = None) -> Approval:
    """The one approval that allows this, or Denied with the reason. Called again before every question."""
    if stopped(config):
        raise Denied("stopped", f"everything is stopped. To go on: usvaf admin go (it removes {config.folder / STOP})")
    moment = moment or now()
    named = [a for a in current(config) if target.name in a.targets]
    if not named:
        raise Denied("not_approved", f"nobody has allowed anything on {target.name}. Add an approval: usvaf approve {target.name}")
    valid = [a for a in named if a.starts <= moment < a.ends]
    if not valid:
        last = max(named, key=lambda a: a.ends)
        if last.starts > moment:
            raise Denied("approval_over", f"the approval {last.id} for {target.name} only begins on {last.starts:%Y-%m-%d}")
        raise Denied("approval_over", f"the approval {last.id} for {target.name} ended on {last.ends:%Y-%m-%d %H:%M} UTC. Make a new one: usvaf approve {target.name}")
    allowed = [a for a in valid if action in a.may]
    if not allowed:
        raise Denied("not_in_approval", f"no valid approval for {target.name} says `{action}`. Allow it with: usvaf approve {target.name} --may {action}" if action != "homes" else f"nobody allowed a look at the home directories of {target.name}. Allow it with: usvaf homes approve {target.name}")
    if len(allowed) > 1:
        raise Denied("two_approvals", f"{' and '.join(a.id for a in allowed)} both allow `{action}` on {target.name}. Keep one, so that it is clear which counts")
    approval = allowed[0]
    if DEPTHS.index(depth) > DEPTHS.index(approval.depth):
        raise Denied("too_deep", f"{approval.id} allows the depth {approval.depth}, not {depth}")
    if target.connect_only and not approval.sensitive:
        raise Denied("sensitive", f"{target.name} makes or moves things. Its approval needs `sensitive: who allowed it`")
    if target.connect_only and action != "services":
        raise Denied("sensitive", f"{target.name} makes or moves things, so it only gets a connect to its ports")
    return approval


def inner(address: str) -> Any:
    """The address itself, also when it is written as IPv6 around an IPv4 address."""
    ip = ipaddress.ip_address(address.partition("%")[0])
    if ip.version == 6:
        for packed in (ip.ipv4_mapped, ip.sixtofour, ip.teredo and ip.teredo[1]):
            if packed:
                return packed
        if ip in ipaddress.ip_network("64:ff9b::/96"):
            return ipaddress.ip_address(int(ip) & 0xFFFFFFFF)
    return ip


def look_up(name: str) -> list[str]:
    try:
        return sorted({row[4][0] for row in socket.getaddrinfo(name, None, type=socket.SOCK_STREAM)})
    except (OSError, UnicodeError):
        return []


def never(address: str) -> bool:
    """No single computer, or a cloud's own service."""
    ip = inner(address)
    return ip.is_link_local or ip.is_multicast or ip.is_unspecified or ip.is_reserved or str(ip) in ("255.255.255.255", "168.63.129.16", "fd00:ec2::254")


def still_there(target: Target, approval: Approval, address: str) -> None:
    """A run stays with the address that it chose. Somebody may take the network of that address out of the approval meanwhile."""
    ip = inner(address)
    if approval.networks and not any(ip.version == network.version and ip in network for network in approval.networks):
        raise Denied("address_not_approved", f"{approval.id} no longer names a network with {address}, the address of {target.name}")


def address_of(target: Target, approval: Approval, resolve: Callable[[str], list[str]] = look_up) -> str:
    """The one address that will be used. A name may lead anywhere, so the approval has to name the network it leads to."""
    try:
        found = [str(ipaddress.ip_address(target.at))]
        written = True
    except ValueError:
        found, written = resolve(target.at), False
    if not found:
        raise Denied("no_address", f"{target.at} has no address in the name service of this computer")
    reasons = []
    for address in found:
        ip = inner(address)
        if never(address):
            reasons.append(f"{address} is never asked: it is no single computer, or a cloud's own service")
        elif any(ip.version == network.version and ip in network for network in approval.networks):
            return address
        elif approval.networks or not written:
            reasons.append(f"{target.name} leads to {address}, which is not in the networks of its approval {approval.id}. {_again(target, approval, address)}")
        elif ip.is_loopback:
            reasons.append(f"{address} is this computer itself, and its approval {approval.id} does not name the network. {_again(target, approval, address)}")
        else:
            return address
    raise Denied("address_not_approved", reasons[0])


def _again(target: Target, approval: Approval, address: str) -> str:
    """The two commands that put it right."""
    ip = inner(address)
    network = ipaddress.ip_network(f"{ip}/{24 if ip.version == 4 else 64}", strict=False)
    new = f"usvaf homes approve {target.name} --area {approval.areas[0]} --network {network} --by \"YOUR NAME\" --reference ..." if approval.areas else f"usvaf approve {target.name} --network {network}"
    return f"If that is right: usvaf approve --end {approval.id}, then {new}"


def network_for(config: Config, network: Any, moment: dt.datetime | None = None) -> Approval:
    """The approval for looking around in a whole network."""
    if stopped(config):
        raise Denied("stopped", "everything is stopped. To go on: usvaf admin go")
    moment = moment or now()
    for approval in current(config):
        if "find" in approval.may and approval.starts <= moment < approval.ends and any(network.version == n.version and network.subnet_of(n) for n in approval.networks):
            return approval
    raise Denied("not_approved", f"no valid approval says `find` for {network}")
