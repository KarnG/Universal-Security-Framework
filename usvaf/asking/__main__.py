"""`python -I -B -m usvaf.asking`: reads one order as JSON, looks at one address from outside, writes one answer as JSON.

This process holds no credential and needs none.
"""

from __future__ import annotations

import ipaddress
import json
import re
import sys
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

from .connect import scan
from .line import Line, Pace
from .ports import CALM, INDUSTRIAL, UDP, usual
from .questions import UNKNOWN, ask_by_packet, ask_port
from .registry import ALL

_AT_ONCE = 4  # ports at the same time: a switch or a camera must stand it
_CONNECT_SECONDS = 3.0
_MOST_ORDER = 1_000_000
_LABEL = re.compile(r"[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?")
_FRAGILE = {"licence server", "scheduler"}


@dataclass(frozen=True)
class Order:
    address: str
    name: str
    ports: list[int]
    questions: set[str] | None
    per_second: float
    seconds: float

    @classmethod
    def read(cls, text: str) -> Order:
        """Raises ValueError with a sentence that says what is wrong."""
        order = json.loads(text)
        if not isinstance(order, dict) or set(order) != {"address", "name", "ports", "questions", "per_second", "seconds"}:
            raise ValueError("it needs address, name, ports, questions, per_second and seconds, and nothing else")
        address, ports, names = str(ipaddress.ip_address(str(order["address"]))), order["ports"], order["questions"]
        if not isinstance(ports, list) or not all(type(port) is int and 0 < port < 65536 for port in ports):
            raise ValueError("ports is a list of numbers from 1 to 65535")
        if names is not None and not (isinstance(names, list) and all(isinstance(name, str) and name in ALL for name in names)):
            raise ValueError("questions is null, or a list of questions that this program has")
        for key, most in (("per_second", 1000), ("seconds", 86400)):
            if type(order[key]) not in (int, float) or not 0 < order[key] <= most:
                raise ValueError(f"{key} is a number above 0 and at most {most}")
        return cls(address, _dns_name(order["name"]), sorted(set(ports)), None if names is None else set(names), order["per_second"], order["seconds"])


def _dns_name(name: object) -> str:
    """A name that can stand in a TLS hello and in a request. Anything else is no use there and is left out."""
    if not isinstance(name, str) or len(name) > 253 or not all(_LABEL.fullmatch(label) for label in name.split(".")):
        return ""
    return "" if re.fullmatch(r"[\d.]+", name) else name


def look(order: Order) -> dict:
    """First the ports that get a connect only. What they show decides how careful we are with the others."""
    pace = Pace(order.per_second, order.seconds)
    calm = scan(order.address, [port for port in order.ports if port in CALM], pace, at_once=_AT_ONCE, timeout=_CONNECT_SECONDS)
    open_kinds = {CALM[row["port"]] for row in calm if row["state"] == "open"}
    others = [port for port in order.ports if port not in CALM]
    answers = [_nothing_sent(row["port"], CALM[row["port"]], "these ports get a connect and nothing else", row["state"]) for row in calm]
    if INDUSTRIAL in open_kinds:
        note = "an industrial port is open here, so this address gets nothing else"
        ports = [*calm, *({"port": port, "state": "not asked"} for port in others)]
        return {"ports": ports, "answers": [*answers, *(_nothing_sent(port, _usual(port), note) for port in others)]}
    if open_kinds & _FRAGILE:
        note = "a licence server or a scheduler runs here, and its helpers listen on free ports: this one only got a connect"
        quiet = scan(order.address, [port for port in others if not usual(port)], pace, at_once=_AT_ONCE, timeout=_CONNECT_SECONDS)
        calm += quiet
        answers += [_nothing_sent(row["port"], UNKNOWN, note, row["state"]) for row in quiet]
        others = [port for port in others if usual(port)]

    def visit(port: int) -> tuple[str, list[dict]]:
        line = Line(order.address, port, pace, name=order.name)
        rows = ask_port(line, order.questions)
        return _port_state(line.reached, {row["state"] for row in rows}), rows

    with ThreadPoolExecutor(_AT_ONCE) as pool:
        for port, (state, rows) in zip(others, pool.map(visit, others)):
            calm.append({"port": port, "state": state})
            answers += rows
    answers += _by_packet(order, pace)
    return {"ports": sorted(calm, key=lambda row: row["port"]), "answers": sorted(answers, key=lambda row: row["port"])}


def _by_packet(order: Order, pace: Pace) -> list[dict]:
    """UDP is only asked when the order names the question: the relay of the cage carries TCP only."""
    return [ask_by_packet(order.address, name, port, pace) for name, ports in UDP.items() for port in ports if name in (order.questions or ())]


def _usual(port: int) -> str:
    return next(iter(usual(port)), UNKNOWN)


def _nothing_sent(port: int, service: str, note: str, state: str = "open") -> dict:
    """Why a port that is open got no question. When it is not open, that says enough."""
    state, note = ("not asked", note) if state == "open" else (state, "")
    return {"port": port, "service": service, "state": state, "fields": {}, "sent": [], "note": note}


def _port_state(reached: bool, states: set[str]) -> str:
    """What the port itself did. The relay takes every connection and hangs up when the port behind it is closed."""
    if reached:
        return "closed" if states == {"closed"} else "open"
    return next(state for state in ("silent", "closed", "not asked") if state in states)


def main() -> int:
    try:
        order = Order.read(sys.stdin.read(_MOST_ORDER))
    except (ValueError, RecursionError) as error:
        print(f"This order for questions cannot be used: {error}", file=sys.stderr)
        return 2
    json.dump(look(order), sys.stdout, ensure_ascii=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
