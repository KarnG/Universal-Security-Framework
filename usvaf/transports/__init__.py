"""The only code that speaks to systems with a credential. One connection for each target, opened and closed by the gateway.

A connection sends the finished line of a question and returns `{state, code, bodies, why, cut}`:

    ok        an answer                       ended    a command ended with the number in `code`
    refused   the account may not ask this    absent   the product does not have this
    failed    no usable answer: timeout, connection, TLS

It never looks into an answer further than the protocol makes it.
"""

from __future__ import annotations

import socket
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any, Protocol

from ..manifest import Adapter, Question
from ..util import UsvafError

MOST_BYTES = 50_000_000


class SignInFailed(UsvafError):
    """The target said no to the credential, or showed a different key than before. It is not tried again."""


class NotReached(UsvafError):
    """Nobody answered."""


class Connection(Protocol):
    def ask(self, question: Question, line: str) -> dict: ...

    def close(self) -> None: ...


@dataclass
class Way:
    """How to get to one target. `address` is the one that the approval names; the name is only used to check the certificate."""

    host: str
    address: str
    port: int
    adapter: Adapter
    credential: dict | None = None
    pin: str = ""
    root: bool = False
    base: str = ""
    ca: str = ""
    seconds: float = 60
    options: dict = field(default_factory=dict)
    jump: Callable[[str, int], socket.socket] | None = None

    def connect(self) -> socket.socket:
        try:
            sock = self.jump(self.address, self.port) if self.jump else socket.create_connection((self.address, self.port), min(self.seconds, 10))
        except OSError as error:
            raise NotReached("not_reached", f"{self.host} port {self.port}: {_words(error)}") from None
        sock.settimeout(self.seconds)
        return sock


def _words(error: OSError) -> str:
    if isinstance(error, TimeoutError):
        return "no answer"
    return (error.strerror or type(error).__name__).lower()


def answer(state: str, *bodies: str, code: int = 0, why: str = "", cut: bool = False) -> dict:
    return {"state": state, "code": code, "bodies": list(bodies), "why": why, "cut": cut}


@contextmanager
def at_most(seconds: float, stop: Callable[[], Any]) -> Iterator[Callable[[], bool]]:
    """Ends an exchange after this time in all, however slowly the other side keeps talking. Yields whether it was late."""
    late = threading.Event()

    def ring() -> None:
        late.set()
        stop()

    timer = threading.Timer(seconds, ring)
    timer.daemon = True
    timer.start()
    try:
        yield late.is_set
    finally:
        timer.cancel()


def hang_up(sock: socket.socket) -> None:
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass


def connect(over: str, way: Way) -> Connection:
    """Loaded when it is needed, so that a missing library matters only to those who need it."""
    if over == "ssh":
        from .ssh import Ssh as kind
    elif over in ("rest", "cloudstack"):
        from .rest import Rest as kind
    elif over == "ldap":
        from .ldap import Ldap as kind
    elif over == "aws":
        from .aws import Aws as kind
    elif over == "snmp":
        from .snmp import Snmp as kind
    elif over == "tool":
        from .tool import Tool as kind
    else:
        raise UsvafError("no_way", f"nothing is asked over {over} with a login")
    return kind(way)
