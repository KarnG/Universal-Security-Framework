"""The list of all questions. A question is a function that gets a `Line` and returns plain facts, never a verdict."""

from __future__ import annotations

import contextlib
import re
import struct
from collections.abc import Callable
from dataclasses import dataclass

from .line import Line, Trouble

ODD = (ValueError, LookupError, struct.error, RecursionError)  # what a parser raises when the other side sends nonsense


@dataclass(frozen=True)
class Question:
    """`tried` names the real program that it was tried on; empty when only a stand-in from the published protocol was there."""

    name: str
    ask: Callable[[Line], dict]
    over: str  # tcp, http or udp
    tried: str
    greeting: re.Pattern[bytes] | None  # what the service says before it is asked
    reply: re.Pattern[bytes] | None  # what it says to `GET / HTTP/1.0`, or to the question of another service
    page: Callable | None  # over http: whether a start page belongs to it

    @property
    def grade(self) -> str:
        return "real" if self.tried else "example"


ALL: dict[str, Question] = {}


def question(name: str, *, over: str = "tcp", tried: str = "", greeting: bytes = b"", reply: bytes = b"", page: Callable | None = None) -> Callable:
    """Registers a question. The usual ports stand under the same name in ports.yaml."""

    def register(ask: Callable[[Line], dict]) -> Callable[[Line], dict]:
        ALL[name] = Question(name, ask, over, tried, *(re.compile(rb"(?s)" + mark) if mark else None for mark in (greeting, reply)), page)
        return ask

    return register


def extra(*more: type[Exception]) -> contextlib.AbstractContextManager:
    """For what is only nice to know. When it fails, its field is missing and the main answer stays."""
    return contextlib.suppress(Trouble, *ODD, *more)
