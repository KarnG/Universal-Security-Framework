"""What the questions to open ports send, in a form that people can read before a run."""

from __future__ import annotations

import functools
import re
from pathlib import Path

from ..util import load_yaml

EVERY = "every port"


@functools.cache
def sent() -> dict[str, list[str]]:
    return load_yaml(Path(__file__).with_name("sent.yaml"))


def plain_form(record: str) -> str:
    """The record of a run in the form of the list: a web request without its headers, a named message without its bytes, Redis without its lengths."""
    if web := re.match(r"([A-Z]+ /\S*) HTTP/1\.1 \| ", record):
        body = record.partition(" |  | ")[2]
        return f"{web[1]} {body}".strip()
    if re.match(r"\*\d+ \| ", record):
        return " ".join(part for part in record.split(" | ") if not re.fullmatch(r"[*$]\d+", part))
    return re.sub(r": hex [0-9a-f]+(\.\.\. \(\d+ bytes\))?$", "", record)


def listed(name: str, record: str) -> bool:
    """Whether a message that went out stands in the list."""
    form = plain_form(record)
    lines = [re.sub(r" \((the name of one|without a body).*", "", line) for line in (*sent()[EVERY], *sent().get(name, ()))]
    return any(re.fullmatch(".*".join(re.escape(part) for part in line.split("...")), form) for line in lines)
