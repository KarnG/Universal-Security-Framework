"""What is known about port numbers, read from ports.yaml once."""

from __future__ import annotations

from pathlib import Path

import yaml

INDUSTRIAL = "industrial"


def _spread(parts: list[int | str]) -> list[int]:
    """[515, "9100-9107"] as single numbers."""
    out: list[int] = []
    for part in parts:
        first, _, last = str(part).partition("-")
        out += range(int(first), int(last or first) + 1)
    return out


_FILE = yaml.safe_load((Path(__file__).parent / "ports.yaml").read_text(encoding="utf-8"))

STANDARD: list[int] = sorted({port for ports in _FILE["standard"].values() for port in ports})
CALM: dict[int, str] = {port: kind for kind, parts in _FILE["calm"].items() for port in _spread(parts)}
UDP: dict[str, list[int]] = _FILE["udp"]
TLS_FIRST: frozenset[int] = frozenset(_FILE["tls_first"])


def usual(port: int) -> list[str]:
    """The names of what usually answers there: questions, or services that we have no question for."""
    return [name for name, ports in _FILE["standard"].items() if port in ports]
