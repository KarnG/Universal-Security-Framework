"""The rows that adapters hand over, checked against facts.yaml. A row that cannot be used becomes a gap, never silence."""
from __future__ import annotations

import ipaddress
from collections import defaultdict
from functools import lru_cache
from pathlib import Path

import yaml

MOST_ROWS, MOST_TEXT, MOST_LIST, MOST_NUMBER, DEEPEST = 3_000_000, 4096, 200_000, 2**32, 100
Row = dict
IPV6 = ".ipv6-literal.net"


@lru_cache(maxsize=1)
def declared() -> dict:
    """facts.yaml is part of the program, so reading it once is enough."""
    return yaml.safe_load((Path(__file__).parent / "facts.yaml").read_text(encoding="utf-8"))


def _fits(value: object, wanted: str) -> bool:
    if wanted == "text":
        return isinstance(value, str) and 0 < len(value) <= MOST_TEXT
    if wanted == "number":
        return isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= MOST_NUMBER
    if wanted == "yesno":
        return isinstance(value, bool)
    return isinstance(value, list) and len(value) <= MOST_LIST and all(_entry(v) for v in value)


def _entry(value: object) -> bool:
    """A list holds texts, or pairs [number, bits] in an ACL."""
    if isinstance(value, (list, tuple)):
        return len(value) == 2 and all(_fits(v, "number") for v in value)
    return _fits(value, "text")


def without_colons(server: str) -> str:
    """An IPv6 address as Windows writes it in a path: 2001-db8--5.ipv6-literal.net. So the first colon of a place always ends the server."""
    try:
        address = ipaddress.IPv6Address(server.strip("[]").partition("%")[0])
    except ValueError:
        return server
    return str(address.ipv4_mapped or address).replace(":", "-") + ("" if address.ipv4_mapped else IPV6)


def tidy(place: str) -> str | None:
    """SERVER:/a//b/ and SERVER:/a/b are one place, and so are [2001:db8::5]:/a and 2001:db8:0::5:/a. None: this is no place."""
    server, colon, path = place.partition(":/")
    server, path = without_colons(server), f"/{path}"
    if ":" in server:
        return None
    parts = [p for p in path.split("/") if p and p != "."]
    if not server or not colon or not path.startswith("/") or ".." in parts or len(parts) > DEEPEST:
        return None
    return f"{server.lower()}:/{'/'.join(parts)}"


class Tables:
    """`rows` are complete, `gaps` say that something was not read, `loose` keeps what joined with nothing."""

    def __init__(self, facts: dict[str, list[Row]]):
        self.rows: dict[str, list[Row]] = {name: [] for name in declared() if name != "ways"}
        self.gaps: dict[str, list[Row]] = {name: [] for name in self.rows}
        self.loose: dict[str, set[str]] = defaultdict(set)
        if sum(len(rows) for rows in facts.values()) > MOST_ROWS:
            raise ValueError(f"More than {MOST_ROWS:,} facts. Split the company into parts and ask for each.")
        for name, rows in facts.items():
            if name not in self.rows:
                self.loose["unknown tables"].add(str(name)[:80])
                continue
            fields = {**declared()[name]["must"], **declared()[name].get("may", {})}
            for row in rows:
                self._take(name, row, fields)

    def _take(self, name: str, row: Row, fields: dict) -> None:
        clean = {k: v for k, v in row.items() if v is not None and k in fields and _fits(v, fields[k])}
        clean.update({k: None for k in fields if k in row and row[k] is None})
        # A mount row has a field `at` of its own, the folder where it is mounted. There the computer says who answered.
        clean["at"], clean["asked_as"] = str(row.get("at") or "")[:MOST_TEXT], str(row.get("asked") or "")[:MOST_TEXT]
        clean["from"] = str(row.get("host") or "")[:200] if name == "mount" else clean["at"][:200]
        wrong = [k for k, v in row.items() if v is not None and k in fields and k not in clean]
        for key in ("place", "copy"):
            if clean.get(key):
                clean[key] = tidy(clean[key])
                wrong += [key] if clean[key] is None else []
        missing = [k for k in declared()[name]["must"] if clean.get(k) is None]
        if wrong or (missing and not row.get("gap")):
            self.loose["rows that could not be used"].add(f"{name}: {', '.join(sorted({*wrong, *missing}))} is missing or has a wrong form")
        if row.get("gap") or wrong or missing:
            clean["gap"] = str(row.get("gap") or f"the {name} row was not complete")[:300]
            self.gaps[name].append(clean)
        else:
            self.rows[name].append(clean)
