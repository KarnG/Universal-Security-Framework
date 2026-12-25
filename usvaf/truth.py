"""What counts as true. A check cannot say "pass" by itself, and it cannot read a missing value as a good one."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field
from typing import Any, NamedTuple

FAIL, PASS, NOT_PROVED, NOT_APPLICABLE = "fail", "pass", "not proved", "does not apply"
PROVEN, TO_CONFIRM = "proven", "to confirm"
REAL, EXAMPLE = "real", "example"


class NotProved(Exception):
    """Something that is needed was not in the answer. The text says what."""


class Judged(NamedTuple):
    """What a check says about ONE row."""

    good: bool
    seen: object


class Row:
    """One thing that a target told us. There is no `get` and no default on purpose."""

    __slots__ = ("_data", "_name", "_note")

    def __init__(self, data: Mapping[str, Any], name: str, note: Callable[[str, bool], None] = lambda path, needed: None):
        self._data, self._name, self._note = data, name, note

    def __getitem__(self, path: str) -> Any:
        self._note(path, True)
        value = self._find(path)
        if value is None:
            raise NotProved(f"{self._name}: no value for {path}")
        return value

    def maybe(self, path: str) -> Any:
        """None when it is missing. The manifest has to list the field under `may_miss`."""
        self._note(path, False)
        return self._find(path)

    def _find(self, path: str) -> Any:
        value: Any = self._data
        for part in path.split("."):
            value = value.get(part) if isinstance(value, Mapping) else None
        return self._wrap(value, path)

    def _wrap(self, value: Any, path: str) -> Any:
        if isinstance(value, Mapping):
            return Row(value, f"{self._name}.{path}", lambda inner, needed: self._note(f"{path}.{inner}", needed))
        if isinstance(value, list):
            return [self._wrap(item, f"{path}.{number}") for number, item in enumerate(value)]
        return value

    def __iter__(self) -> Iterator[str]:
        """The names of the fields, for tables whose columns are data."""
        return iter(list(self._data))

    def keys(self) -> list[str]:
        """Together with [] this allows `{**row}`, which refuses a row with a value that is missing."""
        return list(self._data)

    def __repr__(self) -> str:
        return f"<row of {self._name}>"  # a value must not reach a message by accident


@dataclass
class Table:
    """All rows of one question or one derived table. `gaps` says why it may not be all of them."""

    name: str
    rows: list[Row] = field(default_factory=list)
    gaps: list[str] = field(default_factory=list)


class See:
    """What a check may look up besides its own row."""

    def __init__(self, tables: Mapping[str, Table]):
        self._tables = tables

    def all(self, name: str, /, **match: Any) -> list[Row]:
        """Every row that fits. An incomplete list, or a row that cannot be compared, proves nothing."""
        table = self._tables[name]
        if table.gaps:
            raise NotProved(f"{name}: {table.gaps[0]}")
        return [row for row in table.rows if all(row[key] == value for key, value in match.items())]

    def one(self, name: str, /, **match: Any) -> Row:
        found = self.all(name, **match)
        if len(found) != 1:
            raise NotProved(f"{name}: {len(found) or 'nothing'} found where one was expected")
        return found[0]

    def part(self, name: str, about: str, /, **match: Any) -> list[Row]:
        """Like `all`, for a question that was asked once for each thing. `about` is the thing (a region, a user) that filled the line.
        A gap about another thing does not matter here: one region that refuses must not hide what is known about the others."""
        for gap in self._tables[name].gaps:
            told = re.match(r"\w+ for (.+?): ", gap)
            if not told or about in told[1].split(" "):
                raise NotProved(f"{name}: {gap}")
        return [row for row in self._tables[name].rows if all(row[key] == value for key, value in match.items())]

    def some(self, name: str, /, **match: Any) -> list[Row]:
        """What was seen, complete or not. A hit proves something, silence does not."""
        return [row for row in self._tables[name].rows if all(row.maybe(key) == value for key, value in match.items())]


@dataclass(frozen=True)
class Opinion:
    """What came of one row: good, bad, or not judged (`good` is None and `why` says why)."""

    object: str
    good: bool | None
    seen: str = ""
    why: str = ""


@dataclass
class Verdict:
    verdict: str
    sure: str = PROVEN
    bad: list[Opinion] = field(default_factory=list)
    good: int = 0
    open: list[str] = field(default_factory=list)


def decide(opinions: list[Opinion], gaps: list[str], *, grade: str, empty: str = "", shown: bool = False) -> Verdict:
    """The only place where a verdict is made. `empty` is what the manifest says about a list without rows,
    `shown` whether something known, asked the same way, was seen."""
    bad = [o for o in opinions if o.good is False]
    good = sum(o.good is True for o in opinions)
    open_ = [f"{o.object}: {o.why}" if o.object else o.why for o in opinions if o.good is None] + gaps
    if bad:
        return Verdict(FAIL, PROVEN if grade == REAL else TO_CONFIRM, bad, good, open_)
    if open_:
        return Verdict(NOT_PROVED, good=good, open=open_)
    if not good:
        if empty == "na":
            return Verdict(NOT_APPLICABLE)
        if not (empty and shown):
            return Verdict(NOT_PROVED, open=["nothing was seen, and nothing shows that it would have been seen"])
    if grade != REAL:
        return Verdict(NOT_PROVED, good=good, open=["it looks good, but this check was only tried on a maker's example"])
    return Verdict(PASS, good=good)


def finding_key(asset: str, cls: str, thing: str) -> str:
    """The same fault seen by two sources has one key. The lengths keep "a|b" and "a", "b" apart."""
    parts = (asset, cls, thing)
    return hashlib.sha256("|".join(f"{len(p)}:{p}" for p in parts).encode("utf-8", "replace")).hexdigest()[:12]
