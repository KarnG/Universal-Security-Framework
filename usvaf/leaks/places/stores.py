"""Databases that need no password: Redis, only names, and MongoDB, a few entries of each collection."""

from __future__ import annotations

import json
from collections.abc import Iterator

from ...asking.line import NotThis
from ...asking.stores import _mongo_ask
from .walk import Cut, Name, Place, Refused

ENTRIES = 20


class Keys(Place):
    """Names with SCAN, never a value: reading one resets the clock that decides what Redis throws away."""

    def names(self) -> Iterator[Name]:
        self.line.open()
        mark = b"0"
        while True:
            del self.line.sent[:]
            self.line.send(b"*4\r\n$4\r\nSCAN\r\n$%d\r\n%s\r\n$5\r\nCOUNT\r\n$3\r\n500\r\n" % (len(mark), mark))
            head = self.line.until(b"\r\n", 1000)
            if head.startswith(b"-"):
                raise Refused("strangers may not list the keys")
            if head != b"*2\r\n":
                raise Cut("another answer than Redis gives")
            mark = self._text()
            for _ in range(int(self.line.until(b"\r\n", 100)[1:])):
                yield Name(self._text().decode("utf-8", "replace"))
            if mark == b"0" or not mark.isdigit():
                return

    def _text(self) -> bytes:
        size = int(self.line.until(b"\r\n", 100)[1:])
        if not 0 <= size <= 1_000_000:
            raise Cut("a name longer than it may be")
        return self.line.take(size + 2)[:-2]


class Collections(Place):
    """The first 20 entries of each collection, with a time limit for the server."""

    def names(self) -> Iterator[Name]:
        self.line.open()
        self._ask({"isMaster": 1, "$db": "admin"})
        for database in self._ask({"listDatabases": 1, "nameOnly": True, "$db": "admin"}).get("databases") or []:
            name = str(database.get("name"))
            if name in ("local", "config"):  # the product's own
                continue
            cursor = self._ask({"listCollections": 1, "nameOnly": True, "cursor": {"batchSize": 5000}, "$db": name}).get("cursor", {})
            self.more |= bool(cursor.get("id"))
            for row in cursor.get("firstBatch") or []:
                if isinstance(row, dict) and not str(row.get("name")).startswith("system."):
                    yield Name(f"{name}/{row['name']}")

    def read(self, name: Name, most: int) -> tuple[bytes, bool]:
        database, _, collection = name.path.partition("/")
        try:
            reply = self._ask({"find": collection, "limit": ENTRIES, "singleBatch": True, "maxTimeMS": 2000, "$db": database})
        except NotThis:
            self.line.close()  # more than we take: the rest of the answer stays there
            raise Cut("larger than the limit") from None
        return json.dumps(reply.get("cursor", {}).get("firstBatch"), ensure_ascii=False, indent=1).encode(), False

    def _ask(self, command: dict) -> dict:
        del self.line.sent[:]
        reply = _mongo_ask(self.line, command)
        if reply.get("ok") != 1:
            raise Refused("closed for strangers") if reply.get("code") in (13, 18) else Cut("the database gave an error")
        return reply


__all__ = ["Collections", "Keys"]
