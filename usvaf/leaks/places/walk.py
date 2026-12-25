"""What every open place has in common: limits, the order of work, and what is told afterwards. Never a value.

A place gives names and the first bytes of a file. This module decides which files are opened, and hands the bytes to the same judge
that reads home directories. The bytes stay in the memory of this process.
"""

from __future__ import annotations

import random
import signal
import time
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass, field

from ...asking.line import Closed, Cut, Line, NotAsked, Pace, Silent, Trouble, connect
from .. import look

NAMES = 20_000          # names of one place that are listed
RANKED, RANDOM = 200, 100  # files that are opened: the most telling names, and some by chance
FIRST_BYTES = 256 * 1024
WHOLE_BYTES = 5_000_000  # an Office file or a PDF makes sense only as a whole
PACKED = {"docx", "docm", "xlsx", "xlsm", "pptx", "odt", "ods", "odp", "pdf", "doc", "xls", "ppt", "msg", "zip", "sqlite", "sqlite3", "db"}
PLACE_BYTES = 100_000_000
PLACE_SECONDS = 900
PAUSE = 0.2             # seconds from one file to the next: slower than a person who clicks
REQUESTS = 25           # in a second, on all connections of this program together
CLOSED_DOORS = 10       # so many refusals in a place, and we leave
MOST_ROWS = 500

SECRET = {"password", "password list", "token", "private key", "private key with passphrase", "password hash", "key container", "password database", "Kerberos key file"}


ODD = "an answer that does not follow the rules"


class Refused(Trouble):
    """The place says no. Nothing is tried a second time or in another way."""

    state = "closed"


TURNS = Pace(REQUESTS, 100_000)


class LongLine(Line):
    """The same careful connection with limits for a whole place and not for one question, and a brake for each request."""

    def send(self, data: bytes, says: str = "") -> None:
        TURNS.wait()
        super().send(data, says)

    def begin(self) -> None:
        super().begin()
        self._end, self._bytes, self._connections = min(time.monotonic() + PLACE_SECONDS, self.pace.end), PLACE_BYTES, NAMES

    def beside(self, port: int) -> LongLine:
        return LongLine(self.address, port, self.pace, name=self.name)

    def data(self, port: int, door: int) -> LongLine:
        """A second connection to a port that the server names while we talk, as FTP does. `door` is where the relay takes such wishes."""
        other = LongLine(self.address, port, self.pace, name=self.name)
        self.pace.wait()
        try:
            other._socket = connect(self.address, door or port, 10)
            if door:
                other._socket.sendall(port.to_bytes(2, "big"))
        except TimeoutError:
            raise Silent("no answer to a connect") from None
        except OSError:
            raise Closed("the connection was refused") from None
        return other


@dataclass
class Name:
    path: str
    size: int | None = None  # None when the list does not say it


@dataclass
class Place:
    """One share, folder, bucket or database. The clients of each protocol fill in the two methods."""

    kind: str
    label: str
    line: Line
    names_only: str = ""     # why nothing is opened here
    doors: int = 0           # closed doors so far
    more: bool = False       # there are more names than we listed: a list was cut, not understood, or not given
    notes: list[str] = field(default_factory=list)

    def names(self) -> Iterator[Name]:
        raise NotImplementedError

    def read(self, name: Name, most: int) -> tuple[bytes, bool]:
        """The first bytes, and whether that is all of it."""
        raise NotImplementedError

    def shut(self) -> None:
        """One closed door inside of an open place. It is noted and left alone."""
        self.doors += 1
        if self.doors >= CLOSED_DOORS:
            raise Refused("too many closed doors, so we left")

    def leave(self) -> None:
        self.line.close()


def visit(place: Place, scan: look.Scan, seconds: float = PLACE_SECONDS) -> dict:
    """The names first, then a look into the files that are worth it."""
    began, unread, rows, bytes_, opened, parts = time.monotonic(), Counter(), [], 0, 0, 0
    out = {"kind": place.kind, "label": place.label, "state": "looked", "note": ""}
    names: list[Name] = []
    try:
        for name in place.names():
            names.append(name)
            if len(names) >= NAMES or time.monotonic() - began > seconds / 2:
                place.more = True
                break
    except Exception as error:  # noqa: BLE001 - a stranger's answer must not end the look at the other places
        out["note"] = str(error) if isinstance(error, Trouble) else ODD
        if not names:
            place.leave()
            return out | {"state": "closed" if isinstance(error, Refused) else "not looked", "names": 0, "opened": 0, "rows": []}
        place.more = True
    last, (chosen, by_chance) = 0.0, ([], 0) if place.names_only else choose(names)
    try:
        for name in chosen:
            if bytes_ >= PLACE_BYTES or time.monotonic() - began > seconds:
                out["note"] = "the time or the amount for one place was used up"
                break
            time.sleep(max(0.0, last + PAUSE - time.monotonic()))
            last = time.monotonic()
            try:
                raw, whole = place.read(name, _most(name))
            except Cut:
                unread["could not be read"] += 1
                continue
            except Trouble:
                raise
            except Exception:  # noqa: BLE001 - as above
                unread["could not be read"] += 1
                place.line.close()  # whatever is left of that answer belongs to no other question
                continue
            opened, bytes_, parts = opened + 1, bytes_ + len(raw), parts + (not whole)
            found, reason = judge(scan, f"{place.label}/{name.path.lstrip('/')}", raw, whole)
            unread.update([reason] if reason else [])
            rows += found
    except Trouble as trouble:
        out["note"] = str(trouble)
    place.leave()
    if place.names_only:
        rows, out["note"] = judge_names(place, names), place.names_only
    order = {"certain": 0, "likely": 1, "look": 2}
    best = {}
    for row in sorted(rows, key=lambda r: order[r["sure"]]):
        best.setdefault((row["place"], row["kind"]), row)
    rows = list(best.values())
    return out | {"names": len(names), "more_names": place.more, "names_only": bool(place.names_only), "opened": opened, "parts": parts, "by_chance": min(by_chance, opened), "bytes": bytes_, "closed": place.doors,
                  "unread": dict(unread), "rows": rows[:MOST_ROWS], "more_rows": max(0, len(rows) - MOST_ROWS), "seconds": round(time.monotonic() - began)}


def _most(name: Name) -> int:
    return WHOLE_BYTES if name.path.rsplit(".", 1)[-1].lower() in PACKED else FIRST_BYTES


def score(name: Name, scan: look.Scan) -> int:
    return look.named_score(look.context(scan, f"x/{name.path.lstrip('/')}"), f"x/{name.path.lstrip('/')}", name.size or 0)


def choose(names: list[Name]) -> tuple[list[Name], int]:
    """The best names, then some by chance. Only those by chance say something about all the others."""
    worth = [name for name in names if name.size != 0]
    if len(worth) <= RANKED + RANDOM:
        return sorted(worth, key=lambda n: -score(n, SCAN)), 0
    worth.sort(key=lambda n: -score(n, SCAN))
    return worth[:RANKED] + random.SystemRandom().sample(worth[RANKED:], RANDOM), RANDOM


SCAN = look.Scan()


def judge(scan: look.Scan, rel: str, raw: bytes, whole: bool) -> tuple[list[dict], str | None]:
    signal.signal(signal.SIGALRM, look.stop_file)
    signal.setitimer(signal.ITIMER_REAL, look.LIMITS["file_seconds"] + 5)
    try:
        rows, reason = look.judge_bytes(scan, rel, raw, whole)
    except look.TooSlow:
        rows, reason = [], "took longer than the limit"
    except Exception:  # noqa: BLE001 - a file that our own code stumbles over is a file that was not read
        rows, reason = [], "this program stumbled over it"
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
    for row in rows:
        row.pop("_same", None)
    return rows, reason


SESSIONS = look.re.compile(r"(?i)(?:^|[:/._-])(?:sess(?:ion)?s?|tokens?|auth|jwt|refresh|csrf|oauth|login|password|passwd|secrets?|credentials?|api_?keys?)(?:[:/._-]|$)")


def judge_names(place: Place, names: list[Name]) -> list[dict]:
    """For places where only names are listed. A name can hold a token itself, so only its beginning is told."""
    groups = Counter()
    for name in names:
        if match := SESSIONS.search(name.path):
            groups[look.printable(name.path[: match.end()].rstrip(":/._-"))] += 1
    return [{"place": f"{place.label}/{group}*", "kind": "token", "how": "names that belong to sign-ins or secrets", "sure": "likely", "count": count} for group, count in groups.most_common(50)]


__all__ = ["Closed", "Cut", "LongLine", "Name", "NotAsked", "Pace", "Place", "Refused", "Silent", "Trouble", "visit"]
