"""Answers that somebody else collected: the configuration of a switch, or the file that a script on a Windows server wrote.

Nothing is sent. A file is either one text, which answers the question `all`, or a collection as JSON:

    {"usvaf": 1, "made": "2026-12-25T10:00:00Z", "of": "name", "answers": {"the line of a question": {"out": "text", "code": 0}}}
"""

from __future__ import annotations

import datetime as dt
import json
import os
import stat
from collections.abc import Iterable
from pathlib import Path

from .config import DEPTHS, Target
from .manifest import Adapter
from .transports import MOST_BYTES, answer
from .util import UsvafError, plain

ALL = "all"
OLD = 30        # days after which a good answer no longer proves how things are today


class Evidence:
    """Stands where a signed-in session stands for the other products."""

    def __init__(self, target: Target, adapter: Adapter, depth: str, folder: Path, today: dt.datetime):
        self.adapter, self.depth, self.classes = adapter, depth, set(target.classes)
        path = Path(target.file).expanduser()
        text, written = _read(path if path.is_absolute() else folder / path)
        self.answers, made = _collection(text)
        self.made = made or written
        self.days = (today - self.made).days
        if self.made > today + dt.timedelta(days=1):
            raise UsvafError("odd_file", "the file says that it was made in the future, so its age is unknown")

    @property
    def old(self) -> bool:
        return self.days > OLD

    def left_out(self) -> set[str]:
        return {q.name for q in self.adapter.questions.values() if (q.only and not q.only & self.classes) or DEPTHS.index(q.depth) > DEPTHS.index(self.depth)}

    def ask(self, name: str, lines: Iterable[str]) -> dict[str, dict]:
        return {line: self.answers.get(line) or answer("failed", why="this answer is not in the file") for line in lines}

    @staticmethod
    def next(name: str, line: str, before: dict, mark: str) -> dict:
        return {**before, "cut": True, "why": "the file holds only the first page"}


def open_file(path: Path, most: int = MOST_BYTES) -> tuple[bytes, dt.datetime]:
    """What is in a file that somebody brought, and when it was written. A link or a device is not opened."""
    try:
        handle = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError as error:
        raise UsvafError("no_file", f"{path}: {(error.strerror or 'cannot be read').lower()}") from None
    about = os.fstat(handle)
    if not stat.S_ISREG(about.st_mode) or about.st_size > most:
        os.close(handle)
        raise UsvafError("odd_file", f"{path} is no ordinary file, or larger than {most // 1_000_000} MB")
    with os.fdopen(handle, "rb") as file:
        return file.read(most), dt.datetime.fromtimestamp(about.st_mtime, dt.timezone.utc)


def _read(path: Path) -> tuple[str, dt.datetime]:
    """PowerShell and some terminal programs write UTF-16."""
    data, written = open_file(path)
    kind = "utf-16" if data[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig"
    text = data.decode(kind, "replace")
    if not text.strip():
        raise UsvafError("odd_file", f"{path} is empty")
    return text, written


def _collection(text: str) -> tuple[dict[str, dict], dt.datetime | None]:
    try:
        given = json.loads(text)
    except (ValueError, RecursionError):
        given = None
    if not isinstance(given, dict) or "usvaf" not in given:
        return {ALL: answer("ok", text)}, None
    try:
        made = dt.datetime.fromisoformat(given["made"].replace("Z", "+00:00"))
        rows = {str(line): _one(row) for line, row in given["answers"].items()}
        if made.tzinfo is None:
            raise ValueError
    except (KeyError, ValueError, TypeError, AttributeError):
        raise UsvafError("odd_file", "the collection is damaged: collect it again") from None
    return rows, made


def _one(row: dict) -> dict:
    code = row["code"]
    if not isinstance(row["out"], str) or type(code) is not int:
        raise TypeError
    return answer("ended" if code else "ok", row["out"], code=code, why=plain(str(row.get("why", "")), 200), cut=row.get("cut") is True)
