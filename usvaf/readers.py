"""Raw answer to rows. Runs in the judge process only. A line that does not fit raises: a reader never skips silently."""

from __future__ import annotations

import base64
import json
import re
from typing import Any

MOST_ROWS = 500_000
Rows = list[dict[str, Any]]


class Odd(Exception):
    """The answer does not look like an answer to this question."""


def text(raw: str) -> Rows:
    return [{"text": raw}] if raw.strip() else []


def lines(raw: str) -> Rows:
    return [{"line": line.rstrip("\r")} for line in raw.split("\n") if line.strip()]


def keys(raw: str) -> Rows:
    """`name value`, `name=value` or `name: value`, one row for the whole answer. The first line of a name counts;
    `all.NAME` holds every value, for settings that may stand there more than once."""
    out: dict[str, Any] = {"all": {}}
    for row in lines(raw):
        line = row["line"].strip()
        if line.startswith(("#", ";")):
            continue
        fits = re.fullmatch(r"([A-Za-z0-9_][A-Za-z0-9_./-]*)(?:\s*[=:]\s*|\s+|$)(.*)", line)
        if not fits:
            raise Odd("a line that is no setting")
        name, value = fits[1], fits[2].strip()
        if len(value) > 1 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        out.setdefault(name, value)
        out["all"].setdefault(name, []).append(value)
    return [out] if len(out) > 1 else []


def table(raw: str) -> Rows:
    """Columns between tabs, named c0, c1 ... Every line has as many as the first."""
    out = [{f"c{i}": cell for i, cell in enumerate(row["line"].split("\t"))} for row in lines(raw)]
    if out and any(len(row) != len(out[0]) for row in out):
        raise Odd("lines with different numbers of columns")
    return out


def words(raw: str) -> Rows:
    """Columns between blanks, named w0, w1 ... Lines may differ."""
    return [{f"w{i}": cell for i, cell in enumerate(row["line"].split())} for row in lines(raw)]


def pairs(raw: str) -> Rows:
    """`Name=value Name=value` on each line, as `scontrol --oneliner` prints it. A value may hold blanks."""
    out = []
    for row in lines(raw):
        found = re.split(r"(?:^|\s)([A-Za-z][A-Za-z0-9_:/-]{0,60})=", row["line"])
        if len(found) < 3 or found[0].strip():
            raise Odd("a line that is no list of settings")
        out.append({name: value.strip() for name, value in zip(found[1::2], found[2::2])})
    return out


def passwd(raw: str) -> Rows:
    out = []
    for row in lines(raw):
        parts = row["line"].split(":")
        if len(parts) != 7 or not (parts[2].isdigit() and parts[3].isdigit()):
            raise Odd("a line that is no account")
        name, _, uid, gid, _, home, shell = parts
        stopped = shell.rsplit("/", 1)[-1] in ("nologin", "false", "sync", "shutdown", "halt")
        out.append({"name": name, "uid": int(uid), "gid": int(gid), "home": home, "shell": shell, "login": not stopped})
    return out


def group(raw: str) -> Rows:
    out = []
    for row in lines(raw):
        parts = row["line"].split(":")
        if len(parts) != 4 or not parts[2].isdigit():
            raise Odd("a line that is no group")
        out.append({"name": parts[0], "gid": int(parts[2]), "members": [m for m in parts[3].split(",") if m]})
    return out


def from_json(raw: str, where: str = "") -> Rows:
    """A list of objects is the rows, an object is one row. `where` names the list inside the answer; without it there
    the answer is odd, so that a changed product does not look empty."""
    try:
        value = json.loads(raw)
    except (ValueError, RecursionError):
        raise Odd("no JSON") from None
    for part in filter(None, where.split(".")):
        if not isinstance(value, dict) or part not in value:
            raise Odd(f"no `{where}` in the answer")
        value = value[part]
    if value is None:
        return []
    if where and not isinstance(value, (list, dict)):
        raise Odd(f"`{where}` is no list")
    rows = value if isinstance(value, list) else [value]
    if len(rows) > MOST_ROWS:
        raise Odd(f"more than {MOST_ROWS:,} rows")
    return [row if isinstance(row, dict) else {"value": row} for row in rows]


def ldif(raw: str) -> Rows:
    """One row per entry: `dn`, and under `a` each attribute in small letters with the list of its values."""
    out = []
    for block in re.split(r"\n\s*\n", raw.replace("\r", "").replace("\n ", "")):
        entry: dict[str, Any] = {"a": {}}
        for line in block.split("\n"):
            if not line or line.startswith("#") or line.startswith("version:"):
                continue
            name, sign, value = line.partition(":")
            if not sign:
                raise Odd("a line that is no attribute")
            if value.startswith(":"):
                value = base64.b64decode(value[1:].strip()).decode("utf-8", "replace")
            if name.lower() == "dn":
                entry["dn"] = value.strip()
            else:
                entry["a"].setdefault(name.lower(), []).append(value.strip())
        if "dn" in entry:
            out.append(entry)
        elif entry["a"]:
            raise Odd("an entry without a name")
    return out


READERS = {"text": text, "lines": lines, "keys": keys, "table": table, "words": words, "pairs": pairs, "passwd": passwd, "group": group, "ldif": ldif}
