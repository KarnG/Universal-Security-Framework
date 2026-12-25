"""Judges for the folders of projects. The folders above them count only as doors: one that is closed keeps everybody out."""

from __future__ import annotations

import re

from usvaf.readers import Odd, lines
from usvaf.shared import listing
from usvaf.truth import Judged, NotProved

read_listing = listing
WIDE = {"users", "staff", "everyone", "everybody", "all", "nogroup", "nobody", "domain users", "domänen-benutzer"}


def read_access_list(raw: str) -> list[dict]:
    """What the list gives to others: here, and by default to what is made inside. `default` is None when there is no default."""
    out: dict = {"other": None, "default": None}
    for row in lines(raw):
        line = row["line"].split("#")[0].strip()
        fits = re.fullmatch(r"(default:)?(user|group|mask|other):(\d*):([r-][w-][x-])", line)
        if line and not fits:
            raise Odd("a line that is no entry of an access list")
        if line and fits[2] == "other":
            out["default" if fits[1] else "other"] = fits[4]
    if out["other"] is None:
        raise Odd("an access list without others")
    return [{"other": out["other"], "default": out["default"] or "no default"}]


def read_umask(raw: str) -> list[dict]:
    out = []
    for row in lines(raw):
        fits = re.fullmatch(r"(/[^:]+):\s*(?:umask|UMASK)\s+([0-7]{1,4})\s*(?:[#;].*)?", row["line"])
        if not fits:
            raise Odd("a umask that is no number")
        out.append({"file": fits[1], "umask": int(fits[2], 8)})
    return out


def _is_project(path: str, see) -> bool:
    """The folder of the data itself, and not one of those above it."""
    return not any(other["path"].startswith(path.rstrip("/") + "/") for other in see.all("places"))


def prj_others(row, see) -> Judged | None:
    path = row["asked_for.path"]
    if not _is_project(path, see):
        return None
    if not row["mode"] & 0o007:
        return Judged(True, f"rights {row['mode']:o}")
    above = [other for other in see.all("folders") if path.startswith(other["path"].rstrip("/") + "/")]
    closed = [other["path"] for other in above if other["kind"] == "d" and not other["mode"] & 0o001]
    return Judged(bool(closed), f"rights {row['mode']:o}" + (f", but {closed[0]} is closed" if closed else ""))


def prj_no_setgid(row, see) -> Judged | None:
    if not _is_project(row["asked_for.path"], see):
        return None
    if row["kind"] != "d":
        raise NotProved("it is no folder but a link or a file")
    return Judged(bool(row["mode"] & 0o2000), f"rights {row['mode']:o}")


def prj_wide_group(row, see) -> Judged | None:
    if not _is_project(row["asked_for.path"], see):
        return None
    names = [group["name"] for group in see.all("groups", gid=row["gid"])]
    if not names:
        raise NotProved(f"no group has the number {row['gid']} here")
    return Judged(not any(name.lower().rpartition("\\")[2].partition("@")[0] in WIDE for name in names), f"group {', '.join(names)}")


def prj_others_by_default(row, see) -> Judged | None:
    if not _is_project(row["asked_for.path"], see):
        return None
    return Judged(row["default"] in ("no default", "---"), f"default for others: {row['default']}")


def prj_umask(row, see) -> Judged:
    return Judged(row["umask"] & 0o007 == 0o007, f"umask {row['umask']:03o}")
