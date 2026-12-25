"""Judges for Perforce P4. A setting that is not in the start line may come from the environment of the server, so it is unknown."""

from __future__ import annotations

import re

from usvaf.readers import Odd, lines
from usvaf.shared import listing
from usvaf.truth import Judged, NotProved

read_listing = listing


def read_servers(raw: str) -> list[dict]:
    out = []
    for row in lines(raw):
        user, _, rest = row["line"].strip().partition(" ")
        words = rest.split()
        if not words or words[0].rpartition("/")[2] != "p4d":
            raise Odd("a line that is no p4d")
        after = dict(zip(words, [*words[1:], ""]))
        out.append({"user": user, "root": after.get("-r") or "without -r", "port": after.get("-p") or None})
    return out


def read_release(raw: str) -> list[dict]:
    """`Rev. P4D/LINUX26X86_64/2025.2/2900001 (2025/12/05).`"""
    found = re.findall(r"^Rev\. P4D/[^/\s]+/(\d{4})\.(\d+)(?:\.[^/\s]*)?/\d+ ", raw, re.M)
    if len(found) != 1:
        raise Odd("no release")
    return [{"year": int(found[0][0]), "number": int(found[0][1])}]


def p4_old_defaults(row, see) -> Judged:
    release = see.one("release")
    return Judged((release["year"], release["number"]) >= (2026, 1), f"release {release['year']}.{release['number']}")


def p4_folder_open(row, see) -> Judged:
    if row["kind"] != "d":
        raise NotProved("it is no folder but a link or a file")
    return Judged(not row["mode"] & 0o007, f"rights {row['mode'] & 0o7777:o}")


def p4_root(row, see) -> Judged:
    return Judged(row["user"] not in ("root", "0"), f"runs as {row['user']}")


def p4_cleartext(row, see) -> Judged:
    return Judged(row["port"].lower().startswith("ssl"), f"port {row['port']}")
