"""Judges for FlexNet. Every setting here is a word of the start line, the licence file or the options file."""

from __future__ import annotations

import re

from usvaf.readers import Odd, lines
from usvaf.shared import listening, listing
from usvaf.truth import Judged, NotProved

read_listing = listing
read_listening = listening


def read_managers(raw: str) -> list[dict]:
    """One row for each licence file of each manager. Without -c the file comes from a variable that nobody else sees: `file` stays empty."""
    out = []
    for row in lines(raw):
        user, _, rest = row["line"].strip().partition(" ")
        words = rest.split()
        program = next((word.rpartition("/")[2] for word in words if word.rpartition("/")[2] in ("lmgrd", "lmadmin")), "")
        if not program:
            raise Odd("a line that is no licence manager")
        given = [value for sign, value in zip(words, words[1:]) if sign == "-c"]
        files = [name for value in given for name in value.split(":") if name and "@" not in name]
        off = {value for sign, value in zip(words, words[1:]) if sign == "-x"}
        for name in files or [None]:
            out.append({"user": user, "program": program, "file": name, "folder": name.rpartition("/")[0] or None if name else None, "local": "-local" in words, "off": sorted(off)})
    return out


def read_licence(raw: str) -> list[dict]:
    out = []
    for row in lines(raw):
        words = row["line"].split()
        if words[-1].endswith("\\"):
            raise Odd("a line that goes on in the next one, which was not read")
        if words[0].upper() in ("SERVER", "USE_SERVER"):
            continue
        if words[0].upper() not in ("VENDOR", "DAEMON"):
            raise Odd("a line that we did not ask for")
        if len(words) < 2:
            raise Odd("a VENDOR line without a name")
        named = {word.partition("=")[0].upper(): word.partition("=")[2] for word in words[2:] if "=" in word}
        plain = [word for word in words[2:] if "=" not in word]
        daemon = plain[0] if plain and plain[0].startswith("/") else None
        rest = plain[1:] if daemon else plain
        port = named.get("PORT") or next((word for word in rest if word.isdigit()), "0")
        out.append({"vendor": words[1], "daemon": daemon, "options": named.get("OPTIONS") or next((word for word in rest if word.startswith("/")), None), "port": port})
    if not out:
        raise Odd("a licence file without a VENDOR line")
    return out


def read_borrow(raw: str) -> list[dict]:
    if any(not re.fullmatch(r"BORROW(=\d+)?", row["line"].strip(), re.I) for row in lines(raw)):
        raise Odd("a word that we did not ask for")
    return lines(raw)


def read_options(raw: str) -> list[dict]:
    """`FILE:LINE`, as grep -H writes it."""
    out = []
    for row in lines(raw):
        path, sign, line = row["line"].partition(":")
        if not sign or not path.startswith("/") or not line.split():
            raise Odd("a line that is no option")
        out.append({"file": path, "word": line.split()[0].upper()})
    return out


def vendors(row, see) -> dict:
    return {"vendor": row["vendor"], "options": row.maybe("options"), "port": row["port"], "file": row["asked_for.file"]}


def flx_root(row, see) -> Judged:
    return Judged(row["user"] not in ("root", "0"), f"runs as {row['user']}")


def flx_anybody_stops(row, see) -> Judged | None:
    if row["program"] != "lmgrd":
        return None
    said = ["-local"] if row["local"] else [f"-x {word}" for word in row["off"]]
    return Judged(row["local"] or "lmdown" in row["off"], f"start line with {', '.join(said) or 'neither -local nor -x'}")


def flx_web(row, see) -> Judged | None:
    """Only the ports of lmadmin that are no licence port: it takes 27000 to 27009 for that."""
    if not row["programs"]:
        raise NotProved(f"the server did not say which program listens on {row['at']}")
    if "lmadmin" not in row["programs"] or 27000 <= row["port"] <= 27009:
        return None
    return Judged(row["only_here"], f"lmadmin listens on {row['at']}")


def _others_write(row, see) -> Judged | None:
    if row["kind"] == "l":
        raise ValueError("a link, whose own rights say nothing")
    return Judged(not row["mode"] & 0o002, f"rights {row['mode'] & 0o7777:o}")


flx_writable_file = flx_writable_options = flx_writable_daemon = _others_write


def flx_everybody_borrows(row, see) -> Judged | None:
    if not see.all("borrowed", **{"asked_for.file": row["file"]}):
        return None         # no licence in this file can be borrowed
    own = re.compile(rf"(^|/){re.escape(row['vendor'])}\.opt$")     # where the daemon looks when the VENDOR line names no options file
    rules = [rule for rule in see.all("options") + see.all("beside") if (rule["file"] == row["options"] if row.maybe("options") else own.search(rule["file"]))]
    who = [rule for rule in rules if rule["word"] == "INCLUDE_BORROW"]
    return Judged(bool(who), f"{len(who)} lines with INCLUDE_BORROW")


def flx_any_port(row, see) -> Judged:
    return Judged(row["port"] != "0", f"PORT={row['port']}" if row["port"] != "0" else "no PORT=")
