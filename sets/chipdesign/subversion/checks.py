"""Judges for svnserve. What stands behind a # in svnserve.conf is what holds without the line, so a missing line is an answer."""

from __future__ import annotations

from usvaf.readers import Odd, lines
from usvaf.shared import listing
from usvaf.truth import Judged

read_listing = listing


def read_servers(raw: str) -> list[dict]:
    """The folder after -r, below which all repositories lie. Without -r it is the whole disk, and that is not looked through."""
    out = []
    for row in lines(raw):
        words = row["line"].split()
        if words[0].rpartition("/")[2] != "svnserve":
            raise Odd("a line that is no svnserve")
        root = next((value for sign, value in zip(words, words[1:]) if sign in ("-r", "--root")), None) or next((word[7:] for word in words if word.startswith("--root=")), None)
        port = next((value for sign, value in zip(words, words[1:]) if sign == "--listen-port"), None) or next((word[14:] for word in words if word.startswith("--listen-port=")), "3690")
        out.append({"root": root or "without -r", "port": int(port)})
    return out


def read_found(raw: str) -> list[dict]:
    out = []
    for row in lines(raw):
        if not row["line"].startswith("/") or not row["line"].endswith("/conf/svnserve.conf"):
            raise Odd("a line that is no svnserve.conf")
        folder = row["line"].rpartition("/")[0]
        out.append({"path": row["line"], "folder": folder, "repository": folder.rpartition("/")[0]})
    if not out:
        raise Odd("no repository, where svnserve hands some out")
    return out


def read_settings(raw: str) -> list[dict]:
    """One row for each file, with what holds when a line is missing."""
    out, part = {"anon": "read", "sasl": "false", "least": "0"}, ""
    known = {("general", "anon-access"): "anon", ("sasl", "use-sasl"): "sasl", ("sasl", "min-encryption"): "least"}
    for row in lines(raw):
        line = row["line"].strip()
        if line.startswith("["):
            part = line.strip("[] ")
            continue
        name, sign, value = line.partition("=")
        if not sign or not part:
            raise Odd("a line that is no setting")
        if (part, name.strip()) in known:
            out[known[part, name.strip()]] = value.strip()
    if not part:
        raise Odd("a file without [general]")
    return [out]


def fact_open(row, see) -> dict | None:
    """Whoever reaches the port has the whole repository, whatever the rights of its folder say."""
    if row["anon"] == "none":
        return None
    ports = {server["port"] for server in see.all("servers")}
    return {"host": see.one("target")["name"], "port": min(ports), "service": "svnserve", "gives": "data", "seen": f"anon-access = {row['anon']}", "places": [row["asked_for.repository"]]}


def svn_anonymous(row, see) -> Judged:
    if row["anon"] not in ("none", "read", "write"):
        raise ValueError("another word than none, read or write")
    return Judged(row["anon"] == "none", f"anon-access = {row['anon']}")


def svn_cleartext(row, see) -> Judged:
    sasl = row["sasl"].lower() in ("true", "yes", "on", "1")
    return Judged(sasl and int(row["least"]) >= 128, f"use-sasl = {row['sasl']}, min-encryption = {row['least']}")


def svn_passwords_readable(row, see) -> Judged:
    return Judged(not row["mode"] & 0o004, f"rights {row['mode'] & 0o7777:o}")
