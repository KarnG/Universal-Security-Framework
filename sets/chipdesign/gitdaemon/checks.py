"""Judges for `git daemon`. What it hands out needs no account, so the only questions are what that is, and who gets to the port."""

from __future__ import annotations

from usvaf.readers import Odd, lines
from usvaf.shared import listening
from usvaf.truth import Judged, NotProved

read_listening = listening


def read_servers(raw: str) -> list[dict]:
    """The folder that it serves. Several folders, or none, are not looked through: then `root` is no path, and the question says so."""
    out = []
    for row in lines(raw):
        words = row["line"].split()
        if words[0].rpartition("/")[2] != "git-daemon":
            raise Odd("a line that is no git daemon")
        folders = [word for word in words[1:] if word.startswith("/")]
        base = next((word.partition("=")[2] for word in words if word.startswith("--base-path=")), None)
        out.append({"root": base or (folders[0] if len(folders) == 1 else "no single folder"), "options": [word for word in words[1:] if word.startswith("-")]})
    return out


def read_marked(raw: str) -> list[dict]:
    found = [row["line"].rpartition("/") for row in lines(raw)]
    if any(not folder.startswith("/") for folder, _, _ in found):
        raise Odd("a line that is no whole path")
    return [{"repository": folder} for folder, _, name in found if name == "git-daemon-export-ok"]


def _open(see, place: str, seen: str) -> dict | None:
    ports = [port for port in see.all("listening") if "git-daemon" in port["programs"]]
    if ports and all(port["only_here"] for port in ports):
        return None
    return {"host": see.one("target")["name"], "port": ports[0]["port"] if ports else 9418, "service": "git daemon", "gives": "data", "seen": seen, "places": [place]}


def fact_open(row, see) -> dict | None:
    """Whoever reaches the port has the whole repository, whatever the rights of its folder say."""
    return _open(see, row["repository"], "git-daemon-export-ok")


def fact_open_all(row, see) -> dict | None:
    if "--export-all" not in row["options"]:
        return None
    if not row["root"].startswith("/"):
        raise NotProved("it hands out more than one folder")
    return _open(see, row["root"], "--export-all")


def gitd_open(row, see) -> Judged:
    ports = [port for port in see.all("listening") if "git-daemon" in port["programs"]]
    if not ports:
        raise NotProved("the server did not say where git daemon listens. It may be started for each call, by systemd or inetd")
    open_ = [port["at"] for port in ports if not port["only_here"]]
    return Judged(not open_, f"handed out at {open_[0]}" if open_ else "handed out to this server itself only")


def gitd_all(row, see) -> Judged:
    return Judged("--export-all" not in row["options"], f"start line {'with' if '--export-all' in row['options'] else 'without'} --export-all")


def gitd_write(row, see) -> Judged:
    """`--allow-override=receive-pack` leaves it to each repository."""
    if any(word.endswith("=receive-pack") and word.startswith("--allow-override") for word in row["options"]):
        raise NotProved("each repository decides for itself with daemon.receivepack, and that was not read")
    writes = "--enable=receive-pack" in row["options"]
    return Judged(not writes, f"start line {'with' if writes else 'without'} --enable=receive-pack")
