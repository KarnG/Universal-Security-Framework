"""Judges for RLM. Every setting here is a word of the start line or the licence file."""

from __future__ import annotations

from usvaf.readers import Odd, lines
from usvaf.shared import listening, listing
from usvaf.truth import Judged, NotProved

read_listing = listing
read_listening = listening


def read_managers(raw: str) -> list[dict]:
    """One row for each licence file of each manager. Without -c the file comes from a variable that nobody else sees."""
    out = []
    for row in lines(raw):
        user, _, rest = row["line"].strip().partition(" ")
        words = rest.split()
        if not any(word.rpartition("/")[2] == "rlm" for word in words[:1]):
            raise Odd("a line that is no licence manager")
        after = dict(zip(words, [*words[1:], ""]))
        web = 0 if "-nows" in words else int(after["-ws"]) if after.get("-ws", "").isdigit() else 5054
        stop = "-l" in words or "-x" in words and after["-x"] != "rlmremove"        # -x alone switches both off
        for name in [name for name in after.get("-c", "").split(":") if name and "@" not in name] or [None]:
            out.append({"user": user, "file": name, "web": web, "stop_is_off": stop})
    return out


def read_licence(raw: str) -> list[dict]:
    out = []
    for row in lines(raw):
        words = row["line"].split()
        if words[-1].endswith("\\"):
            raise Odd("a line that goes on in the next one, which was not read")
        if words[0].upper() in ("HOST", "SERVER"):
            continue
        if words[0].upper() not in ("ISV", "DAEMON", "VENDOR") or len(words) < 2:
            raise Odd("a line that we did not ask for")
        named = {word.partition("=")[0].lower(): word.partition("=")[2] for word in words[2:] if "=" in word}
        plain = [word for word in words[2:] if "=" not in word]
        daemon, options = named.get("binary") or (plain[0] if plain else ""), named.get("options") or (plain[1] if len(plain) > 1 else "")
        out.append({"vendor": words[1], "daemon": daemon if daemon.startswith("/") else None, "options": options if options.startswith("/") else None})
    if not out:
        raise Odd("a licence file without an ISV line")
    return out


def rlm_root(row, see) -> Judged:
    return Judged(row["user"] not in ("root", "0"), f"runs as {row['user']}")


def rlm_anybody_stops(row, see) -> Judged:
    return Judged(row["stop_is_off"], "rlmdown is off for the network" if row["stop_is_off"] else "start line with neither -l nor -x rlmdown")


def rlm_web(row, see) -> Judged:
    own = [port for port in see.all("listening") if "rlm" in port["programs"]]
    if not own:
        raise NotProved("the server did not say on which ports rlm listens")
    if not row["web"]:
        return Judged(True, "switched off with -nows")
    open_ = [port["at"] for port in own if port["port"] == row["web"] and not port["only_here"]]
    return Judged(not open_, f"rlm listens on {open_[0]}" if open_ else f"port {row['web']} is not open to the network")


def _others_write(row, see) -> Judged:
    if row["kind"] == "l":
        raise ValueError("a link, whose own rights say nothing")
    return Judged(not row["mode"] & 0o002, f"rights {row['mode'] & 0o7777:o}")


rlm_writable_file = rlm_writable_options = rlm_writable_daemon = _others_write
