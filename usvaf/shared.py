"""What several products have in common when they let computers and people at files."""

from __future__ import annotations

import ipaddress
import re

from .readers import Odd

EVERYBODY = {"S-1-1-0", "S-1-5-11", "S-1-5-32-545", "S-1-5-7", "S-1-5-32-546"}      # Everyone, Authenticated Users, Users, Anonymous, Guests
EVERYBODY_NAMES = {"everyone", "authenticated users", "users", "domain users", "guests", "domain guests", "anonymous logon", "jeder", "tout le monde", "todos", "tutti"}


def is_everybody(name: str, sid: str = "") -> bool:
    """The SID decides when there is one, because the name depends on the language."""
    sid = sid if sid.startswith("S-1-") else name if name.startswith("S-1-") else ""
    if sid:
        return sid in EVERYBODY or (sid.startswith("S-1-5-21-") and sid.endswith(("-513", "-514", "-515")))
    return name.rpartition("\\")[2].partition("@")[0].lower() in EVERYBODY_NAMES


def is_wide(client: str) -> bool:
    """A client of an export rule that is no real limit."""
    try:
        net = ipaddress.ip_network(client, strict=False)
    except ValueError:
        return client in ("0/0", "*")
    return net.prefixlen < (8 if net.version == 4 else 16)


def some(names: list[str]) -> str:
    return ", ".join(names[:3]) + (f" and {len(names) - 3} more" if len(names) > 3 else "")


def directory(name: str) -> str:
    """The realm of a directory, from its base DN or its DNS domain."""
    parts = name.split(",") if "=" in name else [f"dc={part}" for part in name.split(".")]
    return "dir:" + ",".join("=".join(piece.strip() for piece in part.split("=", 1)) for part in parts).lower()


def listing(raw: str) -> list[dict]:
    """`ls -ln` of files that were named with their whole path: kind (`-`, `d`, `l`), mode, whether there is an access list, owner, group, path."""
    out = []
    for line in filter(str.strip, raw.split("\n")):
        fits = re.fullmatch(r"([-dlbcps])([-rwxsStT]{9})([+.@]?)\s+\d+\s+(\d+)\s+(\d+)\s+(?:\d+|\d+,\s*\d+)\s+\S+\s+\S+\s+\S+\s(/.*)", line.rstrip("\r"))
        if not fits:
            raise Odd("a line that is no file")
        mode = sum(0o400 >> place for place, sign in enumerate(fits[2]) if sign not in "-ST") | sum(0o4000 >> place // 3 for place, sign in enumerate(fits[2]) if sign in "sStT")
        out.append({"kind": fits[1], "mode": mode, "list": fits[3] == "+", "uid": int(fits[4]), "gid": int(fits[5]), "path": fits[6]})
    return out


def listening(raw: str) -> list[dict]:
    """`ss -H -l -t -n -p` as root: the address, the port, the programs behind it, and whether only this computer itself gets there."""
    out = []
    for line in filter(str.strip, raw.split("\n")):
        words = line.split()
        if len(words) < 5 or words[0] != "LISTEN" or not (at := re.fullmatch(r"(.+):(\d+)", words[3])):
            raise Odd("a line that is no open port")
        address = at[1].partition("%")[0].strip("[]")
        out.append({"at": words[3], "port": int(at[2]), "programs": sorted(set(re.findall(r'\("([^"]*)",pid=', line))), "only_here": address not in ("*", "::", "0.0.0.0") and ipaddress.ip_address(address.removeprefix("::ffff:")).is_loopback})
    return out
