"""What several products have in common when they let computers and people at files."""

from __future__ import annotations

import ipaddress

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
