"""The owner's folder: which systems there are, who allowed what, which data matters. Everything is read once and checked.

    ~/.usvaf/targets.yaml     systems
    ~/.usvaf/approvals.yaml   who allowed what, on which systems and addresses, until when
    ~/.usvaf/data.yaml        the data that matters and who may reach it
    ~/.usvaf/sets.yaml        optional groups of products that are switched on, see sets/
    ~/.usvaf/accepted.yaml    risks that the owner accepted, with a reason and an end
    ~/.usvaf/vault            credentials, encrypted
    ~/.usvaf/keys/            the key that signs the log, and the public half of the key that seals private results
    ~/.usvaf/log/             what was asked, signed line by line
    ~/.usvaf/results/         one folder for each run
"""

from __future__ import annotations

import datetime as dt
import ipaddress
import os
import re
import stat
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .util import UsvafError, load_yaml, now, parse_time

NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,80}")
CLASS = re.compile(r"[a-z][a-z0-9-]{0,40}")
HOST = re.compile(r"(?=.{1,253}$)[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9])?)*")
MAY = {
    "services": "look at open ports without a login, and run Nmap, testssl.sh and ssh-audit",
    "login": "sign in with a stored credential and read settings",
    "default-passwords": "try the passwords that makers published for the first sign-in, 2 for an account and 5 for a system in 24 hours at most",
    "open-places": "look into shares, buckets and services that let everybody in",
    "homes": "look for passwords and pay data in home directories",
    "find": "look for systems that nobody listed, in the networks of this approval",
}
DEPTHS = ("fast", "standard", "deep")
SENSITIVE = {"ot", "semi"}  # a machine that makes or moves things: it gets a connect and nothing else
SETS = Path(__file__).resolve().parent.parent / "sets"
LONGEST = dt.timedelta(days=370)
MOST_PRIVATE, MOST_PUBLIC = 2 ** 16, 2 ** 8  # addresses in one network of an approval


class Wrong(UsvafError):
    def __init__(self, where: str, message: str):
        super().__init__("configuration", f"{where}: {message}")


def fields(where: str, given: Any, needed: dict[str, Any], may: dict[str, Any]) -> dict:
    """The fields of one entry. A missing, unknown or odd one is named, so that a slip of the pen cannot widen anything."""
    if not isinstance(given, dict):
        raise Wrong(where, "this has to be `name: value` lines")
    if extra := set(given) - set(needed) - set(may):
        raise Wrong(where, f"unknown word {', '.join(sorted(map(str, extra)))}. Known: {', '.join(sorted({*needed, *may}))}")
    if missing := set(needed) - set(given):
        raise Wrong(where, f"{', '.join(sorted(missing))} is missing")
    return {key: _kind(f"{where}, {key}", given[key], {**needed, **may}[key]) for key in given}


def _kind(where: str, value: Any, kind: Any) -> Any:
    if isinstance(kind, list):
        value = value if isinstance(value, list) else [value]
        return [_kind(where, item, kind[0]) for item in value]
    if isinstance(kind, re.Pattern):
        if not isinstance(value, (str, int)) or isinstance(value, bool) or not kind.fullmatch(str(value)):
            raise Wrong(where, f"{str(value)[:60]!r} is not possible here")
        return str(value)
    if isinstance(kind, (set, tuple)):
        if value not in kind:
            raise Wrong(where, f"{str(value)[:60]!r} is not one of {', '.join(sorted(kind))}")
        return value
    if kind is str:
        if not isinstance(value, (str, int, float)) or isinstance(value, bool) or not str(value).strip() or not str(value).isprintable():
            raise Wrong(where, "a text is needed")
        return str(value)
    if kind is int:
        if type(value) is not int or not 0 < value <= 65535:
            raise Wrong(where, "a number from 1 to 65535 is needed")
        return value
    if kind is bool:
        if type(value) is not bool:
            raise Wrong(where, "true or false is needed")
        return value
    if kind is dt.datetime:
        try:
            return parse_time(value)
        except ValueError:
            raise Wrong(where, "a date like 2026-12-31 is needed") from None
    return kind(where, value)


def network(where: str, value: Any) -> Any:
    try:
        network = ipaddress.ip_network(str(value), strict=False)
    except ValueError:
        raise Wrong(where, f"{str(value)[:60]!r} is no address or network") from None
    most = MOST_PRIVATE if network.is_private else MOST_PUBLIC
    if network.num_addresses > most and not (network.version == 6 and network.prefixlen >= 48):
        raise Wrong(where, f"{network} has more than {most:,} addresses. Name smaller networks: a mistake here would reach strangers")
    return network


def _host(where: str, value: Any) -> str:
    text = str(value)
    try:
        ip = ipaddress.ip_address(text)
        return str(getattr(ip, "ipv4_mapped", None) or ip)         # ::ffff:192.0.2.5 is 192.0.2.5
    except ValueError:
        if HOST.fullmatch(text) and not re.fullmatch(r"[\d.]+", text):
            return text.lower()
        raise Wrong(where, f"{text[:60]!r} is no address and no name of a computer") from None


def _path(where: str, value: Any) -> str:
    if not re.fullmatch(r"(/[A-Za-z0-9_-][A-Za-z0-9_.-]*)*", str(value)):
        raise Wrong(where, "a path like /client is needed, without a question mark and without %")
    return str(value)


def _options(where: str, value: Any) -> dict:
    if not isinstance(value, dict) or not all(isinstance(k, str) and isinstance(v, (str, int, bool, list)) for k, v in value.items()):
        raise Wrong(where, "`name: value` lines are needed")
    if any(k.startswith("_") for k in value):
        raise Wrong(where, "a name that begins with _ is for tests of this program only")
    return value


@dataclass(frozen=True)
class Target:
    name: str
    classes: tuple[str, ...]
    at: str
    ports: dict[str, int] = field(default_factory=dict)  # only where a product does not use its usual port
    via: str = ""
    tags: tuple[str, ...] = ()
    login: str = ""
    root: bool = False          # questions marked `root` go through sudo
    base: str = ""
    ca: str = ""
    same_as: tuple[str, ...] = ()
    file: str = ""
    zone: str = ""              # only where two of the owner's networks use the same private addresses
    options: dict = field(default_factory=dict)

    @property
    def connect_only(self) -> bool:
        return bool(SENSITIVE & set(self.tags))


@dataclass(frozen=True)
class Approval:
    id: str
    by: str
    starts: dt.datetime
    ends: dt.datetime
    targets: tuple[str, ...]
    networks: tuple[Any, ...]
    may: frozenset[str]
    depth: str = "standard"
    reference: str = ""
    sensitive: str = ""         # who allowed touching machines that make or move things
    areas: tuple[str, ...] = ()  # for `homes`: whole folders, never one person's
    unattended: bool = False    # for `default-passwords`: also in a run without a person at the terminal
    signature: str = ""         # for `homes`: made with a key that only the owner's passphrase opens


@dataclass(frozen=True)
class Config:
    folder: Path
    targets: dict[str, Target]
    approvals: tuple[Approval, ...]
    data: dict
    accepted: tuple[dict, ...]
    sets: tuple[str, ...] = ()
    mark: tuple | None = None       # the state of approvals.yaml when it was read. When it changes, policy.py reads it again


def folder(given: str | None = None) -> Path:
    return Path(given or os.environ.get("USVAF_HOME") or "~/.usvaf").expanduser().absolute()


def guard(place: Path) -> None:
    """Whoever can write here decides what this program does. So nobody but the owner may."""
    try:
        look = os.lstat(place)
    except OSError:
        raise UsvafError("no_folder", f"{place} is not there yet. Start with: usvaf target add") from None
    if not stat.S_ISDIR(look.st_mode) or look.st_uid != os.geteuid():
        raise UsvafError("folder_not_private", f"{place} has to be a folder of your own")
    if look.st_mode & 0o077:
        hint = " A folder under /mnt/c or /mnt/d belongs to Windows and cannot be private: use the Linux home." if str(place).startswith("/mnt/") else ""
        raise UsvafError("folder_not_private", f"other people can open {place}. Repair it with: chmod 700 {place}.{hint}")


def make(place: Path) -> None:
    place.mkdir(parents=True, exist_ok=True, mode=0o700)
    guard(place)
    for name in ("log", "results", "keys", "tools"):
        (place / name).mkdir(exist_ok=True, mode=0o700)


def _entries(place: Path, name: str, top: str, read: Callable[[str, Any], Any]) -> list[Any]:
    if not (place / name).exists():
        return []
    given = load_yaml(place / name)
    if given is None:
        return []
    rows = fields(name, given, {top: lambda where, value: value}, {})[top] or []
    if not isinstance(rows, list):
        raise Wrong(name, f"`{top}` is a list; each entry begins with a dash")
    return [read(f"{name}, entry {number}", row) for number, row in enumerate(rows, 1)]


def _target(where: str, row: Any) -> Target:
    got = fields(where, row, {"name": NAME, "classes": [CLASS]},
                 {"at": _host, "ports": _options, "via": NAME, "tags": [CLASS], "login": NAME, "root": bool, "base": _path, "ca": str, "same_as": [NAME], "file": str, "zone": NAME, "options": _options})
    if "at" not in got and "file" not in got:
        raise Wrong(f"{where} ({got['name']})", "it needs `at`, the address, or `file`, answers that somebody collected there, or both")
    for port in got.get("ports", {}).values():
        _kind(f"{where}, ports", port, int)
    lists = {key: tuple(got[key]) for key in ("classes", "tags", "same_as") if key in got}
    return Target(**{"at": "", **got, **lists})


def _approval(where: str, row: Any) -> Approval:
    got = fields(where, row, {"id": NAME, "by": str, "from": dt.datetime, "until": dt.datetime, "may": [set(MAY)]},
                 {"targets": [NAME], "networks": [network], "depth": DEPTHS, "reference": str, "sensitive": str, "areas": [str], "signature": str, "unattended": bool})
    where = f"{where} ({got['id']})"
    if not got["from"] < got["until"] or got["until"] - got["from"] > LONGEST:
        raise Wrong(where, "`until` comes after `from`, and one year later at most")
    if not got.get("targets") and "find" not in got["may"] and "homes" not in got["may"]:
        raise Wrong(where, "it names no targets. There is no word for all of them")
    if "find" in got["may"] and not got.get("networks"):
        raise Wrong(where, "`find` needs `networks`")
    if ("homes" in got["may"]) != bool(got.get("areas")):
        raise Wrong(where, "`homes` needs `areas`, and `areas` needs `homes`")
    if "homes" in got["may"] and (len(got["may"]) > 1 or len(got["areas"]) > 1):
        raise Wrong(where, "home directories need an approval of their own, one for each area")
    if "unattended" in got and "default-passwords" not in got["may"]:
        raise Wrong(where, "`unattended` only has a meaning with `default-passwords`")
    if "homes" in got["may"] and len(got.get("targets", ())) != 1:
        raise Wrong(where, "an approval for home directories names one system")
    return Approval(got["id"], got["by"], got["from"], got["until"], tuple(got.get("targets", ())), tuple(got.get("networks", ())), frozenset(got["may"]),
                    got.get("depth", "standard"), got.get("reference", ""), got.get("sensitive", ""), tuple(got.get("areas", ())), got.get("unattended", False), got.get("signature", ""))


def _risk(where: str, row: Any) -> dict:
    return fields(where, row, {"key": re.compile("[0-9a-f]{12}"), "by": str, "reason": str, "until": dt.datetime}, {"says": str, "on": dt.datetime})


def _data(place: Path) -> dict:
    if not (place / "data.yaml").exists():
        return {}
    rows = [str]
    one = lambda where, row: fields(where, row, {"id": NAME, "places": rows, "may": rows}, {"title": str, "owner": str, "seen": _options})  # noqa: E731
    said = lambda where, row: fields(where, row, {"question": str, "answer": bool, "by": str, "on": dt.datetime}, {})  # noqa: E731
    got = fields("data.yaml", load_yaml(place / "data.yaml") or {}, {}, {"data": [one], "administrators": rows, "none_here": rows, "answers": [said]})
    _once([row["id"] for row in got.get("data", ())], "data.yaml")
    _once([row["question"] for row in got.get("answers", ())], "data.yaml")
    if any(row["on"] > now() + dt.timedelta(days=1) for row in got.get("answers", ())):
        raise Wrong("data.yaml", "an answer has a date in the future")
    return got


def all_sets() -> list[str]:
    return sorted(path.parent.name for path in SETS.glob("*/set.yaml"))


def _set(where: str, name: Any) -> str:
    if name not in (known := all_sets()):
        raise Wrong(where, f"{str(name)[:60]!r} is no set of this program. There is: {', '.join(known) or 'none'}")
    return name


def _once(names: list[str], what: str) -> None:
    if twice := {name for name in names if names.count(name) > 1}:
        raise Wrong(what, f"{sorted(twice)[0]} stands there twice")


def mark_of(place: Path) -> tuple:
    try:
        look = os.stat(place / "approvals.yaml")
    except FileNotFoundError:
        return ()
    except OSError as error:
        raise UsvafError("configuration", f"approvals.yaml: {type(error).__name__}") from None
    return look.st_ino, look.st_mtime_ns, look.st_size


def approvals_of(place: Path) -> tuple[Approval, ...]:
    approvals = _entries(place, "approvals.yaml", "approvals", _approval)
    _once([approval.id for approval in approvals], "approvals.yaml")
    return tuple(approvals)


def load(place: Path) -> Config:
    guard(place)
    targets, mark = _entries(place, "targets.yaml", "targets", _target), mark_of(place)
    approvals = approvals_of(place)
    _once([target.name for target in targets], "targets.yaml")
    known = {target.name: target for target in targets}
    for target in targets:
        if target.via and (target.via not in known or known[target.via].via):
            raise Wrong("targets.yaml", f"{target.name} goes via {target.via}, which has to be a target that is reached directly")
    for approval in approvals:
        if approval.ends > now() and (unknown := set(approval.targets) - set(known)):       # one that is over allows nothing, and stays for the log
            raise Wrong("approvals.yaml", f"{approval.id} names {sorted(unknown)[0]}, which is not in targets.yaml")
    sets = _entries(place, "sets.yaml", "sets", _set)
    _once(sets, "sets.yaml")
    return Config(place, known, approvals, _data(place), tuple(_entries(place, "accepted.yaml", "accepted", _risk)), tuple(sets), mark)


def due(accepted: dict, moment: dt.datetime | None = None) -> bool:
    return accepted["until"] <= (moment or now())
