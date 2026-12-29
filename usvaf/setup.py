"""Writing the owner's files. A list is written whole again, so comments in it are lost; the commands say so."""

from __future__ import annotations

import base64
import datetime as dt
import getpass
import os
import ssl
import sys
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

import yaml

from . import config, policy
from .config import Config, Target
from .gateway import PORT
from .locks import file_lock
from .transports import NotReached, Way
from .util import Denied, UsvafError, load_yaml, now, write_private
from .vault import KINDS, SECRET, Vault

NOTE = "# Written by usvaf. You can edit it, but the next `usvaf ... add` writes it anew without your comments.\n"


def rows(place: Path, name: str, top: str) -> list[dict]:
    path = place / f"{name}.yaml"
    return list((load_yaml(path) or {}).get(top) or []) if path.exists() else []


_HELD: set[str] = set()


@contextmanager
def changing(place: Path) -> Iterator[None]:
    """Reading a list, changing it and writing it back is one step. Two commands at the same moment would otherwise undo each other."""
    key = os.path.realpath(place)
    if key in _HELD:         # a step inside a step
        yield
        return
    with file_lock(place / ".changing"):
        _HELD.add(key)
        try:
            yield
        finally:
            _HELD.discard(key)


def store(place: Path, name: str, top: str, new: list[dict], more: dict | None = None) -> None:
    """Checks the new state as a whole before it replaces the old one."""
    path = place / f"{name}.yaml"
    before = path.read_bytes() if path.exists() else None
    write_private(path, NOTE + yaml.safe_dump({**(more or {}), top: new}, sort_keys=False, allow_unicode=True))
    try:
        config.load(place)
    except UsvafError:
        if before is None:
            path.unlink()
        else:
            write_private(path, before)
        raise


def add(place: Path, name: str, top: str, key: str, row: dict) -> None:
    with changing(place):
        _add(place, name, top, key, row)


def _add(place: Path, name: str, top: str, key: str, row: dict) -> None:
    now_there = rows(place, name, top)
    if any(old.get(key) == row[key] for old in now_there):
        raise UsvafError("already_there", f"{row[key]} is already in {place / name}.yaml. " + ("Take it out first, or choose another name: usvaf target remove " + str(row[key]) if name == "targets" else "Edit the file, or remove it first"))
    store(place, name, top, [*now_there, row])


def drop(place: Path, name: str, top: str, key: str, value: str) -> None:
    with changing(place):
        now_there = rows(place, name, top)
        left = [row for row in now_there if row.get(key) != value]
        if len(left) == len(now_there):
            raise UsvafError("not_there", f"{value} is not in {name}.yaml")
        store(place, name, top, left)


def _free(place: Path, day: str) -> str:
    """Ids are never used twice on one day, also not after an approval was ended: the log names them."""
    used = [int(str(row.get("id")).rpartition("-")[2]) for row in rows(place, "approvals", "approvals") if str(row.get("id")).startswith(day + "-") and str(row.get("id")).rpartition("-")[2].isdigit()]
    return f"{day}-{max(used, default=0) + 1}"


def end(place: Path, which: str) -> None:
    """An ended approval stays in the file, so the log can still be read."""
    with changing(place):
        many = rows(place, "approvals", "approvals")
        found = [row for row in many if row.get("id") == which]
        if not found:
            raise UsvafError("not_there", f"there is no approval {which}")
        moment = now().replace(microsecond=0)
        if any(a.id == which and a.starts >= moment for a in config.load(place).approvals):         # it had not begun, so it never will
            found[0]["from"] = (moment - dt.timedelta(seconds=1)).isoformat()
        found[0]["until"] = moment.isoformat()
        store(place, "approvals", "approvals", many)


def approve(place: Path, targets: list[str], may: list[str], days: int, depth: str, reference: str, networks: list[str], by: str, more: dict | None = None) -> dict:
    if not 1 <= days <= 365:
        raise UsvafError("days", "--days is a number from 1 to 365")
    with changing(place):
        return _approve(place, targets, may, days, depth, reference, networks, by, more)


def _approve(place: Path, targets: list[str], may: list[str], days: int, depth: str, reference: str, networks: list[str], by: str, more: dict | None) -> dict:
    today = now().date()
    row: dict[str, Any] = {"id": _free(place, f"{today:%Y%m%d}"), "by": by or getpass.getuser(), "from": today.isoformat(), "until": (today + dt.timedelta(days=days)).isoformat(),
                           "may": may, "depth": depth}
    here = config.load(place)
    for old in here.approvals:
        same = set(old.targets) & set(targets)
        if same and set(old.may) & set(may) and old.ends > now():
            raise UsvafError("already_there", f"{old.id} already allows this on {', '.join(sorted(same))}, until {old.ends:%Y-%m-%d}. For another one, end it first: usvaf approve --end {old.id}")
    row |= {key: value for key, value in (("targets", targets), ("networks", networks), ("reference", reference)) if value} | (more or {})
    add(place, "approvals", "approvals", "id", row)
    return row


def yes(question: str) -> bool:
    if not sys.stdin.isatty():
        return False
    return input(f"{question} [y/N] ").strip().lower() in ("y", "yes")


def shown_key(settings: Config, target: Target, over: str, action: str = "login", usual: int = 0) -> str:
    """What the target shows now: its SSH host key, or the fingerprint of its certificate. Nobody signs in for this."""
    from .transports import rest, ssh

    approval = policy.permit(settings, target, action)
    address = policy.address_of(target, approval)
    port = target.ports.get(over) or usual or PORT[over]
    if over == "ssh":
        return ssh.host_key(address, port)
    try:
        return rest.certificate(Way(target.at, address, port, None, seconds=10))
    except (OSError, ssl.SSLError):
        raise NotReached("not_reached", f"{target.name} port {port} speaks no TLS") from None


def fingerprint_of(pin: str) -> str:
    """As `ssh-keygen -l` and a browser show it."""
    import hashlib

    if pin.startswith("sha256:"):
        return pin
    kind, data = pin.split()[:2]
    return f"{kind} SHA256:{base64.b64encode(hashlib.sha256(base64.b64decode(data)).digest()).decode().rstrip('=')}"


def _lines_of(fd: int) -> list[str]:
    try:
        with open(fd, encoding="utf-8") as file:
            return file.read(100_000).split("\n")
    except (OSError, UnicodeDecodeError):
        raise UsvafError("credential", "the file with the secret cannot be read") from None


def _locked(key: str) -> bool:
    """Has this key a passphrase of its own? The form of OpenSSH says it inside: after its mark stands the name of the cipher."""
    if "OPENSSH PRIVATE KEY" not in key:
        return "ENCRYPTED" in key
    try:
        inside = base64.b64decode("".join(line for line in key.splitlines() if not line.startswith("-----")))
    except ValueError:
        raise UsvafError("credential", "this private key is damaged") from None
    return not inside.startswith(b"openssh-key-v1\0\0\0\0\x04none")


def ask_credential(kind: str, user: str, targets: list[str], until: str, key_file: str, secret_fd: int | None = None) -> dict:
    """Secrets are typed, or come from a file that ssh-keygen made, or one a line from an open file, for a secret manager.
    They are never a parameter: others on this computer could see it."""
    if kind not in KINDS:
        raise UsvafError("credential", f"the kind is one of {', '.join(sorted(KINDS))}")
    given = iter(_lines_of(secret_fd)) if secret_fd is not None else None
    item: dict[str, Any] = {"kind": kind, "for": targets, "until": until}
    for name in sorted(KINDS[kind], key=lambda n: (n in SECRET, n)):
        if name == "user":
            item[name] = user or input("User: ").strip()
        elif name in ("private_key", "certificate"):
            path = Path(key_file if name == "private_key" and key_file else input(f"File with the {name.replace('_', ' ')}: ").strip()).expanduser()
            try:
                item[name] = path.read_text()
            except (OSError, UnicodeDecodeError):
                raise UsvafError("credential", f"{path} cannot be read") from None
            if _locked(item[name]):
                raise UsvafError("credential", "this key has a passphrase of its own. Make a key for this tool alone, without one: it is kept encrypted here")
        elif name in SECRET:
            item[name] = getpass.getpass(f"{name.replace('_', ' ').capitalize()}: ") if given is None else next(given, "")
            if not item[name]:
                raise UsvafError("credential", f"the {name.replace('_', ' ')} is empty")
        else:
            item[name] = input(f"{name.replace('_', ' ').capitalize()}: ").strip()
    return item


def pins(vault: Vault, settings: Config, target: Target, over: str, trust: bool, action: str = "login", usual: int = 0) -> str:
    """Compares what the target shows with what is stored. A new key is stored only after a person has looked at it."""
    try:
        shown = shown_key(settings, target, over, action, usual)
    except Denied as error:
        return error.message
    stored = vault.use(target, list(KINDS)).get("pins", {}).get(f"{target.name}/{over}", "")
    if stored == shown:
        return "the stored key is shown"
    print(f"{target.name} shows {'another' if stored else 'this'} key:\n    {fingerprint_of(shown)}")
    if stored:
        print(f"  stored was:\n    {fingerprint_of(stored)}\n  Find out why it changed before you go on.")
    print("  Compare it on the system itself: " + ("ssh-keygen -l -f /etc/ssh/ssh_host_ed25519_key.pub" if over == "ssh" else "openssl x509 -noout -fingerprint -sha256 -in CERTIFICATE"))
    if trust or yes("Is it the same?"):
        vault.pin(target.login, f"{target.name}/{over}", shown)
        return "the key is stored now"
    return "the key is NOT stored, so nobody will sign in there"
