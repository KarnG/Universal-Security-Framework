"""Credentials in one encrypted file. Each is good for the systems that it names, as long as they show the same key.

The passphrase is asked for once, at the start. From then on the credentials are in the memory of this process: a harmful
program in the owner's account can read them there. Python cannot wipe its strings, so clearing them is a best effort.
"""

from __future__ import annotations

import base64
import getpass
import hmac
import json
import os
import sys
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from .config import Target
from .signing import Signer
from .util import Denied, UsvafError, canonical, now, parse_time, write_private

SHORTEST = 12
TOO_SHORT = f"use at least {SHORTEST} characters, for example four words that have nothing to do with each other"
COST = {"n": 2 ** 17, "r": 8, "p": 1}
# kind -> what has to be there. `pin`, `for` and `until` come on top.
KINDS = {
    "key": {"user", "private_key"}, "password": {"user", "password"}, "basic": {"user", "password"}, "bearer": {"token"}, "header": {"name", "token"},
    "session": {"token"}, "certificate": {"certificate", "private_key"}, "bind": {"user", "password"}, "aws": {"access_key", "secret_key"},
    "signed": {"access_key", "secret_key"}, "snmpv3": {"user", "auth_password", "privacy_password"},
}
MAY = {"session_token", "auth_type", "privacy_type", "note"}
SECRET = {"private_key", "password", "token", "secret_key", "session_token", "auth_password", "privacy_password"}


def _key(passphrase: str, salt: bytes, cost: dict) -> bytes:
    return Scrypt(salt=salt, length=32, n=cost["n"], r=cost["r"], p=cost["p"]).derive(passphrase.encode())


def ask_passphrase(fd: int | None = None, *, new: bool = False) -> str:
    """From the terminal, or from an open file that another program hands over. Never from a parameter or the environment:
    other people on the same computer can see those."""
    if fd is not None:
        with os.fdopen(fd, encoding="utf-8") as file:
            return file.readline().rstrip("\n")
    if not sys.stdin.isatty():
        raise UsvafError("no_passphrase", "there is no terminal to ask for the passphrase. Hand it over with --passphrase-fd")
    first = getpass.getpass("New passphrase: " if new else "Passphrase: ")
    if new and first != getpass.getpass("Again: "):
        raise UsvafError("no_passphrase", "the two were different")
    return first


class Vault:
    """`open` reads it, `save` writes it whole. The head of the file is bound into the encryption."""

    def __init__(self, path: Path, key: bytes, head: dict, content: dict):
        self.path, self._key, self._head, self._content = path, key, head, content

    @classmethod
    def create(cls, path: Path, passphrase: str) -> Vault:
        if path.exists():
            raise UsvafError("vault_exists", f"{path} is already there")
        if len(passphrase) < SHORTEST:
            raise UsvafError("weak_passphrase", TOO_SHORT)
        salt = os.urandom(16)
        head = {"file": "usvaf vault", "format": 1, "salt": base64.b64encode(salt).decode(), "cost": COST}
        seal = X25519PrivateKey.generate()
        vault = cls(path, _key(passphrase, salt, COST), head, {"credentials": {}, "seal": base64.b64encode(seal.private_bytes_raw()).decode()})
        write_private(path.parent / "keys" / "seal.pub", base64.b64encode(seal.public_key().public_bytes_raw()))
        vault.save()
        return vault

    @classmethod
    def open(cls, path: Path, passphrase: str) -> Vault:
        try:
            given = json.loads(path.read_bytes())
            head, cost = given["head"], given["head"]["cost"]
            if head["format"] != 1 or not (2 ** 15 <= cost["n"] <= 2 ** 20 and cost["r"] == 8 and cost["p"] in (1, 2, 3)):
                raise ValueError
            key = _key(passphrase, base64.b64decode(head["salt"]), cost)
            nonce, box = base64.b64decode(given["nonce"]), base64.b64decode(given["box"])
        except FileNotFoundError:
            raise UsvafError("no_vault", "there are no credentials yet. Add one with: usvaf credential add") from None
        except (OSError, ValueError, KeyError, TypeError):
            raise UsvafError("vault_damaged", f"{path} cannot be read. Take it from your backup") from None
        try:
            vault = cls(path, key, head, json.loads(AESGCM(key).decrypt(nonce, box, canonical(head))))
        except InvalidTag:
            raise UsvafError("wrong_passphrase", "the passphrase is wrong, or the file was changed") from None
        vault.check_seal()
        return vault

    def save(self) -> None:
        nonce = os.urandom(12)
        box = AESGCM(self._key).encrypt(nonce, canonical(self._content), canonical(self._head))
        write_private(self.path, json.dumps({"head": self._head, "nonce": base64.b64encode(nonce).decode(), "box": base64.b64encode(box).decode()}))

    def change_passphrase(self, new: str) -> Vault:
        """The same content under another passphrase. The new file is written beside the old one, opened again with the new passphrase and compared.
        Only then it takes the old one's place, in one step: whenever this breaks off, one whole file is there."""
        if len(new) < SHORTEST:
            raise UsvafError("weak_passphrase", TOO_SHORT)
        salt, beside = os.urandom(16), self.path.with_name(self.path.name + ".new")
        head = {**self._head, "salt": base64.b64encode(salt).decode(), "cost": dict(COST)}
        key = _key(new, salt, COST)
        if hmac.compare_digest(_key(new, base64.b64decode(self._head["salt"]), self._head["cost"]), self._key):
            raise UsvafError("same_passphrase", "that is the passphrase that it has already")
        try:
            Vault(beside, key, head, self._content).save()
            if Vault.open(beside, new)._content != self._content:
                raise UsvafError("vault_damaged", "the new file does not hold the same, so the old one stays")
            os.replace(beside, self.path)
        finally:
            beside.unlink(missing_ok=True)
        return Vault(self.path, key, head, self._content)

    # ---- credentials ----

    def names(self) -> list[dict]:
        """For a list on the screen: everything but the secrets."""
        return [{"name": name, **{k: v for k, v in item.items() if k not in SECRET}} for name, item in sorted(self._content["credentials"].items())]

    def put(self, name: str, item: dict) -> None:
        needed = KINDS.get(item.get("kind", ""))
        if needed is None:
            raise UsvafError("credential", f"the kind is one of {', '.join(sorted(KINDS))}")
        if missing := (needed | {"for", "until"}) - {k for k, v in item.items() if v}:
            raise UsvafError("credential", f"{', '.join(sorted(missing))} is missing")
        if extra := set(item) - needed - MAY - {"kind", "for", "until", "pins"}:
            raise UsvafError("credential", f"{', '.join(sorted(extra))} has no meaning for the kind {item['kind']}")
        parse_time(item["until"])
        self._content["credentials"][name] = item
        self.save()

    def drop(self, name: str) -> None:
        if self._content["credentials"].pop(name, None) is None:
            raise UsvafError("credential", f"there is no credential {name}")
        self.save()

    def use(self, target: Target, kinds: list[str]) -> dict:
        """The credential of a target, if it was made for it and has not ended. Only the gateway calls this."""
        item = self._content["credentials"].get(target.login)
        if item is None:
            raise Denied("no_credential", f"there is no credential {target.login!r} for {target.name}")
        if target.name not in item["for"]:
            raise Denied("not_for_this", f"the credential {target.login} was not made for {target.name}. Allow it with: usvaf credential allow {target.login} {target.name}")
        if parse_time(item["until"]) <= now():
            raise Denied("credential_over", f"the credential {target.login} ended on {item['until']}. Make a new one")
        if item["kind"] not in kinds:
            raise Denied("wrong_kind", f"this product takes {', '.join(kinds)}, the credential {target.login} is {item['kind']}")
        return dict(item)

    def pin(self, credential: str, target: str, value: str) -> None:
        self._content["credentials"][credential].setdefault("pins", {})[target] = value
        self.save()

    def owner(self) -> Signer:
        """Signs what only the owner may allow. The log has another key, because that one works without the passphrase."""
        if "owner" not in self._content:
            self._content["owner"] = base64.b64encode(Ed25519PrivateKey.generate().private_bytes_raw()).decode()
            self.save()
        return Signer(Ed25519PrivateKey.from_private_bytes(base64.b64decode(self._content["owner"])))

    def seal_key(self) -> bytes:
        """The key that closes private results for the owner, from inside the vault and not from the open file beside it."""
        return base64.b64encode(X25519PrivateKey.from_private_bytes(base64.b64decode(self._content["seal"])).public_key().public_bytes_raw())

    def check_seal(self) -> None:
        """Runs without the passphrase take the open copy. Whoever swaps it can read what they close, so a swap must not stay unseen."""
        file = self.path.parent / "keys" / "seal.pub"
        if not file.exists():
            write_private(file, self.seal_key())
        elif file.read_bytes().strip() != self.seal_key():
            raise UsvafError("seal_changed", f"{file} is not the one that belongs to your credentials. Somebody who can write there may have read private results of open places since then. Find out who, then delete that file and go on")

    # ---- private results: anybody who runs a scan can close them, only the passphrase opens them ----

    def unseal(self, box: bytes) -> bytes:
        mine = X25519PrivateKey.from_private_bytes(base64.b64decode(self._content["seal"]))
        theirs, rest = X25519PublicKey.from_public_bytes(box[:32]), box[32:]
        try:
            return AESGCM(_shared(mine.exchange(theirs), box[:32], mine.public_key().public_bytes_raw())).decrypt(b"\0" * 12, rest, b"usvaf private result")
        except InvalidTag:
            raise UsvafError("not_readable", "this file was changed, or it was closed for another owner") from None


def _shared(secret: bytes, sender: bytes, owner: bytes) -> bytes:
    return HKDF(algorithm=SHA256(), length=32, salt=None, info=b"usvaf private result" + sender + owner).derive(secret)


def seal(data: bytes, public_key: Path | bytes) -> bytes:
    """A new sender key for each file, so the fixed nonce is used once for each key."""
    try:
        owner = base64.b64decode(public_key if isinstance(public_key, bytes) else public_key.read_bytes(), validate=True)
        theirs = X25519PublicKey.from_public_bytes(owner)
    except (OSError, ValueError):
        raise UsvafError("no_seal", "private results need the owner's key. It is made with the first credential: usvaf credential add") from None
    sender = X25519PrivateKey.generate()
    own = sender.public_key().public_bytes_raw()
    return own + AESGCM(_shared(sender.exchange(theirs), own, owner)).encrypt(b"\0" * 12, data, b"usvaf private result")


def secrets_of(item: dict[str, Any]) -> list[str]:
    """What must never appear in a message, a log or a report."""
    return [str(value) for key, value in item.items() if key in SECRET and value]
