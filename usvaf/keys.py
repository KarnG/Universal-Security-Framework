"""The key that signs the log. It lies readable for the owner alone: whoever can use the owner's account can also write a new log."""

from __future__ import annotations

from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .audit import AuditLog
from .signing import Signer
from .util import write_private


def signer(folder: Path) -> Signer:
    path = folder / "keys" / "log.pem"
    if not path.exists():
        key = Ed25519PrivateKey.generate()
        write_private(path, key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        write_private(folder / "keys" / "log.pub", key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    return Signer.load(path)


def open_log(folder: Path) -> AuditLog:
    return AuditLog(folder / "log" / "log.jsonl", signer(folder))
