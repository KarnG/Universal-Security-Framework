"""Ed25519 signatures over canonical JSON, with a purpose label so that a
signature made for one thing can never be used for another."""

from __future__ import annotations

import base64
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .util import canonical


def _message(purpose: str, value: Any) -> bytes:
    return b"usvaf/" + purpose.encode() + b"\0" + canonical(value)


class Signer:
    def __init__(self, key: Ed25519PrivateKey):
        self._key = key

    @classmethod
    def load(cls, path: Path | str) -> "Signer":
        key = serialization.load_pem_private_key(Path(path).read_bytes(), password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError("expected an Ed25519 key")
        return cls(key)

    def sign(self, purpose: str, value: Any) -> str:
        return base64.b64encode(self._key.sign(_message(purpose, value))).decode()

    def verifier(self) -> "Verifier":
        return Verifier(self._key.public_key())


class Verifier:
    def __init__(self, key: Ed25519PublicKey):
        self._key = key

    @classmethod
    def load(cls, path: Path | str) -> "Verifier":
        key = serialization.load_pem_public_key(Path(path).read_bytes())
        if not isinstance(key, Ed25519PublicKey):
            raise ValueError("expected an Ed25519 key")
        return cls(key)

    def ok(self, purpose: str, value: Any, signature: str) -> bool:
        try:
            self._key.verify(base64.b64decode(signature, validate=True), _message(purpose, value))
            return True
        except (InvalidSignature, ValueError, TypeError):
            return False
