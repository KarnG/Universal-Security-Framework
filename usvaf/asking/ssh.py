"""SSH: what the server offers for the encryption, and which ways to sign in it offers to a stranger.

The first half needs one message in clear text. The second half is only told inside the encryption, so this file holds the
smallest client that gets there. It never checks the host key and never sends anything secret.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
import struct
from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric import ec, x25519
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from .line import Closed, Line, NotThis
from .registry import extra, question

_BANNER = b"SSH-2.0-usvaf"
_NOBODY = b"usvaf"  # an invented user, so that no real account sees a failed sign-in
_HOST_KEYS = (
    "ssh-ed25519,ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521,rsa-sha2-512,rsa-sha2-256,ssh-rsa,ssh-dss"
)
_CIPHERS = {"aes256-gcm@openssh.com": 32, "aes128-gcm@openssh.com": 16, "aes256-ctr": 32, "aes192-ctr": 24, "aes128-ctr": 16}
_MACS = {
    "hmac-sha2-256-etm@openssh.com": "sha256",
    "hmac-sha2-512-etm@openssh.com": "sha512",
    "hmac-sha2-256": "sha256",
    "hmac-sha2-512": "sha512",
    "hmac-sha1-etm@openssh.com": "sha1",
    "hmac-sha1": "sha1",
}
# The primes of RFC 2409 (1024 bits, for old devices) and RFC 3526 (2048 bits).
_PRIME_1 = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381FFFFFFFFFFFFFFFF",
    16,
)
_PRIME_14 = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AACAA68FFFFFFFFFFFFFFFF",
    16,
)
_EXCHANGES = {
    "curve25519-sha256": ("sha256", None),
    "curve25519-sha256@libssh.org": ("sha256", None),
    "ecdh-sha2-nistp256": ("sha256", ec.SECP256R1),
    "ecdh-sha2-nistp384": ("sha384", ec.SECP384R1),
    "ecdh-sha2-nistp521": ("sha512", ec.SECP521R1),
    "diffie-hellman-group14-sha256": ("sha256", _PRIME_14),
    "diffie-hellman-group14-sha1": ("sha1", _PRIME_14),
    "diffie-hellman-group1-sha1": ("sha1", _PRIME_1),
}


@question("ssh", greeting=rb"([^\n]{0,1000}\n){0,20}SSH-\d", tried="OpenSSH 9.6")
def ssh(line: Line) -> dict:
    """The algorithms, the host key, and the ways to sign in that are offered to an invented user."""
    line.open()
    banner = _banner(line)
    line.send(_BANNER + b"\r\n")
    wire = _Wire(line)
    theirs = wire.read()
    if theirs[:1] != b"\x14":
        raise NotThis("SSH that does not begin with its algorithms")
    offer = _Offer.read(theirs)
    facts = {
        "version": banner.decode("ascii", "replace").split("-", 2)[2],
        "protocol": banner.split(b"-")[1].decode(),
        "exchanges": offer.exchanges,
        "host_keys": offer.host_keys,
        "ciphers": sorted({*offer.ciphers_in, *offer.ciphers_out}),
        "macs": sorted({*offer.macs_in, *offer.macs_out}),
    }
    with extra():
        facts["host_key"] = _agree(wire, banner, theirs, offer)
        facts["sign_in_with"] = _ways_to_sign_in(wire)
        if "" in facts["sign_in_with"]:
            facts["answers_without_login"] = "a sign-in without any proof"
    return facts


def _banner(line: Line) -> bytes:
    """A server may say other lines first (RFC 4253, 4.2)."""
    for _ in range(20):
        text = line.until(b"\n", 8192).rstrip(b"\r\n")
        if re.fullmatch(rb"SSH-(2\.0|1\.\d+)-[ -~]*", text):
            return text
    raise NotThis("no SSH greeting")


def _text(data: bytes) -> bytes:
    return struct.pack("!I", len(data)) + data


def _number(value: int) -> bytes:
    """A whole number as SSH writes it, with a zero in front when the first bit is set."""
    return _text(value.to_bytes(value.bit_length() // 8 + 1, "big") if value else b"")


class _Fields:
    """Reads one message from left to right."""

    def __init__(self, data: bytes):
        self.data = data

    def text(self) -> bytes:
        size = struct.unpack_from("!I", self.data)[0]
        if size > len(self.data) - 4:
            raise ValueError("a length that cannot be")
        value, self.data = self.data[4 : 4 + size], self.data[4 + size :]
        return value

    def names(self) -> list[str]:
        return [name for name in self.text().decode("ascii").split(",") if name]


@dataclass
class _Offer:
    exchanges: list[str]
    host_keys: list[str]
    ciphers_in: list[str]
    ciphers_out: list[str]
    macs_in: list[str]
    macs_out: list[str]

    @classmethod
    def read(cls, message: bytes) -> _Offer:
        fields = _Fields(message[17:])
        return cls(*(fields.names() for _ in range(6)))


def _first(ours: dict | list, theirs: list[str]) -> str:
    """The first of ours that they know. That is how SSH decides."""
    for name in ours:
        if name in theirs:
            return name
    raise NotThis("no algorithm in common")


def _agree(wire: _Wire, banner: bytes, theirs: bytes, offer: _Offer) -> str:
    """The key exchange. Returns the fingerprint of the host key, as `ssh-keygen -l` writes it."""
    lists = [",".join(_EXCHANGES), _HOST_KEYS, *[",".join(_CIPHERS)] * 2, *[",".join(_MACS)] * 2, "none", "none", "", ""]
    ours = b"\x14" + secrets.token_bytes(16) + b"".join(_text(names.encode()) for names in lists) + bytes(5)
    wire.write(ours, "SSH: our algorithms")
    exchange = _first(_EXCHANGES, offer.exchanges)
    digest, group = _EXCHANGES[exchange]
    public, finish = _half(group)
    wire.write(b"\x1e" + public, f"SSH: key exchange {exchange}")
    reply = wire.read()
    if reply[:1] != b"\x1f":
        raise NotThis("no reply to the key exchange")
    fields = _Fields(reply[1:])
    host_key, their_half = fields.text(), fields.text()
    shared = _number(finish(their_half))
    halves = public + _text(their_half)
    whole = b"".join(map(_text, (_BANNER, banner, ours, theirs, host_key))) + halves + shared
    session = hashlib.new(digest, whole).digest()

    def key(letter: bytes, size: int) -> bytes:
        out = hashlib.new(digest, shared + session + letter + session).digest()
        while len(out) < size:
            out += hashlib.new(digest, shared + session + out).digest()
        return out[:size]

    wire.write(b"\x15", "SSH: from now on encrypted")
    if wire.read()[:1] != b"\x15":
        raise NotThis("no encryption")
    wire.lock(
        _Lock(_first(_CIPHERS, offer.ciphers_in), offer.macs_in, key, b"ACE"),
        _Lock(_first(_CIPHERS, offer.ciphers_out), offer.macs_out, key, b"BDF"),
    )
    return "SHA256:" + base64.b64encode(hashlib.sha256(host_key).digest()).decode().rstrip("=")


def _half(group: type[ec.EllipticCurve] | int | None):
    """Our half of the exchange as it goes on the wire, and the function that makes the shared number from theirs."""
    if group is None:
        mine = x25519.X25519PrivateKey.generate()
        public = mine.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        return _text(public), lambda theirs: int.from_bytes(mine.exchange(x25519.X25519PublicKey.from_public_bytes(theirs)), "big")
    if isinstance(group, int):
        secret = secrets.randbits(512) | 1 << 511
        return _number(pow(2, secret, group)), lambda theirs: pow(int.from_bytes(theirs[:1024], "big") % group, secret, group)
    curve = group()
    point = ec.generate_private_key(curve)
    public = point.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
    return _text(public), lambda theirs: int.from_bytes(
        point.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(curve, theirs)), "big"
    )


def _ways_to_sign_in(wire: _Wire) -> list[str]:
    """Asks to be let in with "none", the way that RFC 4252 has for this question. The refusal names the real ways."""
    wire.write(b"\x05" + _text(b"ssh-userauth"), "SSH: may I sign in?")
    wire.answer(b"\x06")
    wire.write(b"\x32" + _text(_NOBODY) + _text(b"ssh-connection") + _text(b"none"), "SSH: user usvaf, no password, no key")
    reply = wire.answer(b"\x33\x34")
    ways = [""] if reply[:1] == b"\x34" else _Fields(reply[1:]).names()
    with extra():
        wire.write(b"\x01" + struct.pack("!I", 11) + _text(b"") + _text(b""), "SSH: goodbye")
    return ways


class _Lock:
    """The encryption of one direction. `letters` are the names that RFC 4253 gives to its start value and keys."""

    def __init__(self, cipher: str, macs: list[str], key, letters: bytes):
        start, secret, check = (bytes([letter]) for letter in letters)
        self.gcm = "gcm" in cipher
        if self.gcm:
            self.box, self.start, self.late, self.tag = AESGCM(key(secret, _CIPHERS[cipher])), key(start, 12), True, 16
        else:
            mac = _first(_MACS, macs)
            self.stream = Cipher(algorithms.AES(key(secret, _CIPHERS[cipher])), modes.CTR(key(start, 16))).encryptor()
            self.hash, self.late = _MACS[mac], "etm" in mac
            self.tag = hashlib.new(self.hash).digest_size
            self.check = key(check, self.tag)

    def nonce(self) -> bytes:
        """The counter in the last eight bytes grows by one with each packet."""
        now = self.start
        self.start = now[:4] + ((int.from_bytes(now[4:], "big") + 1) % 2**64).to_bytes(8, "big")
        return now

    def mac(self, number: int, data: bytes) -> bytes:
        return hmac.new(self.check, struct.pack("!I", number) + data, self.hash).digest()


class _Wire:
    """Packets of SSH, in clear text until `lock` is called."""

    def __init__(self, line: Line):
        self.line, self.sent, self.got = line, 0, 0
        self.out: _Lock | None = None
        self.back: _Lock | None = None

    def lock(self, out: _Lock, back: _Lock) -> None:
        self.out, self.back = out, back

    def write(self, message: bytes, says: str) -> None:
        lock = self.out
        block, ahead = (16 if lock else 8), (4 if lock and lock.late else 0)
        padding = block - (len(message) + 5 - ahead) % block
        padding += block if padding < 4 else 0
        size = struct.pack("!I", len(message) + padding + 1)
        body = bytes([padding]) + message + secrets.token_bytes(padding)
        if lock is None:
            data = size + body
        elif lock.gcm:
            data = size + lock.box.encrypt(lock.nonce(), body, size)
        elif lock.late:
            data = size + lock.stream.update(body)
            data += lock.mac(self.sent, data)
        else:
            data = lock.stream.update(size + body) + lock.mac(self.sent, size + body)
        self.sent += 1
        self.line.send(data, says)

    def read(self) -> bytes:
        lock = self.back
        begin = self.line.take(4)
        early = lock.stream.update(begin) if lock and not lock.late else begin
        size = struct.unpack("!I", early)[0]
        if not 2 <= size <= 100_000:
            raise NotThis("not a packet of SSH")
        body = self.line.take(size)
        tag = self.line.take(lock.tag) if lock else b""
        if lock and lock.gcm:
            body = lock.box.decrypt(lock.nonce(), body + tag, begin)
        elif lock:
            body = lock.stream.update(body)
        self.got += 1
        if body[:1] == b"" or body[0] + 1 > len(body):
            raise NotThis("not a packet of SSH")
        return body[1 : len(body) - body[0]]

    def answer(self, kinds: bytes) -> bytes:
        """The next message of one of these kinds. Notices in between are skipped, an end is an end."""
        for _ in range(20):
            message = self.read()
            if message[:1] in {bytes([kind]) for kind in kinds}:
                return message
            if message[:1] == b"\x01":
                raise Closed("ended the conversation")
        raise NotThis("no answer among many notices")
