"""TLS: which releases and which broken ciphers a server still takes, and what its certificate says.

The first messages are written by hand. A modern library cannot offer SSL 3.0 or a cipher without encryption any more.
"""

from __future__ import annotations

import contextlib
import datetime as dt
import hashlib
import secrets
import struct

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from .line import CertificateNeeded, Closed, Line, NotThis, Silent
from .registry import extra, question

_SSL_3, _TLS_1_2, _TLS_1_3 = 0x0300, 0x0303, 0x0304
_RELEASES = {_SSL_3: "SSL 3.0", 0x0301: "TLS 1.0", 0x0302: "TLS 1.1", _TLS_1_2: "TLS 1.2", _TLS_1_3: "TLS 1.3"}
_OLD = {"SSL 3.0", "TLS 1.0", "TLS 1.1"}
_ALERT, _HANDSHAKE, _SERVER_HELLO = 21, 22, 2
_ODD_CERTIFICATE = (UnsupportedAlgorithm, x509.InvalidVersion, x509.DuplicateExtension, x509.UnsupportedGeneralNameType)


def _codes(text: str) -> list[int]:
    return [int(code, 16) for code in text.split()]


_WEAK = {
    "no certificate": _codes("0017 0018 0019 001A 001B 0034 003A 0046 0089 006C 006D 00A6 00A7 C015 C016 C017 C018 C019"),
    "no encryption": _codes("0001 0002 003B C001 C006 C00B C010"),
    "export": _codes("0003 0006 0008 000B 000E 0011 0014 0062 0064"),
    "DES": _codes("0009 000C 000F 0012 0015"),
    "RC4": _codes("0004 0005 0066 C002 C007 C00C C011"),
    "3DES": _codes("000A 000D 0010 0013 0016 C003 C008 C00D C012"),
}
_USUAL = _codes(
    "C02C C030 009F CCA9 CCA8 CCAA C02B C02F 009E C024 C028 006B C023 C027 0067 C00A C014 0039 C009 C013 0033 009D 009C 003D 003C 0035 002F"
    " 00A3 00A2 006A 0040 0038 0032 0088 0045 0084 0041 0096 0007 C005 C00F C004 C00E"
)
_ANY = [*_USUAL, *_WEAK["3DES"], *_WEAK["RC4"]]
_NEWEST = _codes("1301 1302 1303 1304 1305")
_GROUPS = _codes("001D 0017 0018 0019 001E 0100 0101")
_SIGNATURES = _codes("0403 0503 0603 0807 0808 0804 0805 0806 0401 0501 0601 0203 0201 0402 0202")


@question("tls", tried="OpenSSL 3.0 s_server, Node 22", reply=rb"\x15\x03[\x00-\x04]\x00\x02")
def tls(line: Line) -> dict:
    """One hello for each release, a few that offer only broken ciphers, and one complete connection for the certificate."""
    taken: dict[str, bool] = {}
    for release, name in reversed(_RELEASES.items()):
        with contextlib.suppress(Silent):  # some devices drop a hello that they do not like; then we do not know
            answer = _hello(line, release, _NEWEST if release == _TLS_1_3 else _ANY)
            taken[name] = answer is not None and answer[0] == release
    if not any(taken.values()):
        raise NotThis("no TLS that we understand")
    facts: dict = {"versions": sorted(name for name, yes in taken.items() if yes)}
    old = [name for name in facts["versions"] if name in _OLD]
    if old or _OLD <= taken.keys():
        facts["old_versions"] = old
    with extra():
        facts["weak_ciphers"] = _weak_ciphers(line)
    with extra(*_ODD_CERTIFICATE):
        try:
            facts |= _certificate(line)
        except CertificateNeeded:
            facts["client_certificate"] = "needed"
    return facts


def _weak_ciphers(line: Line) -> list[str]:
    """Offers all of them. What the server picks is noted and left out of the next offer, until it refuses the rest."""
    left, found = dict(_WEAK), []
    while left and (answer := _hello(line, _TLS_1_2, [code for codes in left.values() for code in codes])):
        kind = next((name for name, codes in left.items() if answer[1] in codes), None)
        if kind is None:
            raise NotThis("a cipher that we did not offer")
        found.append(kind)
        del left[kind]
    return found


def _hello(line: Line, release: int, ciphers: list[int]) -> tuple[int, int] | None:
    """Offers one release. Returns the release and the cipher that the server picks, or None when it refuses."""
    line.open(tls=False)
    line.send(_client_hello(release, ciphers, line.name), f"TLS: hello with {_RELEASES[release]} and {len(ciphers)} ciphers")
    try:
        kind, _, size = struct.unpack("!BHH", line.take(5))
        if kind not in (_ALERT, _HANDSHAKE) or size > 18_000:
            raise NotThis("not the language of TLS")
        body = line.take(size)
    except Closed:
        return None
    finally:
        line.close()
    if kind == _ALERT:
        return None
    if body[0] != _SERVER_HELLO:
        raise NotThis("not the language of TLS")
    behind = 39 + body[38]  # the random number and the number of the session come first
    cipher = struct.unpack("!H", body[behind : behind + 2])[0]
    newest = b"\0\x2b\0\2\3\4" in body[behind + 3 :]  # TLS 1.3 calls itself 1.2, and says the truth in an extension
    return _TLS_1_3 if newest else struct.unpack("!H", body[4:6])[0], cipher


def _client_hello(release: int, ciphers: list[int], name: str) -> bytes:
    extensions = b""
    if release > _SSL_3:
        extensions = _extension(10, _list(_GROUPS)) + _extension(11, b"\1\0")
        if name:
            extensions += _extension(0, _sized(b"\0" + _sized(name.encode("idna"))))
        if release >= _TLS_1_2:
            extensions += _extension(13, _list(_SIGNATURES))
        if release == _TLS_1_3:  # the half of a key is only a random number: we hang up before it is needed
            extensions += _extension(43, b"\2\3\4") + _extension(51, _sized(b"\0\x1d" + _sized(secrets.token_bytes(32))))
    codes = [*ciphers, 0x00FF]
    body = struct.pack("!H", min(release, _TLS_1_2)) + secrets.token_bytes(32) + b"\0" + _list(codes) + b"\1\0"
    body += _sized(extensions) if extensions else b""
    message = b"\1" + struct.pack("!I", len(body))[1:] + body
    return b"\x16" + struct.pack("!H", min(release, 0x0301)) + _sized(message)


def _sized(data: bytes) -> bytes:
    return struct.pack("!H", len(data)) + data


def _list(codes: list[int]) -> bytes:
    return _sized(b"".join(struct.pack("!H", code) for code in codes))


def _extension(number: int, data: bytes) -> bytes:
    return struct.pack("!H", number) + _sized(data)


def _certificate(line: Line) -> dict:
    line.open(tls=True)
    first, *others = line.certificates()[:10]
    line.close()
    own = x509.load_der_x509_certificate(first)
    until = own.not_valid_after_utc if hasattr(own, "not_valid_after_utc") else own.not_valid_after.replace(tzinfo=dt.timezone.utc)
    facts = {
        "subject": own.subject.rfc4514_string(),
        "issuer": own.issuer.rfc4514_string(),
        "until": until.date().isoformat(),
        "days_left": (until - dt.datetime.now(dt.timezone.utc)).days,
        "self_signed": own.issuer == own.subject,
        "fingerprint": hashlib.sha256(first).hexdigest(),
    }
    with extra(*_ODD_CERTIFICATE):
        facts |= _key(own)
    with extra(*_ODD_CERTIFICATE):
        facts["signature"] = own.signature_hash_algorithm.name if own.signature_hash_algorithm else "none"
    with extra(*_ODD_CERTIFICATE):
        facts["chain"] = [x509.load_der_x509_certificate(data).subject.rfc4514_string() for data in others]
    with extra(*_ODD_CERTIFICATE):
        facts["names"] = _names(own)
        if line.name:
            facts["fits_name"] = any(_fits(line.name.lower(), name.lower()) for name in facts["names"])
    return facts


def _key(certificate: x509.Certificate) -> dict:
    key = certificate.public_key()
    for kind, name in ((rsa.RSAPublicKey, "RSA"), (ec.EllipticCurvePublicKey, "EC")):
        if isinstance(key, kind):
            return {"key": name, "key_bits": key.key_size}
    return {"key": "other"}


def _names(certificate: x509.Certificate) -> list[str]:
    try:
        names = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return []
    return [str(value) for kind in (x509.DNSName, x509.IPAddress) for value in names.get_values_for_type(kind)][:100]


def _fits(name: str, pattern: str) -> bool:
    """A star stands for one part of the name, and only in front (RFC 6125)."""
    if pattern.startswith("*."):
        return name.partition(".")[2] == pattern[2:]
    return name == pattern
