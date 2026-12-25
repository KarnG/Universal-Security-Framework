"""SMB, the file service of Windows: its releases, signing, and what it gives to somebody without a name."""

from __future__ import annotations

import contextlib
import secrets
import struct

from . import ber
from .line import Closed, Cut, Line, NotThis, Unusable
from .registry import extra, question

_RELEASES = {0x0202: "2.0.2", 0x0210: "2.1", 0x0300: "3.0", 0x0302: "3.0.2", 0x0311: "3.1.1"}
_NEGOTIATE, _SESSION, _TREE, _CREATE, _CONTROL = 0, 1, 3, 5, 11
_DONE, _GO_ON = 0, 0xC0000016
_REFUSED = {  # all the ways in which a server says "not you"
    *(0xC0000022, 0xC0000034, 0xC0000061, 0xC0000064, 0xC000006D, 0xC000006E, 0xC0000072),
    *(0xC00000BB, 0xC00000CC, 0xC000015B, 0xC0000413, 0xC0000418),
}
_HEAD = struct.Struct("<4sHHIHHIIQIIQ16s")


@question("smb", tried="Samba 4.19.5")
def smb(line: Line) -> dict:
    """The newest release and signing, the old release 1, then the nameless sign-in ("null session") and the list of shares.

    Windows and Samba let nameless clients in by default and then show them nothing. So only a list counts as an answer.
    """
    try:
        newest, signing = _negotiate(line, list(_RELEASES))
    except Closed:
        if _takes_release_1(line):  # so old that it knows nothing else
            return {"version": "1", "smb1": True}
        raise
    if newest not in _RELEASES:
        raise Unusable("the server chooses a release that we do not know")
    facts: dict = {"version": _RELEASES[newest], "signing_required": bool(signing & 2)}
    with extra():
        facts["smb1"] = _takes_release_1(line)
    with extra():
        facts |= _nameless(line)
    return facts


# ---- release 1 (MS-CIFS 2.2.4.52)


def _takes_release_1(line: Line) -> bool:
    """The hello of release 1 with one dialect. A server without it hangs up, or answers that it knows none of ours."""
    dialect = b"\2NT LM 0.12\0"
    head = b"\xffSMB\x72" + bytes(4) + b"\x18" + struct.pack("<H", 0xC801) + bytes(12) + struct.pack("<HHHH", 0, 1, 0, 0)
    line.open()
    try:
        _send(line, head + b"\0" + struct.pack("<H", len(dialect)) + dialect, "SMB: do you take release 1?")
        reply = _receive(line)
    except Closed:
        return False
    if reply[:5] != b"\xffSMB\x72":
        raise NotThis("not the language of SMB")
    return struct.unpack("<IB", reply[5:10])[0] == 0 and reply[32] > 0 and reply[33:35] == b"\0\0"


# ---- release 2 and 3 (MS-SMB2)


def _send(line: Line, message: bytes, says: str) -> None:
    line.send(struct.pack("!I", len(message)) + message, says)


def _receive(line: Line) -> bytes:
    size = struct.unpack("!I", line.take(4))[0]
    if not 32 <= size <= 300_000:
        raise NotThis("not the language of SMB")
    return line.take(size)


def _negotiate(line: Line, releases: list[int]) -> tuple[int, int]:
    """A new connection and its first message. Returns the release that the server picks and its rules for signing."""
    line.open()
    talk = _Talk(line)
    begin = struct.pack("<HHHHI16s", 36, len(releases), 1, 0, 0x7F, secrets.token_bytes(16))
    listed = b"".join(struct.pack("<H", release) for release in releases)
    if 0x0311 in releases:
        listed += bytes(-(100 + len(listed)) % 8)
        hashes = struct.pack("<HHIHHH", 1, 38, 0, 1, 32, 1) + secrets.token_bytes(32) + b"\0\0"
        ciphers = struct.pack("<HHIHHHHH", 2, 10, 0, 4, 1, 2, 3, 4)
        body = begin + struct.pack("<IHH", 100 + len(listed), 2, 0) + listed + hashes + ciphers
    else:
        body = begin + bytes(8) + listed
    _, reply = talk.ask(_NEGOTIATE, body, "SMB: which release?")
    return struct.unpack("<H", reply[4:6])[0], struct.unpack("<H", reply[2:4])[0]


class _Talk:
    """Counts the messages of one connection and remembers the numbers that the server gave out."""

    def __init__(self, line: Line, count: int = 0):
        self.line, self.count, self.session, self.tree = line, count, 0, 0

    def ask(self, command: int, body: bytes, says: str, allowed: tuple[int, ...] = (_DONE,)) -> tuple[int, bytes]:
        """Returns the status and what stands behind the head. Any status that is not allowed ends the talk."""
        head = _HEAD.pack(b"\xfeSMB", 64, 0, 0, command, 31, 0, 0, self.count, 0, self.tree, self.session, bytes(16))
        _send(self.line, head + body, says)
        for _ in range(3):
            reply = _receive(self.line)
            mark, _, _, status, answered, _, flags, _, number, _, tree, session, _ = _HEAD.unpack(reply[:64])
            if mark != b"\xfeSMB" or not flags & 1 or number != self.count or answered != command:
                raise NotThis("not the language of SMB")
            if status != 0x103:  # "wait, the answer comes later"
                break
        self.count += 1
        if status in _REFUSED:
            raise _Refused("the server refuses what we asked for")
        if status not in allowed:
            raise Unusable("the server answers with an error")
        self.session, self.tree = session or self.session, tree
        return status, reply[64:]


class _Refused(Unusable):
    """The server understood and said no."""


_WISHES = 0x22088205  # NTLM with Unicode and 128 bits, no key: nothing is signed for somebody without a name
_NO_NAME = 0x00000800
_OUR_BUILD = bytes(7) + b"\x0f"


def _nameless(line: Line) -> dict:
    """The sign-in without a name and without a password that SMB has for this (MS-NLMP 3.1.5.1.2), then the list of shares."""
    facts: dict = {"answers_without_login": False}
    with contextlib.suppress(_Refused):
        count, names = _shares(nameless_talk(line, facts))
        facts |= {"answers_without_login": f"the names of {count} shares", "shares": names}
    return facts


def nameless_talk(line: Line, facts: dict | None = None) -> _Talk:
    """Signed in as nobody, or refused. What the server says about itself goes into `facts`."""
    facts = {} if facts is None else facts
    _negotiate(line, [0x0202, 0x0210, 0x0300, 0x0302])
    talk = _Talk(line, 1)
    hello = b"NTLMSSP\0" + struct.pack("<II", 1, _WISHES) + bytes(16) + _OUR_BUILD
    _, reply = talk.ask(_SESSION, _session(_wrapped(hello)), "SMB: sign in without a name, first half", (_GO_ON,))
    facts |= _who(reply)
    places = struct.pack("<HHI", 1, 1, 72) + struct.pack("<HHI", 0, 0, 73) * 5
    proof = b"NTLMSSP\0" + struct.pack("<I", 3) + places + struct.pack("<I", _WISHES | _NO_NAME) + _OUR_BUILD + b"\0"
    _, reply = talk.ask(_SESSION, _session(_answered(proof)), "SMB: sign in without a name, second half")
    facts["let_in_as"] = {1: "guest", 2: "nobody"}.get(struct.unpack("<H", reply[2:4])[0] & 3, "")
    return talk


def _session(blob: bytes) -> bytes:
    return struct.pack("<HBBIIHHQ", 25, 0, 1, 0, 0, 88, len(blob), 0) + blob


_NTLM = bytes.fromhex("060a2b06010401823702020a")  # the number of NTLM, 1.3.6.1.4.1.311.2.2.10


def _wrapped(blob: bytes) -> bytes:
    """The envelope of RFC 4178 for the first half."""
    token = ber.pack(0x30, ber.pack(0xA0, ber.pack(0x30, _NTLM)), ber.pack(0xA2, ber.pack(ber.TEXT, blob)))
    return ber.pack(0x60, bytes.fromhex("06062b0601050502"), ber.pack(0xA0, token))


def _answered(blob: bytes) -> bytes:
    """The envelope for the second half."""
    return ber.pack(0xA1, ber.pack(0x30, ber.pack(0xA2, ber.pack(ber.TEXT, blob))))


_NAMES = {1: "computer", 2: "domain", 3: "full_name", 4: "dns_domain"}


def _who(reply: bytes) -> dict:
    """The challenge names the computer, its domain and its build (MS-NLMP 2.2.1.2). Windows tells this to everybody."""
    blob = reply[reply.index(b"NTLMSSP\0\2\0\0\0") :]
    size, _, at = struct.unpack("<HHI", blob[40:48])
    build = struct.unpack("<BBH", blob[48:52])
    facts = {"build": ".".join(map(str, build))} if build[0] else {}
    named = blob[at : at + size]
    while len(named) >= 4:
        kind, size = struct.unpack("<HH", named[:4])
        if kind in _NAMES:
            facts[_NAMES[kind]] = named[4 : 4 + size].decode("utf-16-le", "replace")
        named = named[4 + size :]
    return facts


# ---- the list of shares (MS-SRVS 3.1.4.8 inside of MS-RPCE)

_SERVICE = bytes.fromhex("c84f324b7016d30112785a47bf6ee188" "03000000")
_FORMAT = bytes.fromhex("045d888aeb1cc9119fe808002b104860" "02000000")
_LIST_SHARES = 15


def _shares(talk: _Talk) -> tuple[int, list[str]]:
    """Opens the service that knows the shares and asks for their names. This is what `net view` does."""
    place = rf"\\{talk.line.address}\IPC$".encode("utf-16-le")
    talk.ask(_TREE, struct.pack("<HHHH", 9, 0, 72, len(place)) + place, "SMB: open IPC$")
    name = "srvsvc".encode("utf-16-le")
    want = struct.pack("<HBBI16xIIIIIHHII", 57, 0, 0, 2, 0x0012019F, 0, 7, 1, 0, 120, len(name), 0, 0) + name
    _, reply = talk.ask(_CREATE, want, "SMB: open the service of shares")
    pipe = reply[64:80]
    bind = struct.pack("<HHIBxxxHBx", 4280, 4280, 0, 1, 0, 1) + _SERVICE + _FORMAT
    if _pipe(talk, pipe, 11, bind, "SMB: hello to the service of shares")[2] != 12:
        raise _Refused("refused")
    server = place[: -len(r"\IPC$") * 2] + b"\0\0"
    count = len(server) // 2
    stub = struct.pack("<IIII", 1, count, 0, count) + server + bytes(-len(server) % 4)
    stub += struct.pack("<IIIIIII", 1, 1, 2, 0, 0, 0xFFFFFFFF, 0)
    reply = _pipe(talk, pipe, 0, struct.pack("<IHH", len(stub), 0, _LIST_SHARES) + stub, "SMB: names of the shares")
    if reply[2] != 2:
        raise _Refused("refused")
    return _share_names(reply[24:], last=bool(reply[3] & 2))


def _pipe(talk: _Talk, pipe: bytes, kind: int, body: bytes, says: str) -> bytes:
    """One message to the service and its answer."""
    message = struct.pack("<BBBBIHHI", 5, 0, kind, 3, 0x10, 16 + len(body), 0, 1) + body
    want = struct.pack("<HHI16sIIIIIIII", 57, 0, 0x0011C017, pipe, 120, len(message), 0, 0, 0, 65536, 1, 0) + message
    _, reply = talk.ask(_CONTROL, want, says)
    at, size = struct.unpack("<II", reply[32:40])
    data = reply[at - 64 : at - 64 + size]
    if len(data) < 24 or data[:1] != b"\5" or len(data) < struct.unpack("<H", data[8:10])[0]:
        raise Cut("the answer broke off")
    return data


def _share_names(stub: bytes, last: bool) -> tuple[int, list[str]]:
    """All entries (name, kind, remark) come first, then the texts. A long list comes in parts, and the first part is enough."""
    _, _, listed, count, _ = struct.unpack("<IIIII", stub[:20])
    if not listed or last and any(stub[-4:]):
        raise _Refused("refused")
    texts, at = [], 24 + 12 * count
    while len(texts) < 2 * count and at + 12 <= len(stub):
        size = 2 * struct.unpack_from("<I", stub, at + 8)[0]
        texts.append(stub[at + 12 : at + 12 + size].decode("utf-16-le", "replace").partition("\0")[0])
        at += 12 + size + -size % 4
    return count, texts[::2]
