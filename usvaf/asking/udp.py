"""Services that speak in single packets: SNMP, DNS, NTP, IPMI, TFTP. Silence proves nothing here, so it is never an answer."""

from __future__ import annotations

import contextlib
import re
import secrets
import struct
from collections.abc import Callable

from . import ber
from .line import Line, NotThis, Silent, Unusable
from .registry import extra, question

# ---- SNMP (RFC 1157, RFC 3416, RFC 3414)

_DESCRIPTION = bytes.fromhex("2b06010201010100")  # 1.3.6.1.2.1.1.1.0, sysDescr
_GET, _RESPONSE, _REPORT = 0xA0, 0xA2, 0xA8


@question("snmp", over="udp", tried="Net-SNMP 5.9.4")
def snmp(line: Line) -> dict:
    """The description of the device with the community "public", which is SNMP's word for guests, for reading only.

    An agent says nothing at all to a wrong community. So version 3 is asked too, which answers everybody who it is: only
    when that answer comes does the silence before it mean "no".
    """
    for release, name in ((1, "2c"), (0, "1")):
        try:
            text = read_one(line, release)
        except Silent:
            continue
        return {"answers_without_login": 'its description, with the community "public"', "version": name, "description": text}
    _agent_lives(line)
    return {"answers_without_login": False, "version": "3"}


def read_one(line: Line, release: int, community: str = "public", what: bytes = _DESCRIPTION, says: str = 'community "public": description') -> str:
    number = secrets.randbelow(2**31)
    wanted = ber.pack(ber.LIST, ber.pack(ber.LIST, ber.pack(ber.NAME, what), ber.pack(ber.NOTHING)))
    ask = ber.pack(_GET, ber.number(number), ber.number(0), ber.number(0), wanted)
    message = ber.pack(ber.LIST, ber.number(release), ber.text(community), ask)
    reply = line.packet(message, f'SNMP version {("1", "2c")[release]}, {says}', _is_ber)
    _, _, (kind, body) = ber.unpack(ber.values(reply)[0])
    back, error, _, held = ber.values(body)
    if kind != _RESPONSE or int.from_bytes(back, "big") != number:
        raise NotThis("not the language of SNMP")
    if any(error):
        raise Unusable("the agent answers strangers with an error")
    return ber.values(ber.values(held)[0])[1].decode("utf-8", "replace")


def _agent_lives(line: Line) -> None:
    """The first message of version 3 names no user and gets the number of the agent."""
    number = ber.number(secrets.randbelow(2**31))
    about = ber.pack(ber.LIST, number, ber.number(65507), ber.pack(ber.TEXT, b"\4"), ber.number(3))
    nobody = ber.pack(ber.LIST, ber.text(""), ber.number(0), ber.number(0), ber.text(""), ber.text(""), ber.text(""))
    ask = ber.pack(ber.LIST, ber.text(""), ber.text(""), ber.pack(_GET, number, ber.number(0), ber.number(0), ber.pack(ber.LIST)))
    reply = line.packet(ber.pack(ber.LIST, ber.number(3), about, ber.pack(ber.TEXT, nobody), ask), "SNMP version 3: who are you?", _is_ber)
    if ber.values(ber.values(reply)[0])[0] != b"\3":
        raise NotThis("not the language of SNMP")


def _is_ber(reply: bytes) -> bool:
    return reply[:1] == b"\x30"


# ---- DNS (RFC 1035)

_LOCALHOST, _VERSION = b"\x011\x010\x010\x03127\x07in-addr\x04arpa\0", b"\x07version\x04bind\0"
_PTR, _TXT, _INTERNET, _CHAOS = 12, 16, 1, 3
_REFUSED = 5


@question("dns")
def dns(line: Line) -> dict:
    """Over TCP, which every DNS server has to speak (RFC 7766)."""
    line.open()

    def exchange(message: bytes, says: str) -> bytes:
        line.send(struct.pack("!H", len(message)) + message, says)
        return line.take(struct.unpack("!H", line.take(2))[0])

    return _dns(exchange)


@question("dns_udp", over="udp")
def dns_udp(line: Line) -> dict:
    """The same over UDP, where strangers can also use a server against others."""
    return _dns(lambda message, says: line.packet(message, says, lambda reply: reply[:2] == message[:2]))


def _dns(exchange: Callable[[bytes, str], bytes]) -> dict:
    """Whether it looks up foreign names for us, asked with a name that no server has to ask others for. And its version."""
    code, may_ask_others, _ = _lookup(exchange, _LOCALHOST, _PTR, _INTERNET, "DNS: the name of 127.0.0.1")
    facts: dict = {"recursion": may_ask_others and code != _REFUSED}
    with extra():
        if text := _lookup(exchange, _VERSION, _TXT, _CHAOS, "DNS: version.bind")[2]:
            facts["version"] = text
    return facts


def _lookup(exchange: Callable[[bytes, str], bytes], name: bytes, kind: int, family: int, says: str) -> tuple[int, bool, str]:
    """Returns the code of the answer, the mark "I can ask others for you", and the text of the first record."""
    ask = struct.pack("!HHHHHH", secrets.randbelow(65536), 0x0100, 1, 0, 0, 0) + name + struct.pack("!HH", kind, family)
    reply = exchange(ask, says)
    number, flags, _, answers = struct.unpack("!HHHH", reply[:8])
    if number != struct.unpack("!H", ask[:2])[0] or not flags & 0x8000 or flags >> 11 & 15:
        raise NotThis("not the language of DNS")
    text = _first_text(reply[len(ask) :]) if answers and kind == _TXT and reply[12 : len(ask)] == ask[12:] else ""
    return flags & 15, bool(flags & 0x0080), text


def _first_text(record: bytes) -> str:
    """Behind the name, written out or as a pointer of two bytes, come ten bytes about the record, then the size of the text."""
    at = 12 if record[0] >= 0xC0 else record.index(b"\0") + 11
    return record[at + 1 : at + 1 + record[at]].decode("utf-8", "replace")


# ---- NTP (RFC 5905, RFC 9327)

_NTP_SETTINGS = bytes.fromhex("160200010000000000000000")


@question("ntp", over="udp")
def ntp(line: Line) -> dict:
    """The time, which is for everybody, then the settings of the server, which are not.

    The list of its clients is not asked for: it is long, and that is why it is misused.
    """
    reply = line.packet(b"\x23" + bytes(47), "NTP: the time", lambda reply: len(reply) >= 48 and reply[0] & 7 == 4)
    facts: dict = {"stratum": reply[1], "answers_without_login": False}
    for _ in range(2):  # it did answer a moment ago, so two silences mean "no"
        with contextlib.suppress(Silent):
            reply = line.packet(_NTP_SETTINGS, "NTP: your settings", lambda reply: len(reply) >= 12 and reply[0] & 7 == 6)
            if not reply[1] & 0x40:  # the mark of an error
                facts["answers_without_login"] = "its settings"
                found = re.search(rb'version="([^"]{1,100})"', reply)
                facts["version"] = found[1].decode("utf-8", "replace") if found else ""
            break
    return facts


# ---- IPMI (IPMI 2.0, 13.14, 13.17, 22.13)

_IPMI_ABILITIES = bytes.fromhex("0600ff07" "00" "00000000" "00000000" "09" "2018c88100388e04b5")
_IPMI_CIPHER_ZERO = bytes.fromhex(
    "0600ff07" "06" "10" "00000000" "00000000" "2000"  # a request to open a session, 32 bytes
    "00000000" "75737661"  # with the most rights that this cipher gives, and with a number of ours
    "0000000800000000" "0100000800000000" "0200000800000000"  # no proof, no check of the messages, no encryption
)


@question("ipmi", over="udp")
def ipmi(line: Line) -> dict:
    """What the management controller tells everybody about its sign-in, and whether it opens a session with "cipher zero".

    With that cipher any password is right. We stop after the opening: no user is named and no password is sent.
    """
    reply = line.packet(_IPMI_ABILITIES, "IPMI: which ways to sign in?", lambda reply: reply[:4] == b"\6\0\xff\7" and len(reply) >= 30)
    code, _, kinds, state, extended = reply[20:25]
    if code:
        raise Unusable("the controller answers with an error")
    facts: dict = {"version": "2.0" if kinds & 0x80 and extended & 2 else "1.5", "anonymous_user": bool(state & 1), "sign_in_without_password": bool(kinds & 1)}
    if facts["version"] == "2.0":
        with extra():
            reply = line.packet(_IPMI_CIPHER_ZERO, "IPMI: open a session with cipher 0", lambda reply: reply[4:6] == b"\6\x11" and len(reply) >= 18)
            facts["cipher_zero"] = reply[17] == 0
    return facts


# ---- TFTP (RFC 1350)


@question("tftp", over="udp")
def tftp(line: Line) -> dict:
    """Asks for a file that does not exist. TFTP has no sign-in: who knows the name of a file gets it."""
    reply = line.packet(b"\0\1usvaf-is-somebody-there\0octet\0", "TFTP: a file that does not exist", lambda reply: reply[:2] in (b"\0\3", b"\0\5"))
    if reply[:2] == b"\0\3":
        return {"answers_without_login": "a file for a name that we made up", "clear_text": True}
    return {"clear_text": True, "code": struct.unpack("!H", reply[2:4])[0]}
