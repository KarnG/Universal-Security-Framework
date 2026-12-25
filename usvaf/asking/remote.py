"""Remote consoles and desktops: Telnet, VNC, X11, RDP."""

from __future__ import annotations

import re
import struct

from .line import Line, NotThis, Unusable
from .registry import extra, question

# ---- Telnet

_LOGIN_PROMPT = re.compile(rb"(login|user ?name|password) ?: ?\Z", re.IGNORECASE)
_SHELL_PROMPT = re.compile(rb"[\w@:~/.()-]{1,60} ?[#$>%] ?\Z")


@question("telnet", greeting=rb"\xff[\xfb-\xfe]|[^\xff]{0,1500}([Ll]ogin|[Uu]sername|[Pp]assword) ?: ?\Z")
def telnet(line: Line) -> dict:
    """Only listens. Telnet carries every password in clear text, whatever its greeting says, unless it runs inside TLS."""
    line.open()
    heard = line.some() + line.meanwhile(1.5)
    text = re.sub(rb"\xff[\xfb-\xfe].|\xff[\xf0-\xfa]", b"", heard).replace(b"\0", b"").strip(b"\r\n")
    if not heard.startswith(b"\xff") and not _LOGIN_PROMPT.search(text):
        raise NotThis("no Telnet greeting")
    facts: dict = {"clear_text": not line.tls, "banner": text.decode("utf-8", "replace")}
    if _LOGIN_PROMPT.search(text):
        facts["answers_without_login"] = False
    elif _SHELL_PROMPT.search(text):
        facts["answers_without_login"] = "a prompt for commands"
    return facts


# ---- VNC (RFC 6143)

_VNC_TYPES = {1: "none", 2: "password", 5: "RA2", 6: "RA2 without encryption", 16: "Tight", 18: "TLS", 19: "VeNCrypt", 30: "Apple"}
_VNC_INNER = {256: "clear-text password", 257: "none inside TLS", 258: "password inside TLS", 260: "none inside TLS with certificate"}


@question("vnc", greeting=rb"RFB \d{3}\.\d{3}\n", tried="TigerVNC 1.13")
def vnc(line: Line) -> dict:
    """Which ways to sign in are offered, and whether "none" works. Stops before the desktop is shown.

    One connection only: some servers shut an address out after five that do not sign in.
    """
    line.open()
    greeting = line.take(12)
    if not re.fullmatch(rb"RFB \d{3}\.\d{3}\n", greeting):
        raise NotThis("no VNC greeting")
    minor = min(int(greeting[8:11]), 8) if greeting[4:7] == b"003" else 8
    minor = minor if minor in (7, 8) else 3
    line.send(b"RFB 003.%03d\n" % minor)
    types = [struct.unpack("!I", line.take(4))[0]] if minor == 3 else list(line.take(line.take(1)[0]))
    if types in ([], [0]):
        raise Unusable("the server refuses to talk, perhaps because of too many connections from this address")
    names = [_VNC_TYPES.get(kind, f"type {kind}") for kind in types]
    facts = {"version": f"{int(greeting[4:7])}.{int(greeting[8:11])}", "sign_in_with": names, "answers_without_login": False}
    if 1 in types:
        if minor == 8:
            line.send(b"\1", "VNC: sign in with none")
            if line.take(4) != bytes(4):
                raise Unusable("the server offers a way without a password and then refuses it")
        facts["answers_without_login"] = "a desktop"
    elif 19 in types:
        del facts["answers_without_login"]
        with extra():
            facts["sign_in_with"] = names + (inner := _inside_vencrypt(line))
            facts["answers_without_login"] = "a desktop" if any(name.startswith("none") for name in inner) else False
    return facts


def _inside_vencrypt(line: Line) -> list[str]:
    """VeNCrypt is only an envelope. The list inside may hold "none" as well."""
    line.send(b"\x13", "VNC: what is inside VeNCrypt?")
    line.take(2)
    line.send(b"\0\2", "VNC: VeNCrypt 0.2")
    if line.take(1) != b"\0":
        raise NotThis("another VeNCrypt")
    kinds = struct.unpack(f"!{(count := line.take(1)[0])}I", line.take(4 * count))
    return [_VNC_INNER.get(kind, f"type {kind}") for kind in kinds]


# ---- X11


@question("x11", tried="Xvfb 21.1")
def x11(line: Line) -> dict:
    """The first message of every X client, without a cookie. Whoever is let in sees the screen and every key."""
    line.open()
    line.send(struct.pack("<cxHHHHxx", b"l", 11, 0, 0, 0), "X11: may I open the display?")
    state, major = struct.unpack("<BxHxxxx", line.take(8))
    if major != 11 or state not in (0, 1, 2):
        raise NotThis("not the language of X11")
    if state != 1:
        return {"answers_without_login": False}
    facts = {"answers_without_login": "a display"}
    with extra():
        release, size = struct.unpack("<I12xH14x", line.take(32))
        facts["version"] = f"{line.take(size).decode()} {release}"
    return facts


# ---- RDP (MS-RDPBCGR 2.2.1)

_SIGN_IN_FIRST = 5  # HYBRID_REQUIRED_BY_SERVER: network level authentication


@question("rdp")
def rdp(line: Line) -> dict:
    """Whether Windows wants the sign-in before it opens a session, and whether it still takes the old encryption."""
    way, refusal = _rdp_offer(line, 1, "TLS")
    facts: dict = {}
    with extra():
        facts["old_encryption"] = _rdp_offer(line, 0, "the old encryption")[0] == 0
    if refusal == _SIGN_IN_FIRST:
        facts["sign_in_first"] = True
    elif way is not None or facts.get("old_encryption"):
        facts["sign_in_first"] = False
    return facts


def _rdp_offer(line: Line, way: int, says: str) -> tuple[int | None, int | None]:
    """Offers one way. Returns the way that the server takes, or the number of its refusal."""
    line.open()
    line.send(struct.pack("!BBHBBHHBBBHI", 3, 0, 19, 14, 0xE0, 0, 0, 0, 1, 0, 0x0800, way << 24), f"RDP: shall we use {says}?")
    version, size = struct.unpack("!BxH", line.take(4))
    if version != 3 or not 11 <= size <= 64:
        raise NotThis("not the language of RDP")
    reply = line.take(size - 4)
    if reply[1] != 0xD0:
        raise NotThis("not the language of RDP")
    if len(reply) < 15:  # a server that is too old to choose has only the old encryption
        return 0, None
    kind, value = reply[7], struct.unpack("<I", reply[11:15])[0]
    if kind not in (2, 3):
        raise NotThis("not the language of RDP")
    return (value, None) if kind == 2 else (None, value)
