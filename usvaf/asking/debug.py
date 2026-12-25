"""Ports of Java that were opened for developers and managers: the debugger (JDWP), the registry of remote objects, and JMX."""

from __future__ import annotations

import struct

from .line import Line, NotThis
from .registry import extra, question

# ---- the debugger

_HANDSHAKE = b"JDWP-Handshake"
_WHO_ARE_YOU = struct.pack("!IIBBB", 11, 1, 0, 1, 1)


@question("jdwp", tried="OpenJDK 21")
def jdwp(line: Line) -> dict:
    """The handshake of a debugger, then its command "version". Whoever gets that answer can run any code in that program.

    A program that was started to wait for its debugger begins to run when we hang up. There is no gentler question.
    """
    line.open()
    line.send(_HANDSHAKE)
    if line.take(len(_HANDSHAKE)) != _HANDSHAKE:
        raise NotThis("not the language of a Java debugger")
    line.send(_WHO_ARE_YOU, "JDWP: version")
    for _ in range(10):  # the program may tell its news first
        size, number, flags, error = struct.unpack("!IIBH", line.take(11))
        if not 11 <= size <= 65536 or flags not in (0, 0x80):
            raise NotThis("not the language of a Java debugger")
        body = line.take(size - 11)
        if flags and number == 1 and not error:
            about = body[4 : 4 + struct.unpack("!I", body[:4])[0]].decode("utf-8", "replace")
            return {"answers_without_login": "the debugger", "version": about.rpartition("JVM version")[2]}
    raise NotThis("not the language of a Java debugger")


# ---- remote objects (Java Remote Method Protocol)

_REGISTRY = bytes(22)  # the number that every registry has
_LIST, _FIND = 1, 2
_REGISTRY_HASH = bytes.fromhex("44154dc9d4e63bdf")
_SIGN_IN_HASH = struct.pack("!q", -1089742558549201240)  # RMIServer.newClient(Object credentials)
_NOTHING = b"\x70"


@question("rmi", tried="rmiregistry and JMX of OpenJDK 21")
def rmi(line: Line) -> dict:
    """The names in the registry. When "jmxrmi" is one, whether the management of the program opens without a user.

    That second step hands over "no credentials", which JMX has for this. Nothing is asked of the program afterwards.
    """
    names = _names(line)
    facts: dict = {"names": names}
    if "jmxrmi" in names:
        with extra():
            facts["answers_without_login"] = _manages(line)
    elif names:
        facts["limited_without_login"] = f"the names of {len(names)} objects, and nobody knows from here what they do"
    else:
        facts["answers_without_login"] = False
    return facts


def _call(line: Line, target: bytes, operation: int, method: bytes, says: str, value: bytes = b"") -> int:
    """One call on a connection of its own. Returns 1 when a result follows and 2 when an error does."""
    line.open()
    line.send(b"JRMI\0\2\x4b", "RMI: hello")
    if line.take(1) != b"\x4e":
        raise NotThis("not the language of RMI")
    line.take(struct.unpack("!H", line.take(2))[0] + 4)  # our own address, as the server sees it
    head = b"\x50\xac\xed\0\5\x77\x22" + target + struct.pack("!i", operation) + method
    line.send(bytes(6) + head + value, f"RMI: {says}")
    if line.take(7) != b"\x51\xac\xed\0\5\x77\x0f":
        raise NotThis("not the language of RMI")
    return line.take(15)[0]


def _names(line: Line) -> list[str]:
    """A list of texts as Java writes it: the class `String[]`, the number, and each text with its size."""
    if _call(line, _REGISTRY, _LIST, _REGISTRY_HASH, "which names are registered?") != 1:
        raise NotThis("the registry does not name its objects")
    line.until(b"[Ljava.lang.String;", 200)
    line.until(b"\x78\x70", 200)
    names = []
    for _ in range(min(500, struct.unpack("!I", line.take(4))[0])):
        if line.take(1) != b"\x74":
            raise NotThis("not a list of texts")
        names.append(line.take(struct.unpack("!H", line.take(2))[0]).decode("utf-8", "replace"))
    return names


def _manages(line: Line) -> str | bool:
    """The registry says on which port the management waits. The address that it names is ignored: we stay at ours."""
    if _call(line, _REGISTRY, _FIND, _REGISTRY_HASH, "where is jmxrmi?", b"\x74\0\6jmxrmi") != 1:
        raise NotThis("the registry does not say where it is")
    line.until(b"UnicastRef", 2000)
    if line.take(1) == b"2" and line.take(2) != b"\0\0":
        raise NotThis("it has a kind of connection of its own, TLS for example")
    line.take(line.take(1)[0])
    port = struct.unpack("!I", line.take(4))[0]
    target = line.take(22)
    with line.beside(port) as other:
        if _call(other, target, -1, _SIGN_IN_HASH, "sign in to the management without a user", _NOTHING) == 1:
            return "the management of the program"
        other.until(b"java.lang.SecurityException", 2000)
    return False
