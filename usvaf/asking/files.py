"""File services: NFS (portmapper and mount service), rsync, FTP."""

from __future__ import annotations

import re
import struct

from .line import Cut, Line, NotThis, Unusable
from .registry import extra, question

MOST_ENTRIES = 500

# ---- NFS: the portmapper knows the mount service, the mount service knows the exports (RFC 1833, RFC 1813)

_PROGRAMS = {100000: "portmapper", 100003: "nfs", 100004: "nis", 100005: "mountd", 100021: "locks", 100024: "status", 100227: "nfs acl"}
_MOUNTD = 100005
_ANYBODY = {"*", "(everyone)", "everyone", "0.0.0.0/0", "0.0.0.0/0.0.0.0", "::/0"}


@question("rpcbind", tried="rpcbind 1.2.6 and NFS-Ganesha 4.3")
def rpcbind(line: Line) -> dict:
    """Which programs answer calls, and from the mount service the list of exports: the same as `rpcinfo -p` and `showmount -e`."""
    line.open()
    reply = _Words(_call(line, 100000, 2, 4, "list of programs"))
    places: dict[tuple[int, int], int] = {}
    while reply.number():
        program, _, protocol, port = (reply.number() for _ in range(4))
        places[program, protocol] = port
        if len(places) > MOST_ENTRIES:
            raise Unusable("the list of programs is longer than it may be")
    facts: dict = {"programs": sorted({_PROGRAMS.get(program, str(program)) for program, _ in places})}
    port = places.get((_MOUNTD, 6))
    if port:
        facts["mountd_port"] = port
        with extra(), line.beside(port) as other:
            facts |= _exports(other)
    return facts


@question("mountd", tried="NFS-Ganesha 4.3")
def mountd(line: Line) -> dict:
    """The list of exports from the mount service itself."""
    return _exports(line)


def _exports(line: Line) -> dict:
    line.open()
    reply = _Words(_call(line, _MOUNTD, 3, 5, "list of exports"))
    exports = []
    while reply.number():
        path, clients = reply.text(), []
        while reply.number():
            clients.append(reply.text())
        exports.append({"path": path, "clients": clients})
        if len(exports) > MOST_ENTRIES:
            raise Unusable("the list of exports is longer than it may be")
    wide = [export["path"] for export in exports if not export["clients"] or _ANYBODY & set(export["clients"])]
    return {"exports": exports, "exports_to_everyone": wide}


class _Words:
    """Reads an answer in the format XDR from left to right."""

    def __init__(self, data: bytes):
        self.data, self.at = data, 0

    def number(self) -> int:
        self.at += 4
        return struct.unpack_from("!I", self.data, self.at - 4)[0]

    def text(self) -> str:
        size = self.number()
        value = self.data[self.at : self.at + size]
        if size > 1024 or len(value) < size:
            raise ValueError("a length that cannot be")
        self.at += size + -size % 4
        return value.decode("utf-8", "replace")


def _call(line: Line, program: int, version: int, procedure: int, says: str) -> bytes:
    """One remote procedure call without any identity (RFC 5531). Returns what stands behind "success"."""
    mark = 0x75737661
    body = struct.pack("!10I", mark, 0, 2, program, version, procedure, 0, 0, 0, 0)
    line.send(struct.pack("!I", 1 << 31 | len(body)) + body, f"RPC: {says}")
    data, last = b"", False
    while not last:
        size = struct.unpack("!I", line.take(4))[0]
        last, size = bool(size >> 31), size & 0x7FFFFFFF
        if len(data) + size > 300_000:
            raise Cut("the answer is longer than it may be") if data else NotThis("not a remote procedure call")
        data += line.take(size)
    if struct.unpack("!II", data[:8]) != (mark, 1):
        raise NotThis("not a remote procedure call")
    refused, _, size = struct.unpack("!III", data[8:20])
    if refused or struct.unpack_from("!I", data, 20 + size)[0]:
        raise Unusable("the program refuses the call")
    return data[24 + size :]


# ---- rsync


@question("rsync", tried="rsync 3.2.8", greeting=rb"@RSYNCD: \d")
def rsync(line: Line) -> dict:
    """The list of modules, and for the first five whether they open without a password. No file name is asked for."""
    version = _rsync_hello(line)
    line.send(b"#list\n")
    modules: list[str] = []
    while not (text := line.until(b"\n", 8192)).startswith(b"@RSYNCD: EXIT"):
        if text.startswith(b"@ERROR"):
            raise Unusable("the server gave an error instead of its list")
        if b"\t" in text:
            modules.append(text.split(b"\t")[0].decode("utf-8", "replace").strip())
        if len(modules) > MOST_ENTRIES:
            raise Unusable("the list of modules is longer than it may be")
    asked, opened = [name for name in modules[:5] if name.isprintable() and len(name) <= 100], []
    facts: dict = {"version": version, "modules": modules}
    with extra():
        for name in asked:
            _rsync_hello(line)
            line.send(name.encode() + b"\n")
            if _rsync_opens(line):
                opened.append(name)
        if opened:
            facts["answers_without_login"] = f"the module {opened[0]}" + (f" and {len(opened) - 1} more" if opened[1:] else "")
        elif len(asked) == len(modules):  # five that are closed say nothing about the sixth
            facts["answers_without_login"] = False
    return facts


def _rsync_hello(line: Line) -> str:
    line.open()
    greeting = re.fullmatch(rb"@RSYNCD: (\d{1,3}\.\d{1,3})[^\n]*\n", line.until(b"\n", 1000))
    if not greeting:
        raise NotThis("no rsync greeting")
    line.send(b"@RSYNCD: 31.0\n")
    return greeting[1].decode()


def _rsync_opens(line: Line) -> bool:
    """The answer to the name of a module. Lines without a mark are its welcome text."""
    for _ in range(200):
        text = line.until(b"\n", 8192)
        if text.startswith(b"@RSYNCD: OK"):
            return True
        if text.startswith((b"@RSYNCD: AUTHREQD", b"@ERROR")):
            return False
    raise Unusable("a welcome text without an end")


# ---- FTP


@question("ftp", tried="vsftpd 3.0.5", greeting=rb"220[ -][^\n]{0,500}(FTP|ftp|FileZilla)")
def ftp(line: Line) -> dict:
    """The guest sign-in that FTP has for public files (RFC 1635). Nothing is listed, read or written."""
    line.open()
    code, greeting = _ftp_reply(line)
    if code != 220:
        raise Unusable("the server does not want to talk now")
    facts: dict = {"banner": greeting}
    if "AUTH TLS" in _ftp(line, "FEAT")[1].upper():
        facts["tls"] = True
    code = _ftp(line, "USER anonymous")[0]
    if code == 331:
        code = _ftp(line, "PASS guest@usvaf.invalid")[0]
    if code in (500, 502):  # it does not know the word "USER", so it is a mail server for example
        raise NotThis("not the language of FTP")
    if code == 230:
        facts["answers_without_login"] = "signed in as the guest \"anonymous\""
    elif code in (430, 530, 532, 550, 331, 332):
        facts["answers_without_login"] = False
    with extra():
        _ftp(line, "QUIT")
    if "tls" not in facts:  # some leave it out of that list: then the first step of TLS itself is the question
        with extra():
            line.close()
            line.open()
            _ftp_reply(line)
            code = _ftp(line, "AUTH TLS")[0]
            if code == 234 or 500 <= code < 560:
                facts["tls"] = code == 234
    return facts


def _ftp(line: Line, command: str) -> tuple[int, str]:
    line.send(command.encode() + b"\r\n")
    return _ftp_reply(line)


def _ftp_reply(line: Line) -> tuple[int, str]:
    """A reply may have many lines. The last one has a blank behind the number."""
    lines = []
    for _ in range(200):
        text = line.until(b"\n", 4096).decode("utf-8", "replace").rstrip()
        lines.append(text[4:] if text[:3].isdigit() else text)
        if re.match(r"\d{3}( |$)", text):
            return int(text[:3]), "\n".join(lines)
        if len(lines) == 1 and not re.match(r"\d{3}-", text):
            raise NotThis("not the language of FTP")
    raise Cut("a reply without an end")
