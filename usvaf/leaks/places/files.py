"""File services: FTP, NFS, rsync and SMB, asked as somebody without a name."""

from __future__ import annotations

import re
import struct
import subprocess
import tempfile
from collections.abc import Iterator
from pathlib import Path

from ...asking import smb as smb_talk
from ...asking.files import _ftp, _ftp_reply, _Words
from ...asking.line import Closed, Cut, NotThis, Trouble, Unusable
from .walk import FIRST_BYTES, Name, Place, Refused

DEPTH = 12
FOLDERS = 2000
NOBODY = 65534  # the user number of nobody. It is fixed, so that a result never shows what one of your people may see

# ---- FTP


class Ftp(Place):
    """Signs in as "anonymous", lists, and reads the beginning of files. Never STOR, DELE or SITE."""

    door = 0

    def _hello(self) -> None:
        self.line.open()
        if _ftp_reply(self.line)[0] != 220:
            raise Closed("the server does not want to talk now")
        code = _ftp(self.line, "USER anonymous")[0]
        if code == 331:
            code = _ftp(self.line, "PASS guest@usvaf.invalid")[0]
        if code != 230:
            raise Refused("strangers may not sign in")
        _ftp(self.line, "TYPE I")

    def _data(self, command: str):
        """The server names a port, we go there. Its address is ignored: we only talk to the one that was approved."""
        code, text = _ftp(self.line, "EPSV")
        found = re.search(r"\(\|\|\|(\d{1,5})\|\)", text) if code == 229 else None
        port = int(found[1]) if found else 0
        if not port:
            found = re.search(r"(\d+),(\d+),(\d+),(\d+),(\d+),(\d+)", _ftp(self.line, "PASV")[1])
            port = int(found[5]) * 256 + int(found[6]) if found else 0
        if not 1024 <= port < 65536:
            raise Cut("no port for the data")
        del self.line.sent[:]
        self.line.send(command.encode() + b"\r\n")
        return self.line.data(port, self.door)

    def _list(self, folder: str) -> list[tuple[str, bool, int | None]]:
        if _ftp(self.line, f"CWD {folder}")[0] >= 400:
            raise Refused("closed")
        with self._data("LIST -a") as data:  # some servers hide names that begin with a dot otherwise
            if _ftp_reply(self.line)[0] >= 400:
                raise Refused("closed")
            text = b""
            try:
                while len(text) < 5_000_000:
                    text += data.some()
                self.more = True
            except Closed:
                pass  # its end is the end of the list
            except Trouble:
                self.more = True
        self.more |= _ftp_reply(self.line)[0] >= 400
        entries = []
        for line in text.decode("utf-8", "replace").splitlines():
            if entry := self._entry(line):
                entries.append(entry)
            elif line.strip() and not re.match(r"l\S{9,10}\s|total \d+$|\S+(?:\s+\S+){7}\s\.\.?$", line):
                self.more = True  # a line that we do not understand can be a file
        return entries

    @staticmethod
    def _entry(line: str) -> tuple[str, bool, int | None] | None:
        """One line as `ls -l` or as Windows writes it."""
        unix = re.match(r"([-dl])\S{9,10}\s+\d+\s+\S+\s+\S+\s+(\d+)\s+\S+\s+\S+\s+\S+\s(.+)$", line)
        if unix:
            return None if unix[1] == "l" or unix[3] in (".", "..") else (unix[3], unix[1] == "d", int(unix[2]))
        dos = re.match(r"\d\d-\d\d-\d\d(?:\d\d)?\s+\d\d:\d\d(?:[AP]M)?\s+(<DIR>|\d+)\s+(.+)$", line)
        return (dos[2], dos[1] == "<DIR>", None if dos[1] == "<DIR>" else int(dos[1])) if dos else None

    def names(self) -> Iterator[Name]:
        self._hello()
        todo, seen = ["/"], 0
        while todo and seen < FOLDERS:
            here, seen = todo.pop(0), seen + 1
            try:
                entries = self._list(here)
            except Refused:
                self.shut()
                continue
            for name, folder, size in entries:
                if "/" in name or not name.isprintable() or folder and here.count("/") >= DEPTH:
                    self.more = True
                elif folder:
                    todo.append(f"{here}{name}/")
                else:
                    yield Name(here + name, size)
        self.more |= bool(todo)

    def read(self, name: Name, most: int) -> tuple[bytes, bool]:
        data = b""
        with self._data(f"RETR {name.path}") as link:
            if _ftp_reply(self.line)[0] >= 400:
                self.shut()
                raise Cut("closed")
            try:
                while len(data) < most:
                    data += link.some()
            except Closed:
                _ftp_reply(self.line)
                return data, True
        self.line.close()  # in the middle of a file: the simplest way out is a new sign-in
        self._hello()
        return data[:most], False


# ---- NFS release 3 (RFC 1813)

_MOUNT, _NFS = (100005, 3), (100003, 3)
_REFUSALS = {1, 13}
_FILE, _FOLDER = 1, 2


class Nfs(Place):
    """As the user "nobody", from an ordinary port. Many servers talk only to ports below 1024: then we have not looked, and say so."""

    export = ""
    mount_port = 0
    _begun = False

    def _call(self, line, program: tuple[int, int], procedure: int, body: bytes, says: str) -> _Words:
        me = struct.pack("!II", 0, 5) + b"usvaf\0\0\0" + struct.pack("!III", NOBODY, NOBODY, 0)
        head = struct.pack("!6I", 0x75737662, 0, 2, *program, procedure) + struct.pack("!II", 1, len(me)) + me + struct.pack("!II", 0, 0)
        del line.sent[:]
        line.send(struct.pack("!I", 1 << 31 | len(head) + len(body)) + head + body, says)
        data, last = b"", False
        while not last:
            size = struct.unpack("!I", line.take(4))[0]
            last, size = bool(size >> 31), size & 0x7FFFFFFF
            if len(data) + size > 2_000_000:
                raise Cut("the answer is longer than it may be")
            data += line.take(size)
        if struct.unpack("!II", data[:8]) != (0x75737662, 1):
            raise NotThis("not a remote procedure call")
        refused, _, size = struct.unpack("!III", data[8:20])
        if refused:
            raise Closed("the server talks only to ports below 1024, or wants Kerberos")
        if struct.unpack_from("!I", data, 20 + size)[0]:
            raise Unusable("the program refuses the call")
        return _Words(data[24 + size:])

    def _enter(self) -> bytes:
        path = self.export.encode()
        with self.line.beside(self.mount_port) as mount:
            reply = self._call(mount, _MOUNT, 1, struct.pack("!I", len(path)) + path + bytes(-len(path) % 4), "NFS: open the export")
            status = reply.number()
            if status:
                # RFC 1813 has one number for "not from this address" and "not from this port", so nothing is claimed
                raise Closed("the server did not let us in from here. It may talk only to ports below 1024, or only to listed computers")
            handle = _bytes(reply, 64)
            self._call(mount, _MOUNT, 3, struct.pack("!I", len(path)) + path + bytes(-len(path) % 4), "NFS: close the export")
        return handle

    def names(self) -> Iterator[Name]:
        self._handles: dict[str, bytes] = {}
        root = self._enter()
        self.line.open()
        todo, folders = [("", root)], 0
        while todo and folders < FOLDERS:
            (here, handle), folders = todo.pop(0), folders + 1
            try:
                for name, kind, size, inner in self._entries(handle):
                    if name in (".", "..", ".snapshot"):
                        continue
                    if "/" in name or not inner or kind == _FOLDER and here.count("/") >= DEPTH:
                        self.more = True
                    elif kind == _FOLDER:
                        todo.append((f"{here}/{name}", inner))
                    elif kind == _FILE:
                        self._handles[f"{here}/{name}"] = inner
                        yield Name(f"{here}/{name}", size)
            except Refused:
                self.shut()
        self.more |= bool(todo)

    def _entries(self, handle: bytes) -> Iterator[tuple[str, int, int, bytes]]:
        cookie, check = 0, bytes(8)
        while True:
            reply = self._call(self.line, _NFS, 17, _opaque(handle) + struct.pack("!Q", cookie) + check + struct.pack("!II", 8192, 65536), "NFS: names in a folder")
            status = reply.number()
            if status in _REFUSALS:
                raise Refused("closed")
            if status:
                self.more = True
                return
            _attributes(reply)
            check, reply.at = reply.data[reply.at:reply.at + 8], reply.at + 8
            some = False
            while reply.number():
                some = True
                reply.at += 8
                name = _bytes(reply, 1024).decode("utf-8", "surrogateescape")
                cookie, reply.at = struct.unpack_from("!Q", reply.data, reply.at)[0], reply.at + 8
                kind, size = _attributes(reply)
                yield name, kind, size, _bytes(reply, 64) if reply.number() else b""
            if reply.number() or not some:
                return

    def read(self, name: Name, most: int) -> tuple[bytes, bool]:
        data, handle = b"", self._handles[name.path]
        while len(data) < most:
            reply = self._call(self.line, _NFS, 6, _opaque(handle) + struct.pack("!QI", len(data), min(65536, most - len(data))), "NFS: read")
            status = reply.number()
            if status in _REFUSALS:
                self.shut()
                raise Cut("closed")
            if status:
                raise Cut("could not be read")
            _attributes(reply)
            reply.number()
            end = reply.number()
            piece = _bytes(reply, 1 << 20)
            data += piece
            if end or not piece:
                return data, True
        return data, False


def _opaque(data: bytes) -> bytes:
    return struct.pack("!I", len(data)) + data + bytes(-len(data) % 4)


def _bytes(reply: _Words, most: int) -> bytes:
    size = reply.number()
    value = reply.data[reply.at:reply.at + size]
    if size > most or len(value) < size:
        raise Cut("a length that cannot be")
    reply.at += size + -size % 4
    return value


def _attributes(reply: _Words) -> tuple[int, int]:
    """Kind and size, when the server added them."""
    if not reply.number():
        return 0, 0
    kind, size = struct.unpack_from("!I16xQ", reply.data, reply.at)
    reply.at += 84
    return kind, size


# ---- SMB: goes on where the question about shares ended

_CLOSE, _READ, _FIND = 6, 8, 14
_NO_MORE, _END = 0x80000006, 0xC0000011
_SMB_CLOSED = {0xC0000022, 0xC0000034, 0xC00000CC, 0xC0000061}


class Smb(Place):
    """A share, as somebody without a name. Files are opened for reading only and let others read, write and delete meanwhile."""

    share = ""

    def _enter(self) -> None:
        self.talk = smb_talk.nameless_talk(self.line)
        place = rf"\\{self.line.address}\{self.share}".encode("utf-16-le")
        try:
            self.talk.ask(smb_talk._TREE, struct.pack("<HHHH", 9, 0, 72, len(place)) + place, "SMB: open a share")
        except smb_talk._Refused:
            raise Refused("this share is closed for strangers") from None

    def _open(self, path: str, folder: bool) -> tuple[bytes, int]:
        name = path.strip("/").replace("/", "\\").encode("utf-16-le")
        access, wish = 0x00120089 if not folder else 0x00100081, 0x1 if folder else 0x40
        body = struct.pack("<HBBI16xIIIIIHHII", 57, 0, 0, 2, access, 0, 7, 1, wish, 120, len(name), 0, 0) + (name or b"\0\0")
        del self.line.sent[:]
        _, reply = self.talk.ask(smb_talk._CREATE, body, "SMB: open for reading")
        return reply[64:80], struct.unpack_from("<Q", reply, 48)[0]

    def _close(self, handle: bytes) -> None:
        self.talk.ask(_CLOSE, struct.pack("<HHI", 24, 0, 0) + handle, "SMB: close")

    def names(self) -> Iterator[Name]:
        self._enter()
        todo, folders = [""], 0
        while todo and folders < FOLDERS:
            here, folders = todo.pop(0), folders + 1
            try:
                handle, _ = self._open(here, True)
            except smb_talk._Refused:
                if not here:
                    raise Refused("this share lists nothing for strangers") from None
                self.shut()
                continue
            for name, folder, size in self._entries(handle):
                if folder and here.count("/") >= DEPTH:
                    self.more = True
                elif folder:
                    todo.append(f"{here}/{name}")
                else:
                    yield Name(f"{here}/{name}", size)
            self._close(handle)
        self.more |= bool(todo)

    def _entries(self, handle: bytes) -> Iterator[tuple[str, bool, int]]:
        star = "*".encode("utf-16-le")
        while True:
            status, reply = self.talk.ask(_FIND, struct.pack("<HBBI16sHHI", 33, 1, 0, 0, handle, 96, len(star), 65536) + star, "SMB: names in a folder", (0, _NO_MORE))
            if status:
                return
            at, size = struct.unpack("<HI", reply[2:8])
            data, spot = reply[at - 64:at - 64 + size], 0
            while True:
                further, = struct.unpack_from("<I", data, spot)
                length, _, marks, count = struct.unpack_from("<QQII", data, spot + 40)
                name = data[spot + 64:spot + 64 + count].decode("utf-16-le", "replace")
                if "\\" in name or "/" in name:
                    self.more = True
                elif name not in (".", "..") and not marks & 0x400:
                    yield name, bool(marks & 0x10), length
                if not further:
                    break
                spot += further

    def read(self, name: Name, most: int) -> tuple[bytes, bool]:
        try:
            handle, size = self._open(name.path, False)
        except smb_talk._Refused:
            self.shut()
            raise Cut("closed") from None
        data = b""
        while len(data) < min(size, most):
            want = struct.pack("<HBBIQ16sIIIHHB", 49, 80, 0, min(65536, most - len(data)), len(data), handle, 0, 0, 0, 0, 0, 0)
            status, reply = self.talk.ask(_READ, want, "SMB: read", (0, _END))
            if status:
                break
            at, count = reply[2], struct.unpack_from("<I", reply, 4)[0]
            if not count:
                break
            data += reply[at - 64:at - 64 + count]
        self._close(handle)
        return data[:most], size <= len(data)


# ---- rsync: its own program, with an empty home and without a password


class Rsync(Place):
    """`rsync` itself lists and fetches, in one connection each. It runs in the same cage."""

    module = ""

    def _run(self, *words: str, stdin: bytes = b"") -> bytes:
        address = f"[{self.line.address}]" if ":" in self.line.address else self.line.address
        self.line.pace.wait()
        env = {"PATH": "/usr/bin:/bin", "HOME": "/nonexistent", "RSYNC_PASSWORD": "", "LC_ALL": "C.UTF-8"}
        argv = ["rsync", f"--port={self.line.port}", "--timeout=30", "--contimeout=10", "--no-motd", *words[:-1], f"rsync://{address}/{self.module}/{words[-1]}"]
        try:
            done = subprocess.run([*argv, *self._into], input=stdin, capture_output=True, timeout=300, env=env, check=False)
        except FileNotFoundError:
            raise Closed("the program rsync is not on this computer") from None
        except subprocess.TimeoutExpired:
            raise Cut("rsync came to no end") from None
        if b"@ERROR" in done.stderr or done.returncode == 5:
            raise Refused("this module is closed for strangers")
        if done.returncode not in (0, 23, 24) and not done.stdout:
            raise Closed("rsync could not list this module")
        self.more |= done.returncode != 0 and not self._into  # a folder in it was closed, or went away meanwhile
        return done.stdout

    _into: tuple = ()

    def names(self) -> Iterator[Name]:
        text = self._run("--recursive", "--list-only", "--no-h", "--8-bit-output", "").decode("utf-8", "surrogateescape")
        for line in text.split("\n"):
            entry = re.match(r"-\S+\s+([\d,.]+)\s+\d{4}/\d\d/\d\d\s\d\d:\d\d:\d\d\s(.+)$", line)
            if entry and entry[2].isprintable():
                yield Name(entry[2], int(re.sub(r"\D", "", entry[1])))
            elif line.startswith("-"):
                self.more = True

    def read(self, name: Name, most: int) -> tuple[bytes, bool]:
        """Whole files only, so that a large one is left out."""
        if (name.size or 0) > max(most, FIRST_BYTES * 4):
            raise Cut("larger than the limit")
        with tempfile.TemporaryDirectory(dir=".") as folder:
            self._into = (f"{folder}/file",)
            try:
                quoted = re.sub(r"([\[\]*?\\])", r"\\\1", name.path) if re.search(r"[*?\[]", name.path) else name.path
                self._run("--no-links", "--no-devices", "--no-specials", quoted)
            finally:
                self._into = ()
            got = Path(folder, "file")
            if not got.is_file():
                raise Cut("could not be read")
            return got.read_bytes()[:most], got.stat().st_size <= most
