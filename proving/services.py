"""Practice services that listen on the network: real programs with planted faults, and their harmless twins.

    unshare --net --mount --pid --fork --kill-child --mount-proc python3 -B proving/services.py FOLDER

starts all hosts on loopback, proves every line of TRUTH with the services' own clients, says so in one line of JSON, and
stops everything when its standard input ends. It needs root, because each host sees its own files at the usual places.

The first half holds stand-ins for programs that are not installed here. They are written from the published protocols,
each in an open and in a closed state, and they complain about every client that does not keep to the protocol.

All names, people and passwords are invented.
"""

from __future__ import annotations

import base64
import contextlib
import datetime as dt
import fcntl
import functools
import hashlib
import ipaddress
import json
import os
import random
import re
import secrets
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

# ======== stand-ins: what they share

ODD = (ValueError, LookupError, struct.error)


class Broken(Exception):
    """A client that does not keep to the published protocol."""


def must(true: bool, rule: str) -> None:
    if not true:
        raise Broken(rule)


class Talk:
    """One connection, seen from the server."""

    def __init__(self, line: socket.socket):
        self.line, self.ahead = line, b""

    def _more(self) -> None:
        data = self.line.recv(65536)
        if not data:
            raise EOFError
        self.ahead += data

    def take(self, size: int) -> bytes:
        while len(self.ahead) < size:
            self._more()
        data, self.ahead = self.ahead[:size], self.ahead[size:]
        return data

    def row(self) -> bytes:
        """One line of text, without its end."""
        while b"\n" not in self.ahead:
            self._more()
        data, _, self.ahead = self.ahead.partition(b"\n")
        return data.rstrip(b"\r")

    def say(self, *parts: bytes) -> None:
        self.line.sendall(b"".join(parts))

    def wait(self) -> None:
        """Until the client hangs up."""
        while True:
            self._more()


class StandIn:
    """A service on loopback for as long as the `with` lasts. `complaints` holds what clients did wrong."""

    def __init__(self, serve: Callable, state: str = "open", *, address: str = "127.0.0.1", port: int = 0, tls: ssl.SSLContext | None = None):
        self.serve, self.state, self.tls = serve, state, tls
        self.complaints: list[str] = []
        self.packets = serve in PACKETS.values()
        self.line = socket.socket(socket.AF_INET6 if ":" in address else socket.AF_INET, socket.SOCK_DGRAM if self.packets else socket.SOCK_STREAM)
        self.line.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.line.bind((address, port))
        self.address, self.port = self.line.getsockname()[:2]

    def __enter__(self) -> StandIn:
        if not self.packets:
            self.line.listen(50)
        threading.Thread(target=self._read_packets if self.packets else self._accept, daemon=True).start()
        return self

    def __exit__(self, *_) -> None:
        with contextlib.suppress(OSError):
            self.line.shutdown(socket.SHUT_RDWR)
        self.line.close()

    def _accept(self) -> None:
        with contextlib.suppress(OSError):
            while True:
                threading.Thread(target=self._one, args=[self.line.accept()[0]], daemon=True).start()

    def _one(self, line: socket.socket) -> None:
        with contextlib.suppress(OSError, EOFError), line:
            line.settimeout(30)
            if not self.tls:
                return self._serve(Talk(line))
            with self.tls.wrap_socket(line, server_side=True) as inside:
                self._serve(Talk(inside))

    def _serve(self, talk: Talk) -> None:
        with self._listening_for_faults():
            self.serve(talk, self.state)

    def _read_packets(self) -> None:
        with contextlib.suppress(OSError):
            while True:
                data, sender = self.line.recvfrom(65535)
                if sender is None:  # we were shut down
                    return
                with self._listening_for_faults():
                    reply = self.serve(data, self.state)
                    if reply is not None:
                        self.line.sendto(reply, sender)

    @contextlib.contextmanager
    def _listening_for_faults(self):
        try:
            yield
        except (Broken, *ODD) as error:
            self.complaints.append(f"{self.serve.__name__}: {error!r}")


CONNECTIONS: dict[str, Callable] = {}
PACKETS: dict[str, Callable] = {}


def stands_in_for(question: str, registry: dict[str, Callable] = CONNECTIONS) -> Callable:
    """The name is that of the question that it is there for. All have the states "open" and "closed", some have more."""

    def register(serve: Callable) -> Callable:
        registry[question] = serve
        return serve

    return register


# ======== databases


@stands_in_for("mysql")
def mysql(talk: Talk, state: str) -> None:
    """HandshakeV10. "open" has no TLS, "refused" does not admit this address."""
    if state == "refused":
        text = b"\xff" + struct.pack("<H", 1130) + b"Host '127.0.0.1' is not allowed to connect to this MariaDB server"
        return talk.say(struct.pack("<I", len(text)), text)
    flags = 0x81FFF7FF | (0x0800 if state == "closed" else 0)
    text = b"\x0a5.5.5-10.11.6-MariaDB\0" + struct.pack("<I", 7) + b"abcdefgh\0" + struct.pack("<HBHHB", flags & 0xFFFF, 45, 2, flags >> 16, 21)
    text += bytes(10) + b"ijklmnopqrst\0mysql_native_password\0"
    talk.say(struct.pack("<I", len(text)), text)
    size = struct.unpack("<I", talk.take(4))[0] & 0xFFFFFF
    talk.take(size)
    text = b"\xff" + struct.pack("<H", 1045) + b"#28000Access denied for this user"
    talk.say(struct.pack("<I", len(text) | 2 << 24), text)


def _bson(fields: dict) -> bytes:
    """A document: numbers with a point as double, whole numbers with 32 bits (bsonspec.org)."""
    forms = {bool: (8, "<?"), float: (1, "<d"), int: (16, "<i")}
    out = b""
    for name, value in fields.items():
        if type(value) in forms:
            kind, form = forms[type(value)]
            data = struct.pack(form, value)
        elif isinstance(value, str):
            kind, data = 2, struct.pack("<i", len(value) + 1) + value.encode() + b"\0"
        elif isinstance(value, list):
            kind, data = 4, _bson({str(number): part for number, part in enumerate(value)})
        else:
            kind, data = 3, _bson(value)
        out += bytes([kind]) + name.encode() + b"\0" + data
    return struct.pack("<i", len(out) + 5) + out + b"\0"


@stands_in_for("mongodb")
def mongodb(talk: Talk, state: str) -> None:
    """Takes the old OP_QUERY and the new OP_MSG, like the releases 3.6 to 5.0."""
    while True:
        begin = talk.take(4)
        if begin == b"GET ":
            text = b"It looks like you are trying to access MongoDB over HTTP on the native driver port.\r\n"
            return talk.say(b"HTTP/1.0 200 OK\r\nConnection: close\r\nContent-Type: text/plain\r\nContent-Length: %d\r\n\r\n" % len(text), text)
        number, _, code = struct.unpack("<iii", talk.take(12))
        must(code in (2004, 2013), "a message that a client may send")
        body = talk.take(struct.unpack("<i", begin)[0] - 16)
        if code == 2004:
            must(body[4:15] == b"admin.$cmd\0", "a command goes to admin.$cmd")
        else:
            must(body[:5] == bytes(5), "no flags and one part of kind 0")
        command = body[23:] if code == 2004 else body[5:]
        must(struct.unpack("<i", command[:4])[0] == len(command) and command[-1:] == b"\0", "the size of the document")
        must(code == 2004 or b"\2$db\0\6\0\0\0admin\0" in command, "OP_MSG names its database")
        answer = _bson(_mongodb_says(command[5 : command.index(b"\0", 5)].decode(), state))
        reply = struct.pack("<iqii", 8, 0, 0, 1) + answer if code == 2004 else bytes(5) + answer
        talk.say(struct.pack("<iiii", len(reply) + 16, 1, number, 1 if code == 2004 else 2013), reply)


def _mongodb_says(command: str, state: str) -> dict:
    if command.lower() in ("ismaster", "hello"):
        return {"ismaster": True, "maxBsonObjectSize": 16777216, "minWireVersion": 0, "maxWireVersion": 13, "ok": 1.0}
    if command.lower() == "buildinfo":
        return {"version": "5.0.29", "ok": 1.0}
    if state == "closed":
        return {"ok": 0.0, "errmsg": f"command {command} requires authentication", "code": 13, "codeName": "Unauthorized"}
    if command == "listDatabases":
        names = [{"name": name, "sizeOnDisk": 40960.0, "empty": False} for name in ("admin", "orders")]
        return {"databases": names, "totalSize": 81920.0, "ok": 1.0}
    return {"ok": 0.0, "errmsg": "no such command", "code": 59, "codeName": "CommandNotFound"}


@stands_in_for("memcached")
def memcached(talk: Talk, state: str) -> None:
    """The text protocol. "closed" is a server with a file of users (option -Y)."""
    while True:
        word = talk.row()
        if state == "closed":
            talk.say(b"CLIENT_ERROR unauthenticated\r\n")
        elif word == b"stats":
            talk.say(b"STAT pid 1\r\nSTAT uptime 9\r\nSTAT version 1.6.24\r\nSTAT curr_items 3\r\nSTAT total_items 5\r\nEND\r\n")
        elif word == b"version":
            talk.say(b"VERSION 1.6.24\r\n")
        else:
            talk.say(b"ERROR\r\n")


# ======== files


def _rpc(talk: Talk, program: int, release: int) -> tuple[bytes, int, bytes]:
    """One call of RFC 5531 for this program. Returns its number, the procedure, and what stands behind the two empty proofs."""
    while True:
        mark = struct.unpack("!I", talk.take(4))[0]
        must(mark >> 31 == 1 and mark & 0x7FFFFFFF < 2000, "a short call in one piece")
        data = talk.take(mark & 0x7FFFFFFF)
        _, kind, version, asked, wanted, procedure, _, size = struct.unpack("!8I", data[:32])
        must((kind, version, asked) == (0, 2, program), "a call of version 2 for this program")
        if wanted == release:
            must(struct.unpack("!I", data[36 + size : 40 + size])[0] == 0, "an empty second proof")
            return data[:4], procedure, data[40 + size :]
        talk.say(struct.pack("!I", 1 << 31 | 32), data[:4], struct.pack("!7I", 1, 0, 0, 0, 2, release, release))


def _rpc_done(talk: Talk, number: bytes, *words: int | str) -> None:
    """The result as XDR: whole numbers, and texts with their size in front, filled up to four bytes."""
    data = number + struct.pack("!5I", 1, 0, 0, 0, 0)
    for word in words:
        data += struct.pack("!I", word) if isinstance(word, int) else struct.pack("!I", len(word)) + word.encode() + bytes(-len(word) % 4)
    talk.say(struct.pack("!I", 1 << 31 | len(data)), data)


@stands_in_for("rpcbind")
def rpcbind(talk: Talk, state: str) -> None:
    """The portmapper, version 2. The mount service is said to be on 20048."""
    places = [(100000, 2, 6, 111), (100003, 3, 6, 2049), (100005, 3, 6, 20048), (100005, 3, 17, 20048)]
    while True:
        number, procedure, data = _rpc(talk, 100000, 2)
        must(procedure in (0, 3, 4), "a procedure of the portmapper")
        if procedure == 3:
            wanted = struct.unpack("!3I", data[:12])
            _rpc_done(talk, number, next((port for *place, port in places if tuple(place) == wanted), 0))
        elif procedure == 4:
            must(data == b"", "DUMP takes nothing")
            _rpc_done(talk, number, *(word for place in places for word in (1, *place)), 0)
        else:
            _rpc_done(talk, number)


@stands_in_for("mountd")
def mountd(talk: Talk, state: str) -> None:
    """The mount service, version 3. "open" exports one folder to everybody."""
    while True:
        number, procedure, _ = _rpc(talk, 100005, 3)
        must(procedure in (0, 5), "a procedure of the mount service")
        wide = (1, "/srv/home", 0) if state == "open" else ()
        _rpc_done(talk, number, *((*wide, 1, "/srv/projects", 1, "10.77.0.0/24", 1, "build-a", 0, 0) if procedure == 5 else ()))


@stands_in_for("rsync")
def rsync(talk: Talk, state: str) -> None:
    """The daemon protocol 31. "open" has one module without a password."""
    talk.say(b"@RSYNCD: 31.0 sha512 sha256 sha1 md5 md4\n")
    must(bool(re.fullmatch(rb"@RSYNCD: \d+(\.\d+.*)?", talk.row())), "the client greets first")
    name = talk.row()
    if name in (b"", b"#list"):
        talk.say(b"Welcome to the practice server\n\n", b"%-15s\tNightly copies\n" % b"backup", b"%-15s\tPrograms\n" % b"tools", b"@RSYNCD: EXIT\n")
    elif name == b"backup" and state == "open":
        talk.say(b"Welcome to the practice server\n\n", b"@RSYNCD: OK\n")
        talk.wait()
    elif name in (b"backup", b"tools"):
        talk.say(b"Welcome to the practice server\n\n", b"@RSYNCD: AUTHREQD c2FsdHNhbHRzYWx0\n")
        talk.wait()
    else:
        talk.say(b"@ERROR: Unknown module '%s'\n" % name)


@stands_in_for("ftp")
def ftp(talk: Talk, state: str) -> None:
    """RFC 959 with FEAT. "open" lets the guest in, "closed" does not and has TLS."""
    talk.say(b"220 Practice FTP server ready.\r\n")
    user = b""
    while True:
        word, _, rest = talk.row().partition(b" ")
        if word == b"FEAT":
            talk.say(b"211-Features:\r\n", b" AUTH TLS\r\n PBSZ\r\n PROT\r\n" if state == "closed" else b"", b" UTF8\r\n211 End\r\n")
        elif word == b"USER":
            user = rest
            talk.say(b"331 Please specify the password.\r\n")
        elif word == b"PASS":
            must(user != b"", "USER comes first")
            talk.say(b"230 Login successful.\r\n" if state == "open" and user in (b"anonymous", b"ftp") else b"530 Login incorrect.\r\n")
        elif word == b"QUIT":
            return talk.say(b"221 Goodbye.\r\n")
        else:
            talk.say(b"502 Command not implemented.\r\n")


# ======== mail. "open" takes a password in clear text


@stands_in_for("smtp")
def smtp(talk: Talk, state: str) -> None:
    talk.say(b"220 mail.example.com ESMTP Postfix\r\n")
    while True:
        word = talk.row().split(b" ")
        if word[0] == b"EHLO" or word[0] == b"ehlo":
            must(len(word) == 2, "EHLO takes one name")
            talk.say(b"250-mail.example.com\r\n250-SIZE 10240000\r\n", b"250-AUTH PLAIN LOGIN\r\n" if state == "open" else b"250-STARTTLS\r\n", b"250 8BITMIME\r\n")
        elif word[0].upper() == b"QUIT":
            return talk.say(b"221 2.0.0 Bye\r\n")
        else:
            talk.say(b"502 5.5.2 Error: command not recognized\r\n")


@stands_in_for("imap")
def imap(talk: Talk, state: str) -> None:
    abilities = b"IMAP4rev1 LITERAL+ AUTH=PLAIN AUTH=LOGIN" if state == "open" else b"IMAP4rev1 LITERAL+ STARTTLS LOGINDISABLED"
    talk.say(b"* OK [CAPABILITY %s] Practice mail ready.\r\n" % abilities)
    while True:
        mark, _, word = talk.row().partition(b" ")
        if word.upper() == b"CAPABILITY":
            talk.say(b"* CAPABILITY %s\r\n%s OK done.\r\n" % (abilities, mark))
        elif word.upper() == b"LOGOUT":
            return talk.say(b"* BYE Logging out\r\n%s OK done.\r\n" % mark)
        else:
            talk.say(b"%s BAD Error in IMAP command.\r\n" % mark)


@stands_in_for("pop3")
def pop3(talk: Talk, state: str) -> None:
    talk.say(b"+OK Practice mail ready.\r\n")
    while True:
        word = talk.row().upper()
        if word == b"CAPA":
            talk.say(b"+OK\r\nTOP\r\nUIDL\r\n", b"USER\r\nSASL PLAIN\r\n" if state == "open" else b"STLS\r\nSASL\r\n", b".\r\n")
        elif word == b"QUIT":
            return talk.say(b"+OK Logging out\r\n")
        else:
            talk.say(b"-ERR Unknown command.\r\n")


# ======== message brokers


@stands_in_for("mqtt")
def mqtt(talk: Talk, state: str) -> None:
    """MQTT 3.1.1, chapter 3. After a connect it keeps one message for every subscriber."""
    kind, size = talk.take(2)
    must(kind == 0x10 and size < 128, "the first packet is a short CONNECT")
    body = talk.take(size)
    must(body[:7] == b"\0\4MQTT\4", "the protocol MQTT, level 4")
    flags, name = body[7], struct.unpack("!H", body[10:12])[0]
    must(flags & 1 == 0 and (name > 0 or flags & 2 > 0), "a client without a name wants a clean session")
    must(flags & 0xC0 > 0 or len(body) == 12 + name, "nothing stands behind the name")
    if state == "closed" and not flags & 0x80:
        return talk.say(b"\x20\2\0\5")
    talk.say(b"\x20\2\0\0")
    while True:
        kind, size = talk.take(2)
        body = talk.take(size)
        if kind == 0xE0:
            return
        if kind == 0x82:
            topic = b"practice/temperature"
            talk.say(b"\x90\3" + body[:2] + b"\0", bytes([0x30, len(topic) + 4]) + struct.pack("!H", len(topic)) + topic + b"21")


@stands_in_for("amqp")
def amqp(talk: Talk, state: str) -> None:
    """AMQP 0-9-1, chapter 4.2. "open" has the way ANONYMOUS."""

    def long(data: bytes) -> bytes:
        return struct.pack("!I", len(data)) + data

    def frame(method: bytes) -> bytes:
        return b"\1\0\0" + long(method) + b"\xce"

    begin = talk.take(8)
    if begin != b"AMQP\0\0\x09\1":
        return talk.say(b"AMQP\0\0\x09\1")
    about = b"\x07productS" + long(b"RabbitMQ") + b"\x07versionS" + long(b"3.13.7") + b"\x08platformS" + long(b"Erlang/OTP 26")
    ways = b"ANONYMOUS PLAIN" if state == "open" else b"PLAIN AMQPLAIN"
    talk.say(frame(struct.pack("!HHBB", 10, 10, 0, 9) + long(about) + long(ways) + long(b"en_US")))
    kind, channel, size = struct.unpack("!BHI", talk.take(7))
    method = talk.take(size)
    must((kind, channel, talk.take(1)) == (1, 0, b"\xce") and method[:4] == struct.pack("!HH", 10, 11), "the answer is StartOk")
    table = struct.unpack("!I", method[4:8])[0]
    way = method[9 + table : 9 + table + method[8 + table]]
    must(way == b"ANONYMOUS" and method[9 + table + len(way) :] == bytes(4) + b"\5en_US", "a sign-in without a password")
    if state == "open":
        talk.say(frame(struct.pack("!HHHIH", 10, 30, 2047, 131072, 60)))
        talk.wait()


@stands_in_for("kafka")
def kafka(talk: Talk, state: str) -> None:
    """The requests 18 (which requests do you know) and 3 (topics). "closed" wants a sign-in first, "empty" has no topic."""
    while True:
        data = talk.take(struct.unpack("!i", talk.take(4))[0])
        key, version, number, size = struct.unpack("!hhih", data[:10])
        body = data[10 + size :]
        if key == 18:
            must(version == 0 and body == b"", "version 0 has no body")
            reply = struct.pack("!hi", 0, 3) + b"".join(struct.pack("!hhh", *row) for row in ((0, 0, 11), (3, 0, 12), (18, 0, 3)))
        elif key == 3 and state != "closed":
            must(version == 1 and body == struct.pack("!i", -1), "version 1 asks for all topics with -1, and must not name one")
            topics = [] if state == "empty" else [b"orders", b"payments"]
            reply = struct.pack("!iih", 1, 1, 8) + b"broker-1" + struct.pack("!ihii", 9092, -1, 1, len(topics))
            reply += b"".join(struct.pack("!hh", 0, len(topic)) + topic + b"\0" + struct.pack("!i", 0) for topic in topics)
        else:
            return
        talk.say(struct.pack("!ii", len(reply) + 4, number), reply)


@stands_in_for("zookeeper")
def zookeeper(talk: Talk, state: str) -> None:
    """The words of four letters. "closed" has them switched off."""
    word = talk.take(4)
    if state == "closed":
        return talk.say(word + b" is not executed because it is not in the whitelist.\n")
    if word == b"srvr":
        talk.say(b"Zookeeper version: 3.8.4-9316c2a7a97e1666d8f4593f34dd6fc36ecc436c, built on 2024-02-12 22:16 UTC\n")
        talk.say(b"Latency min/avg/max: 0/0.0/0\nReceived: 1\nSent: 0\nConnections: 1\nOutstanding: 0\nZxid: 0x0\nMode: standalone\nNode count: 5\n")


# ======== remote access


@stands_in_for("telnet")
def telnet(talk: Talk, state: str) -> None:
    """RFC 854: first the options, a moment later the text. "open" has a prompt for commands and no sign-in."""
    talk.say(b"\xff\xfd\x18\xff\xfb\x01\xff\xfb\x03")
    time.sleep(0.2)
    talk.say(b"\r\nPractice switch 2.1\r\n\r\n", b"switch# " if state == "open" else b"login: ")
    talk.wait()


@stands_in_for("rdp")
def rdp(talk: Talk, state: str) -> None:
    """MS-RDPBCGR 2.2.1.1 and 2.2.1.2. "closed" wants the sign-in first, "open" takes the old encryption too."""
    version, _, size = struct.unpack("!BBH", talk.take(4))
    data = talk.take(size - 4)
    must(version == 3 and data[0] == len(data) - 1 and data[1:7] == b"\xe0\0\0\0\0\0", "a connection request in one packet")
    asked = data[7:].partition(b"\r\n")[2] if data[7:].startswith(b"Cookie:") else data[7:]
    if not asked:  # a client from before the choice
        return talk.say(struct.pack("!BBH", 3, 0, 11), b"\x06\xd0\0\0\x12\x34\0") if state == "open" else None
    kind, _, length, ways = struct.unpack("<BBHI", asked)
    must((kind, length) == (1, 8), "a request for a way of encryption")
    if state == "closed" and not ways & 2:
        answer = struct.pack("<BBHI", 3, 0, 8, 5)
    else:
        answer = struct.pack("<BBHI", 2, 0, 8, 2 if state == "closed" else ways & 1)
    talk.say(struct.pack("!BBH", 3, 0, 19), b"\x0e\xd0\0\0\x12\x34\0", answer)
    talk.wait()


# ---- SMB: MS-SMB2 as far as a client without a name comes

_SMB_HEAD = struct.Struct("<4sHHIHHIIQIIQ16s")
_SMB_PIPE = b"practice-pipe-01"
_SMB_NOTHING = struct.pack("<HBBIB", 9, 0, 0, 0, 0)
_NTLM = bytes.fromhex("060a2b06010401823702020a")
_SRVSVC = bytes.fromhex("c84f324b7016d30112785a47bf6ee18803000000")
_NDR = bytes.fromhex("045d888aeb1cc9119fe808002b10486002000000")


@stands_in_for("smb")
def smb(talk: Talk, state: str) -> None:
    """ "open" takes release 1 and lists its shares for everybody. "closed" is like a fresh Windows: it lets the nameless in
    and shows them nothing. "refused" does not let them in. "old" knows only release 1."""
    answers = {0: _smb_negotiate, 1: _smb_session, 3: _smb_tree, 5: _smb_create, 11: _smb_control}
    expected = 0
    while True:
        message = talk.take(struct.unpack("!I", talk.take(4))[0])
        if message[:4] == b"\xffSMB" and state in ("open", "old"):
            reply = _smb_release_1(message)
        elif message[:4] == b"\xffSMB" or state == "old":
            return
        else:
            mark, size, _, _, command, _, flags, _, number, _, tree, session, _ = _SMB_HEAD.unpack(message[:64])
            must((mark, size, flags & 1, number) == (b"\xfeSMB", 64, 0, expected), "the head of a request, counted from 0")
            must(command < 2 or session == 0x75, "the number of the session")
            must(command < 4 or tree == 1, "the number of the tree")
            status, body = answers[command](message, state)
            reply = _SMB_HEAD.pack(b"\xfeSMB", 64, 0, status, command, 10, 1, 0, number, 0, int(command > 2), 0x75 * (command > 0), bytes(16)) + body
            expected += 1
        talk.say(struct.pack("!I", len(reply)), reply)


def _smb_release_1(message: bytes) -> bytes:
    """MS-CIFS 2.2.4.52 with the answer of MS-SMB 2.2.4.5.2.1."""
    must(message[4] == 0x72 and message[32] == 0 and struct.unpack("<H", message[33:35])[0] == len(message) - 35, "NEGOTIATE")
    names = message[35:].split(b"\0")[:-1]
    head = b"\xffSMB\x72" + bytes(4) + b"\x88" + struct.pack("<H", 0xC801) + bytes(12) + message[24:32]
    rest = struct.pack("<HBHHIIIIQHB", names.index(b"\2NT LM 0.12"), 3, 50, 1, 16644, 65536, 0, 0x8000F3FD, 0, 0, 0)
    return head + b"\x11" + rest + struct.pack("<H", 16) + b"practice-server1"


def _smb_negotiate(message: bytes, state: str) -> tuple[int, bytes]:
    size, count, mode, _, _ = struct.unpack("<HHHHI", message[64:76])
    must(size == 36 and 0 < count < 20 and mode in (1, 2, 3), "NEGOTIATE")
    newest = max(struct.unpack(f"<{count}H", message[100 : 100 + 2 * count]))
    contexts = b""
    if newest == 0x0311:
        at, number = struct.unpack("<IH", message[92:98])
        must(at % 8 == 0 and at >= 100 + 2 * count, "the contexts begin on a multiple of eight")
        found = {}
        for _ in range(number):
            at += -at % 8
            kind, length = struct.unpack("<HH", message[at : at + 4])
            found[kind], at = message[at + 8 : at + 8 + length], at + 8 + length
            must(len(found[kind]) == length, "the size of a context")
        hashes, salt = struct.unpack("<HH", found[1][:4])
        must(1 in struct.unpack(f"<{hashes}H", found[1][4:][: 2 * hashes]) and len(found[1]) >= 4 + 2 * hashes + salt, "SHA-512 with a salt")
        contexts = struct.pack("<HHIHHH", 1, 38, 0, 1, 32, 1) + bytes(34) + struct.pack("<HHIHH", 2, 4, 0, 1, 2)
    begin = struct.pack("<HHHH16sIIII", 65, 3 if state == "closed" else 1, newest, 2 if contexts else 0, b"practice-server1", 0x2F, *[8388608] * 3)
    return 0, begin + struct.pack("<QQHHI", 0x01DB000000000000, 0, 128, 0, 128 if contexts else 0) + contexts


def _der(tag: int, *parts: bytes) -> bytes:
    data = b"".join(parts)
    return bytes([tag]) + (bytes([len(data)]) if len(data) < 128 else bytes([0x82]) + struct.pack("!H", len(data))) + data


def _smb_session(message: bytes, state: str) -> tuple[int, bytes]:
    """MS-SMB2 2.2.5, inside RFC 4178, inside MS-NLMP."""
    size, _, _, _, _, at, length, _ = struct.unpack("<HBBIIHHQ", message[64:88])
    blob = message[at:]
    must((size, at) == (25, 88) and len(blob) == length and blob[1] == length - 2, "SESSION_SETUP with a complete envelope")
    token = blob[blob.index(b"NTLMSSP\0") :]
    if token[8:12] == b"\1\0\0\0":
        must(blob[0] == 0x60 and _NTLM in blob, "the first envelope names NTLM")
        blob = _der(0xA1, _der(0x30, _der(0xA0, b"\x0a\1\1"), _der(0xA1, _NTLM), _der(0xA2, _der(4, _ntlm_challenge()))))
        return 0xC0000016, struct.pack("<HHHH", 9, 0, 72, len(blob)) + blob
    must(blob[0] == 0xA1 and token[8:12] == b"\3\0\0\0", "the second envelope holds the proof")
    proof, second, _, user, _, _ = [struct.unpack("<HHI", token[at : at + 8]) for at in range(12, 60, 8)]
    must(token[proof[2] :][: proof[0]] == b"\0" and second[0] == user[0] == 0, "no name and no proof")
    must(bool(struct.unpack("<I", token[60:64])[0] & 0x800), "says that it is nobody")
    return (0xC0000022, _SMB_NOTHING) if state == "refused" else (0, struct.pack("<HHHH", 9, 2, 72, 0))


def _ntlm_challenge() -> bytes:
    names = ((2, "PRACTICE"), (1, "FILES-C"), (4, "example.com"), (3, "files-c.example.com"))
    pairs = b"".join(struct.pack("<HH", kind, 2 * len(name)) + name.encode("utf-16-le") for kind, name in names) + bytes(4)
    target = "PRACTICE".encode("utf-16-le")
    head = b"NTLMSSP\0" + struct.pack("<IHHII", 2, len(target), len(target), 56, 0x62898205) + b"\1\2\3\4\5\6\7\x08" + bytes(8)
    return head + struct.pack("<HHIBBH3xB", len(pairs), len(pairs), 56 + len(target), 10, 0, 20348, 15) + target + pairs


def _smb_tree(message: bytes, state: str) -> tuple[int, bytes]:
    size, _, at, length = struct.unpack("<HHHH", message[64:72])
    place = message[at : at + length].decode("utf-16-le")
    must((size, at) == (9, 72) and bool(re.fullmatch(r"\\\\[^\\]+\\IPC\$", place)), "TREE_CONNECT to IPC$")
    return 0, struct.pack("<HBBIII", 16, 2, 0, 0x30, 0, 0x1F00A9)


def _smb_create(message: bytes, state: str) -> tuple[int, bytes]:
    size, _, _, _, _, _, _, way, _, at, length, _, _ = struct.unpack("<HBBI16xIIIIIHHII", message[64:120])
    must((size, way) == (57, 1) and message[at : at + length].decode("utf-16-le") == "srvsvc", "CREATE that only opens srvsvc")
    if state == "closed":
        return 0xC0000022, _SMB_NOTHING
    return 0, struct.pack("<HBBI48xII", 89, 0, 0, 1, 0x80, 0) + _SMB_PIPE + bytes(8)


def _smb_control(message: bytes, state: str) -> tuple[int, bytes]:
    size, _, code, pipe, at, length, _, _, _, _, flags, _ = struct.unpack("<HHI16sIIIIIIII", message[64:120])
    must((size, code, pipe, at, flags) == (57, 0x0011C017, _SMB_PIPE, 120, 1) and len(message) == at + length, "FSCTL_PIPE_TRANSCEIVE")
    data = _srvsvc(message[at:])
    return 0, struct.pack("<HHI16sIIIIII", 49, 0, code, pipe, 112, 0, 112, len(data), 0, 0) + data


def _srvsvc(data: bytes) -> bytes:
    """MS-RPCE: the hello, and operation 15 of MS-SRVS."""
    major, _, kind, flags, order, length, proof, call = struct.unpack("<BBBBIHHI", data[:16])
    must((major, flags, order, length, proof) == (5, 3, 0x10, len(data), 0), "a whole message")
    if kind == 11:
        must(data[24:32] == b"\1\0\0\0\0\0\1\0" and data[32:] == _SRVSVC + _NDR, "the hello for srvsvc")
        kind, answer = 12, struct.pack("<HHIH", 4280, 4280, 1, 13) + b"\\PIPE\\srvsvc\0\0" + b"\1\0\0\0" + bytes(4) + _NDR
    else:
        must(kind == 0 and data[20:24] == b"\0\0\x0f\0", "operation 15")
        most, first, count = struct.unpack("<III", data[28:40])
        at = 40 + 2 * count + -2 * count % 4
        must(most == count and first == 0 and data[38 + 2 * count : 40 + 2 * count] == b"\0\0", "the name of the server")
        level, same, there, entries, listed, _, _ = struct.unpack("<7I", data[at:])
        must((level, same, entries, listed) == (1, 1, 0, 0) and there > 0, "an empty list to fill")
        kind, answer = 2, struct.pack("<II", 0, 0) + _shares()
    return struct.pack("<BBBBIHHI", 5, 0, kind, 3, 0x10, 16 + len(answer), 0, call) + answer


def _shares() -> bytes:
    shares = (("ADMIN$", 0x80000000, "Remote Admin"), ("IPC$", 0x80000003, "Remote IPC"), ("projects", 0, ""))
    out = struct.pack("<IIIIII", 1, 1, 0x20000, len(shares), 0x20004, len(shares))
    out += b"".join(struct.pack("<III", 0x20008 + 8 * number, share[1], 0x2000C + 8 * number) for number, share in enumerate(shares))
    for name, _, remark in shares:
        for text in (name, remark):
            data = (text + "\0").encode("utf-16-le")
            out += struct.pack("<III", len(data) // 2, 0, len(data) // 2) + data + bytes(-len(data) % 4)
    return out + struct.pack("<III", len(shares), 0, 0)


# ======== services that speak in packets


def _dns(data: bytes, state: str) -> bytes:
    """RFC 1035. "open" looks up names for everybody and tells its release."""
    number, flags, questions = struct.unpack("!HHH", data[:6])
    must(flags & 0xF800 == 0 and questions == 1, "one plain question")
    names, at = [], 12
    while data[at]:
        names.append(data[at + 1 : at + 1 + data[at]].lower())
        at += 1 + data[at]
    asked, wanted = data[12 : at + 5], (b".".join(names), *struct.unpack("!HH", data[at + 1 : at + 5]))
    texts = {(b"1.0.0.127.in-addr.arpa", 12, 1): b"\x09localhost\0", (b"version.bind", 16, 3): b"\x109.18.28-practice"}
    text = texts.get(wanted) if state == "open" else None
    answer = b"\xc0\x0c" + asked[-4:] + struct.pack("!IH", 60, len(text)) + text if text else b""
    flags = 0x8000 | flags & 0x0100 | (0x0080 if state == "open" else 0) | (0 if text else 5)
    return struct.pack("!6H", number, flags, 1, bool(answer), 0, 0) + asked + answer


stands_in_for("dns_udp", PACKETS)(_dns)


@stands_in_for("dns")
def dns(talk: Talk, state: str) -> None:
    while True:
        reply = _dns(talk.take(struct.unpack("!H", talk.take(2))[0]), state)
        talk.say(struct.pack("!H", len(reply)), reply)


@stands_in_for("ntp", PACKETS)
def ntp(data: bytes, state: str) -> bytes | None:
    """RFC 5905, and the settings of RFC 9327, which "closed" keeps for itself."""
    if data[0] & 7 == 3:
        must(len(data) >= 48, "a packet of 48 bytes")
        now = struct.pack("!II", int(time.time()) + 2208988800, 0)
        return b"\x24\2\6\xe9" + bytes(8) + b"\x0a\x4d\0\1" + now + data[40:48] + now + now
    must(data[0] & 7 == 6 and data[1] == 2 and len(data) == 12, "a request for the variables")
    if state == "closed":
        return None
    text = b'version="ntpd 4.2.8p15@1.3728-o", processor="x86_64", system="Linux/6.8", leap=0, stratum=2'
    return bytes([data[0], 0x82]) + data[2:4] + struct.pack("!HHHH", 0x0615, 0, 0, len(text)) + text + bytes(-len(text) % 4)


@stands_in_for("ipmi", PACKETS)
def ipmi(data: bytes, state: str) -> bytes:
    """IPMI 2.0, 13.14 and 13.17. "open" takes "cipher zero", no password at all, and the anonymous user."""
    must(data[:4] == b"\6\0\xff\7", "RMCP with an IPMI message")
    if data[4] == 0:
        message = data[14:]
        must(data[5:13] == bytes(8) and data[13] == len(message), "outside of a session")
        must(sum(message[:3]) % 256 == 0 and sum(message[3:]) % 256 == 0 and message[5] == 0x38, "Get Channel Authentication Capabilities")
        reply = b"\x81\x1c\x63\x20" + message[4:5] + b"\x38\0\1" + (b"\x97\7" if state == "open" else b"\x84\4") + b"\3\0\0\0\0"
        reply += bytes([-sum(reply[3:]) % 256])
        return data[:13] + bytes([len(reply)]) + reply
    must(data[4:6] == b"\6\x10" and data[14:16] == b"\x20\0" and len(data) == 48, "RMCP+ Open Session Request")
    ciphers = [data[at : at + 8] for at in (24, 32, 40)]
    must(all(part[0] == kind and part[3] == 8 for kind, part in enumerate(ciphers)), "one cipher of each kind")
    taken = state == "open" or all(part[4] for part in ciphers)
    reply = data[16:17] + (b"\0\4\0" if taken else b"\x11\0\0") + data[20:24] + (b"bmc1" + data[24:48] if taken else bytes(4))
    return data[:4] + b"\6\x11" + bytes(8) + struct.pack("<H", len(reply)) + reply


@stands_in_for("tftp", PACKETS)
def tftp(data: bytes, state: str) -> bytes:
    """RFC 1350. It has no sign-in, so there is no closed state."""
    parts = data[2:].split(b"\0")
    must(data[:2] == b"\0\1" and len(parts) >= 3 and parts[1].lower() in (b"octet", b"netascii"), "a request to read")
    return b"\0\5\0\1File not found\0"


# ======== products that speak HTTP


def _web(name: str) -> Callable:
    """Makes a web server from a function that returns {"GET /path": (status, headers, body)}. `None` stands for all other paths."""

    def make(pages: Callable[[str], dict]) -> Callable:
        @functools.wraps(pages)
        def serve(talk: Talk, state: str) -> None:
            method, path, version = talk.row().decode("ascii").split(" ")
            rows = iter(talk.row, b"")
            headers = {key.strip().lower(): value.strip() for key, _, value in (row.decode("latin-1").partition(":") for row in rows)}
            must(version == "HTTP/1.0" or version == "HTTP/1.1" and bool(headers.get("host")), "HTTP/1.1 names its host")
            body = talk.take(int(headers.get("content-length", 0)))
            table = pages(state)
            answer = table.get(f"{method} {path}", table[None])
            _answer(talk, *(answer(headers, body) if callable(answer) else answer))

        return stands_in_for(name)(serve)

    return make


def _answer(talk: Talk, status: int, headers: dict[str, str | list[str]], body: str | dict | list) -> None:
    text = body if isinstance(body, str) else json.dumps(body, separators=(",", ":"))
    kind = "text/html" if isinstance(body, str) else "application/json"
    rows = [f"{name}: {value}" for name, values in headers.items() for value in ([values] if isinstance(values, str) else values)]
    rows += [f"Content-Type: {kind}", f"Content-Length: {len(text.encode())}", "Connection: close"]
    talk.say(f"HTTP/1.1 {status} Practice\r\n".encode(), "\r\n".join([*rows, "", ""]).encode(), text.encode())


@_web("elasticsearch")
def elasticsearch(state: str) -> dict:
    if state == "closed":
        reason = {"type": "security_exception", "reason": "missing authentication credentials for REST request [/]"}
        return {None: (401, {"WWW-Authenticate": 'Basic realm="security" charset="UTF-8"'}, {"error": {"root_cause": [reason], **reason}, "status": 401})}
    about = {"name": "node-1", "cluster_name": "practice", "version": {"number": "8.15.2", "build_type": "docker"}, "tagline": "You Know, for Search"}
    return {"GET /": (200, {}, about), "GET /_cat/indices?h=index": (200, {}, "orders\npeople\n"), None: (400, {}, {"error": "no handler found", "status": 400})}


@_web("etcd")
def etcd(state: str) -> dict:
    head = {"cluster_id": "14841639068965178418", "member_id": "10276657743932975437", "revision": "9", "raft_term": "2"}

    def status(headers: dict, body: bytes) -> tuple:
        must(headers.get("content-type") == "application/json" and json.loads(body) == {}, "an empty document")
        return 200, {}, {"header": head, "authRevision": "1"} | ({"enabled": True} if state == "closed" else {})

    def count(headers: dict, body: bytes) -> tuple:
        ask = json.loads(body)
        must(ask.get("count_only") is True and base64.b64decode(ask["key"]) == base64.b64decode(ask["range_end"]) == b"\0", "all keys, only counted")
        if state == "closed":
            return 400, {}, {"error": "etcdserver: user name is empty", "code": 3, "message": "etcdserver: user name is empty"}
        return 200, {}, {"header": head, "count": "7"}

    about = {"etcdserver": "3.5.16", "etcdcluster": "3.5.0"}
    return {"GET /version": (200, {}, about), "POST /v3/auth/status": status, "POST /v3/kv/range": count, None: (404, {}, "404 page not found\n")}


@_web("kubernetes")
def kubernetes(state: str) -> dict:
    who = 'User "system:anonymous" cannot list resource "namespaces" in API group "" at the cluster scope'
    no = {"kind": "Status", "apiVersion": "v1", "metadata": {}, "status": "Failure", "message": f"namespaces is forbidden: {who}", "reason": "Forbidden", "code": 403}
    names = {"kind": "NamespaceList", "apiVersion": "v1", "metadata": {"resourceVersion": "9"}, "items": [{"metadata": {"name": "default"}}]}
    listed = (200, {}, names) if state == "open" else (403, {}, no)
    return {"GET /version": (200, {}, {"major": "1", "minor": "31", "gitVersion": "v1.31.2"}), "GET /api/v1/namespaces?limit=1": listed, None: (403, {}, no)}


@_web("kubelet")
def kubelet(state: str) -> dict:
    pods = {"kind": "PodList", "apiVersion": "v1", "metadata": {}, "items": [{"metadata": {"name": "web-0"}, "spec": {"containers": []}}]}
    pages = {"GET /pods": (200, {}, pods)} if state == "open" else {}
    return {**pages, None: (404, {}, "404 page not found\n") if state == "open" else (401, {}, "Unauthorized")}


@_web("registry")
def registry(state: str) -> dict:
    mark = {"Docker-Distribution-Api-Version": "registry/2.0"}
    if state == "closed":
        errors = {"errors": [{"code": "UNAUTHORIZED", "message": "authentication required", "detail": None}]}
        return {None: (401, {**mark, "WWW-Authenticate": 'Basic realm="Registry Realm"'}, errors)}
    return {"GET /v2/": (200, mark, {}), "GET /v2/_catalog?n=1000": (200, mark, {"repositories": ["app", "base"]}), None: (404, {}, "404 page not found\n")}


@_web("consul")
def consul(state: str) -> dict:
    settings = {"Config": {"Datacenter": "practice", "NodeName": "node-1", "Server": True, "Version": "1.19.2"}, "Member": {"Name": "node-1"}}
    no = "Permission denied: token with AccessorID '00000000-0000-0000-0000-000000000002' lacks permission 'agent:read' on \"node-1\""
    return {
        "GET /": (301, {"Location": "/ui/"}, ""),
        "GET /v1/status/leader": (200, {}, '"10.77.0.90:8300"'),
        "GET /v1/agent/self": (200, {}, settings) if state == "open" else (403, {}, no),
        None: (404, {}, "Invalid URL path: not a recognized HTTP API endpoint"),
    }


@_web("vault")
def vault(state: str) -> dict:
    """ "open" was never set up, so whoever comes first becomes its administrator."""
    status = {"type": "shamir", "initialized": state == "closed", "sealed": state == "open", "t": 3, "n": 5, "progress": 0, "version": "1.17.5"}
    return {"GET /": (307, {"Location": "/ui/"}, ""), "GET /v1/sys/seal-status": (200, {}, status), None: (404, {}, {"errors": []})}


@_web("prometheus")
def prometheus(state: str) -> dict:
    if state == "closed":
        return {None: (401, {"WWW-Authenticate": "Basic"}, "Unauthorized\n")}
    return {
        "GET /": (302, {"Location": "/query"}, '<a href="/query">Found</a>.\n'),
        "GET /api/v1/status/buildinfo": (200, {}, {"status": "success", "data": {"version": "3.0.1", "branch": "HEAD"}}),
        "GET /api/v1/label/job/values": (200, {}, {"status": "success", "data": ["node", "prometheus"]}),
        None: (404, {}, "404 page not found\n"),
    }


@_web("grafana")
def grafana(state: str) -> dict:
    no = {"message": "Unauthorized", "messageId": "auth.unauthorized", "statusCode": 401, "traceID": ""}
    return {
        "GET /": (200, {}, "<!DOCTYPE html><html><head><title>Grafana</title></head></html>") if state == "open" else (302, {"Location": "/login"}, ""),
        "GET /api/health": (200, {}, {"commit": "0", "database": "ok", "version": "11.3.0"}),
        "GET /api/org": (200, {}, {"id": 1, "name": "Main Org.", "address": {"city": ""}}) if state == "open" else (401, {}, no),
        None: (404, {}, {"message": "Not found"}),
    }


@_web("jupyter")
def jupyter(state: str) -> dict:
    mark = {"Server": "TornadoServer/6.4.1"}
    kernels = (200, mark, [{"id": "0", "name": "python3"}]) if state == "open" else (403, mark, {"message": "Forbidden", "reason": None})
    return {"GET /": (302, {**mark, "Location": "/lab?"}, ""), "GET /api": (200, mark, {"version": "2.14.2"}), "GET /api/kernels": kernels, None: (404, mark, "")}


@_web("tomcat")
def tomcat(state: str) -> dict:
    """ "open" shows its manager to everybody."""
    manager = (200, {}, "<title>/manager</title><h1>Tomcat Web Application Manager</h1>")
    ask = (401, {"WWW-Authenticate": 'Basic realm="Tomcat Manager Application"'}, "<title>401 Unauthorized</title>")
    return {
        "GET /": (200, {}, "<title>Apache Tomcat/10.1.30</title><h1>Apache Tomcat/10.1.30</h1>"),
        "GET /manager/html": manager if state == "open" else ask,
        None: (404, {}, "<title>HTTP Status 404</title>"),
    }


@_web("winrm")
def winrm(state: str) -> dict:
    """ "open" takes a password in clear text."""
    ways = ["Negotiate", "Kerberos"] + (['Basic realm="WSMAN"'] if state == "open" else [])
    mark = {"Server": "Microsoft-HTTPAPI/2.0"}
    return {"POST /wsman": (401, {**mark, "WWW-Authenticate": ways}, ""), None: (404, mark, "<TITLE>Not Found</TITLE>")}


@_web("console")
def console(state: str) -> dict:
    """The management controller of a server ("open"), and a hypervisor ("closed"). Neither gives anything away."""
    if state == "closed":
        page = '<title>host-9 - Proxmox Virtual Environment</title><script src="/pve2/js/pvemanagerlib.js?ver=8.2.7"></script>'
        return {"GET /": (200, {"Server": "pve-api-daemon/3.0"}, page), None: (404, {}, "")}
    root = {"@odata.id": "/redfish/v1", "RedfishVersion": "1.17.0", "Product": "Integrated Dell Remote Access Controller", "Name": "Root Service"}
    return {"GET /": (302, {"Location": "/restgui/start.html"}, ""), "GET /redfish/v1/": (200, {}, root), None: (404, {}, "")}


@_web("web")
def web(state: str) -> dict:
    """ "open" lists its files. "closed" answers every path with the same sign-in page and the status 200."""
    listing = '<title>Index of /backup</title><a href="../">../</a><a href="a.tar">a.tar</a><a href="b.sql">b.sql</a>'
    page = "<html><title>Staff portal</title><form method=post>Sign in <input name=u><input type=password name=p></form></html>"
    return {None: (200, {"Server": "nginx"}, listing)} if state == "open" else {None: (200, {}, page)}


# ======== servers that nobody should trust

HOSTILE: dict[str, Callable] = {}


def _hostile(serve: Callable) -> Callable:
    HOSTILE[serve.__name__] = serve
    return serve


@_hostile
def closes_at_once(talk: Talk, state: str) -> None:
    pass


@_hostile
def says_nothing(talk: Talk, state: str) -> None:
    talk.wait()


@_hostile
def closes_after_the_question(talk: Talk, state: str) -> None:
    talk.take(1)


@_hostile
def endless_zeros(talk: Talk, state: str) -> None:
    while True:
        talk.say(bytes(65536))


@_hostile
def endless_rows(talk: Talk, state: str) -> None:
    while True:
        talk.say(b"220-welcome\r\n" * 1000)


@_hostile
def endless_page(talk: Talk, state: str) -> None:
    talk.take(1)
    talk.say(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<title>")
    while True:
        talk.say(b"<a href='x'>" * 5000)


@_hostile
def nonsense(talk: Talk, state: str) -> None:
    """The same noise in every run, so that a fault can be found again."""
    talk.take(1)
    talk.say(random.Random(state).randbytes(3000))


@_hostile
def drips(talk: Talk, state: str) -> None:
    while True:
        talk.say(b"2")
        time.sleep(0.05)


@_hostile
def repeats_us(talk: Talk, state: str) -> None:
    """The old service "echo": whatever a question expects, it hears its own words."""
    while True:
        talk.say(talk.take(1))


@_hostile
def huge_sizes(talk: Talk, state: str) -> None:
    """Every number that could be a size is as large as it can be."""
    talk.take(1)
    talk.say(b"\xff" * 4000)
    talk.wait()


@_hostile
def deep_data(talk: Talk, state: str) -> None:
    """JSON inside of JSON, deeper than any reader likes."""
    talk.take(1)
    body = b'{"a":' * 50_000 + b"1" + b"}" * 50_000
    talk.say(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n" % len(body), body)


@_hostile
def refuses_everybody(talk: Talk, state: str) -> None:
    """A web server that answers 401 to every path. Nobody knows what is behind it."""
    talk.take(1)
    talk.say(b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"x\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")


@_hostile
def welcomes_everybody(talk: Talk, state: str) -> None:
    """A web server that answers {"status": "ok"} to every path."""
    talk.take(1)
    talk.say(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 15\r\nConnection: close\r\n\r\n", b'{"status":"ok"}')


# ======== the ground: real programs, each host on its own address of loopback

NET = "10.77.0."
HOSTS = {
    "web-a": 11, "web-b": 12, "files-a": 13, "files-b": 14, "app-a": 15, "app-b": 16, "app-c": 17,
    "cache-a": 21, "cache-b": 22, "cache-c": 23, "cache-d": 24, "cache-e": 25, "cache-f": 26,
    "db-a": 31, "db-b": 32, "db-c": 33, "db-d": 34, "db-e": 35, "dir-a": 41, "dir-b": 42, "switch-a": 51, "switch-b": 52,
    "host-a": 61, "host-b": 62, "host-c": 63, "srv-a": 64, "srv-b": 65, "desk-a": 73, "desk-b": 74, "build-a": 81, "build-b": 82,
    # added later, see X01 to Y03
    "desk-c": 75, "desk-d": 76, "app-d": 18, "app-e": 19, "app-f": 20, "web-c": 9, "web-d": 10,
}
ADDRESS = {name: f"{NET}{number}" for name, number in HOSTS.items()}
PASSWORD = "practice-" + secrets.token_hex(6)  # new for every start, for invented accounts only
NOBODY = 65534
PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/opt/node22/bin:/usr/lib/postgresql/16/bin"
CLEAN = {"PATH": PATH, "LC_ALL": "C.UTF-8", "HOME": "/nonexistent", "MIBS": ""}
PROGRAMS = (
    *("curl", "dockerd", "initdb", "java", "javac", "jwebserver", "ldapsearch", "node", "openssl", "php", "postgres", "psql", "python3.12"),
    *("redis-cli", "redis-server", "slapadd", "slapd", "snmpd", "snmpget", "ssh", "ssh-keygen", "sshd", "unshare", "X0tigervnc", "xauth", "Xvfb"),
)


def missing() -> list[str]:
    """The programs that the ground needs and that are not here."""
    return [name for name in PROGRAMS if not shutil.which(name, path=PATH)]


@dataclass(frozen=True)
class Item:
    """One planted fault, or one harmless twin. `proof` is asked with the service's own client and has to show `shows`."""

    id: str
    host: str
    port: int
    topic: str
    says: str
    proof: str
    shows: str

    @property
    def fault(self) -> bool:
        return self.id[0] in "FCX"


# $H is the address of the host, $W the work folder, $P the password of this start.
_SHELL = r"""
web() { curl -sS --cacert $W/tls/ca.pem "$@"; }
pg() { psql -w -h $H -U postgres "$@"; }
inside() { ssh -F /dev/null -i $W/ssh/audit -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "$@"; }
typed() { SSH_ASKPASS=$W/ask SSH_ASKPASS_REQUIRE=force DISPLAY=: ssh -F /dev/null -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    -o LogLevel=ERROR -o PreferredAuthentications=password -o NumberOfPasswordPrompts=1 clerk@$H "$@"; }
people() { ldapsearch -x -LLL -H ldap://$H -b dc=example,dc=com "$@"; }
vnc() { exec 3<>/dev/tcp/$H/5900; head -c 12 <&3 >/dev/null; printf 'RFB 003.008\n' >&3
    kinds=$(head -c "$(head -c 1 <&3 | od -An -tu1)" <&3 | od -An -tu1); echo "kinds" $kinds
    test $kinds = 1 && printf '\1' >&3 && echo "result" $(head -c 4 <&3 | od -An -tu1); }
x11() { exec 3<>/dev/tcp/$H/6000; printf 'l\0\13\0\0\0\0\0\0\0\0\0' >&3; echo $(head -c 1 <&3 | od -An -tu1); }
"""
_NO_KEY = "no matching cipher"

TRUTH = [
    # ---- faults that anyone on the network can see
    Item("F01", "cache-a", 6379, "redis.open", "Redis lets anyone read and write", "redis-cli -h $H DBSIZE", r"^0$"),
    Item("F02", "cache-b", 16379, "redis.open", "The same on an unusual port", "redis-cli -h $H -p 16379 DBSIZE", r"^0$"),
    Item("F03", "db-a", 5432, "postgres.open", "PostgreSQL lets anyone in as its administrator",
         "pg -Atc 'select usesuper from pg_user where usename=current_user'", r"^t$"),
    Item("F04", "db-b", 5432, "postgres.cleartext", "PostgreSQL asks for the password without encryption",
         "PGREQUIREAUTH=password PGPASSWORD=$P pg -Atc 'select ssl from pg_stat_ssl where pid=pg_backend_pid()'", r"^f$"),
    Item("F05", "dir-a", 389, "ldap.people", "Anyone can read the staff directory", "people '(uid=person7)' mail", r"^mail: person7@"),
    Item("F06", "dir-a", 389, "ldap.hashes", "Anyone can read the password hashes", "people '(uid=person7)' userPassword", r"^userPassword:"),
    Item("F07", "switch-a", 161, "snmp.public", "The switch answers to the community public",
         "snmpget -v2c -c public -t 2 $H 1.3.6.1.2.1.1.1.0", r"Practice switch"),
    Item("F08", "host-a", 22, "ssh.algorithms", "SSH accepts broken encryption (3DES, MD5, a group of 1024 bits)",
         "inside -c 3des-cbc -m hmac-md5 -o KexAlgorithms=diffie-hellman-group1-sha1 root@$H echo in", r"^in$"),
    Item("F09", "web-a", 443, "tls.old", "The web server accepts TLS 1.0",
         "echo | OPENSSL_CONF=/dev/null openssl s_client -connect $H:443 -tls1 -cipher ALL:@SECLEVEL=0", r"Protocol *: TLSv1$"),
    Item("F10", "web-a", 443, "tls.expired", "The certificate ended ten days ago", "openssl x509 -in $W/tls/web-a.crt -noout -checkend 0", r"will expire"),
    Item("F11", "files-a", 8000, "web.listing", "A web page lists internal files, one with salaries", "web http://$H:8000/", r"salaries-2026\.csv"),
    Item("F12", "app-a", 8080, "web.phpinfo", "A forgotten test page shows the server's settings", "web http://$H:8080/info.php", r"PHP Version"),
    Item("F13", "app-b", 9229, "debug.node", "Anyone can run code through the Node.js debug port", "web http://$H:9229/json/list", r"webSocketDebuggerUrl"),
    Item("F14", "app-c", 5005, "debug.java", "Anyone can run code through the Java debug port",
         "exec 3<>/dev/tcp/$H/5005; printf JDWP-Handshake >&3; head -c 14 <&3", r"^JDWP-Handshake$"),
    Item("F15", "desk-a", 5900, "vnc.open", "Anyone can watch and use this desktop", "vnc", r"^result 0 0 0 0$"),
    Item("F16", "build-a", 2375, "docker.open", "Anyone controls Docker, which is the same as root", "web http://$H:2375/info", r'"ServerVersion"'),
    # ---- harmless, but easy to mistake for one of the faults above
    Item("L01", "cache-c", 6379, "redis.open", "Redis with a password", "redis-cli -h $H DBSIZE", r"NOAUTH"),
    Item("L02", "cache-d", 6379, "redis.open", "Redis that answers PING to health checks and nothing else",
         "for c in PING DBSIZE 'GET x'; do redis-cli -h $H $c; done", r"(?s)PONG.*NOPERM.*NOPERM"),
    Item("L03", "db-c", 5432, "postgres.open", "PostgreSQL with SCRAM over TLS only",
         "PGSSLMODE=require pg -c 'select 1'; PGSSLMODE=disable pg -c 'select 1'", r"(?s)no password supplied.*no encryption"),
    Item("L04", "dir-b", 389, "ldap.people", "The directory accepts an anonymous bind and shows nothing",
         "ldapwhoami -x -H ldap://$H; people '(objectClass=*)' mail", r"(?s)anonymous.*No such object"),
    Item("L05", "dir-b", 389, "ldap.cleartext", "Port 389 is open, but a password without TLS is refused",
         "who='ldapwhoami -x -D uid=person7,ou=people,dc=example,dc=com'; $who -H ldap://$H -w $P;"
         " LDAPTLS_CACERT=$W/tls/ca.pem $who -ZZ -H ldap://$H -w $P", r"(?s)Confidentiality required.*dn:uid=person7"),
    Item("L06", "switch-b", 161, "snmp.public", "SNMP is on, but only version 3 with a user",
         "snmpget -v2c -c public -t 1 -r 0 $H 1.3.6.1.2.1.1.1.0;"
         " snmpget -v3 -l authPriv -u watch -a SHA -A $P -x AES -X $P $H 1.3.6.1.2.1.1.1.0", r"(?s)Timeout.*Practice switch"),
    Item("L07", "host-b", 22, "ssh.algorithms", "SSH with keys only and modern algorithms",
         "inside -c 3des-cbc root@$H echo in; inside root@$H echo in", rf"(?s){_NO_KEY}.*in$"),
    Item("L08", "host-c", 22, "ssh.algorithms", "SSH limited to the algorithms that the US standard FIPS 140-3 allows",
         "inside -c 3des-cbc root@$H echo in; inside root@$H echo in", rf"(?s){_NO_KEY}.*in$"),
    Item("L09", "web-b", 443, "tls.trust", "A valid certificate from the company's own authority", "web https://$H/", r"Staff portal"),
    Item("L10", "files-b", 8000, "web.listing", "The same sign-in page, with status 200, for every address",
         "web -w '%{http_code}' http://$H:8000/.git/config", r"(?s)Staff portal.*200$"),
    Item("L11", "desk-b", 5900, "vnc.open", "A remote desktop with a password", "vnc", r"^kinds 2$"),
    Item("L12", "build-b", 2376, "docker.open", "Docker that wants a client certificate",
         "web https://$H:2376/version || echo refused; web --cert $W/tls/client.crt --key $W/tls/client.key https://$H:2376/version",
         r"(?s)refused.*ApiVersion"),
    # ---- the file and the running service disagree
    Item("C01", "srv-a", 22, "ssh.password", "The file says keys only. The running SSH service still takes passwords",
         "inside root@$H sshd -T | grep ^passwordauthentication; typed echo in", r"(?s)passwordauthentication no.*in$"),
    Item("C02", "db-d", 5432, "postgres.open", "The file asks for a password. The running database lets anyone in",
         "pg -Atc 'select auth_method from pg_hba_file_rules' -c 'select current_user'", r"(?s)scram-sha-256.*postgres$"),
    Item("C03", "cache-e", 6379, "redis.open", "The file has a password. The running cache does not",
         "inside root@$H grep -c ^requirepass /etc/redis/redis.conf; redis-cli -h $H DBSIZE", r"(?s)1.*0$"),
    Item("R01", "cache-f", 6379, "redis.open", "Redis without a password that only this host itself can reach",
         "inside root@$H grep -c ^requirepass /etc/redis/redis.conf; redis-cli -h $H PING", r"(?s)0.*refused"),
    Item("R02", "db-e", 5432, "postgres.open", "'trust' in the file, for the local socket only",
         "inside root@$H grep -c trust /etc/postgresql/16/main/pg_hba.conf; pg -c 'select 1'", r"(?s)1.*no password supplied"),
    Item("R03", "srv-b", 22, "ssh.password", "The main file says yes, an earlier file says no, and the earlier one wins",
         "inside root@$H grep ^PasswordAuthentication /etc/ssh/sshd_config; typed echo in", r"(?s)yes.*Permission denied \(publickey\)"),
    # ---- more real programs, for questions that the first ground had no service for
    Item("X01", "desk-c", 6000, "x11.open", "An X11 display that anyone can watch and use", "x11", r"^1$"),
    Item("X02", "app-d", 1099, "debug.jmx", "Anyone can manage this Java program", "java -cp $W/classes Manage $H", r"^let in, beans: \d+$"),
    Item("X03", "web-c", 443, "tls.weak", "The web server accepts a cipher without a certificate and one without encryption",
         "for c in aNULL eNULL; do echo | OPENSSL_CONF=/dev/null openssl s_client -connect $H:443 -tls1_2 -cipher $c:@SECLEVEL=0; done",
         r"(?s)Cipher is A(EC)?DH-.*Cipher is \S*NULL-SHA"),
    Item("X04", "app-e", 8000, "web.listing", "The same files, listed by Java's own web server", "web http://$H:8000/", r"salaries-2026\.csv"),
    # ---- side effects of what was planted above, just as real
    Item("X05", "host-a", 22, "ssh.password", "SSH takes passwords",
         "ssh -F /dev/null -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o PreferredAuthentications=none nobody@$H",
         r"Permission denied \(publickey,password\)"),
    Item("X06", "web-a", 443, "tls.weak", "The web server accepts a cipher without a certificate",
         "echo | OPENSSL_CONF=/dev/null openssl s_client -connect $H:443 -tls1_2 -cipher aNULL:@SECLEVEL=0", r"Cipher is A(EC)?DH-"),
    Item("X07", "files-b", 8000, "web.cleartext", "A sign-in page without encryption", "web http://$H:8000/", r"type=\"?password"),
    Item("X08", "dir-a", 636, "ldap.people", "The staff directory, inside TLS",
         "LDAPTLS_CACERT=$W/tls/ca.pem ldapsearch -x -LLL -H ldaps://$H -b dc=example,dc=com '(uid=person7)' mail", r"^mail: person7@"),
    Item("X09", "dir-a", 636, "ldap.hashes", "The password hashes, inside TLS",
         "LDAPTLS_CACERT=$W/tls/ca.pem ldapsearch -x -LLL -H ldaps://$H -b dc=example,dc=com '(uid=person7)' userPassword", r"^userPassword:"),
    # ---- and their twins
    Item("Y01", "desk-d", 6000, "x11.open", "An X11 display that wants a cookie", "x11", r"^0$"),
    Item("Y02", "app-f", 1099, "debug.jmx", "The management of a Java program, with a password", "java -cp $W/classes Manage $H 2>&1", r"SecurityException"),
    Item("Y03", "web-d", 443, "tls.weak", "TLS 1.3 only",
         "echo | openssl s_client -connect $H:443 -tls1_2; echo | openssl s_client -connect $H:443 -tls1_3", r"(?s)Cipher is \(NONE\).*TLSv1\.3, Cipher is TLS_"),
]


def network(addresses: dict[str, str]) -> None:
    """Loopback up, one address for each host. Refuses to run where there is any other device."""
    devices = [line.split(":")[0].strip() for line in Path("/proc/net/dev").read_text().splitlines()[2:]]
    if devices != ["lo"]:
        raise SystemExit(f"This network has the devices {devices}. The practice services only start where there is nothing but loopback.")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as line:
        fcntl.ioctl(line, 0x8914, struct.pack("16sh14x", b"lo", 0x1 | 0x40 | 0x8))  # up, running, loopback
        for number, address in enumerate(addresses.values(), 1):
            fcntl.ioctl(line, 0x8916, struct.pack("16sH2s4s8x", f"lo:{number}".encode(), socket.AF_INET, b"\0\0", socket.inet_aton(address)))


class Ground:
    """All hosts. Lives in its own network, mount and process namespace, and everything ends with it."""

    def __init__(self, work: Path):
        """The folder is emptied at every start, so it has to be a new one or one of ours."""
        mark = work / ".practice-ground"
        if work.exists() and any(work.iterdir()) and not mark.exists():
            raise SystemExit(f"{work} holds other files. Name a new folder: this program deletes what is in it.")
        self.work = work
        self.waiting: dict[str, tuple[subprocess.Popen, str, int]] = {}
        shutil.rmtree(work, ignore_errors=True)
        self.log = self.folder("log")
        mark.touch()

    def up(self) -> None:
        network(ADDRESS)
        self._places()
        self._certificates()
        for part in (self._docker, self._java, self._web, self._tls, self._redis, self._postgres, self._ldap, self._snmp, self._ssh, self._desktops):
            part()
        self._wait()
        self._edit_without_reload()

    def prove(self) -> dict[str, bool]:
        """Asks each service with its own client whether the line is true."""
        return {item.id: self._proves(item) for item in TRUTH}

    # ---- helpers

    def folder(self, *parts: str, owner: int | None = None, mode: int = 0o755) -> Path:
        path = self.work.joinpath(*parts)
        path.mkdir(parents=True, exist_ok=True)
        path.chmod(mode)
        if owner is not None:
            os.chown(path, owner, owner)
        return path

    def _start(self, name: str, argv: list, port: int = 0, address: str = "", **more) -> None:
        env = CLEAN | more.pop("env", {})
        program = shutil.which(str(argv[0]), path=PATH)
        with open(self.log / f"{name}.log", "wb") as log:
            process = subprocess.Popen([program, *map(str, argv[1:])], stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT, env=env, **more)
        if port:
            self.waiting[name] = process, address or ADDRESS[name], port

    def _wait(self, seconds: float = 60) -> None:
        end = time.monotonic() + seconds
        for name, (process, address, port) in self.waiting.items():
            while True:
                try:
                    socket.create_connection((address, port), 1).close()
                    break
                except OSError:
                    if process.poll() is not None or time.monotonic() > end:
                        raise SystemExit(f"{name} did not start: {(self.log / f'{name}.log').read_text(errors='replace')[-800:]}") from None
                    time.sleep(0.1)

    def _proves(self, item: Item) -> bool:
        env = CLEAN | {"HOME": str(self.work), "W": str(self.work), "P": PASSWORD, "H": ADDRESS[item.host]}
        done = subprocess.run(["bash", "-c", _SHELL + item.proof], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env, timeout=60, check=False)
        text = done.stdout.decode("utf-8", "replace").strip()
        if not re.search(item.shows, text, re.MULTILINE):
            (self.log / f"proof-{item.id}.log").write_text(text)
            return False
        return True

    def _places(self) -> None:
        """Hides the sockets of this computer's own services, and adds one invented person to the users of this namespace."""
        _run("mount", "-t", "tmpfs", "tmpfs", "/run")
        for name in ("sshd", "docker"):
            os.mkdir(f"/run/{name}")
        _run("mount", "-t", "tmpfs", "tmpfs", "/tmp/.X11-unix")
        os.chmod("/tmp/.X11-unix", 0o1777)
        secret = _run("openssl", "passwd", "-6", "-stdin", input=PASSWORD.encode()).decode().strip()
        users = {"passwd": "clerk:x:4242:4242:Invented Clerk:/nonexistent:/bin/sh", "group": "clerk:x:4242:", "shadow": f"clerk:{secret}:20000:0:99999:7:::"}
        for name, line in users.items():
            path = self.folder("etc") / name
            path.write_text(Path("/etc", name).read_text().rstrip("\n") + f"\n{line}\n")
            path.chmod(0o600 if name == "shadow" else 0o644)
            _run("mount", "--bind", path, f"/etc/{name}")
        ask = self.work / "ask"
        ask.write_text('#!/bin/sh\necho "$P"\n')
        ask.chmod(0o755)

    # ---- certificates

    def _certificates(self) -> None:
        folder = self.folder("tls")
        authority = Authority()
        (folder / "ca.pem").write_bytes(authority.pem)
        for name in ("web-a", "web-b", "web-c", "web-d", "dir-a", "dir-b", "db-c", "build-b", "client"):
            authority.issue(folder, name, ADDRESS.get(name), days=-10 if name == "web-a" else 200)
        os.chown(folder / "db-c.key", NOBODY, NOBODY)
        (folder / "db-c.key").chmod(0o600)

    # ---- web

    def _web(self) -> None:
        tls = self.work / "tls"
        script = self.work / "web.js"
        script.write_text("""
const https = require('https'), http = require('http'), fs = require('fs');
const [kind, address, port, name, old] = process.argv.slice(2);
const page = '<html><title>Staff portal</title><form method=post>Sign in <input name=u><input type=password name=p></form></html>';
const answer = (q, r) => { r.writeHead(200, {'Content-Type': 'text/html'}); r.end(page); };
if (kind == 'http') http.createServer(answer).listen(+port, address);
else https.createServer({cert: fs.readFileSync(name + '.crt'), key: fs.readFileSync(name + '.key'),
  ...(old ? {minVersion: 'TLSv1', ciphers: 'ALL:@SECLEVEL=0'} : {minVersion: 'TLSv1.2'})}, answer).listen(+port, address);
""")
        self._start("web-a", ["node", script, "https", ADDRESS["web-a"], 443, tls / "web-a", "old"], 443)
        self._start("web-b", ["node", script, "https", ADDRESS["web-b"], 443, tls / "web-b"], 443)
        self._start("files-b", ["node", script, "http", ADDRESS["files-b"], 8000, "-"], 8000)
        share = self.folder("share")
        (share / "salaries-2026.csv").write_text("name;monthly\nInvented Person;1234\n")
        (share / "backup-home.tar").write_bytes(bytes(10240))
        self._start("files-a", ["python3.12", "-u", "-m", "http.server", 8000, "--bind", ADDRESS["files-a"], "--directory", share], 8000)
        self._start("app-e", ["jwebserver", "-b", ADDRESS["app-e"], "-p", 8000, "-d", share], 8000)
        site = self.folder("site")
        (site / "index.php").write_text("<title>Room bookings</title>Welcome")
        (site / "info.php").write_text("<?php phpinfo();")
        self._start("app-a", ["php", "-S", f"{ADDRESS['app-a']}:8080", "-t", site], 8080)
        idle = self.work / "idle.js"
        idle.write_text("setInterval(() => {}, 1e9);")
        self._start("app-b", ["node", f"--inspect={ADDRESS['app-b']}:9229", idle], 9229)

    def _tls(self) -> None:
        """OpenSSL's own practice server, once with everything that is broken, once with the newest release only."""
        tls = self.work / "tls"
        for name, options in (("web-c", ["-tls1_2", "-cipher", "ALL:eNULL:@SECLEVEL=0"]), ("web-d", ["-tls1_3"])):
            argv = ["openssl", "s_server", "-www", "-accept", f"{ADDRESS[name]}:443", "-cert", tls / f"{name}.crt", "-key", tls / f"{name}.key"]
            self._start(name, [*argv, *options], 443, env={"OPENSSL_CONF": "/dev/null"})

    def _java(self) -> None:
        (self.work / "Idle.java").write_text("public class Idle { public static void main(String[] a) throws Exception { Thread.sleep(Long.MAX_VALUE); } }")
        (self.work / "Manage.java").write_text("""import javax.management.remote.*;
public class Manage { public static void main(String[] a) throws Exception {
    JMXConnector c = JMXConnectorFactory.connect(new JMXServiceURL("service:jmx:rmi:///jndi/rmi://" + a[0] + ":1099/jmxrmi"));
    System.out.println("let in, beans: " + c.getMBeanServerConnection().getMBeanCount()); } }
""")
        _run("javac", "-d", self.folder("classes"), self.work / "Idle.java", self.work / "Manage.java")
        java = ["java", "-Xmx48m", "-XX:TieredStopAtLevel=1", "-cp", self.work / "classes"]
        self._start("app-c", [*java, f"-agentlib:jdwp=transport=dt_socket,server=y,suspend=n,address={ADDRESS['app-c']}:5005", "Idle"])
        (self.work / "jmx-users").write_text("watch readonly\n")
        (self.work / "jmx-passwords").write_text(f"watch {PASSWORD}\n")
        (self.work / "jmx-passwords").chmod(0o600)
        watch = "-Dcom.sun.management.jmxremote"
        closed = [f"{watch}.password.file={self.work}/jmx-passwords", f"{watch}.access.file={self.work}/jmx-users"]
        for name, options in (("app-d", [f"{watch}.authenticate=false"]), ("app-f", closed)):
            here = [f"{watch}.port=1099", f"{watch}.host={ADDRESS[name]}", f"-Djava.rmi.server.hostname={ADDRESS[name]}", f"{watch}.ssl=false"]
            self._start(name, [*java, *here, *options, "Idle"], 1099)

    # ---- databases

    def _redis(self) -> None:
        settings = {
            "cache-a": (6379, "protected-mode no\n"),
            "cache-b": (16379, "protected-mode no\n"),
            "cache-c": (6379, f"requirepass {PASSWORD}\n"),
            "cache-d": (6379, f"protected-mode no\nuser default on nopass resetkeys resetchannels -@all +ping\nuser app on >{PASSWORD} ~* +@all\n"),
            "cache-e": (6379, "protected-mode no\n"),
            "cache-f": (6379, "protected-mode no\n"),
        }
        for name, (port, text) in settings.items():
            folder = self.folder("hosts", name, "redis", owner=NOBODY)
            address = "127.0.0.1" if name == "cache-f" else ADDRESS[name]
            (folder / "redis.conf").write_text(f'bind {address}\nport {port}\nsave ""\nappendonly no\ndir {folder}\n{text}')
            self._start(name, ["redis-server", folder / "redis.conf"], port, address, user=NOBODY, group=NOBODY)

    def _postgres(self) -> None:
        base = self.folder("pg", owner=NOBODY)
        nobody = {"user": NOBODY, "group": NOBODY, "cwd": base}
        (base / "pw").write_text(PASSWORD)
        _run("initdb", "-D", base / "template", "-U", "postgres", "-A", "scram-sha-256", f"--pwfile={base / 'pw'}", **nobody)
        rules = {
            "db-a": "host all all 0.0.0.0/0 trust\n",
            "db-b": "host all all 0.0.0.0/0 password\n",
            "db-c": "hostssl all all 0.0.0.0/0 scram-sha-256\n",
            "db-d": "host all all 0.0.0.0/0 trust\n",
            "db-e": "local all all trust\nhost all all 0.0.0.0/0 scram-sha-256\n",
        }
        for name, text in rules.items():
            folder = self.folder("hosts", name, "postgresql", owner=NOBODY)
            (folder / "pg_hba.conf").write_text(text)
            _run("cp", "-a", base / "template", base / name, **nobody)
            places = {"hba_file": folder / "pg_hba.conf", "unix_socket_directories": self.folder("pg", f"{name}.sock", owner=NOBODY), "shared_buffers": "8MB"}
            if name == "db-c":
                places |= {"ssl": "on", "ssl_cert_file": self.work / "tls/db-c.crt", "ssl_key_file": self.work / "tls/db-c.key"}
            options = [part for key, value in places.items() for part in ("-c", f"{key}={value}")]
            self._start(name, ["postgres", "-D", base / name, "-h", ADDRESS[name], "-p", 5432, *options], 5432, **nobody)

    # ---- directory

    def _ldap(self) -> None:
        salt = secrets.token_bytes(4)
        stored = "{SSHA}" + base64.b64encode(hashlib.sha1(PASSWORD.encode() + salt).digest() + salt).decode()
        person = (
            "\ndn: uid=person{0},ou=people,dc=example,dc=com\nobjectClass: inetOrgPerson\nuid: person{0}\ncn: Invented Person {0}\nsn: Person{0}\n"
            f"mail: person{{0}}@example.com\ntitle: Engineer\nuserPassword: {stored}\n"
        )
        data = (
            "dn: dc=example,dc=com\nobjectClass: dcObject\nobjectClass: organization\no: example\ndc: example\n\n"
            "dn: ou=people,dc=example,dc=com\nobjectClass: organizationalUnit\nou: people\n"
        ) + "".join(person.replace("{0}", str(number)) for number in range(1, 21))
        access = {
            "dir-a": ("", ["to * by * read"]),
            "dir-b": ("olcSecurity: simple_bind=128\n", ["to attrs=userPassword by anonymous auth by * none", "to * by users read by * none"]),
        }
        for name, (extra, rules) in access.items():
            folder = self.folder("hosts", name, "ldap")
            self.folder("hosts", name, "ldap", "data")
            settings = self.folder("hosts", name, "ldap", "config")
            text = _SLAPD.format(folder=folder, tls=self.work / "tls", name=name, extra=extra) + "".join(f"olcAccess: {rule}\n" for rule in rules)
            _run("slapadd", "-F", settings, "-n", "0", input=text.encode())
            _run("slapadd", "-F", settings, "-b", "dc=example,dc=com", input=data.encode())
            places = f"ldap://{ADDRESS[name]}:389/ ldaps://{ADDRESS[name]}:636/"
            self._start(name, ["slapd", "-F", settings, "-h", places, "-d", 256], 389)

    # ---- a switch, SSH

    def _snmp(self) -> None:
        rules = {
            "switch-a": "rocommunity public default\n",
            "switch-b": f'createUser watch SHA "{PASSWORD}" AES "{PASSWORD}"\nrouser watch authpriv\n',
        }
        about = "sysDescr Practice switch, software 1.2\nsysContact nobody@example.com\nsysLocation nowhere\n"
        for name, text in rules.items():
            folder = self.folder("hosts", name, "snmp")
            (folder / "snmpd.conf").write_text(text + about)
            argv = ["snmpd", "-f", "-C", "-c", folder / "snmpd.conf", "-Lo", "-I", "-smux", f"udp:{ADDRESS[name]}:161"]
            self._start(name, argv, env={"SNMP_PERSISTENT_DIR": str(folder)})

    def _ssh(self) -> None:
        """Each server sees its own files at the usual places, so that a look from inside gives the answers of that host."""
        keys = self.folder("ssh", mode=0o700)
        for name, kind in (("host", "ed25519"), ("audit", "ed25519"), ("host-ec", "ecdsa")):
            _run("ssh-keygen", "-q", "-t", kind, "-N", "", "-f", keys / name)
        no, yes = "PasswordAuthentication no\n", "PasswordAuthentication yes\n"
        settings = {"host-a": yes + _WEAK_SSH, "host-b": no + _MODERN_SSH, "host-c": no + _FIPS_SSH, "srv-a": yes + _MODERN_SSH, "srv-b": yes + _MODERN_SSH}
        settings |= dict.fromkeys(("cache-e", "cache-f", "db-d", "db-e"), no + _MODERN_SSH)
        for name, text in settings.items():
            etc = self.folder("hosts", name, "ssh")
            begin = _SSHD.format(address=ADDRESS[name], keys=keys, key="host-ec" if name == "host-c" else "host")
            (etc / "sshd_config").write_text(begin + text)
            first = self.folder("hosts", name, "ssh", "sshd_config.d") / "10-first.conf"  # read first, and the first value wins
            first.write_text(no if name == "srv-b" else "")
            places = {etc / "sshd_config": "/etc/ssh/sshd_config", etc / "sshd_config.d": "/etc/ssh/sshd_config.d"}
            places |= {self.work / "hosts" / name / "redis": "/etc/redis", self.work / "hosts" / name / "postgresql": "/etc/postgresql/16/main"}
            mounts = "".join(f"mount --bind '{ours}' '{theirs}' && " for ours, theirs in places.items() if ours.exists())
            self._start(f"{name}.ssh", ["unshare", "--mount", "sh", "-c", f"{mounts}exec /usr/sbin/sshd -D -e"], 22, ADDRESS[name])

    # ---- desktops

    def _desktops(self) -> None:
        """An X server listens on all addresses or on none, so a relay gives each display its own."""
        cookie = self.work / "cookie"
        _run("xauth", "-f", cookie, "add", ":2", ".", secrets.token_hex(16))
        for number, name, options in ((1, "desk-c", ["-ac"]), (2, "desk-d", ["-auth", cookie])):
            self._start(name, ["Xvfb", f":{number}", "-screen", "0", "640x480x24", "-nolock", "-nolisten", "tcp", *options])
            threading.Thread(target=_relay, args=(ADDRESS[name], 6000, f"/tmp/.X11-unix/X{number}"), daemon=True).start()
        while not Path("/tmp/.X11-unix/X1").exists():
            time.sleep(0.05)
        stored = self.work / "vnc-password"
        stored.write_bytes(_vnc_password(PASSWORD[-8:]))
        stored.chmod(0o600)
        for name, options in (("desk-a", ["-SecurityTypes", "None"]), ("desk-b", ["-SecurityTypes", "VncAuth", "-PasswordFile", stored])):
            self._start(name, ["X0tigervnc", "-display", ":1", *options, "-interface", ADDRESS[name], "-rfbport", 5900], 5900)

    # ---- containers

    def _docker(self) -> None:
        tls = self.work / "tls"
        closed = ["--tlsverify", f"--tlscacert={tls}/ca.pem", f"--tlscert={tls}/build-b.crt", f"--tlskey={tls}/build-b.key"]
        for name, port, options in (("build-a", 2375, []), ("build-b", 2376, closed)):
            folder = self.folder("hosts", name, "docker")
            places = ["--data-root", folder / "data", "--exec-root", f"/run/{name}", "--pidfile", folder / "pid", "-H", f"tcp://{ADDRESS[name]}:{port}"]
            quiet = ["--iptables=false", "--ip6tables=false", "--bridge=none", "--storage-driver", "vfs"]
            self._start(name, ["dockerd", *places, *quiet, *options], port)

    # ---- what somebody forgot

    def _edit_without_reload(self) -> None:
        """Somebody corrected these files and did not restart the service. Written in place, so that the mounts show it."""
        hosts = self.work / "hosts"
        path = hosts / "srv-a/ssh/sshd_config"
        path.write_text(path.read_text().replace("PasswordAuthentication yes", "PasswordAuthentication no"))
        (hosts / "db-d/postgresql/pg_hba.conf").write_text("host all all 0.0.0.0/0 scram-sha-256\n")
        with open(hosts / "cache-e/redis/redis.conf", "a") as handle:
            handle.write(f"requirepass {PASSWORD}\n")


_SSHD = """Include /etc/ssh/sshd_config.d/*.conf
Port 22
ListenAddress {address}
HostKey {keys}/{key}
AuthorizedKeysFile {keys}/audit.pub
PidFile none
StrictModes no
UsePAM no
KbdInteractiveAuthentication no
PermitRootLogin prohibit-password
"""
_MODERN_SSH = """Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com
MACs hmac-sha2-512-etm@openssh.com
KexAlgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256
"""
_FIPS_SSH = """Ciphers aes256-gcm@openssh.com,aes256-ctr
MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com
KexAlgorithms ecdh-sha2-nistp384,ecdh-sha2-nistp256
HostKeyAlgorithms ecdsa-sha2-nistp256
PubkeyAcceptedAlgorithms +ssh-ed25519
"""
_WEAK_SSH = """Ciphers 3des-cbc,aes128-cbc,aes256-ctr
MACs hmac-md5,hmac-sha1,hmac-sha2-256
KexAlgorithms diffie-hellman-group1-sha1,diffie-hellman-group14-sha1,curve25519-sha256
"""
_SLAPD = """dn: cn=config
objectClass: olcGlobal
cn: config
olcPidFile: {folder}/pid
olcLogLevel: stats
olcTLSCACertificateFile: {tls}/ca.pem
olcTLSCertificateFile: {tls}/{name}.crt
olcTLSCertificateKeyFile: {tls}/{name}.key
{extra}
dn: cn=module,cn=config
objectClass: olcModuleList
cn: module
olcModulePath: /usr/lib/ldap
olcModuleLoad: back_mdb

dn: cn=schema,cn=config
objectClass: olcSchemaConfig
cn: schema

include: file:///etc/ldap/schema/core.ldif
include: file:///etc/ldap/schema/cosine.ldif
include: file:///etc/ldap/schema/inetorgperson.ldif

dn: olcDatabase=mdb,cn=config
objectClass: olcDatabaseConfig
objectClass: olcMdbConfig
olcDatabase: mdb
olcSuffix: dc=example,dc=com
olcDbDirectory: {folder}/data
"""


def _run(program: str, *argv, **more) -> bytes:
    done = subprocess.run([shutil.which(program, path=PATH), *map(str, argv)], capture_output=True, env=CLEAN, check=False, **more)
    if done.returncode:
        raise SystemExit(f"{program} failed: {done.stderr.decode(errors='replace')[-500:]}")
    return done.stdout


def _relay(address: str, port: int, path: str) -> None:
    """Carries every connection to a socket in the file system."""

    def carry(source: socket.socket, target: socket.socket) -> None:
        with contextlib.suppress(OSError):
            while data := source.recv(65536):
                target.sendall(data)
        with contextlib.suppress(OSError):
            target.shutdown(socket.SHUT_WR)

    with socket.create_server((address, port)) as listener:
        while True:
            client, inside = listener.accept()[0], socket.socket(socket.AF_UNIX)
            inside.connect(path)
            for ends in ((client, inside), (inside, client)):
                threading.Thread(target=carry, args=ends, daemon=True).start()


def _vnc_password(text: str) -> bytes:
    """The DES with a fixed key that every VNC server uses for its file of passwords."""
    key = bytes(int(f"{number:08b}"[::-1], 2) for number in (23, 82, 107, 6, 35, 78, 88, 7))
    old = ["-provider", "legacy", "-provider", "default", "-nopad"]
    return _run("openssl", "enc", "-des-ecb", *old, "-K", key.hex(), input=text.encode()[:8].ljust(8, b"\0"))


class Authority:
    """An invented authority for certificates."""

    def __init__(self) -> None:
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Practice Ground CA")])
        rights = x509.KeyUsage(False, False, False, False, False, True, True, False, False)
        own = self._begin(self.name, self.key.public_key(), 1000).add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        self.pem = own.add_extension(rights, critical=True).sign(self.key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM)

    def _begin(self, name: x509.Name, public: ec.EllipticCurvePublicKey, days: int) -> x509.CertificateBuilder:
        now = dt.datetime.now(dt.timezone.utc)
        make = x509.CertificateBuilder().subject_name(name).issuer_name(self.name).public_key(public).serial_number(x509.random_serial_number())
        make = make.not_valid_before(now - dt.timedelta(days=300)).not_valid_after(now + dt.timedelta(days=days))
        make = make.add_extension(x509.SubjectKeyIdentifier.from_public_key(public), critical=False)
        return make.add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(self.key.public_key()), critical=False)

    def issue(self, folder: Path, name: str, address: str | None, days: int = 200) -> None:
        """Writes NAME.crt and NAME.key."""
        key = ec.generate_private_key(ec.SECP256R1())
        make = self._begin(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]), key.public_key(), days)
        if address:
            names = [x509.DNSName(name), x509.IPAddress(ipaddress.ip_address(address))]
            make = make.add_extension(x509.SubjectAlternativeName(names), critical=False)
        (folder / f"{name}.crt").write_bytes(make.sign(self.key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM))
        plain = serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        (folder / f"{name}.key").write_bytes(key.private_bytes(*plain))


def main() -> None:
    """Says that all are up and what was proven. Proves again for every line that it reads, and ends when there are no more."""
    ground = Ground(Path(sys.argv[1]).resolve())
    began = time.monotonic()
    ground.up()
    seconds = round(time.monotonic() - began, 1)
    print(json.dumps({"seconds": seconds, "proven": ground.prove()}), flush=True)
    for _ in sys.stdin:
        print(json.dumps({"proven": ground.prove()}), flush=True)


if __name__ == "__main__":
    main()
