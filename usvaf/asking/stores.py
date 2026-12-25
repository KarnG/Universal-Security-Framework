"""Databases and caches with a protocol of their own."""

from __future__ import annotations

import re
import struct

from .line import Line, NotThis, Unusable
from .registry import extra, question

# ---- Redis


@question("redis", tried="Redis 7.0.15", reply=rb"-(ERR|NOAUTH|NOPERM|DENIED|LOADING) ")
def redis(line: Line) -> dict:
    """DBSIZE and not PING: a server may allow strangers just that, and then it is not open."""
    line.open()
    reply = _redis(line, "DBSIZE")
    if reply.startswith((b"-NOAUTH", b"-DENIED")):
        return {"answers_without_login": False}
    if reply.startswith(b"-NOPERM"):
        return {"limited_without_login": "a stranger is signed in, but may not count the keys"}
    if reply.startswith(b"-LOADING"):
        raise Unusable("the server is still loading its data")
    if re.fullmatch(rb":\d{1,19}", reply):
        facts = {"answers_without_login": f"DBSIZE {reply.decode()}"}
        with extra():
            facts["version"] = _redis_version(line)
        return facts
    if reply.startswith(b"-ERR unknown command"):  # a Sentinel has no keys to count
        return {"answers_without_login": "INFO server", "version": _redis_version(line)}
    raise NotThis("not the language of Redis")


def _redis(line: Line, *words: str) -> bytes:
    """One command, and the first line of the reply. A long string comes whole."""
    line.send(b"*%d\r\n" % len(words) + b"".join(b"$%d\r\n%s\r\n" % (len(word), word.encode()) for word in words))
    reply = line.until(b"\r\n", 1000)[:-2]
    if re.fullmatch(rb"\$\d{1,5}", reply):
        return line.take(int(reply[1:]) + 2)[:-2]
    return reply


def _redis_version(line: Line) -> str:
    found = re.search(rb"(?:redis|valkey)_version:([\w.-]{1,30})", _redis(line, "INFO", "server"))
    if not found:
        raise NotThis("no version")
    return found[1].decode()


# ---- PostgreSQL

_SSL_REQUEST = struct.pack("!II", 8, 80877103)
_STARTUP = struct.pack("!I", 196608) + b"user\0postgres\0database\0postgres\0application_name\0usvaf\0\0"
_METHODS = {0: "none", 3: "password", 5: "md5", 7: "kerberos", 9: "windows", 10: "scram"}


@question("postgresql", tried="PostgreSQL 16")
def postgresql(line: Line) -> dict:
    """The first packet of every client, as the user postgres. The server says how that user has to prove who they are."""
    line.open(tls=False)
    line.send(_SSL_REQUEST, "PostgreSQL: do you speak TLS?")
    offered = line.take(1)
    if offered not in (b"S", b"N"):
        raise NotThis("not the language of PostgreSQL")
    facts: dict = {"tls": offered == b"S"}
    if facts["tls"]:
        with extra():
            line.start_tls()
            facts |= _sign_in(line, "method_with_tls")
        line.open(tls=False)
    facts |= _sign_in(line, "method_without_tls")
    methods = [facts.get(name) for name in ("method_with_tls", "method_without_tls") if name == "method_without_tls" or facts["tls"]]
    if "none" in methods:
        facts["answers_without_login"] = "signed in as postgres without a password"
    elif None not in methods:
        facts["answers_without_login"] = False
    return facts


def _sign_in(line: Line, field: str) -> dict:
    """Says "postgres" and nothing else. No password is sent, whatever the server asks for."""
    line.send(struct.pack("!I", len(_STARTUP) + 4) + _STARTUP, "PostgreSQL: user postgres, no password")
    kind, body = _postgres_message(line)
    if kind == b"E":
        return {field: _postgres_refusal(body)}
    if kind != b"R":
        raise NotThis("not the language of PostgreSQL")
    facts = {field: _METHODS.get(struct.unpack("!I", body[:4])[0], "other")}
    if facts[field] == "none":
        with extra():
            for _ in range(40):
                kind, body = _postgres_message(line)
                if kind == b"S" and body.startswith(b"server_version\0"):
                    facts["version"] = body.split(b"\0")[1].decode()
                if kind == b"Z":
                    break
            line.send(b"X\0\0\0\4", "PostgreSQL: goodbye")
    return facts


def _postgres_message(line: Line) -> tuple[bytes, bytes]:
    kind, size = struct.unpack("!cI", line.take(5))
    if not 4 <= size <= 65536:
        raise NotThis("not the language of PostgreSQL")
    return kind, line.take(size - 4)


def _postgres_refusal(body: bytes) -> str:
    """28xxx: this address, this user or this way without TLS is not admitted. Anything else says nothing about the sign-in."""
    codes = [part[1:] for part in body.split(b"\0") if part.startswith(b"C")]
    if codes and codes[0].startswith(b"28"):
        return "refused"
    raise Unusable("the database gave an error before it asked for a sign-in")


# ---- MySQL and MariaDB


@question("mysql", greeting=rb"...\0(\x0a\d|\xff)")
def mysql(line: Line) -> dict:
    """The greeting holds everything. No second connection: a server blocks an address after 100 unfinished ones."""
    line.open()
    size, beyond, number = struct.unpack("<HBB", line.take(4))
    if beyond or number:
        raise NotThis("not the language of MySQL")
    greeting = line.take(size)
    if greeting[:1] == b"\xff":
        if struct.unpack("<H", greeting[1:3])[0] == 1130:  # "Host ... is not allowed to connect"
            return {"answers_without_login": False, "refuses_this_address": True}
        raise Unusable("the server turned the connection away with an error")
    version, _, rest = greeting[1:].partition(b"\0")
    if greeting[:1] != b"\x0a" or not re.match(rb"\d+\.\d", version):
        raise NotThis("not the language of MySQL")
    low = struct.unpack("<H", rest[13:15])[0]
    return {"version": version.decode().removeprefix("5.5.5-"), "tls": bool(low & 0x0800)}


# ---- MongoDB


@question("mongodb", tried="MongoDB 9.0.9", reply=rb"HTTP/1\.\d 200 OK\r\n.{0,400}MongoDB")
def mongodb(line: Line) -> dict:
    """The names of the databases, which only a signed-in user may see. The first message is the one that all releases understand."""
    line.open()
    hello = _bson({"isMaster": 1})
    line.send(_mongo(2004, struct.pack("<I", 0) + b"admin.$cmd\0" + struct.pack("<ii", 0, -1) + hello), "MongoDB: isMaster")
    first = _mongo_reply(line)
    if "maxWireVersion" not in first and "ismaster" not in first:
        raise NotThis("not the language of MongoDB")
    names = _mongo_ask(line, {"listDatabases": 1, "nameOnly": True, "$db": "admin"})
    facts: dict = {}
    if names.get("ok") == 1 and names.get("databases"):  # an open server has at least its own two
        facts["answers_without_login"] = f"names of {len(names['databases'])} databases"
    elif names.get("code") in (13, 18):
        facts["answers_without_login"] = False
    with extra():
        facts["version"] = str(_mongo_ask(line, {"buildInfo": 1, "$db": "admin"})["version"])
    return facts


def _mongo(code: int, body: bytes) -> bytes:
    return struct.pack("<iiii", len(body) + 16, 1, 0, code) + body


def _mongo_ask(line: Line, command: dict) -> dict:
    line.send(_mongo(2013, struct.pack("<IB", 0, 0) + _bson(command)), f"MongoDB: {next(iter(command))}")
    return _mongo_reply(line)


def _mongo_reply(line: Line) -> dict:
    size, _, _, code = struct.unpack("<iiii", line.take(16))
    if not 21 <= size <= 1_000_000 or code not in (1, 2013):
        raise NotThis("not the language of MongoDB")
    body = line.take(size - 16)
    return _from_bson(body, 20 if code == 1 else 5)[0]


def _bson(fields: dict) -> bytes:
    """Only what our own questions need: whole numbers, yes or no, text, and one document in another."""
    out = b""
    for name, value in fields.items():
        key = name.encode() + b"\0"
        if isinstance(value, bool):
            out += b"\x08" + key + bytes([value])
        elif isinstance(value, int):
            out += b"\x10" + key + struct.pack("<i", value)
        elif isinstance(value, dict):
            out += b"\x03" + key + _bson(value)
        else:
            out += b"\x02" + key + struct.pack("<i", len(value.encode()) + 1) + value.encode() + b"\0"
    return struct.pack("<i", len(out) + 5) + out + b"\0"


_BSON_SIZES = {0x01: 8, 0x07: 12, 0x08: 1, 0x09: 8, 0x0A: 0, 0x10: 4, 0x11: 8, 0x12: 8, 0x13: 16, 0x7F: 0, 0xFF: 0}
_BSON_FORMS = {0x01: "<d", 0x08: "<?", 0x10: "<i", 0x12: "<q"}


def _from_bson(data: bytes, at: int, depth: int = 0) -> tuple[dict, int]:
    """A document and the place behind it. Kinds of values that we never look at become None."""
    if depth > 20:
        raise ValueError("too deep")
    end = at + struct.unpack_from("<i", data, at)[0]
    if not at + 5 <= end <= len(data):
        raise ValueError("a length that cannot be")
    fields, at = {}, at + 4
    while at < end - 1:
        kind, stop = data[at], data.index(b"\0", at + 1)
        name, at = data[at + 1 : stop].decode(), stop + 1
        if kind in (0x03, 0x04):
            inner, at = _from_bson(data, at, depth + 1)
            fields[name] = list(inner.values()) if kind == 0x04 else inner
        elif kind == 0x02:
            size = struct.unpack_from("<I", data, at)[0]
            fields[name], at = data[at + 4 : at + 3 + size].decode(), at + 4 + size
        elif kind == 0x05:
            fields[name], at = None, at + 5 + struct.unpack_from("<I", data, at)[0]
        else:
            size = _BSON_SIZES[kind]
            form = _BSON_FORMS.get(kind)
            fields[name], at = struct.unpack_from(form, data, at)[0] if form else None, at + size
    return fields, end


# ---- memcached


@question("memcached", reply=rb"(ERROR\r\n|CLIENT_ERROR )")
def memcached(line: Line) -> dict:
    """Its counters. Whoever gets them can read, change and empty the whole cache."""
    line.open()
    line.send(b"stats\r\n")
    first = line.until(b"\r\n", 1000)
    if first.startswith(b"CLIENT_ERROR unauthenticated"):
        return {"answers_without_login": False}
    if not first.startswith(b"STAT "):
        raise NotThis("not the language of memcached")
    text = first + line.until(b"END\r\n")
    stats = dict(part.split(b" ", 2)[1:] for part in text.split(b"\r\n") if part.count(b" ") >= 2)
    return {"answers_without_login": f"stats: {int(stats[b'curr_items'])} items", "version": stats[b"version"].decode()}
