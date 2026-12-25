"""Message brokers and what belongs to them: MQTT, AMQP, Kafka, ZooKeeper. No message is read, and none is sent."""

from __future__ import annotations

import re
import struct

from .line import Closed, Line, NotThis, Unusable
from .registry import extra, question

# ---- MQTT 3.1.1

_MQTT_REFUSED = {4, 5}  # bad user or password, not authorised


@question("mqtt")
def mqtt(line: Line) -> dict:
    """The connect that has no user name. Then goodbye: nothing is subscribed.

    The client has no name either. Two clients with one name would push each other out.
    """
    code = _mqtt_connect(line, b"")
    if code == 2:  # a server may insist on a name
        code = _mqtt_connect(line, b"usvaf-question")
    if code in _MQTT_REFUSED:
        return {"answers_without_login": False}
    if code != 0:
        raise Unusable("the broker does not take a connection in this version now")
    with extra():
        line.send(b"\xe0\0", "MQTT: goodbye")
    return {"answers_without_login": "connected without a name"}


def _mqtt_connect(line: Line, name: bytes) -> int:
    line.open()
    body = b"\0\4MQTT\4\2\0\x0a" + struct.pack("!H", len(name)) + name  # version 4, clean session, 10 seconds
    line.send(b"\x10" + bytes([len(body)]) + body, "MQTT: connect without a user")
    reply = line.take(4)
    if reply[:2] != b"\x20\2" or reply[2] > 1:
        raise NotThis("not the language of MQTT")
    return reply[3]


# ---- AMQP 0-9-1

_AMQP_HELLO = b"AMQP\0\0\x09\1"


@question("amqp", reply=rb"AMQP")
def amqp(line: Line) -> dict:
    """The greeting names the product and the ways to sign in. When one of them is ANONYMOUS, it is tried."""
    line.open()
    line.send(_AMQP_HELLO, "AMQP 0-9-1")
    begin = line.take(4)
    if begin == b"AMQP" and line.take(4) != _AMQP_HELLO[4:]:  # our own words back would be an echo
        raise Unusable("the broker speaks another version of AMQP")
    kind, body = _amqp_frame(line, begin)
    if kind != 1 or body[:4] != b"\0\x0a\0\x0a":
        raise NotThis("not the language of AMQP")
    table = struct.unpack("!I", body[6:10])[0]
    about, ways = body[10 : 10 + table], _amqp_long(body[10 + table :]).decode("ascii", "replace").split()
    facts = {"sign_in_with": ways, "product": _amqp_text(about, b"product"), "version": _amqp_text(about, b"version")}
    if "ANONYMOUS" not in ways:
        return facts | {"answers_without_login": False}
    with extra():
        facts["answers_without_login"] = _amqp_guest(line)
    return facts


def _amqp_guest(line: Line) -> str | bool:
    """The guest way that AMQP has for this. "Tune" is the answer to a sign-in that worked."""
    method = b"\0\x0a\0\x0b" + bytes(4) + b"\x09ANONYMOUS" + bytes(4) + b"\5en_US"
    line.send(b"\1\0\0" + struct.pack("!I", len(method)) + method + b"\xce", "AMQP: sign in as ANONYMOUS")
    try:
        _, body = _amqp_frame(line, line.take(4))
    except Closed:
        return False
    return "signed in as ANONYMOUS" if body[:4] == b"\0\x0a\0\x1e" else False


def _amqp_frame(line: Line, begin: bytes) -> tuple[int, bytes]:
    kind, channel, size = struct.unpack("!BHI", begin + line.take(3))
    if kind not in (1, 8) or channel or size > 65536:
        raise NotThis("not the language of AMQP")
    body = line.take(size)
    if line.take(1) != b"\xce":
        raise NotThis("not the language of AMQP")
    return kind, body


def _amqp_long(data: bytes) -> bytes:
    size = struct.unpack("!I", data[:4])[0]
    return data[4 : 4 + size]


def _amqp_text(table: bytes, name: bytes) -> str:
    """A text in the table of the server's properties."""
    at = table.find(bytes([len(name)]) + name + b"S")
    return _amqp_long(table[at + len(name) + 2 :]).decode("utf-8", "replace") if at >= 0 else ""


# ---- Kafka


@question("kafka")
def kafka(line: Line) -> dict:
    """Which requests the broker knows, then the list of its topics, of which only the number is kept.

    The list is asked for as a whole. A question for one topic could create it.
    """
    line.open()
    known = _kafka(line, 18, 0, 1, b"", "which requests do you know?")
    error, count = struct.unpack("!hi", known[:6])
    keys = {key: (low, high) for key, low, high in struct.iter_unpack("!hhh", known[6 : 6 + 6 * count])}
    if error or 3 not in keys:
        raise NotThis("not the language of Kafka")
    if not keys[3][0] <= 1 <= keys[3][1]:
        raise Unusable("the broker does not know our old way to ask for the topics")
    try:
        topics = _kafka_topics(_kafka(line, 3, 1, 2, struct.pack("!i", -1), "which topics are there?"))
    except Closed:  # a broker that wants a sign-in hangs up here
        return {"answers_without_login": False}
    if not topics:  # nothing there, or nothing for strangers: the broker does not say which
        return {"limited_without_login": "the broker talks with strangers and names no topic"}
    return {"answers_without_login": f"the names of {topics} topics"}


def _kafka(line: Line, key: int, version: int, number: int, body: bytes, says: str) -> bytes:
    request = struct.pack("!hhih", key, version, number, 5) + b"usvaf" + body
    line.send(struct.pack("!i", len(request)) + request, f"Kafka: {says}")
    size, back = struct.unpack("!ii", line.take(8))
    if back != number or not 4 <= size <= 900_000:
        raise NotThis("not the language of Kafka")
    return line.take(size - 4)


def _kafka_topics(data: bytes) -> int:
    """Jumps over the brokers (number, host, port, rack) to the number of topics."""
    at = 4
    for _ in range(struct.unpack_from("!i", data)[0]):
        at += 4
        at += 2 + struct.unpack_from("!h", data, at)[0] + 4
        at += 2 + max(0, struct.unpack_from("!h", data, at)[0])
        if at > len(data):
            raise ValueError("a length that cannot be")
    return struct.unpack_from("!i", data, at + 4)[0]


# ---- ZooKeeper


@question("zookeeper")
def zookeeper(line: Line) -> dict:
    """`srvr`, the only word that every release answers. A real client would leave a session behind."""
    line.open()
    line.send(b"srvr")
    text = line.rest(4096)
    version = re.match(rb"Zookeeper version: ([\w.-]{1,60})", text)
    if version:
        nodes = re.search(rb"Node count: (\d{1,12})", text)
        return {"answers_without_login": f"its state, with {int(nodes[1]) if nodes else 'an unknown number of'} nodes", "version": version[1].decode()}
    if b"is not executed because it is not in the whitelist" in text:
        return {"answers_without_login": False}
    raise NotThis("not the language of ZooKeeper")
