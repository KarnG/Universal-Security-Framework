"""The little that LDAP and SNMP need of ASN.1 in its basic encoding (X.690)."""

from __future__ import annotations

from collections.abc import Iterator

INTEGER, TEXT, NOTHING, NAME, CHOICE, LIST, SET, BOOLEAN = 2, 4, 5, 6, 10, 0x30, 0x31, 1


def pack(tag: int, *parts: bytes) -> bytes:
    """One element. Several parts are put one behind the other."""
    value = b"".join(parts)
    size = len(value)
    if size < 128:
        return bytes([tag, size]) + value
    long = size.to_bytes((size.bit_length() + 7) // 8, "big")
    return bytes([tag, 128 | len(long)]) + long + value


def number(value: int, tag: int = INTEGER) -> bytes:
    return pack(tag, value.to_bytes(value.bit_length() // 8 + 1, "big", signed=True))


def text(value: str) -> bytes:
    return pack(TEXT, value.encode())


def head(data: bytes) -> tuple[int, int, int]:
    """Tag, place of the value, size of the value. Fails when the head is not complete."""
    if data[0] & 0x1F == 0x1F:
        raise ValueError("a tag that neither LDAP nor SNMP has")
    size = data[1]
    if size < 128:
        return data[0], 2, size
    count = size & 127
    if not 1 <= count <= 4 or len(data) < 2 + count:
        raise ValueError("a length that cannot be")
    return data[0], 2 + count, int.from_bytes(data[2 : 2 + count], "big")


def unpack(data: bytes) -> Iterator[tuple[int, bytes]]:
    """The elements that stand in `data` one behind the other."""
    while data:
        tag, at, size = head(data)
        if at + size > len(data):
            raise ValueError("an element that is not complete")
        yield tag, data[at : at + size]
        data = data[at + size :]


def values(data: bytes) -> list[bytes]:
    """Only the values, when the order says what they are."""
    return [value for _, value in unpack(data)]
