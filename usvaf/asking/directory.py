"""LDAP: what a stranger sees of a directory. Names of attributes only, never a value of a person's entry."""

from __future__ import annotations

from . import ber
from .line import Cut, Line, NotThis, Unusable
from .registry import question

_PEOPLE = ("person", "posixAccount", "user")
_HASHES = ("userPassword", "sambaNTPassword", "krbPrincipalKey")
_ABOUT = ("namingContexts", "supportedExtension", "supportedSASLMechanisms", "vendorName", "vendorVersion", "objectClass", "forestFunctionality")
_STARTTLS = "1.3.6.1.4.1.1466.20037"
_ACTIVE_DIRECTORY = "Active Directory"
_MOST_SUFFIXES = 3
_SUCCESS = 0
_NOTHING_FOR_YOU = {_SUCCESS, 4, 8, 32, 48, 50, 53}  # done, more than one, sign in first, no such object, refused


@question("ldap", tried="OpenLDAP 2.6")
def ldap(line: Line) -> dict:
    """The root entry, which is public, then at most one person and one password hash, with `types only`: no value is sent.

    There is no sign-in, not even an anonymous one. LDAP version 3 lets everybody ask without it.
    """
    line.open()
    about, code = _search(line, 1, "", 0, _present("objectClass"), _ABOUT, types_only=False)
    if code != _SUCCESS:
        raise Unusable("the directory does not show its root entry")
    suffixes = about.get("namingcontexts", [])
    facts = {
        "suffixes": suffixes,
        "starttls": _STARTTLS in about.get("supportedextension", []),
        "mechanisms": about.get("supportedsaslmechanisms", []),
        "product": _product(about),
    }
    closed = _NOTHING_FOR_YOU | ({1} if facts["product"] == _ACTIVE_DIRECTORY else set())  # there "operations error" means: sign in first
    seen: list[list[str] | None] = []
    for number, suffix in enumerate(suffixes[:_MOST_SUFFIXES]):
        people = b"".join(_equal("objectClass", kind) for kind in _PEOPLE)
        seen.append(_names(line, 2 + 2 * number, suffix, people, ("*",), closed))
        seen.append(_names(line, 3 + 2 * number, suffix, b"".join(map(_present, _HASHES)), _HASHES, closed))
    facts["readable"] = sorted({name for names in seen for name in names or ()})
    complete = 0 < len(suffixes) <= _MOST_SUFFIXES and None not in seen
    if facts["readable"] or complete:
        facts["answers_without_login"] = "entries of people" if facts["readable"] else False
    hashes = any(name in _HASHES for names in seen for name in names or ())
    if hashes or complete:
        facts["password_hashes_readable"] = hashes
    return facts


def _product(about: dict[str, list[str]]) -> str:
    if "forestfunctionality" in about:
        return _ACTIVE_DIRECTORY
    if "OpenLDAProotDSE" in about.get("objectclass", []):
        return "OpenLDAP"
    return " ".join(about.get("vendorname", [])[:1] + about.get("vendorversion", [])[:1])


def _names(line: Line, number: int, suffix: str, any_of: bytes, attributes: tuple[str, ...], closed: set[int]) -> list[str] | None:
    """The names of the attributes of the first entry that fits. None when the directory could not say, for lack of time for example."""
    found, code = _search(line, number, suffix, 2, ber.pack(0xA1, any_of), attributes, types_only=True)
    return list(found) if found or code in closed else None


def _present(attribute: str) -> bytes:
    return ber.pack(0x87, attribute.encode())


def _equal(attribute: str, value: str) -> bytes:
    return ber.pack(0xA3, ber.text(attribute), ber.text(value))


def _search(line: Line, number: int, base: str, scope: int, wanted: bytes, attributes: tuple[str, ...], types_only: bool) -> tuple[dict, int]:
    """One search for at most one entry and three seconds. Returns its attributes, by names in small letters, and the result code."""
    limits = ber.number(1) + ber.number(3)
    request = ber.pack(
        0x63,
        ber.text(base),
        ber.number(scope, ber.CHOICE),
        ber.number(0, ber.CHOICE),
        limits,
        ber.pack(ber.BOOLEAN, b"\xff" if types_only else b"\0"),
        wanted,
        ber.pack(ber.LIST, *map(ber.text, attributes)),
    )
    line.send(ber.pack(ber.LIST, ber.number(number), request), f"LDAP: search {base!r}, one entry" + (", names of attributes only" if types_only else ""))
    entry: dict[str, list[str]] = {}
    for _ in range(100):
        tag, body = _message(line, number)
        if tag == 0x64:
            entry["dn"] = []
            for part in ber.values(ber.values(body)[1]):
                name, held = ber.values(part)
                entry[name.decode() if types_only else name.decode().lower()] = [value.decode("utf-8", "replace") for value in ber.values(held)]
        elif tag == 0x65:
            return entry, int.from_bytes(ber.values(body)[0], "big")
        elif tag != 0x73:  # a hint at another server, which nobody asked
            raise NotThis("not the language of LDAP")
    raise Unusable("a search without an end")


def _message(line: Line, number: int) -> tuple[int, bytes]:
    """The next message with our number, without its envelope."""
    begin = line.take(2)
    if begin[0] != ber.LIST:
        raise NotThis("not the language of LDAP")
    if begin[1] > 128:
        begin += line.take(begin[1] & 127)
    _, _, size = ber.head(begin)
    if size > 300_000:
        raise Cut("the answer is longer than it may be")
    parts = list(ber.unpack(line.take(size)))
    if parts[0] != (ber.INTEGER, bytes([number])):
        raise NotThis("an answer to somebody else")
    return parts[1]
