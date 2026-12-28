"""Configurations of network devices: text to a tree. Runs in the judge process only.

A configuration is full of secrets. So the first thing that happens to a line is that `Mask` hides what a password word leads to.
The readers of the products then hand on only names, numbers and yes or no, never a whole line."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable, Iterator
from typing import NamedTuple

from .readers import Odd

MOST_LINES, MOST_LETTERS, DEEPEST = 2_000_000, 4_000, 60
_LEADS = re.compile(r"(?i)([a-z0-9-]*(password|passwd|passphrase|secret|pwd|psk|ppk|pre-shared|key-string|keystring|phash|token|auth-pass|passcode)|key|server-key|pre-shared-key|authentication-key|privacy-key|shared-key|private-key|wpa-key|"
                    r"authkey|pass|community|community-name|ascii-text|hexadecimal|string|value|text|md5|sha|sha-?\d+|des|3des|aes|aes-?\d+|priv|auth|enc)")
_KINDS = re.compile(r"(?i)(enc|ascii-text|ascii|hex|hexadecimal|encrypted|clear|cleartext|unencrypted|sha512|sha256|sha-?1?|scrypt|md5|des|3des|aes|set-key|local|remote|level|\d{1,3})")
_HASH = re.compile(r"\$[0-9A-Za-z-]{1,14}\$")
# words that may follow a password word without being a secret
_PLAIN = {"in", "out", "ro", "rw", "group", "local", "default", "login", "enable", "disable", "chain", "required", "encryption", "strength-check", "policy", "traps", "trap", "role", "priv", "{", "}", "[", "]", ";"}
_TRAPS = {"traps", "informs", "version", "1", "2c", "3", "auth", "noauth", "priv", "vrf", "use-vrf", "udp-port", "source-interface"}


class Mask:
    """Replaces every secret by `hidden:NUMBER`. The same secret gets the same number. The kind of a hash stays readable: `hidden:3:$6$`.
    It hides too much rather than too little."""

    def __init__(self) -> None:
        self.seen: dict[str, int] = {}

    def words(self, given: list[str]) -> list[str]:
        out = list(given)
        for at, word in enumerate(given):
            if _HASH.match(word.strip('"')):
                out[at] = self._mark(word)
            if not _LEADS.fullmatch(word):
                continue
            to = at + 1
            while to < len(given) and _KINDS.fullmatch(given[to]) and to + 1 < len(given):
                to += 1
            if to >= len(given) or given[to].lower() in _PLAIN and to == at + 1:
                continue
            if "community" in word.lower() and given[to].strip('"').lower() in ("public", "private"):
                continue
            out[to] = self._mark(given[to])
        return out

    def _mark(self, secret: str) -> str:
        secret = secret.strip('"')
        kind = _HASH.match(secret)
        return f"hidden:{self.seen.setdefault(secret, len(self.seen) + 1)}" + (f":{kind[0]}" if kind else "")

    def line(self, text: str) -> str:
        words = self.words(re.findall(r'"[^"]*"|\S+', re.sub(r"//[^/@\s]+@", "//hidden@", text)))
        if words[:2] == ["snmp-server", "host"]:      # the community stands there without a word in front of it
            words = words[:3] + [word if word in _TRAPS or word.startswith("hidden:") else self._mark(word) for word in words[3:]]
        return " ".join(words)


class Line(NamedTuple):
    """One line and what stands below it."""

    text: str
    below: list[Line]


def prepared(raw: str) -> list[str]:
    """Lines of a sane size. A pager or a web page in between means that this is not the whole text."""
    if "--More--" in raw or "---(more" in raw.lower():
        raise Odd("the file holds the marks of a pager; switch paging off and save it again")
    if re.search(r"(?i)<(!doctype )?html", raw[:2000]):
        raise Odd("this is a web page, not a configuration")
    lines = raw.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    if len(lines) > MOST_LINES or "\x00" in raw:
        raise Odd("too many lines, or no text")
    return lines


def indented(lines: Iterable[str]) -> list[Line]:
    """IOS, NX-OS, EOS, AOS-CX: what is written further to the right belongs to the line above. Texts for people and certificates are left out,
    because anybody can write commands into a banner."""
    root: list[Line] = []
    mask = Mask()
    stack: list[tuple[int, list[Line]]] = []
    end = None
    for raw in lines:
        text = raw.strip()
        if end is not None:
            end = None if (text == end if len(end) > 1 and not end.startswith("^") else end in raw) else end
            continue
        if len(raw) > MOST_LETTERS:
            if not re.match(r"(description|remark) ", text):
                raise Odd("a line that is longer than any command")
            text = text[:20]
        if not text or text.startswith("!"):
            continue
        end = _opens_text(text)
        if end is not None:
            end = end or None      # "" is a text that ends on the same line
            continue
        depth = len(raw) - len(raw.lstrip())
        while stack and stack[-1][0] >= depth:
            stack.pop()
        if len(stack) > DEEPEST:
            raise Odd("lines nested deeper than any configuration")
        line = Line(text if text.startswith("ip ssh ") else mask.line(text), [])
        (stack[-1][1] if stack else root).append(line)
        stack.append((depth, line.below))
    if end is not None:
        raise Odd("a banner or a certificate does not end: the file was cut off")
    return root


def _opens_text(text: str) -> str | None:
    """The mark that ends a text of many lines, when this line begins one."""
    if found := re.match(r"(?:banner (?:motd|login|exec|incoming|slip-ppp|prompt-timeout|config-save)|aaa authentication (?:banner|fail-message)) ?(.*)$", text):
        if not found[1]:
            return "EOF"
        mark = found[1][:2] if found[1][0] == "^" else found[1][0]
        return "" if mark in found[1][len(mark):] else mark
    if re.match(r"certificate( self-signed| ca| ra-\S+| rollover)? [0-9A-Fa-f]{2,}$", text):
        return "quit"
    return None


def hits(lines: Iterable[Line], pattern: str) -> Iterator[tuple[re.Match, Line]]:
    """Every line that fits as a whole."""
    fits = re.compile(pattern)
    for line in lines:
        if found := fits.fullmatch(line.text):
            yield found, line


def first(lines: Iterable[Line], pattern: str) -> re.Match | None:
    return next((found for found, _ in hits(lines, pattern)), None)


SERVER_KEY = re.compile(r"(?:^|\s)(?:server-)?key(?: (\d{1,2}))? hidden:\S+(?:\s|$)")


def server_keys(top: list[Line]) -> list[dict]:
    """IOS and NX-OS: one row for each key that the device shares with a TACACS+ or RADIUS server. `form` is the number in front of it, 0 when there is none.
    None: the line has a key in a way that is not known."""
    lines = [(re.sub(r" (?:auth-port|acct-port|key|timeout|single-connection|vrf|port)\b.*", "", line.text), line.text) for _, line in hits(top, r"(?:tacacs|radius)-server (?:.+ )?key .+")]
    for found, at in hits(top, r"(tacacs server \S+|radius server \S+|aaa group server (?:tacacs\+|radius) \S+|aaa server radius dynamic-author)"):
        for line in at.below:
            if re.match(r"(key|server-key|server-private|client) ", line.text) and re.search(r"(^|\s)(server-)?key\s", line.text):
                lines.append((" ".join([found[1], *line.text.split()[1:2]]) if line.text.startswith(("server-private", "client")) else found[1], line.text))
    return [{"kind": "key", "name": name, "form": (kept[1] or "0") if (kept := SERVER_KEY.search(text)) else None} for name, text in lines]


def switch(lines: Iterable[Line], command: str) -> bool | None:
    """`command` is on, `no command` is off, the last one counts. None: the text says nothing."""
    out = None
    for found, _ in hits(lines, rf"(no )?{command}"):
        out = not found[1]
    return out


def last_word(lines: list[str]) -> str:
    """The last line that says something, without the prompt of a terminal."""
    said = [line.strip() for line in lines[-20:] if line.strip() and not re.fullmatch(r"[\w.()/@-]+[#>]\s*\S{0,10}", line.strip())]
    return said[-1] if said else ""


# ---- lists of addresses

NO_SIGN_IN = {"icmp", "icmp6", "icmpv6", "igmp", "pim", "ospf", "eigrp", "vrrp", "gre", "ahp", "esp", "1", "58"}      # nobody signs in with these, and SNMP does not use them

SIGN_IN_WORDS = {"22", "ssh", "23", "telnet", "80", "www", "http", "443", "https", "830", "161", "snmp"}
OTHER_PORTS = {"179", "bgp", "49", "tacacs", "53", "domain", "123", "ntp", "646", "ldp", "639", "msdp", "67", "bootps", "68", "bootpc", "319", "320", "514", "syslog", "520", "rip", "1812", "1813", "1985", "3784", "3785"}     # nor at these


def lets_everybody(entries: Iterable[str]) -> bool | None:
    """Does a list let everybody in? Entries are read in their order, until one refuses all the rest. None: an entry that cannot be read.
    A list without an entry that permits something is None too, because products differ in what an empty list means."""
    permits, unknown = 0, False
    for entry in entries:
        words = re.sub(r"^(seq )?\d+ ", "", entry).split()
        if not words or words[0] in ("remark", "statistics", "no", "fragments", "counters", "description"):
            continue
        if words[0] not in ("permit", "deny"):
            unknown = True
            continue
        rest = words[1:]
        if rest and not _begins_address(rest[0]):
            protocol, rest = rest[0], rest[1:]
        else:
            protocol = "ip"
        if protocol in NO_SIGN_IN or words[0] == "permit" and "established" in rest:
            continue
        wide = _wide(rest)
        if words[0] == "permit" and wide and _only_other_ports(rest):
            continue
        if words[0] == "permit":
            permits += 1
            if wide:
                return True
            unknown |= wide is None
        elif wide and protocol in ("ip", "any", "ipv6") and rest[0] == "any" and set(rest[1:]) <= {"any", "log", "log-input"}:      # `deny ip any 10.9.0.0/16` refuses one target only
            break
    return None if unknown or not permits else False


def _begins_address(word: str) -> bool:
    return word in ("any", "host", "any4", "any6", "addrgroup", "object-group") or bool(re.match(r"[0-9a-fA-F]*[.:]", word))


def _only_other_ports(rest: list[str]) -> bool:
    """Is the entry for services where nobody signs in, such as BGP? The port of the target counts. Anybody can choose the port that he comes from."""
    after = _past_address(rest)
    if after and after[0] in ("eq", "neq", "gt", "lt", "range"):       # the port of the sender
        after = after[1:]
        while after and not _begins_address(after[0]):
            after = after[1:]
    after = _past_address(after)
    ports = []
    if after and after[0] == "eq":
        for word in after[1:]:
            if not (word.isdigit() or word in OTHER_PORTS):
                break
            ports.append(word)
    return bool(ports) and set(ports) <= OTHER_PORTS and not SIGN_IN_WORDS & set(after)


def _past_address(rest: list[str]) -> list[str]:
    """What stands behind an address of an entry: `any`, one word with a mask, or two words."""
    if not rest or not _begins_address(rest[0]):
        return []
    two = rest[0] in ("host", "addrgroup", "object-group") or len(rest) > 1 and "/" not in rest[0] and not rest[0].startswith("any") and re.fullmatch(r"[\d.]+", rest[1])
    return rest[2:] if two else rest[1:]


def _wide(rest: list[str]) -> bool | None:
    """Is the source more than a /8 (IPv4) or a /16 (IPv6)?"""
    if not rest or rest[0] in ("addrgroup", "object-group"):
        return None
    if rest[0].startswith("any"):
        return True
    if rest[0] == "host":
        return False
    try:
        if "/" in rest[0]:
            net = ipaddress.ip_network(rest[0], strict=False)
            return net.prefixlen < (8 if net.version == 4 else 16)
        ipaddress.ip_address(rest[0])
        if len(rest) > 1 and re.fullmatch(r"[\d.]+", rest[1]):
            wild = int(ipaddress.IPv4Address(rest[1]))
            return bin(wild).count("1") > 24
        return False
    except ValueError:
        return None


def numbers(text: str) -> set[int]:
    """`1,10-12` as it is written in lists of VLANs."""
    out: set[int] = set()
    for part in text.replace(" ", "").split(","):
        found = re.fullmatch(r"(\d{1,4})(?:-(\d{1,4}))?", part)
        if not found:
            raise Odd("a list of VLANs that cannot be read")
        out |= set(range(int(found[1]), int(found[2] or found[1]) + 1))
    return out
