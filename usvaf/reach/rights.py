"""Who may pass: folders, and lists where the first rule that fits decides. Everything with an order or a "not" in it
is settled here with sets, so that a step built on it only ever adds.
"""
from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field

from usvaf.reach.names import NOW, NUMBER, Look, Names, Question, Some
from usvaf.reach.tables import Row
from usvaf.shared import is_everybody

SEARCH, READ = 1, 4
ANY_NUMBER = NUMBER, "*"


@dataclass(frozen=True, slots=True)
class Node:
    uid: int
    gid: int
    mode: int
    users: tuple = ()
    groups: tuple = ()
    group_obj: int | None = None     # with an ACL, the mode's group bits are the mask
    mask: int | None = None


def allows(node: Node, uid: int, gids: frozenset[int], want: int = SEARCH) -> bool:
    """One person, one folder, the way the kernel decides it: the first class that matches (acl(5))."""
    if uid == node.uid:
        return node.mode >> 6 & want == want
    if node.mask is not None and not node.mode >> 3 & 7:
        # Linux does not look at an ACL whose mask is empty. Named users and groups then count as "other".
        return node.gid not in gids and node.mode & want == want
    mask = 7 if node.mask is None else node.mask
    named = next((bits for number, bits in node.users if number == uid), None)
    if named is not None:
        return named & mask & want == want
    own = node.mode >> 3 & 7 if node.group_obj is None else node.group_obj
    matching = [bits for gid, bits in ((node.gid, own), *node.groups) if gid in gids]
    if matching:
        return any(bits & mask & want == want for bits in matching)
    return node.mode & want == want


def matter(joined: frozenset, groups: frozenset) -> frozenset:
    """The changes that a gate notices. Another first group also takes the old one away, so every gate that looks at numbers notices it."""
    return frozenset(g for g in joined if g in groups or (g[0] == NUMBER and ANY_NUMBER in groups)) if joined else joined


class Gate:
    """Lets some people pass. It can be asked again how it decides after a repair or after somebody joined a group."""

    __slots__ = ("_decide", "now", "repairs", "_seen", "groups")

    def __init__(self, decide: Callable[[Look], Some], repairs: frozenset[str] = frozenset(), groups: frozenset = frozenset()):
        self._decide, self.repairs, self.groups, self._seen = decide, repairs, groups, {}
        self.now = decide(NOW)

    def under(self, look: Look) -> Some:
        off, joined = look.off & self.repairs, matter(look.joined, self.groups)
        if not off and not joined:
            return self.now
        key = Look(joined, off)
        if key not in self._seen:
            self._seen[key] = self._decide(key)
        return self._seen[key]


def switch(repair: str, some: Some) -> Gate:
    """A single fact that a repair takes away."""
    return Gate(lambda look: Some(0, 0) if repair in look.off else some, frozenset([repair]))


def doubt(names: Names, question: Question) -> Gate:
    """Nobody passes for certain, everybody perhaps."""
    return Gate(lambda look: Some(0, names.all, (question,)))


@dataclass(slots=True)
class Folder:
    """One folder as one computer sees it."""
    place: str
    node: Node
    at: str
    names: Names
    realm: str
    want: int = SEARCH
    repairs: dict[str, tuple] = field(default_factory=dict)

    def gate(self) -> Gate:
        n, p = self.node, self.place
        self.repairs = {f"close:{p}": ("other",), f"owner:{p}": ("owner",), f"group:{p}:{n.gid}": ("group", n.gid)}
        self.repairs |= {f"group:{p}:{g}": ("group", g) for g, _ in n.groups} | {f"user:{p}:{u}": ("user", u) for u, _ in n.users}
        groups = {g for gid in {n.gid, *(g for g, _ in n.groups)} for r in self.names.order(self.realm)
                  for name in self.names.named.get((r, gid), ()) for g in self.names.inside((r, name))}
        leaves = {f"leave:{g[0]}/{g[1]}" for g in groups if f"leave:{g[0]}/{g[1]}" in self.names.out}
        numbers = {ANY_NUMBER, *((NUMBER, str(g)) for g in {n.gid, *(g for g, _ in n.groups)})}
        return Gate(self._decide, frozenset({*self.repairs, *leaves}), frozenset(groups | numbers))

    def _decide(self, look: Look, uid: int | None = None) -> Some:
        """The rules of `allows`, for all people at once. A repair sets the bits of one class to nothing.
        With `uid` everybody carries this user number and keeps the own groups."""
        off = {self.repairs[r] for r in look.off if r in self.repairs}
        node, names, want, who = self.node, self.names, self.want, names_look(look)
        ok = lambda bits, *cls: bits & want == want and cls not in off  # noqa: E731
        empty = node.mask is not None and not node.mode >> 3 & 7
        mask = 7 if node.mask is None else node.mask
        own = node.mode >> 3 & 7 if node.group_obj is None else node.group_obj
        classes = [(node.gid, 0 if empty else own), *(() if empty else node.groups)]
        carry = [(names.with_gid(self.realm, g, who), ok(bits & mask, "group", g)) for g, bits in classes]
        sure = maybe = taken = perhaps = 0
        for some, fine in carry:
            taken |= some.sure
            if fine:
                sure, maybe = sure | some.sure, maybe | some.maybe
            else:
                perhaps |= some.maybe       # they may have to stay out, although everybody else may enter
        if ok(node.mode, "other"):
            sure, maybe = sure | names.real & ~perhaps, maybe | names.all & ~taken
        special = [(node.uid, ok(node.mode >> 6, "owner"))] + [(u, ok(b & mask, "user", u)) for u, b in (() if empty else node.users)]
        if uid is not None:
            fine = next((fine for number, fine in special if number == uid), None)
            return Some(sure, maybe, self._questions(carry, maybe & ~sure)) if fine is None else Some(names.real, names.all) if fine else Some(0, 0)
        for number, fine in reversed(special):
            bits = names.by_uid.get(number, 0)
            sure, maybe = (sure | bits, maybe | bits) if fine else (sure & ~bits, maybe & ~bits)
        if maybe or any(ok(b, c, u) for c, u, b in self._entries()):
            maybe |= names.no_number
        sure &= ~names.no_number
        return Some(sure, maybe, self._questions(carry, maybe & ~sure))

    def _entries(self) -> list[tuple]:
        mask = 7 if self.node.mask is None else self.node.mask
        return [("user", u, b & mask) for u, b in self.node.users] + [("owner", None, self.node.mode >> 6)]

    def _questions(self, carry: list, between: int) -> tuple[Question, ...]:
        if not between:
            return ()
        found = [q for some, _ in carry for q in some.open]
        if between & self.names.no_number or not found:
            found.append(Question("Which user numbers do the accounts have whose number was not read?", self.realm))
        return tuple(dict.fromkeys(found))


EVERY_SID = {"S-1-1-0", "S-1-5-11", "S-1-5-2", "S-1-5-15"}                  # Everyone, Authenticated Users, Network, This Organization
AT_THE_SERVER = {"S-1-5-4", "S-1-5-14", "S-1-2-0", "S-1-2-1"}               # Interactive, remote desktop, Local, at the screen
NOBODY_SID = re.compile(r"S-1-5-(32-546$|7$|6$|18$|19$|20$|8\d-|9\d-|21-.*-(501|514|515|516)$)|S-1-3-|S-1-15-")        # guests, computers, services, the owner's place holders


def by_sid(names: Names, realm: str, row: Row, here: bool) -> Callable[[Look], Some]:
    """Whom one entry of a Windows list means. `here`: they have a program on the computer itself. A group that holds nearly everybody
    lets everybody in, but what is denied to it is not denied to everybody for certain."""
    sid = row["sid"].upper()
    if sid in EVERY_SID or sid in AT_THE_SERVER:
        return lambda look: Some(names.real, names.all) if (sid in EVERY_SID and (sid != "S-1-5-2" or not here)) or (here and sid in AT_THE_SERVER) else Some(0, 0)
    if NOBODY_SID.match(sid):
        return lambda look: Some(0, 0)
    if is_everybody(row.get("who") or "", sid):
        question = Question(f"Who is not in the group {row.get('who') or sid}?", realm, "smb")
        return lambda look: Some(names.real, names.all) if row["allow"] else Some(0, names.all, (question,))
    who, kind = (sid if names.knows_sid(realm, sid) else row.get("who") or row["sid"]), row.get("kind") or "either"
    return lambda look: names.meant(realm, who, kind, names_look(look))


def windows_list(names: Names, realm: str, place: str, rows: list[Row], here: bool, repairs: dict[int, str], groups: frozenset, want: int) -> Gate:
    """Who may read by a Windows access list. The entries count in their order: what an earlier one denies, no later one gives back.
    Windows lets everybody pass the folders above (bypass traverse checking), so only the folder itself decides."""
    parts = [(row, by_sid(names, realm, row, here), repairs.get(row["order"], "")) for row in rows if row["read"] or row.get("change")]

    def view(look: Look, side: str) -> Some:
        sure = maybe = 0
        left, perhaps, open_ = names.real, names.all, {}
        for row, who, repair in parts:
            if row.get(side) is False or not row["read"] or (repair and repair in look.off):
                continue
            some = who(look)
            open_.update(dict.fromkeys(some.open))
            if row["allow"]:
                sure, maybe = sure | left & some.sure, maybe | perhaps & some.maybe
            else:
                left, perhaps = left & ~some.maybe, perhaps & ~some.sure
        return Some(sure, maybe, tuple(open_))

    def decide(look: Look) -> Some:
        shown = view(look, "here")
        if want == READ:
            out = shown
        else:
            files = view(look, "files")
            names_only = shown.maybe & ~files.maybe
            out = Some(files.sure, files.maybe | shown.maybe, (*files.open, *shown.open, *((Question(f"May those who see the list of {place} also read its files? Their rights are not in the list of the folder.", realm, "smb"),) if names_only else ())))
        changes, asked = 0, []
        for row, who, repair in parts:
            if row.get("change") and row["allow"] and not (repair and repair in look.off):
                more = who(look).maybe & ~out.maybe
                if more:
                    changes |= more
                    asked.append(Question(f"Does {row.get('who') or row['sid']} still need the right to change who may open {place}? Whoever has it can let themselves in.", realm, "smb"))
        return Some(out.sure, out.maybe | changes, tuple(dict.fromkeys((*out.open, *asked))))
    return Gate(decide, frozenset(r for _, _, r in parts if r) | frozenset(f"leave:{r}/{n}" for r, n in groups if f"leave:{r}/{n}" in names.out), groups)


def any_number(folders: list[Folder], fixed: int) -> Gate:
    """Who passes all folders when the account may carry one user number of choice. Not 0: that needs more than a number.
    `fixed` are the accounts that the computer finds in its own files, where a change in the directory does nothing."""
    known = {f.node.uid for f in folders} | {u for f in folders for u, _ in f.node.users}
    unused = next(n for n in range(1, len(known) + 2) if n not in known)

    def decide(look: Look) -> Some:
        sure, maybe, open_ = 0, 0, {}
        for uid in sorted({*known - {0}, unused}):
            s = m = -1
            for part in (f._decide(look, uid) for f in folders):
                s, m = s & part.sure, m & part.maybe
                open_.update(dict.fromkeys(part.open))
            sure, maybe = sure | s, maybe | m
        return Some(sure & ~fixed, maybe & ~fixed, tuple(open_))
    gates = [f.gate() for f in folders]
    return Gate(decide, frozenset(r for g in gates for r in g.repairs), frozenset(x for g in gates for x in g.groups))


def names_look(look: Look) -> Look:
    """Only these changes matter for who is in a group, so that answers are kept across other repairs."""
    return Look(look.joined, frozenset(r for r in look.off if r.startswith("leave:")))


def anybody(node: Node, squashed: bool, want: int = SEARCH) -> bool:
    """Root on a trusted computer sends any number it likes. With root squash the number 0 becomes nobody."""
    if not squashed:
        return True
    uids, gids = {node.uid, *(u for u, _ in node.users)}, {node.gid, *(g for g, _ in node.groups)}
    unused = next(n for n in range(1, len(uids) + 2) if n not in uids)
    return any(allows(node, u, frozenset(g), want) for u in {*uids - {0}, unused} for g in ((), *((g,) for g in gids - {0})))


def matches(pattern: str, text: str) -> bool:
    """`*` and `?` as sshd reads them. Two fingers instead of a regular expression: never slower than length times length."""
    p = t = 0
    star, mark = -1, 0
    while t < len(text):
        if p < len(pattern) and pattern[p] in ("?", text[t]) and pattern[p] != "*":
            p, t = p + 1, t + 1
        elif p < len(pattern) and pattern[p] == "*":
            star, mark, p = p, t, p + 1
        elif star >= 0:
            mark += 1
            p, t = star + 1, mark
        else:
            return False
    return all(c == "*" for c in pattern[p:])
