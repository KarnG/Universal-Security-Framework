"""Which computer may mount an export, and which account may sign in on a computer. The first rule that fits decides."""
from __future__ import annotations

import ipaddress
from collections import defaultdict
from collections.abc import Callable
from typing import NamedTuple

from usvaf.reach.names import GIVEN, NUMBER, Computers, Look, Names, Question, Some
from usvaf.reach.rights import ANY_NUMBER, Gate, matches, names_look
from usvaf.reach.tables import Row, Tables

SYS, KERBEROS, CLOSED = {"sys", "unix", "any"}, {"krb5", "krb5i", "krb5p"}, {"none", "never", "ntlm"}
EVERY_CLIENT = {"*", "0.0.0.0/0", "::/0", "everyone", "world"}


class Entry(NamedTuple):
    """What one export rule gives to the computers for which it decides. Computers are a bit set too."""
    row: Row
    trusts: bool                      # the computer says who the user is (sys)
    squashed: bool
    sure: int
    maybe: int
    open: tuple[Question, ...]
    strangers: tuple[Question, ...]   # clients of the rule that nobody has read


class Exports:
    def __init__(self, tables: Tables, computers: Computers, closed: set[str]):
        self.tables, self.computers, self.closed = tables, computers, closed      # closed: networks where unknown devices get no address
        self.rules: dict[tuple[str, str], list[Row]] = defaultdict(list)
        for row in sorted(tables.rows["export"], key=lambda r: r["order"]):
            self.rules[computers.find(row["server"]), row["export"]].append(row)
        self.gaps: dict[tuple[str, str], str] = {}
        for row in tables.gaps["export"]:
            if row.get("server"):
                self.gaps[computers.find(row["server"]), row.get("export") or ""] = row["gap"]
        self.netgroups: dict[tuple[str, str], list] = defaultdict(lambda: [set(), set(), False])
        for row in (*tables.rows["netgroup"], *tables.gaps["netgroup"]):
            if row.get("netgroup"):
                entry = self.netgroups[row.get("realm", "").lower(), row["netgroup"]]
                entry[0] |= {row["host"]} if row.get("host") else set()
                entry[1] |= {row["inner"]} if row.get("inner") else set()
                entry[2] |= "gap" in row or not (row.get("host") or row.get("inner"))
        self._admitted: dict[tuple[str, str], list[Entry] | None] = {}
        self._specs: dict[tuple[str, str], tuple] = {}

    def hole(self, server: str, export: str) -> str:
        return self.gaps.get((server, export)) or self.gaps.get((server, "")) or ""

    def admitted(self, server: str, export: str) -> list[Entry] | None:
        """None: nobody has read this list of rules."""
        key = server, export
        if key not in self._admitted:
            known = key in self.rules or self.hole(*key)
            self._admitted[key] = self._decide(server, export) if known else None
        return self._admitted[key]

    def _decide(self, server: str, export: str) -> list[Entry]:
        out, decided, perhaps, covered = [], 0, 0, []
        for row in self.rules.get((server, export), ()):
            sure = maybe = 0
            open_: list[Question] = []
            strangers: list[Question] = []
            for client in row["clients"]:
                s, m, q, stranger = self._client(server, client)
                sure, maybe, open_ = sure | s, maybe | s | m, open_ + list(q)
                if stranger and client not in self.closed and not any(self._covers(c, client) for c in covered):
                    strangers.append(stranger)
            level, doubt = self._level(row)
            if level:
                fine = 0 if doubt or self.hole(server, export) else sure & ~decided & ~perhaps
                more = [Question(f"What does \"{doubt}\" mean in the export {export} of {server}?", server, "nfs")] if doubt else []
                more += [Question(f"Which rules has the export {export} of {server}? {self.hole(server, export)}", server, "nfs")] if self.hole(server, export) else []
                more += [Question(f"Which rule of the export {export} of {server} fits first?", server, "nfs")] if perhaps & (sure | maybe) else []
                out.append(Entry(row, level == "sys", not row["root"], fine, maybe & ~decided, tuple(dict.fromkeys(open_ + more)), tuple(strangers)))
            decided, perhaps = decided | sure, perhaps | maybe & ~sure
            covered += row["clients"]
        if self.hole(server, export):
            why = Question(f"Which rules has the export {export} of {server}? {self.hole(server, export)}", server, "nfs")
            unread = {"server": server, "export": export, "order": "that was not read", "at": server, "from": server, "asked_as": ""}
            out.append(Entry(unread, True, False, 0, self._bits(self.computers.order) & ~decided, (why,), (why,)))
        return out

    @staticmethod
    def _level(row: Row) -> tuple[str, str]:
        words = {w.lower() for w in (*row["read"], *row["write"])}
        strange = sorted(words - SYS - KERBEROS - CLOSED)
        level = "sys" if words & SYS or strange else "krb" if words & KERBEROS else ""
        return level, strange[0][:40] if strange and not words & SYS else ""

    @staticmethod
    def _covers(earlier: str, client: str) -> bool:
        if earlier in EVERY_CLIENT:
            return True
        try:
            big, small = ipaddress.ip_network(earlier, strict=False), ipaddress.ip_network(client, strict=False)
        except ValueError:
            return earlier.lower() == client.lower()
        return big.version == small.version and small.subnet_of(big)

    def _client(self, server: str, client: str) -> tuple[int, int, list[Question], Question | None]:
        """The known computers behind one client entry, those that may be, and what nobody has read about it."""
        key = server if client.startswith("@") else self.computers.zone(server), client
        if key not in self._specs:
            self._specs[key] = self._netgroup(server, client[1:]) if client.startswith("@") else self._pattern(client, server)
        return self._specs[key]

    def _bits(self, hosts) -> int:
        return sum(1 << self.computers.order[h] for h in set(hosts))

    def _pattern(self, client: str, server: str) -> tuple[int, int, list[Question], Question | None]:
        c, low = self.computers, client.lower()
        where = "get into your network" if low in EVERY_CLIENT else f"get an address in {client}"
        unknown = Question(f"Can somebody connect an own computer and {where}? An NFS export trusts every computer {'that gets there' if low in EVERY_CLIENT else 'with such an address'}.", client, "client_root", True)
        if low in EVERY_CLIENT:
            return self._bits(c.order), 0, [], unknown
        try:
            net = ipaddress.ip_network(client, strict=False)
        except ValueError:
            pass
        else:
            fits = {h: {c.holds(h, str(a), server) for a in c.addresses[h] if a.version == net.version and a in net} for h in c.order}
            sure = self._bits(h for h, said in fits.items() if "yes" in said)
            blind = self._bits(h for h in c.order if not c.addresses[h] or h in c.doubtful or "perhaps" in fits[h]) & ~sure
            if net.num_addresses == 1 and sure:
                unknown = None
            return sure, blind, [Question(f"Which computers have an address in {client}?", client, "nfs")] if blind else [], unknown
        if "*" in low or "?" in low or low.startswith("."):
            low = f"*{low}" if low.startswith(".") else low
            return self._bits(h for h in c.order if any(matches(low, n) for n in c.names[h])), 0, [], unknown
        host = c.find(low)
        if host in c.order:
            bit = self._bits([host])
            return (0, bit, [Question(f"Which computer is {client}?", client, "nfs")], None) if host in c.doubtful else (bit, 0, [], None)
        return 0, 0, [], Question(f"Which computer is {client}, and who is root there? It is trusted, and nobody has read it.", client, "client_root")

    def _netgroup(self, server: str, name: str) -> tuple[int, int, list[Question], Question | None]:
        seen, todo, hosts, strange = set(), [name], set(), False
        while todo:
            n = todo.pop()
            if n in seen:
                continue
            seen.add(n)
            found = [v for (realm, g), v in self.netgroups.items() if g == n and (not realm.startswith("host:") or self.computers.find(realm[5:]) == server)]
            strange |= not found or any(f[2] for f in found)
            for part in found:
                hosts |= part[0]
                todo += part[1]
        if "*" in hosts:            # a triple without a host fits every computer
            return self._pattern("*", server)
        known = {self.computers.find(h) for h in hosts} & set(self.computers.order)
        sure, rest = self._bits(known), sorted(h for h in hosts if self.computers.find(h) not in known)
        blind = Question(f"Which computers are in the netgroup {name}?", server, "client_root")
        unread = Question(f"Which computer is {rest[0]}, and who is root there? It is trusted through {name}, and nobody has read it.", server, "client_root") if rest else None
        maybe = self._bits(self.computers.order) & ~sure if strange else 0
        return sure, maybe, [blind._replace(way="nfs")] if strange else [], blind if strange else unread


class Logins:
    """Who may sign in: what sshd decides, then the other rules (pam_access and its like)."""

    def __init__(self, tables: Tables, computers: Computers, names: Names, keys_read: Callable[[str], bool]):
        self.names, self.computers, self.keys_read = names, computers, keys_read
        self.rules, self.gates, self.keys = defaultdict(list), defaultdict(list), defaultdict(list)
        self.holes: dict[str, list[str]] = defaultdict(list)
        self.key_holes: set[str] = set()
        for row in tables.rows["ssh_rule"]:
            self.rules[computers.find(row["host"])].append(row)
        for row in sorted(tables.rows["gate"], key=lambda r: r["order"]):
            self.gates[computers.find(row["host"])].append(row)
        for row in tables.rows["key_login"]:
            self.keys[computers.find(row["host"])].append(row)
        for name in ("ssh_rule", "gate"):
            for row in tables.gaps[name]:
                if row.get("host"):
                    self.holes[computers.find(row["host"])].append(row["gap"])
        for row in tables.gaps["key_login"]:
            if row.get("host"):
                self.key_holes.add(computers.find(row["host"]))
        self.homes_from_afar = {computers.find(r["host"]) for r in tables.rows["mount"] if r["at"].startswith(("/home", "/users", "/u/"))}
        self._cache: dict[tuple[str, str], Gate] = {}
        self.locked = any(names.password["no"].values()) or any(names.password["unknown"].values())       # else nobody asks about it, which saves time

    def knows(self, realm: str) -> Gate:
        """Who has a password of their own there: a locked account has none."""
        def decide(look: Look) -> Some:
            return Some(self.names.real, self.names.all) if GIVEN in look.off else self.names.with_password(realm)
        return Gate(decide, frozenset({GIVEN}))

    def in_use(self) -> tuple[int, int]:
        """Accounts with which somebody can begin at all, for certain and perhaps: a password opens them somewhere, or they have a key."""
        names, state = self.names, self.names.password
        yes, unknown, no = (self._any(state[word].values()) for word in ("yes", "unknown", "no"))
        sure, maybe = names.all & ~unknown & ~no | yes, names.all & ~no | yes | unknown
        for host in self.computers.order if names.all & ~sure else ():
            keys = self._own_keys(host, next((r["elsewhere"] for r in self.rules[host] if r.get("elsewhere")), ""))
            sure, maybe = sure | keys.sure & names.at(host).sure, maybe | keys.maybe & names.at(host).maybe
        unread = [names.who(f"host:{host}", r["account"]) for host in set(self.keys) - set(self.computers.order) for r in self.keys[host]]      # a computer that told nothing about itself
        return sure, maybe | self._any(unread)

    def gate(self, host: str, how: str) -> Gate:
        """`how`: password, key (any key that sshd accepts for the account), self (own password or own key)."""
        if (host, how) not in self._cache:
            realm = f"host:{host}"
            named = {n for r in self.rules[host] for k in ("allow_groups", "deny_groups") for n in r.get(k) or ()}
            named |= {n for r in self.gates[host] for n in r.get("groups") or ()}
            groups = {ANY_NUMBER} | {g for n in named for r in self.names.order(realm) for g in self._groups_like(r, n)}
            leaves = frozenset(f"leave:{g[0]}/{g[1]}" for g in groups if f"leave:{g[0]}/{g[1]}" in self.names.out)
            if how == "self" and self.locked:
                leaves |= {GIVEN}
            self._cache[host, how] = Gate(lambda look: self._decide(host, how, look), leaves, frozenset(groups))
        return self._cache[host, how]

    def _groups_like(self, realm: str, name: str) -> list:
        """The groups that a list may mean: by name, by a pattern, and every group with the same number."""
        hits = [g for g in self.names.direct if g[0] == realm and matches(name, g[1])] if "*" in name or "?" in name else [(realm, name)]
        same = [(realm, n) for g in hits for gid in self.names.gids.get(g, ()) for n in self.names.named.get((realm, gid), ())]
        return [i for g in {*hits, *same} for i in self.names.inside(g)] + [(NUMBER, str(gid)) for g in hits for gid in self.names.gids.get(g, ())]

    def _decide(self, host: str, how: str, look: Look) -> Some:
        known, given = self.names.at(host), GIVEN in look.off
        look = names_look(look)
        if not self.rules[host] or self.holes[host]:
            why = (self.holes[host] or ["No rules for signing in were read there."])[0]
            return Some(0, known.maybe, (Question(f"Who may sign in on {host}? {why}", host),))
        parts = [self._sshd(host, row, how, look, given) for row in self.rules[host]]
        shells = ~self.names.without_shell(host)
        sure, maybe = known.sure & shells & self._any(p.sure for p in parts), known.maybe & shells & self._any(p.maybe for p in parts)
        after = self._first_match(host, look)
        open_ = dict.fromkeys(q for p in (known, *parts, after) for q in p.open)
        if maybe & ~sure and not open_:
            open_ = {Question(f"Which accounts does {host} know?", host): None}
        return Some(sure & after.sure, maybe & after.maybe, tuple(open_))

    @staticmethod
    def _any(sets) -> int:
        out = 0
        for bits in sets:
            out |= bits
        return out

    def _sshd(self, host: str, row: Row, how: str, look: Look, given: bool = False) -> Some:
        """DenyUsers, AllowUsers, DenyGroups, AllowGroups: whoever is denied stays out, whoever is missing in a list too."""
        names = self.names
        ways = [self._means(host, row, h, given) for h in (("own password", "own key") if how == "self" else (how,))]
        sure, maybe, open_ = self._any(w.sure for w in ways), self._any(w.maybe for w in ways), [q for w in ways for q in w.open]
        for field, find in (("users", self._users), ("groups", self._groups)):
            if row.get(f"deny_{field}"):
                some = find(host, row[f"deny_{field}"], look)
                sure, maybe, open_ = sure & ~some.maybe, maybe & ~some.sure, open_ + list(some.open)
            if row.get(f"allow_{field}"):
                some = find(host, row[f"allow_{field}"], look)
                sure, maybe, open_ = sure & some.sure, maybe & some.maybe, open_ + list(some.open)
        return Some(sure & names.real, maybe, tuple(open_))

    def _means(self, host: str, row: Row, how: str, given: bool = False) -> Some:
        root, names = self.names.by_uid.get(0, 0), self.names
        word = row["root"].lower()
        if how in ("password", "own password"):
            some = Some(0, 0) if not row["password"] else Some(names.real, names.all) if how == "password" or given or not self.locked else names.with_password(f"host:{host}")
            return some if word == "yes" else Some(some.sure & ~root, some.maybe & ~root, some.open)
        some = Some(names.real, names.all) if how == "key" else self._own_keys(host, row.get("elsewhere") or "")
        if how == "own key" and given:
            shut = ~names.with_password(f"host:{host}").maybe
            some = Some(some.sure | names.real & shut, some.maybe | names.all & shut, some.open)
        if not row["key"]:
            return Some(0, 0)
        return some if word in ("yes", "prohibit-password", "without-password") else Some(some.sure & ~root, some.maybe & ~root, some.open)

    def _own_keys(self, host: str, elsewhere: str = "") -> Some:
        rows, realm = self.keys[host], f"host:{host}"
        free = self._any(self.names.who(realm, r["account"]) for r in rows if not r.get("only_from") and not r.get("only_command"))
        bound = self._any(self.names.who(realm, r["account"]) for r in rows if r.get("only_from") and not r.get("only_command"))
        open_, more = [], bound
        if bound & ~free:
            open_.append(Question(f"From where do people sign in on {host}? Some keys are only accepted from a few addresses.", host, "sudo_keys"))
        if elsewhere:
            open_, more = [*open_, Question(f"Who can sign in on {host} through {elsewhere}?", host, "sudo_keys")], self.names.all
        if host in self.key_holes or (not rows and not self.keys_read(host)):
            open_, more = [*open_, Question(f"Which keys open accounts on {host}?", host, "sudo_keys")], self.names.all
        elif host in self.homes_from_afar:
            open_, more = [*open_, Question(f"Can people put a key into their home before they sign in on {host}? The homes come from a server.", host, "sudo_keys", True)], self.names.all
        return Some(free & self.names.real, free | more, tuple(open_))

    def _users(self, host: str, patterns: list[str], look: Look) -> Some:
        """A pattern may carry an origin (NAME@HOST). Whether that fits is not known here."""
        sure = maybe = 0
        open_ = []
        for pattern in patterns:
            name, at, origin = pattern.partition("@")
            bits = self._like(host, name)
            maybe |= bits | (self.names.strangers(f"host:{host}") if {"*", "?"} & set(name) else 0)        # a pattern may fit a name that was not read
            if at:
                open_.append(Question(f"Who signs in on {host} from {origin[:60]}?", host))
            else:
                sure |= bits
        return Some(sure, maybe, tuple(open_))

    def _like(self, host: str, pattern: str) -> int:
        realm = f"host:{host}"
        if "*" not in pattern and "?" not in pattern:
            return self.names.who(realm, pattern)
        found = {n: b for r in reversed(self.names.order(realm)) for n, b in self.names.account.get(r, {}).items()}
        return self._any(b for n, b in found.items() if matches(pattern, n))

    def _groups(self, host: str, patterns: list[str], look: Look) -> Some:
        realm = f"host:{host}"
        wild = [p for p in patterns if "*" in p or "?" in p]
        plain = [p for p in patterns if p not in wild]
        plain += sorted({g[1] for g in self.names.direct for p in wild if g[0] in self.names.order(realm) and matches(p, g[1])})
        parts = [self.names.group_named(realm, p, look) for p in plain]
        return Some(self._any(p.sure for p in parts), self._any(p.maybe for p in parts), tuple(q for p in parts for q in p.open))

    def _first_match(self, host: str, look: Look) -> Some:
        names, realm = self.names, f"host:{host}"
        sure = maybe = 0
        left, perhaps = names.real, names.all          # who comes to the next rule: for certain, perhaps
        open_: list[Question] = []
        for row in self.gates[host]:
            parts = [Some(names.real, names.all)] if row.get("everyone") else []
            parts += [Some(b & names.real, b) for b in (names.who(realm, n) for n in row.get("who") or ())]
            parts += [names.group_named(realm, g, look) for g in row.get("groups") or ()]
            fits = Some(self._any(p.sure for p in parts), self._any(p.maybe for p in parts))
            open_ += [q for p in parts for q in p.open]
            if row["allow"]:
                sure, maybe = sure | left & fits.sure, maybe | perhaps & fits.maybe
            left, perhaps = left & ~fits.maybe, perhaps & ~fits.sure
        return Some(sure | left, maybe | perhaps, tuple(open_))
