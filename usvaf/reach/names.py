"""Which person, group and computer is meant by a name or a number, as the computer that decides resolves it.

A set of people is one whole number with a bit for each account. An answer has two sets: who is in there for certain,
and who may be in there because something was not read.
"""
from __future__ import annotations

import ipaddress
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass
from typing import NamedTuple

from usvaf.reach.tables import Row, Tables

Group = tuple[str, str]     # realm, name
NUMBER = "#"                # in place of a realm: this group number is the first group of somebody who changed it


class Question(NamedTuple):
    """Something that nobody has answered. `way` is one of the fourteen kinds, or empty when it concerns them all."""
    text: str
    at: str
    way: str = ""


class Look(NamedTuple):
    """What is different from today: groups that somebody joined, repairs that are made."""
    joined: frozenset = frozenset()
    off: frozenset = frozenset()


class Some(NamedTuple):
    """People: for certain, perhaps, and the questions between the two."""
    sure: int
    maybe: int
    open: tuple[Question, ...] = ()


@dataclass(slots=True)
class Person:
    name: str
    uid: int | None
    label: str
    ghost: bool = False         # named or numbered somewhere, but never read as an account
    asleep: bool = False        # switched off everywhere, or a service account without a shell


NOW = Look()
ANY = "any directory"      # where a system looks up a name when nobody read which directory it asks


def leave(group: Group) -> str:
    return f"leave:{group[0]}/{group[1]}"


def plain_address(name: str) -> str:
    """One way to write a name or an address: 2001:DB8:0:0::5 and 2001:db8::5 are the same, and so are ::ffff:10.0.0.5 and 10.0.0.5."""
    name = name.lower()
    if ":" not in name:
        return name
    try:
        address = ipaddress.IPv6Address(name.partition("%")[0].strip("[]"))
    except ValueError:
        return name
    return str(address.ipv4_mapped or address)


class Computers:
    """Every computer once, whatever name or address somebody used for it."""

    def __init__(self, tables: Tables):
        self.rows: dict[str, Row] = {}
        self.alias: dict[str, str] = {}
        self.addresses: dict[str, list] = defaultdict(list)
        self.names: dict[str, set[str]] = defaultdict(set)
        self.doubtful: set[str] = set()
        for row in tables.rows["host"]:
            if not row.get("told"):
                self._add(row, tables)
        told = [row for row in tables.rows["host"] if row.get("told")]
        for row in told:
            self._add_told(row, told, tables)
        for row in tables.rows["mount"]:      # the name in a mount belongs to whoever has the address that it was mounted from
            if row.get("address") and plain_address(row["address"]) in self.alias:
                self.alias.setdefault(row["place"].partition(":")[0], self.alias[plain_address(row["address"])])
        for row in tables.gaps["host"]:
            if row.get("host"):
                self._add({"names": [], "addresses": [], **{k: v for k, v in row.items() if v is not None}}, tables)
                self.doubtful.add(row["host"].lower())
        self.order = {h: i for i, h in enumerate(self.rows)}

    def _add(self, row: Row, tables: Tables) -> None:
        host = row["host"].lower()
        self.rows[host] = row
        self._know(host, [host, *row["names"]], row["addresses"], tables)

    def _know(self, host: str, names: Iterable[str], addresses: Iterable[str], tables: Tables) -> None:
        for name in map(str.lower, names):
            if self.alias.setdefault(name, host) != host:
                tables.loose["names that two computers claim"].add(f"{name}: {self.alias[name]} and {host}")
                self.doubtful |= {host, self.alias[name]}
            self.names[host].add(name)
        for text in addresses:
            try:
                address = ipaddress.ip_address(text)
            except ValueError:
                self.doubtful.add(host)
                tables.loose["addresses that could not be read"].add(f"{host}: {text[:60]}")
                continue
            if address not in self.addresses[host]:
                self.addresses[host].append(address)
            self.alias.setdefault(str(address), host)

    def _add_told(self, row: Row, told: list[Row], tables: Tables) -> None:
        """A cloud, a hypervisor or a cluster speaks about a computer that may have been read itself. An address that both know joins them,
        then a name. Two machines of one cloud may have the same address, and a name may be a mere label: then nothing is joined."""
        heard = [plain_address(a) for a in row["addresses"]]
        met = {self.alias[a] for a in heard if a in self.alias}
        if len(met) > 1:        # an address that moves between two servers, or one that both have for themselves: more addresses in common decide
            shared = {host: sum(str(a) in heard for a in self.addresses[host]) for host in met}
            best = [host for host in met if shared[host] == max(shared.values())]
            if len(best) == 1:
                met = set(best)
            else:
                tables.loose["addresses that two machines have"].add(f"{row['host']} may be {' or '.join(sorted(best))}")
                self.doubtful |= {*best, row["host"].lower()}
        named = {self.alias[n.lower()] for n in (row["host"], *row["names"]) if n.lower() in self.alias}
        twice = {a for other in told if other["host"] != row["host"] and other.get("at") == row.get("at") for a in other["addresses"]} & set(row["addresses"])
        known = met or {host for host in named if not (self.addresses[host] and row["addresses"])}
        if len(known) == 1 and not twice:
            self._know(known.pop(), [row["host"], *row["names"]], row["addresses"], tables)
            return
        if twice and met:
            tables.loose["addresses that two machines have"].add(f"{row['host']} may be {min(met)}")
            self.doubtful |= {*met, row["host"].lower()}
        if row["host"].lower() in self.rows:        # two clusters both have a node1. Too many ways are shown rather than too few, and what was read about the first one stays
            tables.loose["names that two computers claim"].add(f"{row['host']}: one at {', '.join(row['addresses'][:3])}, and one that was read or told before")
            self.doubtful.add(row["host"].lower())
            self._know(row["host"].lower(), row["names"], row["addresses"], tables)
            return
        self._add(row, tables)      # nobody knows it, or two computers claim it, and that is told there

    def find(self, name: str) -> str:
        name = plain_address(name)
        return self.alias.get(name, name)

    def place(self, place: str) -> str:
        server, _, path = place.partition(":")
        return f"{self.find(server)}:{path}"


class Names:
    def __init__(self, tables: Tables, computers: Computers):
        self.tables, self.computers = tables, computers
        self.people: list[Person] = []
        self.account: dict[str, dict[str, int]] = defaultdict(dict)       # realm -> name -> bit
        self.by_uid: dict[int, int] = defaultdict(int)
        self.primary: dict[tuple[str, int], int] = defaultdict(int)       # realm, gid -> people whose first group it is
        self.no_primary = 0
        self.asleep: dict[str, int] = defaultdict(int)                    # realm -> accounts that are switched off there
        self.no_shell: dict[str, int] = defaultdict(int)
        self.sid: dict[str, tuple[str, str, str]] = {}                    # sid -> kind, realm, name
        self.gids: dict[Group, set[int]] = defaultdict(set)
        self.named: dict[tuple[str, int], set[str]] = defaultdict(set)    # realm, gid -> group names
        self.direct: dict[Group, list] = {}                               # people, inner groups
        self.holes: dict[Group, list[Question]] = defaultdict(list)
        self.out: dict[str, int] = {}                                     # repair -> who it takes out of its group
        self.real, self.sealed = 0, False
        self._closed: dict[Group, tuple[Group, ...]] = {}
        self._cache: dict = {}
        self._accounts()
        self.realms = {r for r in self.account}
        self.dirs = sorted({self.realm(r["realm"]) for t in ("account", "group", "member") for r in (*tables.rows[t], *tables.gaps[t])
                            if r.get("realm") and not r["realm"].startswith("host:")})
        self._groups()
        self._uses: dict[str, tuple[list[str], list[str]]] = {}
        self._members()

    # ---- accounts ----

    def realm(self, text: str) -> str:
        kind, _, name = text.partition(":")
        return f"host:{self.computers.find(name)}" if kind == "host" else text.lower()

    def _new(self, person: Person) -> int:
        self.people.append(person)
        bit = 1 << (len(self.people) - 1)
        if person.uid is not None:
            self.by_uid[person.uid] |= bit
        return bit

    def _accounts(self) -> None:
        """The same name with the same number is one account. With another number it is somebody else."""
        rows = [*self.tables.rows["account"], *(r for r in self.tables.gaps["account"] if r.get("realm") and r.get("name"))]
        rows.sort(key=lambda r: r["realm"].startswith("host:"))
        found: dict[str, list[tuple[Person, int, list[str]]]] = defaultdict(list)
        for row in rows:
            name, uid, realm = row["name"], row.get("uid"), self.realm(row["realm"])
            same = next((f for f in found[name] if uid is not None and f[0].uid == uid), None)
            if same is None and uid is None:
                same = next((f for f in found[name] if f[2] and not realm.startswith("host:") and realm in f[2]), None)
            if same is None:
                person = Person(name, uid, name, asleep=True)
                same = (person, self._new(person), [])
                found[name].append(same)
            person, bit, where = same
            where.append(realm)
            asleep = row.get("active") is False or (row.get("person") is False and row.get("shell") is False)
            person.asleep &= asleep
            self.asleep[realm] |= bit if asleep else 0
            self.no_shell[realm] |= bit if row.get("shell") is False else 0
            self.account[realm][name] = self.account[realm].get(name, 0) | bit
            if row.get("gid") is not None:
                self.primary[realm, row["gid"]] |= bit
            else:
                self.no_primary |= bit
            if row.get("sid"):
                self.sid[row["sid"].upper()] = ("account", realm, name)
        for name, many in found.items():
            self._labels(name, many)
        for row in self.tables.gaps["account"]:
            if row.get("realm") and not row.get("name"):
                self.stranger(self.realm(row["realm"]))

    def _labels(self, name: str, many: list) -> None:
        for person, _, where in many:
            first = where[0]
            if first.startswith("host:") and (len(many) > 1 or len(set(where)) == 1):
                person.label = f"{name} at {first[5:]}"
            elif len(many) > 1 and not first.startswith("host:") and person is not many[0][0]:
                person.label = f"{name} in {first}"
        if len(many) > 1 and name != "root":
            self.tables.loose["same name, another account"].add(
                f"{name} has number " + ", ".join(sorted(f"{'not read' if p.uid is None else p.uid} in {w[0]}" for p, _, w in many)))

    def stranger(self, realm: str) -> int:
        """Stands for the accounts of a list that was not read, or not read to its end."""
        return self.ghost(realm, "", f"accounts of {realm} that were not read")

    def ghost(self, realm: str, name: str, label: str = "", uid: int | None = None) -> int:
        key = ("ghost", realm, name, uid)
        if key not in self._cache:
            self._cache[key] = self._new(Person(name, uid, label or name, ghost=True))
            if name:
                self.account[realm].setdefault(name, self._cache[key])
                self.tables.loose["names without an account"].add(f"{name} in {realm}")
        return self._cache[key]

    # ---- groups ----

    def _groups(self) -> None:
        for row in (*self.tables.rows["group"], *self.tables.gaps["group"]):
            if not row.get("realm") or not row.get("name"):
                continue
            group = self.realm(row["realm"]), row["name"]
            self.direct.setdefault(group, [0, set()])
            if row.get("gid") is not None:
                self.gids[group].add(row["gid"])
                self.named[group[0], row["gid"]].add(group[1])
            if row.get("sid"):
                self.sid[row["sid"].upper()] = ("group", *group)
            if row.get("gap"):
                self.holes[group].append(Question(f"Who is in the group {group[1]}? {row['gap']}", row["at"]))

    def _members(self) -> None:
        for row in self.tables.rows["member"]:
            group = self.realm(row["realm"]), row["group"]
            entry = self.direct.setdefault(group, [0, set()])
            if row["kind"] == "group":
                entry[1].add(self.group(group[0], row["who"]) or (group[0], row["who"]))
            elif row["kind"] == "account":
                entry[0] |= self.who(group[0], row["who"])
            elif row["kind"] == "either" and (inner := self.group(group[0], self._by_sid(group[0], row["who"])[1])):
                entry[1].add(inner)
            elif row["kind"] == "either" and any(self._by_sid(group[0], row["who"])[1] in self.account.get(r, ()) for r in self.order(group[0])):
                entry[0] |= self.who(group[0], self._by_sid(group[0], row["who"])[1])
            else:
                self.holes[group].append(Question(f"Who is {row['who']} in the group {group[1]}?", row["at"]))
        for row in self.tables.gaps["member"]:
            if row.get("realm"):
                realm = self.realm(row["realm"])
                hit = [(realm, row["group"])] if row.get("group") else [g for g in self.direct if g[0] == realm]
                for group in hit:
                    self.direct.setdefault(group, [0, set()])
                    self.holes[group].append(Question(f"Who is in the group {group[1]}? {row['gap']}", row["at"]))

    def uses(self, host: str) -> tuple[list[str], list[str]]:
        """The directories that a computer asks, and those of which nobody knows whether it asks them."""
        if host not in self._uses:
            own = self.account.get(f"host:{host}")
            if self.computers.rows.get(host, {}).get("own_accounts_only"):
                self._uses[host] = [], []
            elif asks := {self.realm(r) for r in self.computers.rows.get(host, {}).get("asks") or ()} & set(self.dirs):
                self._uses[host] = [d for d in self.dirs if d in asks], []
            elif not own:
                self._uses[host] = (self.dirs, []) if len(self.dirs) < 2 else ([], self.dirs)
            else:
                sure = [d for d in self.dirs if any(self.account[d].get(n, 0) & b for n, b in own.items()) or self._mentions(host, d)]
                self._uses[host] = sure, [d for d in self.dirs if d not in sure]
        return self._uses[host]

    def _mentions(self, host: str, realm: str) -> bool:
        """A computer whose own rules name what only the directory has does ask that directory."""
        if "mentions" not in self._cache:
            heard: dict[str, set] = defaultdict(set)
            t = self.tables.rows
            for row in t["ssh_rule"]:
                heard[row["host"]] |= {n for k in ("allow_users", "allow_groups") for n in row.get(k) or ()}
            for row in t["gate"]:
                heard[row["host"]] |= {n for k in ("who", "groups") for n in row.get(k) or ()}
            for row in t["becomes"]:
                heard[row["host"]].add(row["who"])
            for row in t["key_login"]:
                heard[row["host"]].add(row["account"])
            for row in t["admin"]:
                heard[row["system"]].add(row["who"].rpartition("\\")[2])
            clean: dict[str, set] = defaultdict(set)
            for h, names in heard.items():
                clean[self.computers.find(h)] |= names
            self._cache["mentions"] = clean
        local = f"host:{host}"
        return any((n in self.account[realm] and n not in self.account[local]) or ((realm, n) in self.direct and (local, n) not in self.direct)
                   for n in self._cache["mentions"].get(host, ()))

    def order(self, realm: str) -> list[str]:
        """Where a name is looked up: a computer looks at its own files first."""
        if not realm.startswith("host:"):
            return self.dirs or sorted(self.realms) if realm == ANY else [realm]
        sure, perhaps = self.uses(realm[5:])
        return [realm, *sure, *perhaps]

    def group(self, realm: str, name: str) -> Group | None:
        return next(((r, name) for r in self.order(realm) if (r, name) in self.direct), None)

    def who(self, realm: str, name: str) -> int:
        """The account that a name means there. A name that nobody read becomes somebody unknown."""
        for r in self.order(realm):
            if name in self.account.get(r, ()):
                return self.account[r][name]
        return self.ghost(realm, name, uid=0 if name == "root" else None) if not self.sealed else 0

    @property
    def all(self) -> int:
        return (1 << len(self.people)) - 1

    def seal(self, hosts: set[str], numbers: set[int]) -> None:
        """After every table was looked at once, no new name can appear. A list of accounts that is missing gets a stranger."""
        for host in sorted(hosts):
            if not self.account.get(f"host:{host}"):
                self.stranger(f"host:{host}")
        if not self.dirs and not self.people:
            self.stranger(ANY)
        for uid in sorted(numbers):
            if uid not in self.by_uid:
                self.ghost("", "", f"number {uid}", uid)
        ghosts = {k: b for k, b in self._cache.items() if k[0] == "ghost" and not k[2]}
        self.sealed = True
        self._strangers = {k[1]: b for k, b in ghosts.items() if k[3] is None}
        self._numbers = self._join(b for k, b in ghosts.items() if k[3] is not None)
        self.ghosts = sum(1 << i for i, p in enumerate(self.people) if p.ghost)
        self.real = self.all & ~self.ghosts
        self.no_number = sum(1 << i for i, p in enumerate(self.people) if p.uid is None)
        self.awake = sum(1 << i for i, p in enumerate(self.people) if not p.asleep and not p.ghost and not (p.uid == 0 and p.name == "root"))

    def inside(self, group: Group) -> tuple[Group, ...]:
        """The group and every group inside it, also when they form a circle."""
        if group not in self._closed:
            seen, todo = [], [group]
            while todo:
                g = todo.pop()
                if g not in seen:
                    seen.append(g)
                    todo += self.direct.get(g, (0, ()))[1]
            self._closed[group] = tuple(seen)
        return self._closed[group]

    def members(self, group: Group, look: Look = NOW) -> Some:
        inner = self.inside(group)
        joined = look.joined & set(inner)
        off = frozenset(r for r in look.off if r.startswith("leave:") and r in {leave(g) for g in inner}) if look.off else look.off
        key = (group, joined, off)
        if key not in self._cache:
            found, open_ = 0, []
            for g in inner:
                found |= self.direct.get(g, (0, ()))[0] & ~(self.out.get(leave(g), 0) if leave(g) in off else 0)
                open_ += self.holes.get(g, ())
                if g not in self.direct:
                    open_.append(Question(f"Who is in the group {g[1]}? It is named inside {group[1]}, but it was not read.", g[0]))
            if joined:
                found |= self.real
            self._cache[key] = Some(found & self.real, self.all if open_ else found, tuple(open_))
        return self._cache[key]

    def _hiding(self, host: str) -> dict[str, int]:
        """The computer's own accounts whose names hide the same name in the directory. Windows keeps the two apart (COMPUTER\\NAME, DOMAIN\\NAME)."""
        return {} if self.computers.rows.get(host, {}).get("two_lists") else self.account.get(f"host:{host}", {})

    def local(self, host: str) -> int:
        """People whose name the computer finds in its own files, so that it does not ask the directory for them."""
        return sum(set(self._hiding(host).values()))

    def at(self, host: str) -> Some:
        """Every account in use that this computer knows. Its own files decide before the directory does."""
        key = ("at", host)
        if key not in self._cache:
            own = self._hiding(host)
            bits = self._join(self.account.get(f"host:{host}", {}).values()) & ~self.asleep[f"host:{host}"]
            sure, perhaps = self.uses(host)
            known = [self._join(b for n, b in self.account[d].items() if n not in own) & ~self.asleep[d] for d in sure]
            more = [self._join(b for n, b in self.account[d].items() if n not in own) for d in perhaps]
            open_ = [Question(f"Does {host} know the accounts of {d}?", host) for d in perhaps]
            more += [self._strangers.get(r, 0) for r in self.order(f"host:{host}")] + [self._numbers]
            if f"host:{host}" in self._strangers:
                open_.append(Question(f"Which accounts exist only on {host}?", host))
            certain = self._join([bits, *known])
            self._cache[key] = Some(certain & self.real, self._join([certain, *more]), tuple(open_))
        return self._cache[key]

    def without_shell(self, host: str) -> int:
        own = f"host:{host}"
        return self.no_shell[own] | self._join(self.no_shell[d] for d in self.order(own)[1:]) & ~self.local(host)

    def in_use(self, realm: str) -> int:
        """Accounts that a service can let in which asks this realm, or any directory."""
        if realm.startswith("host:"):
            return self.at(realm[5:]).maybe
        return self.all & ~self._join(self.asleep[r] for r in self.order(realm))

    @staticmethod
    def _join(sets) -> int:
        out = 0
        for bits in sets:
            out |= bits
        return out

    def swaps(self, host: str) -> tuple[tuple[int, int], ...]:
        """Names that mean somebody else on this computer. Its own account then carries the groups that the directory gives to the name."""
        key = ("swaps", host)
        if key not in self._cache:
            own = self._hiding(host)
            self._cache[key] = tuple(sorted({(self.account[d][n], b) for d in self.dirs for n, b in own.items() if self.account[d].get(n, b) != b}))
        return self._cache[key]

    def _swapped(self, some: Some, realm: str) -> Some:
        sure, maybe, _ = some
        for theirs, own in self.swaps(realm[5:]) if realm.startswith("host:") else ():
            sure, maybe = sure | (own if sure & theirs else 0), maybe | (own if maybe & theirs else 0)
        return Some(sure, maybe, some.open)

    def with_gid(self, realm: str, gid: int, look: Look = NOW) -> Some:
        """Everybody who carries a group number there: members of a group with it, and people whose first group it is.
        Somebody who changed the own first group (NUMBER in `joined`) has lost the old one."""
        key = ("gid", realm, gid, look)
        if key not in self._cache:
            parts, first = [], 0
            shadowed = self.local(realm[5:]) if realm.startswith("host:") else 0
            changed = {n for r, n in look.joined if r == NUMBER}
            for r in self.order(realm):
                some = [self.members((r, n), look) for n in sorted(self.named.get((r, gid), ()))]
                parts += [self._swapped(s, realm) for s in some] if r != realm else some
                first |= self.primary.get((r, gid), 0) & (~shadowed if r != realm else -1)
            if changed:
                first = (first & shadowed) | (self.real & ~shadowed if str(gid) in changed else 0)
            open_ = [q for p in parts for q in p.open]
            if not parts:
                open_.append(Question(f"Who is in the group with the number {gid}? No group with this number was read.", realm))
            sure = first | self._join(p.sure for p in parts)
            maybe = self.all if open_ else sure | self._join(p.maybe for p in parts) | self.no_primary
            if self.no_primary & ~sure and not open_:
                open_.append(Question("Which first group do accounts have whose group number was not read?", realm))
            self._cache[key] = Some(sure & self.real, maybe, tuple(open_))
        return self._cache[key]

    def group_named(self, realm: str, name: str, look: Look = NOW) -> Some:
        """As sshd and sudo see it: the names of all groups that a person carries, the first group included."""
        parts = [self.members((r, name), look) for r in self.order(realm) if (r, name) in self.direct]
        parts = [self._swapped(p, realm) for p in parts]
        if not parts:
            return Some(0, self.all, (Question(f"Who is in the group {name}? It was not read.", realm),))
        gids = {g for r in self.order(realm) for g in self.gids.get((r, name), ())}
        parts += [self.with_gid(realm, g, look) for g in gids]
        return Some(self._join(p.sure for p in parts), self._join(p.maybe for p in parts), tuple(dict.fromkeys(q for p in parts for q in p.open)))

    def meant(self, realm: str, who: str, kind: str, look: Look = NOW) -> Some:
        """The people behind `who` and `kind` of a row, as the program that decides there would read it."""
        if kind == "everyone":
            return Some(self.real, self.all)
        if kind == "number":
            return self._numbered(realm, who, look)
        realm, name, known = self._by_sid(realm, who)
        kind = known or kind
        if kind == "group":
            return self.group_named(realm, name, look)
        if kind == "either":
            if self.group(realm, name):
                return self.group_named(realm, name, look)
            kind = "account" if any(name in self.account.get(r, ()) for r in self.order(realm)) else ""
        if kind != "account":
            return Some(0, self.all, (Question(f"What does {who} mean here?", realm),))
        bits = self.who(realm, name)
        sure = bits & self.real
        return Some(sure, bits, () if sure == bits else (Question(f"Who is {name}? No such account was read.", realm),))

    def _numbered(self, realm: str, who: str, look: Look) -> Some:
        if not who.isdigit():
            return Some(0, self.all, (Question(f"Whose number is {who}?", realm),))
        owner, group = self.by_uid.get(int(who), 0), self.with_gid(realm, int(who), look)
        return Some(owner & group.sure, owner | group.maybe, (Question(f"Is {who} the number of an account or of a group?", realm),))

    def _by_sid(self, realm: str, who: str) -> tuple[str, str, str]:
        """SMB compares SIDs. Names appear as DOMAIN\\NAME or NAME@DOMAIN, and Windows does not care about capital letters in them."""
        if who.upper() in self.sid:
            kind, realm, name = self.sid[who.upper()]
            return realm, name, kind

        def known(name: str) -> bool:
            return any(name in self.account.get(r, ()) or (r, name) in self.direct for r in self.order(realm))

        if "\\" not in who and ("@" not in who or known(who)):
            return realm, who, ""
        name = who.rpartition("\\")[2] if "\\" in who else who.partition("@")[0]
        return realm, name.lower() if known(name.lower()) and not known(name) else name, ""

    def list(self, bits: int) -> list[str]:
        return sorted({p.label for i, p in enumerate(self.people) if bits >> i & 1})
