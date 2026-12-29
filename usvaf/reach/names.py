"""Which person, group and computer is meant by a name or a number, as the computer that decides resolves it.

A set of people is one whole number with a bit for each account. An answer has two sets: who is in there for certain,
and who may be in there because something was not read.
"""
from __future__ import annotations

import hashlib
import ipaddress
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass
from typing import NamedTuple

from usvaf.reach.tables import IPV6, Row, Tables, without_colons

Group = tuple[str, str]     # realm, name
BUILTIN = "S-1-5-32-"
NUMBER = "#"                # in place of a realm: this group number is the first group of somebody who changed it


class Question(NamedTuple):
    """Something that nobody has answered. `way` is one of the fourteen kinds, or empty when it concerns them all."""
    text: str
    at: str
    way: str = ""
    plain: bool = False         # the owner can answer it with yes or no, and yes lets people through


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
GIVEN = "given:password"    # in `Look.off`: as if somebody gave a password or a key to the accounts that have none
ANY = "any directory"      # where a system looks up a name when nobody read which directory it asks


def key_of(question: str) -> str:
    """A short name for a question, to answer it with. The same question has the same one in every run."""
    return hashlib.sha256(question.encode("utf-8", "replace")).hexdigest()[:8]


def leave(group: Group) -> str:
    return f"leave:{group[0]}/{group[1]}"


def plain_address(name: str) -> str:
    """One way to write a name or an address: 2001:DB8:0:0::5 and 2001:db8::5 are the same, and so are ::ffff:10.0.0.5 and 10.0.0.5."""
    name = name.lower()
    if name.endswith(IPV6):
        name = name[:-len(IPV6)].replace("-", ":")
    if ":" not in name:
        return name
    try:
        address = ipaddress.IPv6Address(name.partition("%")[0].strip("[]"))
    except ValueError:
        return name
    return str(address.ipv4_mapped or address)


def _own_list(row: Row) -> set[str]:
    """The addresses that the computer itself told. A row that only repeats where it was asked tells nothing of that kind."""
    told = {plain_address(a) for a in row["addresses"]}
    return set() if told <= {plain_address(row.get("reached") or "")} else told


def one_computer(a: Row, b: Row) -> str:
    """Are two systems that were read by themselves one computer? "yes", "perhaps: why", or "" for no.
    An address alone proves little: two private networks may use the same one, containers do so everywhere, and some move between servers."""
    if a["host"].lower() in map(str.lower, b.get("same_as") or ()) or b["host"].lower() in map(str.lower, a.get("same_as") or ()):
        return "yes"
    if a.get("at") == b.get("at") or (a.get("zone") and b.get("zone") and a["zone"] != b["zone"]):
        return ""
    at_a, at_b = plain_address(a.get("reached") or ""), plain_address(b.get("reached") or "")
    has_a, has_b, keys = _own_list(a), _own_list(b), {a.get("key"), b.get("key")} - {None}
    if len(keys) == 2 and a.get("key") and b.get("key"):
        return ""
    same_key = a.get("key") is not None and a.get("key") == b.get("key")
    hit = bool(at_a and (at_a == at_b or at_a in has_b) or at_b and at_b in has_a)
    if same_key and (hit or has_a and has_a == has_b):
        return "yes"
    if not hit:
        return "perhaps: both have the same host key" if same_key and not (has_a and has_b) else ""
    if (a.get("via") or "") != (b.get("via") or "") and not a.get("zone"):
        return "perhaps: both have the same address, but they were reached through different jump hosts"
    if at_a and has_b and at_a not in has_b or at_b and has_a and at_b not in has_a:
        return "perhaps: an address of one leads to the other, but their own lists differ"
    return "yes"


def merged(rows: list[Row]) -> Row:
    """Several products, or several targets, told about one computer. What only one of them knows counts, and a doubt about its accounts does too."""
    if len(rows) == 1:
        return rows[0]
    out = {**rows[0], "names": list(dict.fromkeys(n for r in rows for n in r["names"])), "addresses": list(dict.fromkeys(a for r in rows for a in r["addresses"]))}
    for name, how in (("serves_files", any), ("two_lists", any), ("own_accounts_only", all)):
        said = [r[name] for r in rows if r.get(name) is not None]
        out |= {name: how(said)} if said else {}
    for name in ("release", "zone", "reached", "key", "via"):
        out[name] = next((r[name] for r in rows if r.get(name)), None)
    asks = list(dict.fromkeys(d for r in rows for d in r.get("asks") or ()))
    return out | ({"asks": asks} if asks else {})


class Computers:
    """Every computer once, whatever name or address somebody used for it."""

    def __init__(self, tables: Tables):
        self.rows: dict[str, Row] = {}
        self.alias: dict[str, str] = {}
        self.addresses: dict[str, list] = defaultdict(list)
        self.names: dict[str, set[str]] = defaultdict(set)
        self.doubtful: set[str] = set()
        self.claims: dict[str, dict[str, None]] = defaultdict(dict)      # address -> every computer that has it
        self.zones = {row["at"]: row["zone"] for row in tables.rows["host"] if row.get("zone") and row.get("at")}
        self.perhaps: list[tuple[str, str, str]] = []       # two systems that may be one computer, and why
        for row in self._read_once(tables):
            self._add(row, tables)
        told = [row for row in tables.rows["host"] if row.get("told")]
        for row in told:
            self._add_told(row, told, tables)
        for row in tables.rows["mount"]:      # the name in a mount belongs to whoever has the address that it was mounted from
            many = self.claimants(row["address"], self._teller(row)) if row.get("address") else []
            if len(many) == 1:
                self.alias.setdefault(row["place"].partition(":")[0], many[0])
            elif many and row["place"].partition(":")[0] not in self.alias:
                self._twice(tables, row["address"], many)
        for row in tables.gaps["host"]:
            if row.get("host"):
                self._add({"names": [], "addresses": [], **{k: v for k, v in row.items() if v is not None}}, tables)
                self.doubtful.add(row["host"].lower())
        self.order = {h: i for i, h in enumerate(self.rows)}
        self._settle(tables)

    def _read_once(self, tables: Tables) -> list[Row]:
        """One row for each computer that was read by itself, also when the owner gave it as two targets."""
        by_name: dict[str, list[Row]] = defaultdict(list)
        for row in tables.rows["host"]:
            if not row.get("told"):
                by_name[row["host"].lower()].append(row)
        rows = {name: merged(many) for name, many in by_name.items()}
        clues: dict[str, list[str]] = defaultdict(list)          # only systems with something in common are compared
        for name, row in rows.items():
            for clue in {*map(plain_address, (row.get("reached") or "", *row["addresses"])), row.get("key") or "", *(f"={n.lower()}" for n in (name, *(row.get("same_as") or ())))} - {""}:
                clues[clue].append(name)
        first = {name: name for name in rows}
        pairs = sorted({(a, b) for clue, many in clues.items() if len(many) <= 200 or clue.startswith("=") for i, a in enumerate(many) for b in many[i + 1:]})
        for a, b in pairs:
            said = one_computer(rows[a], rows[b])
            if said == "yes" and first[a] != first[b]:
                keep, gone = sorted((first[a], first[b]), key=lambda n: (not _own_list(rows[n]), list(rows).index(n)))
                first = {name: keep if now == gone else now for name, now in first.items()}
                tables.loose["targets that are one computer"].add(f"{a} and {b}")
            elif said.startswith("perhaps"):
                self.perhaps.append((a, b, said[9:]))
                tables.loose["targets that may be one computer"].add(f"{a} and {b}: {said[9:]}")
        out = []
        for keep in dict.fromkeys(first.values()):
            many = [keep, *(n for n in rows if first[n] == keep and n != keep)]
            out.append(merged([rows[n] for n in many]) | {"names": list(dict.fromkeys([*many[1:], *(n for m in many for n in rows[m]["names"])]))})
        return out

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
            self.claims[str(address)].setdefault(host)

    def zone(self, host: str) -> str:
        return self.rows.get(host, {}).get("zone") or ""

    def claimants(self, address: str, at: str = "") -> list[str]:
        """Who has this address, as seen by the system that names it. Inside a zone of the owner its own computers come first."""
        many = list(self.claims.get(plain_address(address), ()))
        zone = self.zones.get(at, "")
        return [h for h in many if self.zone(h) == zone] or [h for h in many if not zone or not self.zone(h)] if len(many) > 1 or zone else many

    def holds(self, host: str, address: str, server: str) -> str:
        """Does a computer that comes to `server` with this address have to be `host`? "yes", "perhaps", or "" for no."""
        zone, theirs, others = self.zone(host), self.zone(server), [h for h in self.claims.get(address, ()) if h != host]
        if zone and theirs and zone != theirs and not ipaddress.ip_address(address).is_global:
            return "" if any(self.zone(h) == theirs for h in others) else "perhaps"
        return "yes" if not others or zone and zone == theirs and all(self.zone(h) not in ("", zone) for h in others) else "perhaps"

    def _settle(self, tables: Tables) -> None:
        """A row that names a server by an address which several computers have. It is not known which one is meant, so it becomes a gap."""
        keep = []
        for row in tables.rows["mount"]:
            server, _, path = row["place"].partition(":/")
            many = self.claimants(server, self._teller(row))
            if len(many) == 1:
                row = {**row, "place": f"{many[0]}:/{path}"}
            elif len(many) > 1:
                self._twice(tables, server, many)
                tables.gaps["mount"].append({**row, "servers": many, "gap": f"It mounts {row['place']}, and {' and '.join(many[:5])} have this address. Tell them apart with `zone` in targets.yaml"})
                continue
            keep.append(row)
        tables.rows["mount"] = keep
        for row in list(tables.rows["runs"]):
            named, perhaps = [], []
            for name in row.get("hosts") or ():
                many = self.claimants(name, row["from"])
                named += many if len(many) == 1 else [] if many else [name]
                perhaps += [name] if len(many) > 1 else []
            perhaps = [name for name in perhaps if not {self.find(n) for n in named} & set(self.claims[plain_address(name)])]
            if row.get("hosts"):
                row["hosts"] = named
            for name in perhaps:
                many = self.claimants(name, row["from"])
                self._twice(tables, name, many)
                tables.gaps["runs"].append({**row, "hosts": many, "places": None, "everything": None, "gap": f"It holds a computer with the address {name}, and {' and '.join(many[:5])} have this address"})

    def _teller(self, row: Row) -> str:
        """The target behind a mount row, whose field `at` is taken by the folder: the computer itself."""
        return next((r["at"] for r in (self.rows.get(self.find(row["host"])),) if r), "")

    @staticmethod
    def _twice(tables: Tables, address: str, many: list[str]) -> None:
        tables.loose["addresses that two machines have"].add(f"{address}: {', '.join(many[:5])}")

    def _add_told(self, row: Row, told: list[Row], tables: Tables) -> None:
        """A cloud, a hypervisor or a cluster speaks about a computer that may have been read itself. An address that both know joins them,
        then a name. Two machines of one cloud may have the same address, and a name may be a mere label: then nothing is joined."""
        heard = [plain_address(a) for a in row["addresses"]]
        met = {host for a in heard for host in self.claimants(a, row.get("at") or "")}
        if len(met) > 1:        # an address that moves between two servers, or one that both have for themselves: more addresses in common decide
            shared = {host: sum(str(a) in heard for a in self.addresses[host]) for host in met}
            best = [host for host in met if shared[host] == max(shared.values())]
            if len(best) == 1:
                met = set(best)
            else:
                tables.loose["addresses that two machines have"].add(f"{row['host']} may be {' or '.join(sorted(best))}")
                self.perhaps += [(row["host"].lower(), host, "both have the same address, and so has another computer") for host in best]
                self.doubtful |= {*best, row["host"].lower()}
        named = {self.alias[n.lower()] for n in (row["host"], *row["names"]) if n.lower() in self.alias}
        twice = {a for other in told if other["host"] != row["host"] and other.get("at") == row.get("at") for a in other["addresses"]} & set(row["addresses"])
        if len(met) == 1 and not named & met and (self.rows[min(met)].get("via") or "") != (row.get("via") or "") and not self.rows[min(met)].get("zone"):
            why = "both have the same address, but they were asked through different jump hosts, so these may be two networks"
            self.perhaps.append((row["host"].lower(), min(met), why))
            tables.loose["targets that may be one computer"].add(f"{row['host']} and {min(met)}: {why}")
            self.doubtful |= {*met, row["host"].lower()}
            self._add(row, tables)
            return
        known = met or {host for host in named if not (self.addresses[host] and row["addresses"])}
        if len(known) == 1 and not twice:
            self._know(known.pop(), [row["host"], *row["names"]], row["addresses"], tables)
            return
        if twice and met:
            tables.loose["addresses that two machines have"].add(f"{row['host']} may be {min(met)}")
            self.perhaps.append((row["host"].lower(), min(met), "both have the same address, and so has another machine of the same cloud"))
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
        return f"{without_colons(self.find(server))}:{path}"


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
        self.password: dict[str, dict[str, int]] = {word: defaultdict(int) for word in ("yes", "no", "unknown")}      # what is known about it -> realm -> accounts
        self.sid: dict[str, tuple[str, str, str]] = {}                    # sid -> kind, realm, name
        self.builtin: dict[tuple[str, str], str] = {}                     # realm, sid -> the name of a group that every Windows has
        self.gids: dict[Group, set[int]] = defaultdict(set)
        self.named: dict[tuple[str, int], set[str]] = defaultdict(set)    # realm, gid -> group names
        self.numberless: dict[str, set[str]] = defaultdict(set)          # realm -> groups whose number was lost with the rest of the answer
        self.direct: dict[Group, list] = {}                               # people, inner groups
        self.holes: dict[Group, list[Question]] = defaultdict(list)
        self.out: dict[str, int] = {}                                     # repair -> who it takes out of its group
        self.real, self.sealed = 0, False
        self._closed: dict[Group, tuple[Group, ...]] = {}
        self._cache: dict = {}
        self._accounts()
        self.realms = {r for r in self.account}
        self.cut = {self.realm(r["realm"]) for r in tables.gaps["account"] if r.get("realm") and not r.get("name")}        # lists of accounts that ended too early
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
        rows.sort(key=lambda r: (r["realm"].startswith("host:"), r.get("uid") is None))
        found: dict[str, list[tuple[Person, int, list[str]]]] = defaultdict(list)
        for row in rows:
            name, uid, realm = row["name"], row.get("uid"), self.realm(row["realm"])
            same = next((f for f in found[name] if uid is not None and f[0].uid == uid), None)
            if same is None and uid is None:
                same = next((f for f in found[name] if realm in f[2]), None)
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
            word = str(row.get("password") or "yes").lower()
            self.password[word if word in self.password else "unknown"][realm] |= 0 if row.get("active") is False else bit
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

    def strangers(self, realm: str) -> int:
        """The accounts that a computer or directory may know beyond those that were read."""
        return self._join(self._strangers.get(r, 0) for r in self.order(realm))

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
            if row.get("sid", "") and row["sid"].startswith(BUILTIN):         # the same SID on every computer
                self.builtin[group[0], row["sid"]] = group[1]
            elif row.get("sid"):
                self.sid[row["sid"].upper()] = ("group", *group)
            if row.get("gap"):
                self.holes[group].append(Question(f"Who is in the group {group[1]}? {row['gap']}", row["at"]))
                if row.get("gid") is None and not row.get("sid"):
                    self.numberless[group[0]].add(group[1])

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
        uid = 0 if name == "root" else None
        realm = next((r for r in self.order(realm) if r in self.cut and name != "root"), realm)        # most likely it is one of those missing in this list, and the same everywhere
        return self.ghost(realm, name, uid=uid) if not self.sealed else self._cache.get(("ghost", realm, name, uid), 0)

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
        self.no_primary |= self._join(b for k, b in self._cache.items() if k[0] == "ghost" and k[1] in self.cut and k[3] is None)      # they have some first group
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
            open_ = [Question(f"Does {host} know the accounts of {d}?", host, "", True) for d in perhaps]
            more += [self._strangers.get(r, 0) for r in self.order(f"host:{host}")] + [self._numbers]
            if f"host:{host}" in self._strangers:
                open_.append(Question(f"Which accounts exist only on {host}?", host))
            certain = self._join([bits, *known])
            self._cache[key] = Some(certain & self.real, self._join([certain, *more]), tuple(open_))
        return self._cache[key]

    def without_shell(self, host: str) -> int:
        own = f"host:{host}"
        return self.no_shell[own] | self._join(self.no_shell[d] for d in self.order(own)[1:]) & ~self.local(host)

    def with_password(self, realm: str) -> Some:
        """Everybody, but without the accounts of this realm that no password opens. One place that takes the password of an account is enough."""
        key = ("password", realm)
        if key not in self._cache:
            perhaps = self.uses(realm[5:])[1] if realm.startswith("host:") else ()          # directories of which nobody knows whether this computer asks them
            yes, no, unknown = (self._join(self.password[word][r] for r in self.order(realm) if r not in perhaps) for word in ("yes", "no", "unknown"))
            unknown = (unknown | no & self._join(self.password[word][r] for r in perhaps for word in ("yes", "unknown"))) & ~yes
            shut = no & ~yes & ~unknown
            some = self.list(unknown)
            open_ = (Question(f"Can these accounts of {realm.partition(':')[2] or realm} sign in with a password, or are they locked? It was not read: {', '.join(some[:5])}{' ...' if len(some) > 5 else ''}", realm.partition(":")[2] or realm),) if some else ()
            self._cache[key] = Some(self.real & ~shut & ~unknown, self.all & ~shut, open_)
        return self._cache[key]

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
            maybe = self.all if open_ else sure | self._join(p.maybe for p in parts) | self.no_primary | (self.ghosts if str(gid) in changed else 0)
            if self.no_primary & ~sure and not open_:
                open_.append(Question("Which first group do accounts have whose group number was not read?", realm))
            nameless = [(r, n) for r in self.order(realm) for n in sorted(self.numberless.get(r, ())) if not self.gids.get((r, n))]
            others = self._join(self._swapped(self.members(g, look), realm).maybe for g in nameless)
            if others & ~maybe:
                maybe |= others
                open_.append(Question(f"Which number do these groups have: {', '.join(sorted({n for _, n in nameless})[:5])}? It was not read.", realm))
            self._cache[key] = Some(sure & self.real, maybe, tuple(open_))
        return self._cache[key]

    def _sids_only(self, realm: str) -> bool:
        """Windows compares SIDs. The number that a group has for Unix means nothing to it."""
        return realm.startswith("host:") and bool(self.computers.rows.get(realm[5:], {}).get("two_lists"))

    def group_named(self, realm: str, name: str, look: Look = NOW, windows: bool = False) -> Some:
        """As sshd and sudo see it: the names of all groups that a person carries, the first group included."""
        parts = [self.members((r, name), look) for r in self.order(realm) if (r, name) in self.direct]
        parts = [self._swapped(p, realm) for p in parts]
        if not parts:
            return Some(0, self.all, (Question(f"Who is in the group {name}? It was not read.", realm),))
        gids = set() if windows or self._sids_only(realm) else {g for r in self.order(realm) for g in self.gids.get((r, name), ())}
        parts += [self.with_gid(realm, g, look) for g in gids]
        return Some(self._join(p.sure for p in parts), self._join(p.maybe for p in parts), tuple(dict.fromkeys(q for p in parts for q in p.open)))

    def meant(self, realm: str, who: str, kind: str, look: Look = NOW) -> Some:
        """The people behind `who` and `kind` of a row, as the program that decides there would read it."""
        if kind == "everyone":
            return Some(self.real, self.all)
        if kind == "number":
            return self._numbered(realm, who, look)
        windows = self._sids_only(realm)
        realm, name, known = self._by_sid(realm, who)
        kind = known or kind
        if kind == "group":
            return self.group_named(realm, name, look, windows)
        if kind == "either":
            if self.group(realm, name):
                return self.group_named(realm, name, look, windows)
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

    def knows_sid(self, realm: str, sid: str) -> bool:
        return sid in self.sid or (realm, sid) in self.builtin

    def groups_of(self, realm: str, who: str) -> list[Group]:
        """The group that a name or a SID means, and all groups inside it."""
        realm, name, kind = self._by_sid(realm, who)
        found = self.group(realm, name) if kind != "account" else None
        return list(self.inside(found)) if found else []

    def _by_sid(self, realm: str, who: str) -> tuple[str, str, str]:
        """SMB compares SIDs. Names appear as DOMAIN\\NAME or NAME@DOMAIN, and Windows does not care about capital letters in them."""
        if (realm, who) in self.builtin:
            return realm, self.builtin[realm, who], "group"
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
