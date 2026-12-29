"""Invented companies with the truth: who can really reach what.

`truth` is a second opinion. It plays one person at a time, step by step, as the manual pages describe the programs:
sshd_config(5), sudoers(5), access.conf(5), exports(5), acl(5), initgroups(3). It shares no code with usvaf/reach, and
it must not: where both agree, two different readings of the manuals agree.
"""
from __future__ import annotations

import ipaddress
import random
from dataclasses import dataclass, field, replace
from itertools import combinations

WAYS = ["nfs", "smb", "snapshot", "copy", "backup", "storage_admin", "client_root", "sudo_keys", "job", "open_service", "account_change", "hypervisor",
        "management_controller", "config_server"]
DIRECTORY = "dir:corp.example"


@dataclass
class Host:
    name: str
    address: str
    server: bool = False
    local: dict[str, tuple[int, int]] = field(default_factory=dict)         # accounts in its own files: name -> uid, gid
    groups: dict[str, tuple[int, list[str]]] = field(default_factory=dict)  # groups in its own files: name -> gid, members
    password: bool = True
    key: bool = True
    root: str = "no"
    lists: dict[str, list[str] | None] = field(default_factory=dict)        # allow_users, deny_users, allow_groups, deny_groups
    gate: list[tuple[bool, list[str], list[str], bool]] = field(default_factory=list)      # allow, who, groups, everyone
    sudo: list[tuple[str, str, str, bool, bool]] = field(default_factory=list)             # who, kind, as, password, full
    keys: list[tuple[str, str, list[str] | None, str | None]] = field(default_factory=list)      # account, fingerprint, only_from, only_command
    mounts: list[tuple[str, str]] = field(default_factory=list)              # at, place


@dataclass
class Folder:
    uid: int
    gid: int
    mode: int
    users: list[tuple[int, int]] = field(default_factory=list)
    groups: list[tuple[int, int]] = field(default_factory=list)
    group_obj: int | None = None
    mask: int | None = None


@dataclass
class Rule:
    clients: list[str]
    read: list[str]
    root: bool = False


@dataclass
class Entry:
    """One entry of a Windows access list, in the order in which it is stored. `files`: it also counts for the files in the folder."""
    allow: bool
    sid: str
    read: bool = True
    files: bool = True
    inherited: bool = False


@dataclass
class WindowsServer:
    name: str
    address: str
    groups: dict[str, tuple[str, list[str]]] = field(default_factory=dict)          # its own groups: name -> SID, SIDs of the members
    shares: list[tuple[str, str, list[tuple[bool, str]]]] = field(default_factory=list)     # share, folder, allow and SID
    folders: dict[str, list[Entry]] = field(default_factory=dict)


@dataclass
class World:
    accounts: dict[str, tuple[int, int]] = field(default_factory=dict)       # directory: name -> uid, gid
    disabled: set[str] = field(default_factory=set)
    noshell: set[str] = field(default_factory=set)
    locked: set[tuple[str, str]] = field(default_factory=set)                # accounts that no password opens: computer ("" for the directory), name
    groups: dict[str, tuple[int, list[str], list[str]]] = field(default_factory=dict)      # name -> gid, people, inner groups
    hosts: dict[str, Host] = field(default_factory=dict)
    windows: dict[str, WindowsServer] = field(default_factory=dict)
    netgroups: dict[str, tuple[list[str], list[str]]] = field(default_factory=dict)
    folders: dict[str, Folder] = field(default_factory=dict)
    volumes: dict[str, tuple[str | None, bool, bool]] = field(default_factory=dict)        # place -> export, snapshots visible, encrypted
    exports: dict[tuple[str, str], list[Rule]] = field(default_factory=dict)
    shares: list[tuple[str, str, str, str, str, bool]] = field(default_factory=list)       # server, share, place, who, kind, allow
    copies: list[tuple[str, str, str]] = field(default_factory=list)
    queues: list[tuple[str, str, list[str], list[str], bool, list[str]]] = field(default_factory=list)     # scheduler, queue, who, groups, everyone, hosts
    secrets: list[tuple[str, str, bool, str | None, str | None]] = field(default_factory=list)             # place, kind, locked, fingerprint, opens
    services: list[tuple[str, int, str, list[str]]] = field(default_factory=list)                          # host, port, gives, places
    admins: list[tuple[str, str, str, bool]] = field(default_factory=list)                                 # system, who, kind, second factor
    systems: list[tuple[str, str, list[str], list[str], bool]] = field(default_factory=list)               # system, kind, hosts, places, everything
    changes: list[tuple[str, str, str, str]] = field(default_factory=list)                                 # who, kind, what, name
    data: list[dict] = field(default_factory=list)
    administrators: list[str] = field(default_factory=lambda: ["account:root"])


# ---- facts, as adapters would hand them over ---------------------------------------------------------------------


def facts(w: World) -> dict[str, list[dict]]:
    f: dict[str, list[dict]] = {name: [] for name in ("host account group member netgroup ssh_rule gate key_login becomes job volume export mount rights share copy secret open admin "
                                                      "runs may_change asked access").split()}
    for name, (uid, gid) in w.accounts.items():
        f["account"].append({"realm": DIRECTORY, "name": name, "uid": uid, "gid": gid, "sid": f"S-1-5-21-7-{uid}", "active": name not in w.disabled, "person": True, "shell": name not in w.noshell, **_password(w, "", name)})
    for name, (gid, people, inner) in w.groups.items():
        f["group"].append({"realm": DIRECTORY, "name": name, "gid": gid, "sid": f"S-1-5-21-8-{gid}"})
        f["member"] += [{"realm": DIRECTORY, "group": name, "who": p, "kind": "account"} for p in people] + [{"realm": DIRECTORY, "group": name, "who": g, "kind": "group"} for g in inner]
    for name, (hosts, inner) in w.netgroups.items():
        f["netgroup"] += [{"realm": DIRECTORY, "netgroup": name, "host": h} for h in hosts] + [{"realm": DIRECTORY, "netgroup": name, "inner": n} for n in inner]
    for h in w.hosts.values():
        _host_facts(f, h, w)
    f["job"] = [{"scheduler": s, "queue": q, "who": who, "groups": groups, "everyone": everyone, "hosts": hosts} for s, q, who, groups, everyone, hosts in w.queues]
    f["volume"] += [{"place": p, "export": e, "snapshots_visible": s, "encrypted": c} for p, (e, s, c) in w.volumes.items()]
    f["export"] = [{"server": s, "export": e, "order": i + 1, "clients": r.clients, "read": r.read, "write": [], "root": r.root} for (s, e), rules in w.exports.items() for i, r in enumerate(rules)]
    f["rights"] = [{"place": p, "uid": n.uid, "gid": n.gid, "mode": n.mode, **({"users": [list(u) for u in n.users], "groups": [list(g) for g in n.groups], "group_obj": n.group_obj, "mask": n.mask}
                                                                               if n.mask is not None else {})} for p, n in w.folders.items()]
    f["share"] += [{"server": s, "share": n, "place": p, "who": who, "kind": k, "allow": a, "may": "read"} for s, n, p, who, k, a in w.shares]
    f["copy"] = [{"place": p, "copy": c, "kind": k} for p, c, k in w.copies]
    f["secret"] = [{"place": p, "kind": k, "locked": lock, "fingerprint": fp, "opens": o} for p, k, lock, fp, o in w.secrets]
    f["open"] = [{"host": h, "port": port, "service": "files", "gives": gives, "seen": "a list", "places": places} for h, port, gives, places in w.services]
    for one in w.windows.values():
        _windows_facts(f, one)
    f["admin"] += [{"system": s, "who": who, "kind": k, "how": "a role", "second_factor": second} for s, who, k, second in w.admins]
    f["runs"] += [{"system": s, "kind": k, "hosts": hosts, "places": places, "everything": everything} for s, k, hosts, places, everything in w.systems]
    f["may_change"] = [{"realm": DIRECTORY, "who": who, "kind": k, "what": what, "name": name, "how": "a rule of the directory"} for who, k, what, name in w.changes]
    f["asked"] = [{"way": way, "about": "*", "state": "asked" if _there(w, way) else "none"} for way in WAYS]
    for rows in f.values():
        for n, row in enumerate(rows):
            row.setdefault("at", "practice")
            row["asked"] = f"question {n}"
    return f


def _windows_facts(f: dict, one: WindowsServer) -> None:
    realm = f"host:{one.name}"
    f["host"].append({"host": one.name, "names": [f"{one.name}.corp.example"], "addresses": [one.address], "serves_files": True, "two_lists": True, "asks": [DIRECTORY]})
    f["group"] += [{"realm": realm, "name": n, "sid": sid} for n, (sid, _) in one.groups.items()]
    f["member"] += [{"realm": realm, "group": n, "who": sid, "kind": "either"} for n, (_, members) in one.groups.items() for sid in members]
    f["admin"] += [{"system": one.name, "who": sid, "kind": "either", "how": "in the group Administrators", "second_factor": False} for sid in one.groups["Administrators"][1]]
    f["runs"].append({"system": one.name, "kind": "storage", "hosts": [one.name]})
    f["volume"] += [{"place": top, "export": None, "snapshots_visible": False} for top in {top for _, top, _ in one.shares}]
    f["share"] += [{"server": one.name, "share": n, "place": top, "who": "Everyone" if sid == "S-1-1-0" else sid, "kind": "everyone" if sid == "S-1-1-0" else "either", "allow": a, "may": "read"} for n, top, rows in one.shares for a, sid in rows]
    f["access"] += [{"place": p, "order": i, "allow": e.allow, "sid": e.sid, "read": e.read, "write": False, "enter": e.read, "files": e.files, "inherited": e.inherited} for p, rows in one.folders.items() for i, e in enumerate(rows, 1)]


def _password(w: World, home: str, name: str) -> dict:
    return {"password": "no"} if (home, name) in w.locked else {}


def _host_facts(f: dict, h: Host, w: World) -> None:
    realm = f"host:{h.name}"
    f["host"].append({"host": h.name, "names": [f"{h.name}.corp.example"], "addresses": [h.address], "serves_files": h.server})
    f["account"] += [{"realm": realm, "name": n, "uid": uid, "gid": gid, "person": n != "root", "shell": True, **_password(w, h.name, n)} for n, (uid, gid) in h.local.items()]
    f["group"] += [{"realm": realm, "name": n, "gid": gid} for n, (gid, _) in h.groups.items()]
    f["member"] += [{"realm": realm, "group": n, "who": p, "kind": "account"} for n, (_, people) in h.groups.items() for p in people]
    f["ssh_rule"].append({"host": h.name, "password": h.password, "key": h.key, "root": h.root, **{k: h.lists.get(k) for k in ("allow_users", "deny_users", "allow_groups", "deny_groups")}})
    f["gate"] += [{"host": h.name, "order": i, "allow": a, "who": who, "groups": groups, "everyone": everyone} for i, (a, who, groups, everyone) in enumerate(h.gate)]
    f["becomes"] += [{"host": h.name, "who": who, "kind": k, "as": to, "password": pw, "full": full, "rule": f"{who} may become {to}{' without a password' if not pw else ''}{'' if full else ' for one command'}"}
                     for who, k, to, pw, full in h.sudo]
    f["key_login"] += [{"host": h.name, "account": a, "fingerprint": fp, "only_from": frm, "only_command": cmd} for a, fp, frm, cmd in h.keys]
    f["mount"] += [{"host": h.name, "at": at, "place": place, "how": "always"} for at, place in h.mounts]


def _there(w: World, way: str) -> bool:
    kinds, copies, hosts = {s[1] for s in w.systems}, {c[2] for c in w.copies}, w.hosts.values()
    return bool({"nfs": w.exports, "smb": w.shares or w.windows, "snapshot": any(v[1] for v in w.volumes.values()) or "snapshot" in copies, "copy": copies & {"mirror", "clone"}, "backup": "backup" in copies | kinds,
                 "storage_admin": "storage" in kinds or w.windows, "client_root": any(h.sudo for h in hosts) or w.admins or w.windows, "sudo_keys": any(h.sudo or h.keys for h in hosts), "job": w.queues, "open_service": w.services,
                 "account_change": w.changes, "hypervisor": "hypervisor" in kinds, "management_controller": "management_controller" in kinds, "config_server": "configuration" in kinds}[way])


def wanted(w: World) -> dict:
    return {"data": w.data, "administrators": w.administrators, "none_here": []}


def forget_locks(f: dict[str, list[dict]], r: random.Random) -> dict[str, list[dict]]:
    """The same company, but of some accounts nobody could read whether they are locked."""
    return {**f, "account": [{**row, "password": "unknown"} if r.random() < 0.4 else row for row in f["account"]]}


GONE_QUIETLY = ["rights", "ssh_rule", "volume", "export", "host"]      # tables where the other facts show that a row is missing
CUT_SHORT = {"account": ["realm"], "group": ["realm", "name"], "member": ["realm", "group"], "netgroup": ["realm", "netgroup"], "ssh_rule": ["host"], "gate": ["host"], "key_login": ["host"],
             "becomes": ["host"], "job": [], "volume": ["place"], "export": ["server"], "mount": ["host"], "rights": ["place"], "access": ["place"], "share": ["server"], "copy": ["place", "kind"], "secret": [],
             "open": ["host"], "admin": ["system"], "runs": ["system"], "may_change": ["realm"], "host": ["host"]}
OF_ONE_KIND = {"smb": "share", "job": "job", "open_service": "open", "account_change": "may_change"}


def take_away(f: dict[str, list[dict]], r: random.Random) -> tuple[dict[str, list[dict]], str]:
    """The same company with something that nobody could read. Says what is gone."""
    f = {name: list(rows) for name, rows in f.items()}
    how = r.choice(["quiet", "short", "short", "short", "kind"])
    if how == "kind":
        way = r.choice(sorted(OF_ONE_KIND))
        f[OF_ONE_KIND[way]] = []
        f["asked"] = [{**row, "state": "no"} if row["way"] == way else row for row in f["asked"]]
        return f, f"nobody asked about {way}"
    table = r.choice([t for t in (GONE_QUIETLY if how == "quiet" else sorted(set(CUT_SHORT) - {"secret"})) if any("gap" not in row for row in f[t])])
    row = r.choice([row for row in f[table] if "gap" not in row])
    if how == "quiet":
        same = [x for x in f[table] if x is row or table == "export" and "gap" not in x and (x["server"], x["export"]) == (row["server"], row["export"])]
        f[table] = [x for x in f[table] if x not in same]
        return f, f"{table} without {same[0]}"
    left = {k: row[k] for k in CUT_SHORT[table]} | {"at": "practice", "asked": "a question", "gap": "The answer ended too early."}
    f[table] = [left if x is row else x for x in f[table]]
    return f, f"{table} cut short: {row}"


# ---- the truth: one person, step by step -------------------------------------------------------------------------


@dataclass(frozen=True)
class Session:
    """A shell somewhere: which computer, under which name and numbers, and does the person know the password of it."""
    host: str
    name: str
    uid: int
    gids: frozenset
    password: bool


class Play:
    """What one person has. Everything is tried again until nothing new turns up."""

    def __init__(self, w: World, person: str, home: str, known: dict[str, set] | None = None, asked_groups: frozenset = frozenset(), before: World | None = None):
        self.before = before or w         # a new number in the directory does not make somebody the owner of another key or password
        self.w, self.person, self.home, self.asked_groups = w, person, home, asked_groups
        self.has: dict[str, set] = {k: set(v) for k, v in (known or {}).items()}
        for kind in ("password", "home", "key", "rules", "root", "disk", "holds", "session", "file", "edit"):
            self.has.setdefault(kind, set())
        self.has["session"] = set()
        self.has["password"] |= {(realm, name) for realm, name in entries(self.before, person, home) if (realm, name) not in w.locked and (realm or self.alive(name))}
        self.has["own"] = {(home, person)}

    def get(self, kind: str, thing) -> None:
        if thing not in self.has[kind]:
            self.has[kind].add(thing)
            self.moved = True

    def run(self) -> Play:
        self.moved = True
        while self.moved:
            self.moved = False
            for turn in (self.sign_in, self.become, self.submit, self.administer, self.lead_windows, self.look_at_files, self.use_services, self.change_directory):
                turn()
        return self

    # -- names on one computer: its own files first, then the directory

    def entry(self, h: Host | None, name: str) -> tuple[int, int, str] | None:
        if h and name in h.local:
            return (*h.local[name], h.name)
        return (*self.w.accounts[name], "") if name in self.w.accounts else None

    def same(self, h: Host, realm: str, name: str, w: World | None = None) -> bool:
        """Is the account `name` of `realm` the one that this computer means by the name?"""
        w = w or self.w
        here = h.local.get(name) or w.accounts.get(name)
        there = w.hosts[realm].local.get(name) if realm else w.accounts.get(name)
        return here is not None and there is not None and here[0] == there[0]

    def groups_in_directory(self, name: str) -> set[str]:
        found, grew = {g for g, (_, people, _) in self.w.groups.items() if name in people}, True
        while grew:
            more = {g for g, (_, _, inner) in self.w.groups.items() if set(inner) & found} - found
            found, grew = found | more, bool(more)
        return found

    def gids(self, h: Host | None, name: str) -> frozenset:
        entry = self.entry(h, name)
        out = {entry[1]} | {self.w.groups[g][0] for g in self.groups_in_directory(name)}
        return frozenset(out | {gid for gid, people in (h.groups.values() if h else ()) if name in people})

    def group_names(self, h: Host, name: str) -> set[str]:
        gids = self.gids(h, name)
        return {g for g, (gid, _, _) in self.w.groups.items() if gid in gids} | {g for g, (gid, _) in h.groups.items() if gid in gids}

    # -- sshd and pam_access

    def awake(self, h: Host, name: str) -> bool:
        entry = self.entry(h, name)
        return entry is not None and (entry[2] != "" or self.alive(name))

    def alive(self, name: str) -> bool:
        """Only a shell sign-in asks for a shell. File services, batch systems and web pages do not."""
        return name not in self.w.disabled

    @staticmethod
    def fits(pattern: str, text: str) -> bool:
        if not pattern:
            return not text
        if pattern[0] == "*":
            return Play.fits(pattern[1:], text) or bool(text) and Play.fits(pattern, text[1:])
        return bool(text) and pattern[0] in ("?", text[0]) and Play.fits(pattern[1:], text[1:])

    def lets_in(self, h: Host, name: str, how: str) -> bool:
        entry = self.entry(h, name)
        if entry is None or not self.awake(h, name) or (not entry[2] and name in self.w.noshell) or not (h.password if how == "password" else h.key):
            return False
        if entry[0] == 0 and not (h.root == "yes" or how == "key" and h.root == "prohibit-password"):
            return False
        mine = self.group_names(h, name)
        some = lambda k, names: any(self.fits(p, n) for p in h.lists.get(k) or () for n in names)  # noqa: E731
        if some("deny_users", [name]) or (h.lists.get("allow_users") and not some("allow_users", [name])):
            return False
        if some("deny_groups", mine) or (h.lists.get("allow_groups") and not some("allow_groups", mine)):
            return False
        for allow, who, groups, everyone in h.gate:
            if everyone or name in who or mine & set(groups):
                return allow
        return True

    def enter(self, h: Host, name: str, password: bool) -> None:
        self.get("session", Session(h.name, name, self.entry(h, name)[0], self.gids(h, name), password))

    def sign_in(self) -> None:
        for h in self.w.hosts.values():
            for name in {name for _, name in self.has["password"]}:
                if self.knows(h, name) and self.lets_in(h, name, "password"):
                    self.enter(h, name, True)
            for realm, name in list(self.has["home"]):
                if self.same(h, realm, name) and self.lets_in(h, name, "key"):
                    self.enter(h, name, False)
            for account, print_, origin, command in h.keys:
                mine = account == self.person and self.same(h, *next(iter(self.has["own"])), self.before)
                if (print_ in self.has["key"] or mine) and not command and self.entry(h, account) and self.lets_in(h, account, "key") and self.near(origin):
                    self.enter(h, account, self.knows(h, account))

    def knows(self, h: Host, name: str) -> bool:
        """A password that this person knows and that this computer accepts for the name: from its own files, or from the directory."""
        return any((realm, name) in self.has["password"] and self.same(h, realm, name) for realm in (h.name, ""))

    def near(self, origin: list[str] | None) -> bool:
        """from="..." in authorized_keys: is there a shell on a computer with such an address?"""
        if not origin:
            return True
        places = {s.host for s in self.has["session"]} | self.has["root"]
        return any(ipaddress.ip_address(self.w.hosts[p].address) in ipaddress.ip_network(o) for p in places if p in self.w.hosts for o in origin)

    # -- sudo, batch systems, administrators

    def become(self) -> None:
        for s in list(self.has["session"]):
            h = self.w.hosts[s.host]
            if s.uid == 0:
                self.get("root", h.name)
            for who, kind, to, password, full in h.sudo:
                hit = kind == "everyone" or who == s.name if kind != "group" else who in self.group_names(h, s.name)
                if not hit or not full or (password and not s.password):
                    continue
                if to == "root":
                    self.get("root", h.name)
                elif self.entry(h, to):
                    self.enter(h, to, self.knows(h, to))

    def submit(self) -> None:
        for scheduler, _, who, groups, everyone, hosts in self.w.queues:
            cluster = {h for q in self.w.queues if q[0] == scheduler for h in q[5]}
            as_anybody = bool(cluster & self.has["root"])
            for name in {n for h in hosts for n in (*self.w.accounts, *self.w.hosts[h].local)}:
                for h in (self.w.hosts[x] for x in hosts):
                    if not self.awake(h, name) or not (everyone or name in who or self.group_names(h, name) & set(groups)):
                        continue
                    password = self.knows(h, name)
                    if password or as_anybody or any(s.name == name and s.host in cluster and self.entry(h, name)[0] == s.uid for s in self.has["session"]):
                        self.enter(h, name, password)

    def means(self, who: str, kind: str, name: str) -> bool:
        """For services that ask the directory."""
        return kind == "everyone" or (who == name if kind == "account" else who in {g for g, (gid, _, _) in self.w.groups.items() if gid in self.gids(None, name)})

    def administer(self) -> None:
        for system, who, kind, second in self.w.admins:
            for realm, name in self.has["password"]:
                if not realm and self.alive(name) and self.means(who, kind, name) and (not second or ("", name) in self.has["own"]):
                    self.get("rules", system)
        for system, kind, hosts, places, everything in self.w.systems:
            if system in self.has["root"]:
                self.get("rules", system)
            if system not in self.has["rules"]:
                continue
            for h in [*self.w.hosts, *self.w.windows] if everything and kind not in ("storage", "backup") else hosts:
                self.get("disk" if kind in ("storage", "backup") else "root", h)
            for place in places:
                self.get("holds", place)
            if everything and kind in ("storage", "backup"):
                self.get("holds", "*")
        for system in self.has["rules"] & {*self.w.hosts, *self.w.windows}:
            self.get("root", system)

    # -- Windows: the access token, and the list that is read from the top (AccessCheck in the Windows documentation)

    def token(self, one: WindowsServer, name: str) -> set[str]:
        """The SIDs that a colleague carries who comes over the network: the own one, all groups, and those of everybody. A number for Unix changes none of them."""
        out = {f"S-1-5-21-7-{1000 + NAMES.index(name)}", "S-1-1-0", "S-1-5-11", "S-1-5-2"} | {f"S-1-5-21-8-{self.w.groups[g][0]}" for g in self.groups_in_directory(name)}
        return out | {sid for sid, members in one.groups.values() if out & set(members)}

    def tokens(self, one: WindowsServer) -> list[set[str]]:
        return [self.token(one, name) for realm, name in self.has["password"] if not realm and name in self.w.accounts and self.alive(name)]

    def lead_windows(self) -> None:
        for one in self.w.windows.values():
            if any("S-1-5-32-544" in token for token in self.tokens(one)):
                self.get("root", one.name)

    def over_windows(self, one: WindowsServer, place: str) -> bool:
        for token in self.tokens(one):
            for _, top, rows in one.shares:
                stops = any(sid in token for allow, sid in rows if not allow)
                if self.below(place, top) and not stops and any(sid in token for allow, sid in rows if allow):
                    first = next((e for e in one.folders[place] if e.read and e.files and e.sid in token), None)
                    if first and first.allow:
                        return True
        return False

    # -- files

    @staticmethod
    def may(node: Folder, uid: int, gids: frozenset, bit: int) -> bool:
        """acl(5). One thing differs in Linux: an ACL with an empty mask is not looked at."""
        if uid == node.uid:
            return bool(node.mode >> 6 & bit)
        if node.mask is None:
            return bool(node.mode >> 3 & bit) if node.gid in gids else bool(node.mode & bit)
        if node.mask == 0:
            return node.gid not in gids and bool(node.mode & bit)
        for number, bits in node.users:
            if number == uid:
                return bool(bits & node.mask & bit)
        mine = [bits for gid, bits in [(node.gid, node.group_obj), *node.groups] if gid in gids]
        return any(bits & node.mask & bit for bits in mine) if mine else bool(node.mode & bit)

    def walks(self, path: list[str], uid: int, gids: frozenset, last: int = 1) -> bool:
        nodes = [(p, self.w.folders.get(p)) for p in path]
        return all(n is not None and self.may(n, uid, gids, last if p == path[-1] else 1) for p, n in nodes if not p.endswith("/.snapshot"))

    @staticmethod
    def path(top: str, bottom: str) -> list[str]:
        out, here = [top], top
        for part in bottom[len(top):].strip("/").split("/"):
            if part:
                here = f"{here}/{part}"
                out.append(here)
        return out

    @staticmethod
    def below(place: str, top: str) -> bool:
        return place == top or place.startswith(top + "/")

    def volume(self, place: str) -> str | None:
        return max((v for v in self.w.volumes if self.below(place, v)), key=len, default=None)

    def in_netgroup(self, name: str, host: str, seen: frozenset = frozenset()) -> bool:
        hosts, inner = self.w.netgroups.get(name, ([], []))
        return host in hosts or any(self.in_netgroup(i, host, seen | {name}) for i in inner if i not in seen)

    def rule(self, h: Host, volume: str | None) -> Rule | None:
        """The first rule of the export that names this computer."""
        if volume is None or self.w.volumes[volume][0] is None:
            return None
        for rule in self.w.exports.get((volume.split(":")[0], self.w.volumes[volume][0]), []):
            for c in rule.clients:
                if c == "*" or c in (h.name, f"{h.name}.corp.example", h.address) or (c[0] == "@" and self.in_netgroup(c[1:], h.name)) or (
                        "/" in c and ipaddress.ip_address(h.address) in ipaddress.ip_network(c)) or ("*" in c and c != "*" and self.fits(c, f"{h.name}.corp.example")):
                    return rule
        return None

    def spots(self, place: str) -> list[tuple[str, str, str]]:
        """Where the same files lie: the place, what kind of copy, and the source of a snapshot. Snapshots hold no snapshots."""
        out = [(place, "", "")]
        for p, _, _ in out:
            for source, copy, kind in self.w.copies:
                if "/.snapshot/" in p and "/.snapshot/" not in source:
                    continue
                new = copy + p[len(source):] if self.below(p, source) else copy if self.below(source, p) else None
                if new and new not in [o[0] for o in out]:
                    out.append((new, kind, source if kind == "snapshot" else ""))
        return out

    def reads(self, place: str, last: int = 1) -> bool:
        return any(self.reads_spot(p, kind, source, last) for p, kind, source in self.spots(place))

    def reads_spot(self, place: str, kind: str, source: str, last: int) -> bool:
        server = place.split(":")[0]
        if server in self.has["root"] | self.has["disk"] or any(h == "*" or self.below(place, h) or self.below(h, place) for h in self.has["holds"]):
            return True
        if server in self.w.windows:
            return self.over_windows(self.w.windows[server], place)
        volume = self.volume(place)
        if volume and ((kind == "snapshot" and not self.w.volumes[volume][1]) or (kind == "backup" and self.w.volumes[volume][2])):
            return False
        return self.over_smb(server, place, source, last) or self.on_server(server, place, last) or self.over_nfs(place, source, last)

    def paths(self, top: str, place: str, source: str) -> list[list[str]]:
        """From a mounted folder to the place, to a part of it, or into the snapshot that shows up inside the folder."""
        if self.below(place, top):
            return [self.path(top, place)]
        if self.below(top, place):
            return [[top]]
        if source and self.below(top, source):
            copy = next(c for s, c, k in self.w.copies if s == source and k == "snapshot" and self.below(place, c))
            inside = copy + top[len(source):]
            if self.below(place, inside):
                return [[top, *self.path(inside, place)]]
        return []

    def over_nfs(self, place: str, source: str, last: int) -> bool:
        server = place.split(":")[0]
        for s in self.has["session"]:
            h = self.w.hosts[s.host]
            for _, top in h.mounts:
                if top.split(":")[0] != server or h.name == server:
                    continue
                for path in self.paths(top, place, source):
                    rules = [self.rule(h, v) for v in {self.volume(p) for p in path}]
                    trusted = all(r and "sys" in r.read for r in rules)
                    ticket = all(r and r.read for r in rules) and s.password
                    if (trusted or ticket) and self.walks(path, s.uid, s.gids, last if path[-1] == place else 1):
                        return True
        for name in self.has["root"] & set(self.w.hosts):
            for v in {self.volume(place), *(v for v in self.w.volumes if self.below(v, place) and last == 1)} - {None}:
                rule = self.rule(self.w.hosts[name], v)
                bottom = place if self.below(place, v) else v
                if rule and "sys" in rule.read and bottom in self.w.folders and (rule.root or self.some_number(self.w.folders[bottom], last)):
                    return True
        return False

    def some_number(self, node: Folder, bit: int) -> bool:
        """Root on a trusted computer tries every number. 0 is turned into nobody by the server."""
        uids = {node.uid, 65533, *(u for u, _ in node.users)} - {0}
        gids = {node.gid, *(g for g, _ in node.groups)} - {0}
        return any(self.may(node, u, frozenset(g), bit) for u in uids for g in [(), *((x,) for x in gids)])

    def on_server(self, server: str, place: str, last: int) -> bool:
        path = [p for p in self.path(f"{server}:", place)[1:] if p in self.w.folders]
        return place in path and any(s.host == server and self.walks(path, s.uid, s.gids, last) for s in self.has["session"])

    def over_smb(self, server: str, place: str, source: str, last: int) -> bool:
        for share, top in {(n, p) for s, n, p, *_ in self.w.shares if s == server}:
            entries = [(who, kind, allow) for s, n, p, who, kind, allow in self.w.shares if (s, n, p) == (server, share, top)]
            for realm, name in self.has["password"]:
                h = self.w.hosts[server]
                if not self.awake(h, name) or realm not in ("", server) or not self.same(h, realm, name):
                    continue
                hits = [allow for who, kind, allow in entries if kind == "everyone" or (who == name if kind == "account" else who in self.group_names(h, name))]
                if hits and all(hits) and any(self.walks(p, self.entry(h, name)[0], self.gids(h, name), last if p[-1] == place else 1) for p in self.paths(top, place, source)):
                    return True
        return False

    def look_at_files(self) -> None:
        for place, _, locked, print_, opens in self.w.secrets:
            if locked or not self.reads(place, 4):
                continue
            if print_:
                self.get("key", print_)
            if opens and opens.startswith("account:"):
                if ("", opens[8:]) not in self.w.locked:      # a password that was written down before the account was locked
                    self.get("password", ("", opens[8:]))
            elif opens:
                self.get("rules", opens[7:])

    def use_services(self) -> None:
        for host, _, gives, places in self.w.services:
            for place in places:
                self.get("holds", place)
            if gives == "root":
                self.get("root", host)

    # -- the directory

    def change_directory(self) -> None:
        for who, kind, what, name in self.w.changes:
            for realm, me in list(self.has["password"]):
                if realm or not self.alive(me) or not self.means(who, kind, me):
                    continue
                names = list(self.w.accounts) if name == "*" else [me] if name == "self" else [name]
                if what == "group":
                    self.get("edit", ("group", name))
                elif what == "number":
                    for n in names:
                        self.get("edit", ("number", n))
                else:
                    for n in names:
                        self.get("password" if what == "password" else "home", ("", n))


def play(w: World, person: str, home: str) -> list[Play]:
    """Everything one person can end up with. A change in the directory gives a new world, and the person goes on in it."""
    plays, seen, todo = [], set(), [(w, {}, frozenset(), None)]
    while todo:
        world, known, joined, number = todo.pop()
        p = Play(world, person, home, known, before=w).run()
        plays.append(p)
        mine = [person]
        if home:         # somebody from one computer's own list uses the accounts whose passwords turned up, and a group that names this name counts there too
            mine = sorted({n for realm, n in p.has["password"] if not realm} | ({person} & set(w.accounts)))
        keep = {k: frozenset(v) for k, v in p.has.items() if k not in ("session", "own")}
        for new_joined, new_number in _edits(w, p, joined, number, bool(home)):
            key = new_joined, new_number, tuple(sorted((k, v) for k, v in ((k, tuple(sorted(map(str, v)))) for k, v in keep.items())))
            if key not in seen:
                seen.add(key)
                todo.append((_edited(w, mine, new_joined, new_number), keep, new_joined, new_number))
    return plays


def _edits(w: World, p: Play, joined: frozenset, number: tuple | None, home: bool):
    groups = {n for what, n in p.has["edit"] if what == "group"}
    groups = set(w.groups) if "*" in groups else groups & set(w.groups)
    for size in range(1, len(groups) + 1):
        for some in combinations(sorted(groups), size):
            if joined < frozenset(some) or not joined:
                yield frozenset(some), number
    if not home and ("number", p.person) in p.has["edit"] and number is None:
        uids = {n.uid for n in w.folders.values()} | {u for n in w.folders.values() for u, _ in n.users} | {49999, w.accounts[p.person][0]}
        for uid in uids - {0}:
            for gid in {w.accounts[p.person][1], *(g[0] for g in w.groups.values())}:
                yield joined, (uid, gid)


def _edited(w: World, mine: list[str], joined: frozenset, number: tuple | None) -> World:
    groups = {g: (gid, sorted({*people, *mine}) if g in joined else people, inner) for g, (gid, people, inner) in w.groups.items()}
    return replace(w, groups=groups, accounts={**w.accounts, **({mine[0]: number} if number else {})})


def truth(w: World, only: str = "") -> dict[str, set[str]]:
    """data -> everybody who can reach it, by the names that the answer uses."""
    out: dict[str, set[str]] = {d["id"]: set() for d in w.data}
    for label, name, home in people(w):
        if only and label != only or not begins(w, name, home):
            continue
        plays = play(w, name, home)
        for d in w.data:
            if any(p.reads(place) for p in plays for place in d["places"]):
                out[d["id"]].add(label)
    return out


def entries(w: World, name: str, home: str) -> list[tuple[str, str]]:
    """Every list that holds this account: the same name with the same number."""
    uid = w.hosts[home].local[name][0] if home else w.accounts.get(name, (None,))[0]
    return [(h.name, name) for h in w.hosts.values() if name in h.local and h.local[name][0] == uid] + ([("", name)] if name in w.accounts and w.accounts[name][0] == uid else [])


def begins(w: World, name: str, home: str) -> bool:
    """Does anybody use this account at all? With a password that opens it somewhere, or with a key."""
    mine = entries(w, name, home)
    with_password = any(e not in w.locked and (e[0] or name not in w.disabled) for e in mine)
    p = Play(w, "", "")
    return with_password or any(account == name and not command and p.same(h, home, name) and p.awake(h, name) for h in w.hosts.values() for account, _, _, command in h.keys)


def if_given(w: World) -> dict[str, set[str]]:
    """data -> the locked accounts that could reach it, if somebody gave this one account a password and a key."""
    out: dict[str, set[str]] = {d["id"]: set() for d in w.data}
    now, nobody = truth(w), Play(w, "", "")
    for label, name, home in people(w):
        mine = {e for e in entries(w, name, home) if e in w.locked}
        if mine:
            shut = [n for n, h in w.hosts.items() if nobody.same(h, home, name) and not any(e not in w.locked and (e[0] == n or not e[0] and name not in w.disabled) for e in entries(w, name, home))]
            hosts = {n: replace(h, keys=[*h.keys, (name, f"SHA256:new {name}", None, None)]) if n in shut else h for n, h in w.hosts.items()}
            for d, who in truth(replace(w, locked=w.locked - mine, hosts=hosts), label).items():
                out[d] |= who - now[d]
    return out


def people(w: World) -> list[tuple[str, str, str]]:
    """label, name, the computer whose own files hold the account ("" for the directory). One account may be known in both."""
    awake_somewhere = {n for h in w.hosts.values() for n, (uid, _) in h.local.items() if w.accounts.get(n, (None,))[0] == uid}
    out = [(n, n, "") for n in w.accounts if n not in w.disabled or n in awake_somewhere]
    places: dict[tuple[str, int], list[str]] = {}
    for h in w.hosts.values():
        for name, (uid, _) in h.local.items():
            if name != "root" and w.accounts.get(name, (None,))[0] != uid:
                places.setdefault((name, uid), []).append(h.name)
    names = [n for n, _ in places]
    for (name, uid), hosts in places.items():
        alone = len(hosts) == 1 or name in w.accounts or names.count(name) > 1
        out.append((f"{name} at {hosts[0]}" if alone else name, name, hosts[0]))
    return out


def on_list(w: World, data: dict) -> set[str]:
    """The owner's list and the administrators, read by hand: group:NAME and account:NAME in the directory."""
    p, out = Play(w, "", ""), set()
    for entry in (*data["may"], *w.administrators):
        kind, _, name = entry.partition(":")
        out |= {n for n in w.accounts if (n == name if kind == "account" else name in {g for g, (gid, _, _) in w.groups.items() if gid in p.gids(None, n)})}
    return out


# ---- random companies --------------------------------------------------------------------------------------------


NAMES = ["asha", "bela", "cyra", "deno", "edda", "femi", "gorm"]
GROUPS = ["hr", "ops", "lab", "staff"]


def some_world(seed: int) -> World:
    """A small company with a bit of everything, careless enough that ways exist and careful enough that many do not."""
    r = random.Random(seed)
    w = World()
    count = r.randrange(4, len(NAMES) + 1)
    w.groups = {g: (200 + i, [], []) for i, g in enumerate(GROUPS)}
    w.accounts = {n: (1000 + i, r.choice([100, 100, 200 + r.randrange(4)])) for i, n in enumerate(NAMES[:count])}
    for g in GROUPS:
        w.groups[g] = (w.groups[g][0], r.sample(NAMES[:count], r.choice([0, 1, 1, 2])), [r.choice(GROUPS)] if r.random() < 0.25 else [])
    w.groups["users"] = (100, [], [])
    w.disabled = {n for n in NAMES[:count] if r.random() < 0.06}
    w.noshell = {n for n in NAMES[:count] if r.random() < 0.05}
    for i, name in enumerate(["files01", "pc1", "pc2", "node1"][:r.choice([3, 4, 4])]):
        w.hosts[name] = _some_host(r, w, name, i)
    _some_storage(r, w)
    _some_systems(r, w)
    _some_windows(random.Random(seed + 1_000_000), w)
    _some_locks(random.Random(seed + 2_000_000), w)
    for d in w.data:
        d["may"] = [f"group:{r.choice(GROUPS)}"] + ([f"account:{r.choice(list(w.accounts))}"] if r.random() < 0.5 else [])
    return w


def _some_locks(r: random.Random, w: World) -> None:
    """In two of three companies some accounts are locked: in the directory, in the files of a computer, or in both."""
    if r.random() < 0.67:
        w.locked = {("", n) for n in w.accounts if r.random() < 0.25} | {(h.name, n) for h in w.hosts.values() for n in h.local if n != "root" and r.random() < 0.5}


def _some_host(r: random.Random, w: World, name: str, i: int) -> Host:
    h = Host(name, f"10.20.{i % 2}.{10 + i}", server=name == "files01", local={"root": (0, 0)}, groups={"root": (0, [])})
    names, one = list(w.accounts), lambda: r.choice(list(w.accounts))
    if r.random() < 0.3:
        who = one()
        h.local[who] = r.choice([w.accounts[who], w.accounts[one()], (1500 + i, 100)])
    if r.random() < 0.2:
        h.local["temp"] = (r.choice([1600, 1600 + i]), 100)
    if r.random() < 0.2:
        h.groups[r.choice(["hr", "local"])] = (r.choice([200, 201, 300]), r.sample(names, 1))
    h.password, h.key = r.random() < 0.7, r.random() < 0.8
    h.root = r.choice(["no", "no", "yes", "prohibit-password"])
    h.lists = {"allow_groups": r.sample(GROUPS, r.choice([1, 2])) if r.random() < 0.4 else None, "deny_users": [one()] if r.random() < 0.15 else None,
               "allow_users": r.sample(names, 2) + r.sample(["a*", "?ela"], 1) if r.random() < 0.15 else None, "deny_groups": [r.choice(GROUPS)] if r.random() < 0.1 else None}
    if name == "files01":
        h.lists["allow_groups"] = [r.choice(["ops", "nobody-here"])]
        w.groups.setdefault("nobody-here", (299, [], []))
    if r.random() < 0.3:
        h.gate = [(r.random() < 0.7, [one()] if r.random() < 0.5 else [], [r.choice(GROUPS)] if r.random() < 0.6 else [], False) for _ in range(r.choice([1, 2]))] + ([(False, [], [], True)] if r.random() < 0.7 else [])
    h.sudo.append(("ops", "group", "root", False, False))      # one harmless rule, which shows that the computer asks the directory
    for _ in range(r.choice([0, 0, 1, 1, 2])):
        kind = r.choice(["account", "group", "group"])
        h.sudo.append((one() if kind == "account" else r.choice(GROUPS), kind, r.choice(["root", "root", one()]), r.random() < 0.6, r.random() < 0.85))
    for n in names:
        if r.random() < 0.3:
            h.keys.append((n, f"SHA256:{n}", r.choice([None, None, None, ["10.20.0.0/24"]]), "/bin/true" if r.random() < 0.1 else None))
    return h


def _some_folder(r: random.Random, w: World) -> Folder:
    uids, gids = [0, *(u for u, _ in w.accounts.values())], [100, 200, 201, 202, 203]
    node = Folder(r.choice(uids), r.choice(gids), r.choice([0o750, 0o750, 0o2770, 0o700, 0o755, 0o751, 0o710, 0o705, 0o770]))
    if r.random() < 0.25:
        node.users, node.groups = [(r.choice(uids[1:]), r.choice([0, 5, 7]))] if r.random() < 0.6 else [], [(r.choice([g for g in gids if g != node.gid]), r.choice([0, 1, 5]))] if r.random() < 0.6 else []
        node.group_obj, node.mask = node.mode >> 3 & 7, r.choice([0, 5, 7, 7, 1])
        node.mode = node.mode & 0o7707 | node.mask << 3
    return node


def _some_rules(r: random.Random, w: World) -> list[Rule]:
    clients = ["pc1", "pc2", "node1.corp.example", "10.20.0.12", "@lab-machines", "10.20.1.11/32"]
    clients = [c for c in clients if c[0] == "@" or c[0] == "1" and any(h.address == c.split("/")[0] for h in w.hosts.values()) or c.split(".")[0] in w.hosts]
    return [Rule(r.sample(clients, min(len(clients), r.choice([1, 1, 2]))), r.choice([["sys"], ["sys"], ["sys", "krb5"], ["krb5p"], []]), r.random() < 0.1) for _ in range(r.choice([1, 2, 3]))]


def _some_storage(r: random.Random, w: World) -> None:
    w.netgroups = {"lab-machines": ([h for h in ("pc1", "node1") if r.random() < 0.6 and h in w.hosts] or ["pc1"], ["more"] if r.random() < 0.3 else []), "more": (["pc2"], ["lab-machines"])}
    for v in ("projects", "homes"):
        w.volumes[f"files01:/{v}"] = (v, r.random() < 0.4, False)
        w.exports["files01", v] = _some_rules(r, w)
        w.folders[f"files01:/{v}"] = _some_folder(r, w) if r.random() < 0.4 else Folder(0, 100, 0o755)
    for i, name in enumerate(["hr", "design"]):
        place = f"files01:/projects/{name}"
        w.folders[place] = _some_folder(r, w)
        if r.random() < 0.5:
            w.folders[f"{place}/new"] = _some_folder(r, w)
            place = f"{place}/new" if r.random() < 0.5 else place
        w.data.append({"id": name, "title": name.title(), "owner": "asha", "places": [place], "may": ["group:hr"]})
        w.folders[f"files01:/homes/box{i}"] = _some_folder(r, w)
    w.data = w.data[:r.choice([1, 2])]
    tops = ["files01:/projects", "files01:/projects", "files01:/projects/hr", "files01:/projects/design", *(p for p in w.folders if p.endswith("/new"))]
    for h in w.hosts.values():
        if not h.server:
            h.mounts = [(f"/m{i}", p) for i, p in enumerate(sorted({r.choice(tops) for _ in range(r.choice([0, 1, 2]))} | ({"files01:/homes"} if r.random() < 0.5 else set())))]
    for source, copy, kind in (("files01:/projects", "files01:/projects/.snapshot/old", "snapshot"), ("files01:/projects", "files01:/homes/mirror", "mirror"), ("files01:/projects/hr", "files01:/vault/hr", "backup")):
        if r.random() < 0.3:
            _some_copy(r, w, source, copy, kind)
    if r.random() < 0.3:
        who, kind = r.choice([("hr", "group"), ("users", "group"), (r.choice(list(w.accounts)), "account"), ("everyone", "everyone")])
        w.shares = [("files01", "work", r.choice(tops), who, kind, True)]
        w.shares += [(*w.shares[0][:3], r.choice(list(w.accounts)), "account", False)] if r.random() < 0.4 else []
    if any(w.volumes[v][1] for v in w.volumes) and not any(c[2] == "snapshot" for c in w.copies):
        w.volumes = {p: (e, False, c) for p, (e, _, c) in w.volumes.items()}
    if w.volumes["files01:/homes"][1]:
        w.volumes["files01:/homes"] = ("homes", False, False)


def _some_copy(r: random.Random, w: World, source: str, copy: str, kind: str) -> None:
    w.copies.append((source, copy, kind))
    for place, node in list(w.folders.items()):
        if (place == source or place.startswith(source + "/")) and ".snapshot" not in place:
            w.folders[copy + place[len(source):]] = _some_folder(r, w) if r.random() < 0.5 else replace(node)
    if kind == "backup":
        w.volumes["files01:/vault"] = ("vault", False, r.random() < 0.4)
        w.exports["files01", "vault"] = _some_rules(r, w)
        w.folders["files01:/vault"] = Folder(0, 100, 0o755)


def _some_windows(r: random.Random, w: World) -> None:
    """In half of the companies: a Windows server with one share, a folder with pay data in it, lists that deny, groups in groups, and SIDs that nobody knows."""
    if r.random() < 0.5:
        return
    person, group = lambda: f"S-1-5-21-7-{r.choice(list(w.accounts.values()))[0]}", lambda: f"S-1-5-21-8-{r.choice(list(w.groups.values()))[0]}"
    one = WindowsServer("win01", "10.20.3.30")
    one.groups = {"Administrators": ("S-1-5-32-544", [r.choice([person, group])()] if r.random() < 0.4 else []), "Readers": ("S-1-5-21-9-1005", [person(), group()] if r.random() < 0.6 else [])}
    anybody = lambda: r.choice([person, group, group, lambda: "S-1-5-21-9-1005", lambda: "S-1-1-0", lambda: "S-1-5-11"])()  # noqa: E731
    top = "win01:/D:/Office"
    one.shares = [("office", top, [(True, r.choice(["S-1-1-0", "S-1-1-0", anybody()]))] + ([(False, person())] if r.random() < 0.2 else []))]
    for place in (top, f"{top}/Pay"):
        rows = [Entry(False, r.choice([person, group, lambda: "S-1-5-32-546"])(), r.random() < 0.8) for _ in range(r.choice([0, 0, 1]))]
        rows += [Entry(True, r.choice([anybody, anybody, lambda: "S-1-3-0", lambda: "S-1-5-21-66-66"])(), r.random() < 0.8, r.random() < 0.9) for _ in range(r.choice([0, 1, 2]))]
        above = [Entry(e.allow, e.sid, e.read, e.files, True) for e in one.folders.get(top, []) if r.random() < 0.7] if place != top else []
        one.folders[place] = [*rows, *above, Entry(True, "S-1-5-18"), Entry(True, "S-1-5-32-544")]
    w.windows[one.name] = one
    w.data.append({"id": "pay", "title": "Pay", "owner": "asha", "places": [f"{top}/Pay"], "may": ["group:hr"]})


def _some_systems(r: random.Random, w: World) -> None:
    one, hosts = lambda: r.choice(list(w.accounts)), list(w.hosts)
    clients = [h for h in hosts if h != "files01"]
    whom = lambda: r.choice([(one(), "account"), (r.choice(GROUPS), "group")])  # noqa: E731
    for system, kind in (("vm-manager", "hypervisor"), ("tape", "backup"), ("filer-console", "storage"), ("pusher", "configuration"), ("ipmi", "management_controller")):
        if r.random() < 0.15:
            w.systems.append((system, kind, [r.choice(hosts)] if r.random() < 0.6 else [], ["files01:/projects/hr"] if kind in ("backup", "storage") and r.random() < 0.5 else [], r.random() < 0.3))
            if not any(w.systems[-1][2:]):
                w.systems[-1] = (system, kind, ["pc1"], [], False)
            w.admins.append((system, *whom(), r.random() < 0.5))
    if r.random() < 0.3:
        who, kind = whom()
        w.queues = [("batch", "short", [who] if kind == "account" else [], [who] if kind == "group" else [], r.random() < 0.3, r.sample(clients, r.choice([1, 2])))]
    for i in range(2):
        if r.random() < 0.3:
            place = f"files01:/homes/box{i}/found"
            who = one()
            w.folders[place] = Folder(w.accounts[who][0], 100, r.choice([0o600, 0o644, 0o640]))
            w.secrets.append((place, "private key", r.random() < 0.3, f"SHA256:{who}", None) if r.random() < 0.6 else (place, "password", False, None, r.choice([f"account:{who}", *(f"system:{s[0]}" for s in w.systems)])))
    if r.random() < 0.08:
        w.services.append(("files01", 873, "files", [r.choice(["files01:/homes/box0", "files01:/projects/hr"])]))
    if r.random() < 0.3:
        who, kind = whom()
        what = r.choice(["group", "number", "password", "home"])
        w.changes.append((who, kind, what, {"group": r.choice(GROUPS), "number": r.choice(["self", "*", one()]), "password": one(), "home": one()}[what]))
