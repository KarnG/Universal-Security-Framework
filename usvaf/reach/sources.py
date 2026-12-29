"""Reads the tables one by one and says what each fact offers to whom: accounts, computers, systems, changes, keys."""
from __future__ import annotations

from collections import defaultdict

from usvaf.reach.doors import Exports, Logins
from usvaf.reach.names import ANY, NUMBER, Computers, Group, Names, Question, Some
from usvaf.reach.rights import ANY_NUMBER, Gate, doubt, names_look, switch
from usvaf.reach.steps import Hat, Joiner, Offer
from usvaf.reach.tables import Row, Tables
from usvaf.reach.walk import EVERYBODY

KIND_WAY = {"storage": "storage_admin", "hypervisor": "hypervisor", "backup": "backup", "configuration": "config_server",
            "management_controller": "management_controller", "scheduler": "job"}
HOLDS_FILES = {"storage", "backup"}
ROOT, NOTHING = {"root", "ALL", "all", "0", "#0"}, {"nothing", "version", "banner"}


class Sources:
    def __init__(self, tables: Tables, listed: dict[str, list[str]], none_here: set[str]):
        self.tables, self.rows, self.gaps, self.loose = tables, tables.rows, tables.gaps, tables.loose
        self.repairs: dict[str, dict] = {}
        self.computers = Computers(tables)
        self.names = Names(tables, self.computers)
        self.none_here = none_here
        self.asked = self._asked()
        self._meet()
        self.names.seal({*self.computers.order, *self._hosts()}, self._numbers())
        self._leaves(listed)
        self.exports = Exports(tables, self.computers, {r["about"] for r in self.rows["asked"] if r["way"] == "client_root" and r["state"] == "none"})
        self.logins = Logins(tables, self.computers, self.names, lambda host: self.was_asked("sudo_keys", host))
        self.join = Joiner(self.logins)
        self.maps: list[str] = []
        self.shells = {self.computers.find(r["host"]) for part in (self.rows, self.gaps) for n in ("ssh_rule", "gate", "key_login", "becomes") for r in part[n] if r.get("host")}

    # ---- what was asked, and every name that a row mentions ----

    def _asked(self) -> dict[tuple[str, str], str]:
        """(kind, about) -> state. The worst state counts when two answers differ."""
        worst = {"no": 2, "asked": 1, "none": 0}
        out: dict[tuple[str, str], str] = {}
        for row in (*self.rows["asked"], *(r for r in self.gaps["asked"] if r.get("way"))):
            state = "no" if "gap" in row else row["state"]
            if state not in worst:
                self.loose["unknown words"].add(f"asked: state {state[:40]}")
                state = "no"
            key = row["way"], self.computers.find(row.get("about") or "*")
            out[key] = max(state, out.get(key, "none"), key=worst.__getitem__)
        return out

    def was_asked(self, way: str, host: str) -> bool:
        """Somebody says that this list of this computer was read, or that there is none."""
        return any(self.asked.get((way, about), "no") != "no" for about in (host, "*"))

    def _hosts(self) -> set[str]:
        t = self.rows
        return {self.computers.find(r["host"]) for n in ("ssh_rule", "gate", "key_login", "becomes", "mount") for r in t[n]} | {
            self.computers.find(h) for r in (*t["job"], *t["runs"]) for h in r.get("hosts") or ()}

    def _numbers(self) -> set[int]:
        rows = self.rows["rights"]
        return ({r["uid"] for r in rows} | {pair[0] for r in rows for pair in r.get("users") or () if isinstance(pair, (list, tuple))}) - {0, 65534}

    def _meet(self) -> None:
        """Look every name up once, so that a name without an account becomes somebody unknown before anybody is counted."""
        t, host, who = self.rows, lambda r: f"host:{self.computers.find(r['host'])}", self.names.who
        for row in t["key_login"]:
            who(host(row), row["account"])
        for row in t["ssh_rule"]:
            for name in (*(row.get("allow_users") or ()), *(row.get("deny_users") or ())):
                if not {"*", "?"} & set(name):
                    who(host(row), name.partition("@")[0])
        for row in t["gate"]:
            for name in row.get("who") or ():
                who(host(row), name)
        for row in t["becomes"]:
            if row["as"] not in ROOT:
                who(host(row), row["as"])
        for row in t["job"]:
            for h in row["hosts"]:
                for name in row.get("who") or ():
                    who(f"host:{self.computers.find(h)}", name)
        for name in ("becomes", "share", "admin", "may_change"):
            for row in t[name]:
                self.names.meant(self._realm(name, row), row["who"], row["kind"])
        for row in t["may_change"]:
            if row["what"] in ("password", "home", "number") and row["name"] not in ("*", "self"):
                who(self.names.realm(row["realm"]), row["name"])
        for row in t["secret"]:
            if (row.get("opens") or "").startswith("account:"):
                self._opened(row["opens"])
        self.names._cache = {k: v for k, v in self.names._cache.items() if k[0] in ("ghost", "mentions") or k == "mentions"}

    def _realm(self, table: str, row: Row) -> str:
        if table == "may_change":
            return self.names.realm(row["realm"])
        if row.get("realm"):
            return self.names.realm(row["realm"])
        host = self.computers.find(row.get("host") or row.get("server") or row.get("system") or "")
        return f"host:{host}" if host in self.computers.order or table == "becomes" else ANY

    def _leaves(self, listed: dict[str, list[str]]) -> None:
        """For every group that opens a folder of a data set: who sits in it directly and is on no list for it."""
        inside: dict[Group, int] = defaultdict(int)
        excused = self.listed(listed.get("administrators", [])).maybe
        for name, entries in listed.items():
            if name.startswith("/places/"):
                continue
            allowed = self.listed(entries).maybe | excused
            for place in listed.get(f"/places/{name}", ()):
                for group in self._groups_on(place):
                    inside[group] |= allowed
        for group, allowed in inside.items():
            out = self.names.direct.get(group, (0, ()))[0] & ~allowed & self.names.real
            if out:
                self.names.out[f"leave:{group[0]}/{group[1]}"] = out
                people = self.names.list(out)
                self.repair(f"leave:{group[0]}/{group[1]}", f"Take {'one account that is' if len(people) == 1 else f'{len(people)} accounts that are'} on no list out of the group {group[1]}: {', '.join(people[:8])}"
                            + (" ..." if len(people) > 8 else ""), "They lose everything else that this group gives them.", group[0])

    def _groups_on(self, place: str) -> set[Group]:
        """All groups that a folder of this data, or of a copy, lets in by number."""
        found = set()
        path = place.partition(":")[2].rstrip("/") + "/"
        for row in self.rows["rights"]:
            other = row["place"].partition(":")[2].rstrip("/") + "/"
            if place.startswith(row["place"]) or row["place"].startswith(place) or other.endswith(path) or path.endswith(other):
                gids = {row["gid"], *(p[0] for p in row.get("groups") or () if isinstance(p, (list, tuple)))}
                found |= {g for (realm, gid), names in self.names.named.items() if gid in gids for n in names for g in self.names.inside((realm, n))}
        return found

    def listed(self, entries: list) -> Some:
        """The people behind the owner's list: group:NAME, account:NAME, account:NAME at COMPUTER."""
        bits, perhaps, open_ = 0, 0, []
        for entry in entries:
            kind, _, name = str(entry).partition(":")
            name, _, host = name.partition(" at ")
            realms = [f"host:{self.computers.find(host)}"] if host else [*self.names.dirs, *sorted(r for r in self.names.account if r.startswith("host:"))]
            hits = 0
            if kind == "group":
                near = [r for r in realms if (r, name) in self.names.direct]
                for realm in [r for r in near if r in self.names.dirs] or near:
                    some = self.names.group_named(realm, name)
                    hits, perhaps, open_ = hits | some.sure, perhaps | some.maybe, open_ + list(some.open)
            else:
                near = [r for r in realms if name in self.names.account.get(r, ())]
                for realm in [r for r in near if r in self.names.dirs] or near:
                    hits |= self.names.account[realm][name]
            if not near:
                self.loose["names on the owner's list that nobody has read"].add(str(entry)[:200])
            bits |= hits
        return Some(bits, bits | perhaps, tuple(dict.fromkeys(open_)))

    # ---- small helpers ----

    def repair(self, key: str, text: str, breaks: str, system: str) -> str:
        self.repairs.setdefault(key, {"text": text, "breaks": breaks, "system": system})
        return key

    def ask(self, text: str, at: str, way: str = "", plain: bool = False) -> Gate:
        return doubt(self.names, Question(text, at, way, plain))

    def people(self, realm: str, who: str, kind: str, repair: str = "", asleep: bool = False) -> Gate:
        """Everybody whom a row means, as long as the account is in use. sudo does not ask whether an account was switched off."""
        names, groups = self.names, set()
        if kind != "account":
            by_name = [*((r, who) for r in names.order(realm)), *names.groups_of(realm, who)] if kind != "number" else []         # `who` may be a SID
            gids = {g for n in by_name for g in names.gids.get(n, ())} | ({int(who)} if kind == "number" and who.isdigit() else set())
            same = [(r, n) for r in names.order(realm) for gid in gids for n in names.named.get((r, gid), ())]
            groups = {i for g in {*by_name, *same} for i in names.inside(g)} | {(NUMBER, str(gid)) for gid in gids} | {ANY_NUMBER}
        leaves = {f"leave:{r}/{n}" for r, n in groups} & set(names.out)
        used = names.all if asleep else names.in_use(realm)

        def decide(look) -> Some:
            if repair and repair in look.off:
                return Some(0, 0)
            some = names.meant(realm, who, kind, names_look(look))
            return Some(some.sure & used, some.maybe & used, some.open)
        return Gate(decide, frozenset({repair, *leaves} - {""}), frozenset(groups))

    def give(self, needs: tuple[str, ...], gives: str | Hat, way: str, text: str, row: Row | None = None, *gates: Gate) -> None:
        self.join.step(needs, gives, way, text, (row,) if row else (), gates)

    # ---- tables ----

    def read(self) -> None:
        self._jobs()
        self._sudo()
        self._two_with_one_name()
        self._changes()
        self._systems()
        self._keys()
        self._open()
        self._perhaps_one()

    def _perhaps_one(self) -> None:
        """Two names that may be one computer: whoever rules the first may then rule the second."""
        for pair in self.computers.perhaps:
            for a, b in (pair[:2], pair[1::-1]):
                gate = self.ask(f"Are {pair[0]} and {pair[1]} one computer? {pair[2][:1].upper()}{pair[2][1:]}. Say so with `same_as` in targets.yaml, or set them apart with `zone`.", b, "client_root")
                for power in ("root", "ctl"):
                    self.give((f"{power}:{a}",), f"{power}:{b}", "client_root", f"rules {a}, which may be {b}", None, gate)

    def _jobs(self) -> None:
        for row in self.rows["job"]:
            name = f"{row['scheduler']}/{row['queue']}"
            key = self.repair(f"queue:{name}", f"Limit the queue {row['queue']} of {row['scheduler']} to the people who need it", "Jobs of everybody else in this queue.", row["scheduler"])
            for host in {self.computers.find(h) for h in row["hosts"]}:
                self.join.jobs[host].append((self._submitters(row, host, key), row["scheduler"], row))
                self.join.cluster[row["scheduler"]].add(host)
        for row in self.gaps["job"]:
            for host in {self.computers.find(h) for h in row.get("hosts") or self.computers.order}:
                gate = self.ask(f"Who may run jobs on {host}? {row['gap']}", host, "job")
                self.join.jobs[host].append((gate, row.get("scheduler") or "a scheduler", {**row, "queue": row.get("queue") or "a queue"}))
        for scheduler, hosts in self.join.cluster.items():
            for host in hosts:
                self.give((f"root:{host}",), f"root in {scheduler}", "job", f"root on {host} starts jobs of {scheduler} as anybody")
        for host, jobs in list(self.join.jobs.items()):
            for gate, scheduler, row in jobs:
                hat = Hat(f"anybody in {scheduler}/{row['queue']}@{host}", self.names.all, "session", host, (gate,))
                if scheduler in self.join.cluster:
                    self.give((f"root in {scheduler}",), hat, "job", f"has a program on {host} as somebody who may use {row['queue']}", row)

    def _submitters(self, row: Row, host: str, key: str) -> Gate:
        realm, known = f"host:{host}", self.names.at(host)
        parts = [self.people(realm, "", "everyone", key)] if row["everyone"] else []
        parts += [self.people(realm, n, "account", key) for n in row.get("who") or ()] + [self.people(realm, n, "group", key) for n in row.get("groups") or ()]

        def decide(look) -> Some:
            sure, maybe, open_ = 0, 0, dict.fromkeys(known.open)
            for part in (p.under(look) for p in parts):
                sure, maybe = sure | part.sure, maybe | part.maybe
                open_.update(dict.fromkeys(part.open))
            return Some(sure & known.sure, maybe & known.maybe, tuple(open_))
        return Gate(decide, frozenset(r for p in parts for r in p.repairs), frozenset(g for p in parts for g in p.groups))

    def _sudo(self) -> None:
        for row in self.rows["becomes"]:
            host = self.computers.find(row["host"])
            if not row["full"] and not row.get("perhaps"):
                continue
            key = self.repair(f"sudo:{host}:{row['rule'][:200]}", f"Take back or limit the sudo rule \"{row['rule'][:120]}\" on {host}", "Work that is done through this rule.", host)
            who = self.people(f"host:{host}", row["who"], row["kind"], key, asleep=True)
            if not row["full"]:
                who = self._only_perhaps(who, Question(f"May {row['who'] or 'everybody'} become {row['as']} on {host}? {row['perhaps']}", host, "sudo_keys"))
            gives: str | Hat = f"root:{host}"
            if row["as"] not in ROOT:
                gives = self._session(self.names.who(f"host:{host}", row["as"]), host)
            self.join.offer(Offer(host, (who,), gives, "sudo_keys", f"becomes {row['as']} on {host} through the rule \"{row['rule'][:80]}\"", (row,), password=row["password"], own=f"host:{host}" if row["password"] else ""))
        for row in self.gaps["becomes"]:
            for host in [self.computers.find(row["host"])] if row.get("host") else self.computers.order:
                self._perhaps_root(host, row["gap"])
        for host in self.computers.order:
            if not self.was_asked("sudo_keys", host) and not self.was_asked("client_root", host):
                self._perhaps_root(host, "The sudo rules were not read.")

    def _two_with_one_name(self) -> None:
        """The computer's own account hides the directory's account of the same name, but many computers take the password of either."""
        names, root = self.names, self.names.by_uid.get(0, 0)
        for host in self.computers.order:
            gate = self.logins.gate(host, "password")
            for realm in names.order(f"host:{host}")[1:]:
                for theirs in sorted({t for t, own in names.swaps(host) if t in names.account[realm].values()}):
                    own = names._join(o for t, o in names.swaps(host) if t == theirs) & ~root
                    question = Question(f"Does {host} also take the password from {realm} for its own account {', '.join(names.list(theirs))}? The two have different numbers.", host, "sudo_keys", True)

                    def decide(look, theirs=theirs, own=own, gate=gate, question=question) -> Some:
                        some = gate.under(look)
                        return Some(0, theirs if some.maybe & own else 0, (question, *some.open))
                    if own:
                        self.join.offer(Offer("", (Gate(decide, gate.repairs, gate.groups),), self._session(own, host), "sudo_keys", f"signs in on {host}, which has an account of its own with this name", (), password=True, own=realm))

    @staticmethod
    def _only_perhaps(who: Gate, question: Question) -> Gate:
        """The same people, but none of them for certain."""
        return Gate(lambda look: Some(0, who.under(look).maybe, (question, *who.under(look).open)), who.repairs, who.groups)

    def _perhaps_root(self, host: str, why: str) -> None:
        self.join.offer(Offer(host, (self.ask(f"Who can become root on {host}? {why}", host, "client_root"),), f"root:{host}", "client_root", f"becomes root on {host}"))

    def _session(self, bits: int, host: str) -> Hat:
        return Hat(f"at:{'/'.join(self.names.list(bits))}@{host}", bits, "session", host)

    def _systems(self) -> None:
        kinds: dict[str, set[str]] = defaultdict(set)
        for row in self.rows["runs"]:
            system = self.computers.find(row["system"])
            if row.get("by_anybody_there"):
                for place in row.get("places") or ():
                    text = f"has a program on {system}, which may read {place}"
                    self.join.offer(Offer(system, (), f"holds:{self.computers.place(place)}", "storage_admin", text, (row,)))
                    self.give((f"root:{system}",), f"holds:{self.computers.place(place)}", "storage_admin", text, row)
                continue
            kinds[system].add(row["kind"])
            self._holds(system, row)
        for row in self.gaps["runs"]:
            if row.get("system"):
                system = self.computers.find(row["system"])
                way = KIND_WAY.get(row.get("kind") or "", "")
                if row.get("kind"):
                    kinds[system].add(row["kind"])
                named = [f"root:{self.computers.find(h)}" for h in row.get("hosts") or ()] + [f"holds:{p}" for place in row.get("places") or () for p in self._behind(place)]
                for gives in named or ["everything"]:
                    self.give((f"ctl:{system}",), gives, way, f"{system} may hold more", row, self.ask(f"What does {system} hold? {row['gap']}", system, way))
        led = set()
        for row in self.rows["admin"]:
            system = self.computers.find(row["system"])
            led.add(system)
            way = next((KIND_WAY[k] for k in sorted(kinds[system]) if k in KIND_WAY), "client_root")
            key = self.repair(f"admin:{system}:{row['kind']}:{row['who']}", f"Take the {row['kind']} {row['who']} off the administrators of {system}", f"{row['who']} can no longer look after {system}.", system)
            second = {True: switch("", Some(0, 0)), False: None}.get(row.get("second_factor"), self.ask(f"Does {system} ask administrators for a second factor?", system, way))
            who = self.people(self._realm("admin", row), row["who"], row["kind"], key)
            self.join.offer(Offer("", (who,), f"ctl:{system}", way, f"administers {system} ({row['how'][:80]})", (row,), password=True, own=self._realm("admin", row), second=second))
        for row in self.gaps["admin"]:
            if row.get("system"):
                system = self.computers.find(row["system"])
                led.add(system)
                self._perhaps_leads(system, kinds[system], row["gap"])
        for system in sorted(set(kinds) - led):
            ways = {KIND_WAY.get(k, "") for k in kinds[system]}
            if not any(self.asked.get((w, system)) in ("none", "asked") for w in ways):      # its list was read, and nobody stands there
                self._perhaps_leads(system, kinds[system], "No list of administrators was read.")
        for system in {*led, *kinds}:
            way = next((KIND_WAY[k] for k in sorted(kinds[system]) if k in KIND_WAY), "client_root")
            if system in self.computers.order:
                self.give((f"ctl:{system}",), f"root:{system}", way, f"rules the computer {system}")
                self.give((f"root:{system}",), f"ctl:{system}", way, f"root on {system} rules what it holds")

    def _perhaps_leads(self, system: str, kinds: set[str], why: str) -> None:
        way = next((KIND_WAY[k] for k in sorted(kinds) if k in KIND_WAY), "client_root")
        self.give((EVERYBODY,), f"ctl:{system}", way, f"administers {system}", None, self.ask(f"Who administers {system}? {why}", system, way))

    def _holds(self, system: str, row: Row) -> None:
        way = KIND_WAY.get(row["kind"])
        if not way:
            self.loose["unknown words"].add(f"runs: kind {row['kind'][:40]}")
            way = "config_server"
        text = f"{system} ({row['kind'].replace('_', ' ')}) holds"
        gives = "disk" if row["kind"] in HOLDS_FILES else "root"
        hosts = {self.computers.find(h) for h in row.get("hosts") or ()}
        if row.get("everything"):
            if row["kind"] in HOLDS_FILES and (row["kind"] == "backup" or system not in self.computers.order):
                self.give((f"ctl:{system}",), "everything", way, f"{text} everything", row)
            hosts |= set(self.computers.order) if row["kind"] not in HOLDS_FILES else {system}
            for server in self._strange_servers() if row["kind"] not in HOLDS_FILES else ():
                self.give((f"ctl:{system}",), f"{gives}:{server}", way, f"{text} {server}", row, self.ask(f"Does {system} hold {server} too? Nothing tells what kind of computer it is.", system, way))
        for host in sorted(hosts):
            self.give((f"ctl:{system}",), f"{gives}:{host}", way, f"{text} {host}", row)
        for place in row.get("places") or ():
            for one in self._behind(place):
                self.give((f"ctl:{system}",), f"holds:{one}", way, f"{text} {place}", row)
        if not hosts and not row.get("places") and not row.get("everything"):
            self.give((f"ctl:{system}",), "everything", way, text, row, self.ask(f"What does {system} hold? Nobody has listed it.", system, way))

    def _strange_servers(self) -> list[str]:
        """Names in front of folders of which no answer says what they are: no computer that was asked, and no system that holds files."""
        find, runs, admins = self.computers.find, (*self.rows["runs"], *self.gaps["runs"]), (*self.rows["admin"], *self.gaps["admin"])
        itself = {find(r["system"]) for r in runs if r.get("system") and find(r["system"]) in {find(h) for h in r.get("hosts") or ()}}         # what holds itself is a computer that serves files
        known = {*self.computers.order, *({find(r["system"]) for r in (*runs, *admins) if r.get("system")} - itself)}
        named = {self.computers.place(r["place"]).partition(":/")[0] for part in (self.rows, self.gaps) for n in ("rights", "access", "volume") for r in part[n] if ":/" in (r.get("place") or "")}
        return sorted(named - known)

    def _behind(self, place: str) -> list[str]:
        """The place, and what lies there from elsewhere: a folder of a computer may be a folder of a file server that is mounted there."""
        out = [self.computers.place(place)]
        host, _, path = out[0].partition(":")
        for row in self.rows["mount"]:
            at = row["at"].rstrip("/")
            if self.computers.find(row["host"]) == host:
                if f"{path}/".startswith(f"{at}/"):
                    out.append(self.computers.place(row["place"]).rstrip("/") + path[len(at):])
                elif f"{at}/".startswith(f"{path.rstrip('/')}/"):
                    out.append(self.computers.place(row["place"]))
        return out

    def _changes(self) -> None:
        for row in self.rows["may_change"]:
            self._change(row)
        for row in self.gaps["may_change"]:
            realm = self.names.realm(row.get("realm") or ANY)
            whose = (self.people(realm, row["who"], row["kind"]),) if row.get("who") and row.get("kind") else ()      # a gap that names somebody says nothing about the others
            self.join.offer(Offer("", (*whose, self.ask(f"Who may change accounts in {realm}? {row['gap']}", realm, "account_change")), self._anybody(realm), "account_change", f"changes an account of {realm}"))
        self._directory_servers()

    def _anybody(self, realm: str, what: str = "password") -> Hat:
        bits = 0
        for r in self.names.order(realm):
            for b in self.names.account.get(r, {}).values():
                bits |= b
        return Hat(f"{what} of anybody in {realm}", bits, "password" if what == "password" else "key")

    def _change(self, row: Row) -> None:
        realm, what, name = self.names.realm(row["realm"]), row["what"], row["name"]
        key = self.repair(f"change:{realm}:{what}:{name}:{row['kind']}:{row['who']}",
                          f"Do not let the {row['kind']} {row['who']} change {what} of {'everything' if name == '*' else name} in {realm}", "They have to ask an administrator for this change.", realm)
        who = self.people(realm, row["who"], row["kind"], key)
        text = f"may change {what} of {'everybody' if name == '*' else 'the own entry' if name == 'self' else name} in {realm} ({row['how'][:80]})"
        mine = name == "self" or (what == "number" and name != "*")

        def give(gives: str | Hat, *more: Gate) -> None:
            only_mine = mine and gives in ("number:own", f"join:{realm}/*")
            self.join.offer(Offer("", (who, *more), gives, "account_change", text, (row,), password=True, own=realm, mine=only_mine))
        whom = 0 if name in ("*", "self") else self.names.who(realm, name)
        if what == "group":
            self._regroup(realm, name, give)
        elif what in ("number", "account"):
            if name in ("*", "self") or what == "account":
                self.join.numbered.setdefault("number:own", self.names.all)
                give("number:own")
                if name == "self":
                    self.join.own_number.append(who)
            if name == "*":
                self.join.numbered["number:any"] = self._anybody(realm).accounts
                give("number:any")
            if whom and what == "number":
                self.join.numbered.setdefault("number:own", self.names.all)
                give("number:own", Gate(lambda look: Some(whom & self.names.real, whom)))
                self.join.numbered[f"number:{name}"] = whom
                give(f"number:{name}")
        elif what in ("password", "home"):
            if name != "self":
                how = "password" if what == "password" else "key"
                give(Hat(f"{what} of {name} in {realm}", whom, how) if whom else self._anybody(realm, what))
        elif what == "mounts":
            self.maps.append(realm)
            give(f"maps:{realm}")
            give(self._anybody(realm, "home"))
        else:
            self.loose["unknown words"].add(f"may_change: what {what[:40]}")
            give(self._anybody(realm), self.ask(f"What can {row['who']} change with \"{what[:60]}\" in {realm}?", realm, "account_change"))

    def _regroup(self, realm: str, name: str, give) -> None:
        if name in ("*", "self"):
            self.join.joinable |= {g for g in self.names.direct if g[0] == realm}
            give(f"join:{realm}/*")
        elif (realm, name) in self.names.direct:
            self.join.joinable.add((realm, name))
            give(f"join:{realm}/{name}")
        else:
            self.loose["groups that nobody has read"].add(f"{name} in {realm}")
            self.join.joinable |= {g for g in self.names.direct if g[0] == realm}
            give(f"join:{realm}/*", self.ask(f"Which group is {name} in {realm}? It can be changed, but it was not read.", realm, "account_change"))

    def _directory_servers(self) -> None:
        """Root on the computer that answers for a directory may well be able to change it. Nobody asked, so it is a question."""
        for realm in self.names.dirs:
            if self.asked.get(("account_change", realm)) == "none":
                continue
            for host in sorted({self.computers.find(r["at"]) for r in self.rows["account"] if self.names.realm(r["realm"]) == realm and r["at"]} & set(self.computers.order)):
                self.give((f"root:{host}",), self._anybody(realm), "account_change", f"changes accounts of {realm} on its server", None,
                          self.ask(f"Can root on {host} change accounts of {realm}?", host, "account_change", True))

    # ---- keys and other secrets, services without a login ----

    def _keys(self) -> None:
        found = {r.get("fingerprint") for r in self.rows["secret"] if r.get("fingerprint") and not r["locked"]}
        opens: dict[str, list[Row]] = defaultdict(list)
        for row in self.rows["key_login"]:
            opens[row["fingerprint"]].append(row)
        for print_, rows in sorted(opens.items()):
            accounts = {self.names.who(f"host:{self.computers.find(r['host'])}", r["account"]) for r in rows if not r.get("only_command")}
            if print_ not in found and len(accounts) < 2:
                continue
            for row in rows:
                if not row.get("only_command"):
                    self._key(print_, row)
            if len(accounts) > 1:
                gate = Gate(lambda look, a=accounts, p=print_, h=rows[0]["host"]: Some(0, self.names._join(a), (Question(f"Who holds the key {p}? It opens several accounts.", h, "sudo_keys"),)))
                self.give((EVERYBODY,), f"key:{print_}", "sudo_keys", f"holds the key {print_}", rows[0], gate)
        for print_ in sorted(p for p in found if p not in opens):
            self.loose["keys that open no account that was read"].add(print_)
        for row in self.rows["secret"]:
            self._secret(row)

    def _key(self, print_: str, row: Row) -> None:
        host = self.computers.find(row["host"])
        bits = self.names.who(f"host:{host}", row["account"])
        key = self.repair(f"key:{host}:{row['account']}:{print_}", f"Take the key {print_} off the list of {row['account']} on {host}", "Whoever signs in with this key.", host)
        gates = [switch(key, Some(self.names.real, self.names.all)), self.logins.gate(host, "key")]
        text = f"signs in on {host} as {row['account']} with this key"
        there = self._session(bits, host)
        if not row.get("only_from"):
            self.join.step((f"key:{print_}",), there, "sudo_keys", text, (row,), tuple(gates), bits)
            return
        near = [h for h in self.computers.order if any(self.exports._client(host, c)[0] >> self.computers.order[h] & 1 for c in row["only_from"] if not c.startswith("!"))]
        if any(c.startswith("!") for c in row["only_from"]):
            near = []
        for origin in near[:200]:
            self.join.step((f"key:{print_}", self.join.on(origin, frozenset())), there, "sudo_keys", f"{text}, from {origin}", (row,), tuple(gates), bits)
            self.join.step((f"key:{print_}", f"root:{origin}"), there, "sudo_keys", f"{text}, from {origin}", (row,), tuple(gates), bits)
        gates.append(self.ask(f"Who can start from {', '.join(row['only_from'])[:120]}? A key is accepted from there.", host, "sudo_keys"))
        self.join.step((f"key:{print_}",), there, "sudo_keys", text, (row,), tuple(gates), bits)

    def _secret(self, row: Row) -> None:
        """What a found secret opens. Where it lies is a place like any other, see targets."""
        place = self.computers.place(row["place"])
        if row["locked"]:
            return
        key = self.repair(f"secret:{place}", f"Remove the {row['kind']} from {place} and replace it", "Programs that use it need the new one.", place.partition(":")[0])
        gate = switch(key, Some(self.names.real, self.names.all))
        say = f"finds a {row['kind']} in {place}"
        if row.get("fingerprint"):
            self.give((f"file:{place}",), f"key:{row['fingerprint']}", "sudo_keys", say, row, gate)
        opens = row.get("opens") or ""
        if opens.startswith("account:"):
            self.give((f"file:{place}",), Hat(f"password of {opens[8:]}", self._opened(opens), "password", "", self._still_opens(opens)), "sudo_keys", say, row, gate)
        elif opens.startswith("system:"):
            self.give((f"file:{place}",), f"ctl:{self.computers.find(opens[7:])}", "sudo_keys", say, row, gate)
        elif not row.get("fingerprint"):
            self.loose["secrets of which nobody knows what they open"].add(place)

    def _opened(self, opens: str) -> int:
        name, _, host = opens.partition(":")[2].partition(" at ")
        return self.names.who(f"host:{self.computers.find(host)}" if host else ANY, name)

    def _still_opens(self, opens: str) -> tuple[Gate, ...]:
        """A password that somebody wrote down opens nothing once the account is locked."""
        host = opens.partition(" at ")[2]
        return (Gate(lambda look: self.names.with_password(f"host:{self.computers.find(host)}" if host else ANY)),) if self.logins.locked else ()

    def _open(self) -> None:
        for row in self.rows["open"]:
            host, gives = self.computers.find(row["host"]), row["gives"].lower()
            key = self.repair(f"service:{host}:{row['port']}", f"Close {row['service']} on {host} port {row['port']}, or ask for a login", "Programs that use it without a login.", host)
            gate = switch(key, Some(self.names.real, self.names.all))
            text = f"asks {row['service']} on {host} port {row['port']} without a login"
            for place in row.get("places") or ():
                self.give((EVERYBODY,), f"holds:{self.computers.place(place) if ':/' in place else f'{host}:{place}'}", "open_service", text, row, gate)
            if gives in ("root", "administration"):
                self.give((EVERYBODY,), f"ctl:{host}" if gives == "administration" else f"root:{host}", "open_service", text, row, gate)
            elif not row.get("places") and gives not in NOTHING:
                self.give((EVERYBODY,), f"root:{host}", "open_service", text, row, gate, self.ask(f"What does {row['service']} on {host} port {row['port']} give without a login?", host, "open_service"))
        for row in self.gaps["open"]:
            host = self.computers.find(row.get("host") or "a computer")
            self.give((EVERYBODY,), f"root:{host}", "open_service", f"asks a service on {host} without a login", row, self.ask(f"What does the service on {host} give without a login? {row['gap']}", host, "open_service"))
