"""Every way that ends at one place: mounted, shared, on the server itself, forged by root of a trusted computer, copied."""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass

from usvaf.reach.names import ANY, Question, Some
from usvaf.reach.rights import ANY_NUMBER, READ, SEARCH, Folder, Gate, Node, any_number, anybody, switch, windows_list
from usvaf.reach.sources import Sources
from usvaf.reach.steps import Offer, Window
from usvaf.reach.tables import Row
from usvaf.reach.walk import EVERYBODY

SNAPSHOT_NAMES = {".snapshot", ".snapshots", ".zfs", "snapshot", "~snapshot"}
MOST_COPIES = 2000


@dataclass(slots=True)
class Spot:
    """One place where the files of a goal lie: the original or a copy."""
    goal: str
    place: str
    way: str                         # the kind of way that this spot belongs to, "" for the original
    want: int
    gates: tuple[Gate, ...] = ()     # what must hold besides: snapshots are visible
    source: str = ""                 # a snapshot also shows up inside every folder below its source
    row: Row | None = None


def under(place: str, top: str) -> bool:
    return place == top or place.startswith(top.rstrip("/") + "/")


def between(top: str, bottom: str) -> list[str]:
    """Every folder from the top to the bottom, both included."""
    rest = [p for p in bottom[len(top):].split("/") if p]
    return [top] + ["/".join([top.rstrip("/"), *rest[:n + 1]]) for n in range(len(rest))]


class Targets:
    def __init__(self, sources: Sources):
        self.s, self.join, c = sources, sources.join, sources.computers
        self.nodes: dict[str, Row] = {}
        self.unread_rights = {c.place(r["place"]): r["gap"] for r in sources.gaps["rights"] if r.get("place")}
        for row in sources.rows["rights"]:
            place = c.place(row["place"])
            old = self.nodes.setdefault(place, row)
            if self._facts(old) != self._facts(row):         # nobody knows which of the two is true, so neither decides
                sources.loose["folders that were read twice with different rights"].add(place)
                self.unread_rights[place] = "It was read twice, with different rights."
        for place in sources.loose.get("folders that were read twice with different rights", ()):
            del self.nodes[place]
        self.lists: dict[str, list[Row]] = defaultdict(list)       # Windows access lists
        for row in sorted(sources.rows["access"], key=lambda r: r["order"]):
            self.lists[c.place(row["place"])].append(row)
        for row in sources.gaps["access"]:
            if row.get("place"):
                self.lists.pop(c.place(row["place"]), None)       # a list with a hole decides nothing
                self.unread_rights[c.place(row["place"])] = row["gap"]
        self.volumes = {c.place(r["place"]): r for r in sources.rows["volume"]}
        self.volumes_of, self.mounts, self.shares = defaultdict(list), defaultdict(lambda: defaultdict(list)), defaultdict(list)
        for place in self.volumes:
            self.volumes_of[place.partition(":")[0]].append(place)
        for row in sources.rows["mount"]:
            place, host = c.place(row["place"]), c.find(row["host"])
            self.mounts[place.partition(":")[0]][place].append((host, row))
        for row in sources.rows["share"]:
            self.shares[c.find(row["server"])].append(row)
        self.copies: dict[str, list[Row]] = defaultdict(list)
        for row in self._both_ends((*sources.rows["copy"], *sources.gaps["copy"])):
            if row.get("place"):
                self.copies[c.place(row["place"])].append(row)
        self._same_folder()
        self.mounting = {h for tops in self.mounts.values() for many in tops.values() for h, _ in many}
        self.hosts = sorted({*c.order, *sources._hosts()})
        self.unread_mounts: dict[str, list[tuple[str, list[str]]]] = defaultdict(list)       # why, and the servers that it may be about
        for row in sources.gaps["mount"]:
            if row.get("host"):
                self.unread_mounts[c.find(row["host"])].append((row["gap"], row.get("servers") or []))
        gids = {r["gid"] for r in sources.rows["rights"]} | {p[0] for r in sources.rows["rights"] for p in r.get("groups") or () if isinstance(p, (list, tuple))}
        self.gids, self._alike, self._folders, self._trusted, self._looks = gids, {}, {}, set(), {}
        self.used: set[str] = set()

    def _same_folder(self) -> None:
        """One volume that two servers give out, or one server twice, is one folder: the same rights, with doors of its own at each name."""
        alike: dict[tuple[str, str], list[str]] = defaultdict(list)
        for place, row in self.volumes.items():
            if row.get("known_as"):
                alike[row.get("at") or "", row["known_as"]].append(place)
        read = list(self.nodes.items())
        for (at, name), places in alike.items():
            tops = [name] + [name[:n] for n, letter in enumerate(name) if letter == "/"]       # a server may also give out a folder inside
            for one in (other.rstrip("/") + name[len(top):] for top in tops for other in alike.get((at, top), ())):
                for other in places:
                    if other != one:
                        self._again(one, other, at, read)
                        self._again(other, one, at, read)

    def _again(self, one: str, other: str, at: str, read: list[tuple[str, Row]]) -> None:
        if not any(row.get("copy") == other for row in self.copies.get(one, ())):
            self.copies[one].append({"place": one, "copy": other, "kind": "again", "at": at})
            for place, row in read:
                if under(place, one):
                    self.nodes.setdefault(other.rstrip("/") + place[len(one.rstrip("/")):], row)

    def _both_ends(self, rows: tuple[Row, ...]) -> list[Row]:
        """A mirror is told by each storage system in names of volumes. The other system may know where such a volume is mounted."""
        where: dict[str, set[str]] = defaultdict(set)
        for place, row in self.volumes.items():
            if row.get("known_as"):
                where[row["known_as"]].add(place)
        place_of = lambda name: next(iter(where[name])) if len(where.get(name or "", ())) == 1 else None  # noqa: E731
        hidden, out, seen = {(r.get("of"), r["to"]) for r in rows if r.get("mounted") is False and r.get("to")}, [], set()
        for row in rows:
            if row.get("of") and row.get("to"):
                if (row["of"], row["to"]) in hidden:
                    continue        # its own system says that this copy is mounted nowhere, so only administrators reach it
                row = {**row, "place": row.get("place") or place_of(row["of"]), "copy": row.get("copy") or place_of(row["to"])}
                if (row["of"], row["to"], row["place"], row["copy"]) in seen or not row["place"]:
                    self.s.loose["copies whose original nobody has read"] |= {f"{row['of']} to {row['to']}"} if not row["place"] else set()
                    continue
                seen.add((row["of"], row["to"], row["place"], row["copy"]))
            out.append(row)
        return out

    @staticmethod
    def _facts(row: Row) -> tuple:
        return tuple(str(row.get(k)) for k in ("uid", "gid", "mode", "users", "groups", "group_obj", "mask"))

    # ---- all ways to a goal ----

    def reach(self, goal: str, place: str, want: int = SEARCH) -> None:
        for spot in self._spots(goal, place, want):
            self._held(spot)
            locked = self._encrypted(spot)
            if locked:
                continue
            if locked is None:
                spot.gates = (*spot.gates, self.s.ask(f"Is the backup {spot.place} encrypted?", spot.place.partition(":")[0], "backup"))
            volumes, hole = self._volumes(spot)
            if hole:
                self.s.give((EVERYBODY,), goal, spot.way or "nfs", f"reads {spot.place}", None, hole, *spot.gates)
            self._mounted(spot, volumes)
            self._shared(spot)
            self._on_the_server(spot)
            if want == SEARCH:
                self._unread_copies(spot)

    def _spots(self, goal: str, place: str, want: int) -> list[Spot]:
        """The original and every copy, also copies of copies."""
        spots, seen = [Spot(goal, place, "", want)], {place}
        for spot in spots:
            server, _, _ = spot.place.partition(":")
            for source, rows in self.copies.items():
                if source.partition(":")[0] != server or not (under(spot.place, source) or under(source, spot.place)):
                    continue
                if spot.source and spot.row and not under(source, self.s.computers.place(spot.row["copy"])):
                    continue        # a snapshot holds no other snapshots, and copies of its source are found from the original
                for row in rows:
                    if not row.get("copy"):
                        way = self._way(row)
                        self.s.give((EVERYBODY,), goal, way, f"reads a copy of {source}", row, self.s.ask(f"Where is the copy of {source}? {row.get('gap', '')}", server, way))
                        continue
                    copy = self.s.computers.place(row["copy"])
                    where = copy.rstrip("/") + spot.place[len(source.rstrip("/")):] if under(spot.place, source) else copy
                    if where not in seen and len(spots) < MOST_COPIES:
                        seen.add(where)
                        way = self._way(row)
                        gates = (*spot.gates, *(self._visible(copy, row) if way == "snapshot" else ()))
                        spots.append(Spot(goal, where.rstrip("/") if where[-2:] != ":/" else where, way, want, gates, source if way == "snapshot" else "", row))
        return spots

    @staticmethod
    def _way(row: Row) -> str:
        return {"snapshot": "snapshot", "backup": "backup", "again": ""}.get(row.get("kind") or "", "copy")

    def _volume(self, place: str) -> str | None:
        fits = [v for v in self.volumes_of[place.partition(":")[0]] if under(place, v)]
        return max(fits, key=len) if fits else None

    def _unread(self, place: str) -> str:
        """Whoever asked for the rights of this folder may have said why they cannot be followed."""
        return self.unread_rights.get(place) or ("Windows rights decide there, and it is not known which Windows account the server takes for whom." if place in self.lists else "") or "Its owner and rights were not read."

    def _visible(self, place: str, row: Row) -> tuple[Gate, ...]:
        """Snapshots that the server hides are out of reach for everybody but root on the server."""
        volume = self._volume(place)
        seen = self.volumes[volume].get("snapshots_visible") if volume else None
        if seen is None:
            return (self.s.ask(f"Can everybody see the snapshots of {volume or place}?", place.partition(":")[0], "snapshot", True),)
        key = self.s.repair(f"snapshots:{volume}", f"Hide the snapshots of {volume}, or delete those with the old rights", "People can no longer get an old file back by themselves.", volume.partition(":")[0])
        return (switch(key, Some(self.s.names.real, self.s.names.all) if seen else Some(0, 0)),)

    def _unread_copies(self, spot: Spot) -> None:
        """Snapshots that everybody can see, but of which nobody has read the rights inside."""
        volume = self._volume(spot.place)
        row = self.volumes.get(volume or "")
        if spot.way == "snapshot" or not row or not (row.get("snapshots_visible") or ("snapshots_visible" not in row and self.s.was_asked("snapshot", spot.place.partition(":")[0]))):
            return
        inside = [r for source, rows in self.copies.items() for r in rows if r.get("kind") == "snapshot" and self._volume(source) == volume and (under(spot.place, source) or under(source, spot.place))]
        if not inside:
            gate = self.s.ask(f"Which rights do the snapshots of {volume} still have?", volume.partition(":")[0], "snapshot")
            self.s.give((EVERYBODY,), spot.goal, "snapshot", f"reads a snapshot of {volume}", row, gate)

    def _encrypted(self, spot: Spot) -> bool | None:
        """An encrypted backup is of no use to somebody who only reads its files. None: nobody has read whether it is."""
        volume = self._volume(spot.place)
        if spot.way != "backup":
            return False
        return bool(self.volumes[volume]["encrypted"]) if volume and "encrypted" in self.volumes[volume] else None

    # ---- those who hold the place ----

    def _held(self, spot: Spot) -> None:
        server = spot.place.partition(":")[0]
        self.used.add(spot.place)
        say = f"reads {spot.place}"
        for state in (f"root:{server}", f"disk:{server}", "everything"):
            self.s.give((state,), spot.goal, self._own_way(state, spot), f"{say} as {'root' if state.startswith('root') else 'somebody who holds the files'}", spot.row)
        for state in self.holds:
            if under(spot.place, state[6:]) or (under(state[6:], spot.place) and spot.want == SEARCH):
                self.s.give((state,), spot.goal, spot.way or "open_service", say, spot.row)

    @staticmethod
    def _own_way(state: str, spot: Spot) -> str:
        return spot.way or ("storage_admin" if state.startswith("root") else "backup")

    @property
    def holds(self) -> set[str]:
        if "holds" not in self._looks:
            self._looks["holds"] = {s.gives for s in self.join.steps if s.gives.startswith("holds:")}
        return self._looks["holds"]

    # ---- over NFS ----

    def _volumes(self, spot: Spot) -> tuple[list[str], Gate | None]:
        """Volumes at, above and inside the place. Without any the export rules are unknown, and that is a question."""
        server = spot.place.partition(":")[0]
        volume = self._volume(spot.place)
        inner = [v for v in self.volumes_of[server] if under(v, spot.place) and v != volume] if spot.want == SEARCH else []
        if volume or inner:
            return [v for v in (volume, *inner) if v], None
        if self.s.computers.rows.get(server, {}).get("serves_files") is False:
            return [], None
        return [], self.s.ask(f"To which volume does {spot.place} belong, and who may mount it?", server, spot.way or "nfs")

    def _mounted(self, spot: Spot, volumes: list[str]) -> None:
        server = spot.place.partition(":")[0]
        for volume in volumes:
            self._forged(spot, volume)
        for top, hosts in sorted(self.mounts[server].items()):
            chain = self._chain(spot, top)
            if chain:
                self._window(spot, top, chain, [h for h, _ in hosts], hosts[0][1])
        silent = {h: "Nobody has read it." for h in self.hosts if h not in self.mounting and h not in self.unread_mounts and not self.s.was_asked("nfs", h)}
        for host, whys in self.unread_mounts.items():
            silent |= {host: why for why, servers in whys if not servers or server in servers}
        bottom = spot.place if self._volume(spot.place) else (volumes or [""])[0]
        for top in self._tops(spot, bottom) if bottom and silent else ():
            self._window(spot, top, [top], sorted(silent), None, silent)
        for realm in self.s.maps if bottom else ():
            asking = [h for h in self.s.computers.order if h != server and realm in self.s.names.order(f"host:{h}")]
            for top in self._tops(spot, bottom):
                self._window(spot, top, [top], asking, None, also=(f"maps:{realm}",))

    def _tops(self, spot: Spot, bottom: str) -> list[str]:
        """What a computer may have mounted of which nobody told it: the place, or a folder inside, past the rights of the folders above. One folder stands for all with the same rights."""
        inner = {self._facts(row): place for place, row in sorted(self.nodes.items(), reverse=True) if place != bottom and under(place, bottom)} if spot.want == SEARCH and bottom == spot.place else {}
        return [bottom, *sorted(inner.values())]

    def _chain(self, spot: Spot, top: str) -> list[str]:
        """The folders that somebody passes from a mounted folder. Empty: this mount does not lead there."""
        if under(spot.place, top):
            return between(top, spot.place)
        if under(top, spot.place) and spot.want == SEARCH:
            return [top]
        if spot.source and under(top, spot.source) and spot.row:
            copy = self.s.computers.place(spot.row["copy"]).rstrip("/")
            inside = copy + top[len(spot.source.rstrip("/")):]
            if under(spot.place, inside):
                return [top, *between(inside, spot.place)]
        return []

    def _window(self, spot: Spot, top: str, chain: list[str], hosts: list[str], row: Row | None, unread: dict[str, str] | None = None, also: tuple[str, ...] = ()) -> None:
        passed = tuple(dict.fromkeys(v for v in (self._volume(folder) for folder in chain) if v))
        groups: dict[tuple, dict[str, Gate]] = defaultdict(dict)
        looks: dict[tuple, str] = {}
        for host in dict.fromkeys(hosts):
            if host == top.partition(":")[0]:
                continue
            for ticket, gate in self._admission(host, passed).items():
                look = self._sight(host)
                looks.setdefault(look, host)
                if unread:
                    why = self.s.ask(f"What does {host} mount? {unread[host]}", host, "nfs")
                    gate = Gate(lambda k, a=gate, b=why: Some(0, a.under(k).maybe & b.under(k).maybe, (*a.under(k).open, *b.under(k).open)), gate.repairs)
                groups[look, ticket][host] = gate
        for (look, ticket), admitted in groups.items():
            key = f"{top}|{'+'.join(passed)}|{looks[look]}|{ticket}|{bool(unread)}|{also}"
            self.join.window(Window(key, ticket, admitted))
            gates, numbers = self._pass(chain, f"host:{looks[look]}", spot)
            text = f"opens {spot.place}" + (f", mounted as {row['at']}" if row else "")
            facts = tuple(r for r in (row, *(self.nodes.get(f) for f in chain)) if r)
            self.join.offer(Offer(key, (*gates, *spot.gates), spot.goal, spot.way or "nfs", text, facts, numbers=self._all(numbers, spot.gates) if numbers else None, also=also))

    def _all(self, first: Gate, more: tuple[Gate, ...]) -> Gate:
        def decide(look) -> Some:
            parts = [g.under(look) for g in (first, *more)]
            sure = maybe = -1
            for part in parts:
                sure, maybe = sure & part.sure, maybe & part.maybe
            return Some(sure, maybe, tuple(q for p in parts for q in p.open))
        return Gate(decide, frozenset(r for g in (first, *more) for r in g.repairs), frozenset(x for g in (first, *more) for x in g.groups)) if more else first

    def _sight(self, host: str) -> tuple:
        """Two computers with the same answer here see the same people behind the numbers on the folders."""
        if host not in self._alike:
            names, realm = self.s.names, f"host:{host}"
            own = {g for (r, g) in (*names.named, *names.primary) if r == realm} & self.gids if realm in names.realms or any(r == realm for r, _ in names.named) else set()
            fixed = (names.swaps(host), names.local(host) if self.join.numbered else 0)
            self._alike[host] = tuple(map(tuple, names.uses(host))), fixed, tuple((g, *names.with_gid(realm, g)[:2]) for g in sorted(own))
        return self._alike[host]

    def _admission(self, host: str, volumes: tuple[str, ...]) -> dict[bool, Gate]:
        """Does every volume on the way let this computer mount it: with the word of the computer, or with a ticket?"""
        key = host, volumes
        if key not in self._looks:
            sys, ticket = self._admitted(host, volumes, False), self._admitted(host, volumes, True)
            self._looks[key] = {t: g for t, g in ((False, sys), (True, ticket)) if g.now.maybe}
        return self._looks[key]

    def _admitted(self, host: str, volumes: tuple[str, ...], ticket: bool) -> Gate:
        names = self.s.names
        bit = 1 << self.s.computers.order[host] if host in self.s.computers.order else 0
        sure, open_, rules = True, [], []
        for volume in volumes or ("",):
            server, entries, why = volume.partition(":")[0], self._entries(volume), ""
            if entries is None:
                sure = False
                open_.append(Question(f"Who may mount {volume or 'this place'}? The export rules were not read.", server, "nfs"))
                continue
            fits = [e for e in entries if (e.sure | e.maybe) & bit and (ticket or e.trusts)] if bit else []
            if not fits and not bit and entries:
                why = f"May {host} mount {volume}? No name and no address of {host} were read."
            elif not fits:
                return Gate(lambda look: Some(0, 0))
            hit = next((e for e in fits if e.sure & bit), None)
            if hit:
                rules.append(self._rule(server, hit.row) if hit.trusts and not ticket else "")
            else:
                sure = False
                open_ += [q for e in fits for q in e.open] or [Question(why or f"May {host} mount {volume}?", server, "nfs")]
        cut = frozenset(r for r in rules if r)
        some = Some(names.real if sure else 0, names.all, tuple(dict.fromkeys(open_)))
        return Gate(lambda look: Some(0, 0) if look.off & cut else some, cut)

    def _entries(self, volume: str) -> list | None:
        """[]: the volume is not exported. None: nobody has read whether and to whom."""
        row = self.volumes.get(volume)
        if row is None or "export" not in row:
            return None
        return [] if row["export"] is None else self.s.exports.admitted(volume.partition(":")[0], row["export"])

    def _rule(self, server: str, row: Row) -> str:
        key = f"kerberos:{server}:{row['export']}:{row['order']}"
        return self.s.repair(key, f"Ask for Kerberos (krb5p) in rule {row['order']} of the export {row['export']} on {server}, or leave out computers that others administer",
                             "Computers without Kerberos can no longer mount it.", server)

    # ---- folders ----

    def folder(self, place: str, realm: str, want: int) -> Folder | None:
        row = self.nodes.get(place)
        if row is None:
            return None
        pairs = lambda k: tuple((p[0], p[1] & 7) for p in row.get(k) or () if isinstance(p, (list, tuple)))  # noqa: E731
        node = Node(row["uid"], row["gid"], row["mode"] & 0o7777, pairs("users"), pairs("groups"), row.get("group_obj"), row.get("mask"))
        self._texts(place, node, row)
        return Folder(place, node, row["at"], self.s.names, realm, want)

    def _texts(self, place: str, node: Node, row: Row) -> None:
        name = lambda gid: next((n for (_, g), many in self.s.names.named.items() if g == gid for n in sorted(many)), str(gid))  # noqa: E731
        user = lambda uid: next((p.name for p in self.s.names.people if p.uid == uid and not p.ghost), f"number {uid}")  # noqa: E731
        server = place.partition(":")[0]
        if f"close:{place}" in self.s.repairs:
            return
        self.s.repair(f"close:{place}", f"Close {place} for everybody else (chmod o-rwx)", "Everybody who only gets in because it is open to all.", server)
        self.s.repair(f"owner:{place}", f"Give {place} another owner, or take the rights of its owner away", "Programs that run as this owner.", server)
        for gid in {node.gid, *(g for g, _ in node.groups)}:
            self.s.repair(f"group:{place}:{gid}", f"Take the right to enter {place} away from the group {name(gid)}", "Everybody who gets in through this group.", server)
        for uid, _ in node.users:
            self.s.repair(f"user:{place}:{uid}", f"Take the entry of the user {user(uid)} out of the ACL of {place}", "This account.", server)

    def _list_decides(self, place: str) -> bool:
        return bool(self.volumes.get(self._volume(place) or "", {}).get("list_decides"))

    def _windows(self, place: str, realm: str, here: bool, want: int) -> Gate:
        """The gate of a folder with a Windows access list."""
        key = place, realm, f"windows {here} {want}"
        if key not in self._folders:
            repairs, groups, server = {}, {ANY_NUMBER}, place.partition(":")[0]
            for row in self.lists[place]:
                name = row.get("who") or row["sid"]
                if row["allow"]:
                    repairs[row["order"]] = self.s.repair(f"access:{place}:{row['sid']}", f"Take the right to read {place} away from {name}" + (". It comes from a folder above, so stop it there or cut the inheritance" if row["inherited"] else ""),
                                                          "Everybody who gets in through this entry.", server)
                groups |= set(self.s.names.groups_of(realm, row["sid"] if self.s.names.knows_sid(realm, row["sid"].upper()) else name))
            self._folders[key] = None, windows_list(self.s.names, realm, place, self.lists[place], here, repairs, frozenset(groups), want)
        return self._folders[key][1]

    def _pass(self, chain: list[str], realm: str, spot: Spot, windows: str = "") -> tuple[list[Gate], Gate | None]:
        """A gate for every folder of the way, and one gate for somebody who may choose the own user number. `windows`: the person comes as a
        Windows account, over the network or at the computer itself. Over NFS a Windows list stays a question, because the server translates names."""
        gates, folders, unknown = [], [], []
        if windows and any(place in self.lists for place in chain):
            last = chain[-1]
            if last in self.lists:
                gates.append(self._windows(last, realm, windows == "here", spot.want if last == spot.place else SEARCH))
                chain = chain[:-1]
            chain = [place for place in chain if place == last or place in self.nodes]
        for place in chain:
            want = spot.want if place == spot.place else SEARCH
            key = place, realm, want
            if key not in self._folders:
                folder = self.folder(place, realm, want)
                self._folders[key] = folder, folder.gate() if folder else None
            folder, gate = self._folders[key]
            if folder:
                gates.append(gate)
                folders.append(folder)
            elif place.rpartition("/")[2] not in SNAPSHOT_NAMES and not self._list_decides(place):
                unknown.append(self.s.ask(f"Who may {'read' if want == READ else 'enter'} {place}? {self._unread(place)}", place.partition(":")[0], spot.way or ("" if windows == "here" else "nfs")))
                gates.append(unknown[-1])
        if not self.join.numbered or not folders or len(folders) + len(unknown) != len(gates):
            return gates, None
        chosen = any_number(folders, self.s.names.local(realm[5:]))         # somebody who may choose the own number gets past the folders that were read
        return gates, self._all(chosen, unknown) if unknown else chosen

    # ---- over SMB, on the server itself, forged ----

    def _shared(self, spot: Spot) -> None:
        server = spot.place.partition(":")[0]
        lists: dict[tuple[str, str], list[Row]] = defaultdict(list)
        for row in self.shares[server]:
            lists[row["share"], self.s.computers.place(row["place"])].append(row)
        for (share, top), rows in sorted(lists.items()):
            chain = self._chain(spot, top)
            if chain:
                gates, numbers = self._pass(chain, f"host:{server}", spot, "network")
                facts = (*rows[:1], *(self.nodes[f] for f in chain if f in self.nodes), *[row for row in self.lists.get(chain[-1], ()) if row["allow"] and row["read"]][:4])
                if not any(row["allow"] for row in rows):
                    continue
                rows = [*rows, *(row for (name, below), more in lists.items() for row in more if name == share and not row["allow"] and row.get("over") and below != top and under(spot.place, below))]
                entry = self._entry(server, share, rows)
                self.join.offer(Offer("", (entry, *gates, *spot.gates), spot.goal, spot.way or "smb", f"opens {spot.place} through the {'rights on the bucket' if rows[0].get('over') else 'share'} {share} of {server}", facts,
                                      password=True, own=f"host:{server}", numbers=self._all(numbers, (entry, *spot.gates)) if numbers else None))
        for row in self.s.gaps["share"]:
            place = self.s.computers.place(row["place"]) if row.get("place") else ""
            if self.s.computers.find(row.get("server") or server) != server or place and not self._chain(spot, place):
                continue
            whose = (self.s.people(self.s._realm("share", row), row["who"], row["kind"]),) if row.get("who") and row.get("kind") else ()       # a gap that names somebody says nothing about the others
            what = f"the {'bucket' if row.get('over') else 'share'} {row['share']}" if row.get("share") else f"the shares of {server}"
            self.join.offer(Offer("", (*whose, self.s.ask(f"Who may open {what}? {row['gap']}", server, "smb")), spot.goal, "smb", f"opens {what}", (row,), password=bool(whose), own=f"host:{server}" if whose else ""))

    def _entry(self, server: str, share: str, rows: list[Row]) -> Gate:
        """An entry that denies wins over every entry that allows."""
        yes, no = [], []
        for row in rows:
            realm = ANY if row.get("over") and row["kind"] == "everyone" else self.s._realm("share", row) if row.get("realm") else f"host:{server}"
            key = self.s.repair(f"share:{server}:{share}:{row['kind']}:{row['who']}", f"Take the right to read the bucket {share} away from {row['who']}" if row.get("over") else f"Take {row['who']} off the list of the share {share} on {server}", "Whoever opens the share through this entry.", server) if row["allow"] else ""
            (yes if row["allow"] else no).append(self.s.people(realm, row["who"], row["kind"], key))
        apart = next((self.s.names.realm(row["realm"]) for row in rows if row.get("realm")), f"host:{server}")
        known = self.s.names.at(apart[5:]) if apart.startswith("host:") and not any(row.get("over") for row in rows) else Some(self.s.names.real, self.s.names.all)

        def decide(look) -> Some:
            sure = maybe = deny = perhaps = 0
            open_ = dict.fromkeys(known.open)
            for gates, allow in ((yes, True), (no, False)):
                for part in (g.under(look) for g in gates):
                    open_.update(dict.fromkeys(part.open))
                    if allow:
                        sure, maybe = sure | part.sure, maybe | part.maybe
                    else:
                        deny, perhaps = deny | part.sure, perhaps | part.maybe
            return Some(sure & ~perhaps & known.sure, maybe & ~deny & known.maybe, tuple(open_))
        return Gate(decide, frozenset(r for g in (*yes, *no) for r in g.repairs), frozenset(x for g in (*yes, *no) for x in g.groups))

    def _on_the_server(self, spot: Spot) -> None:
        """Whoever has a program on the server itself needs no export: the rights of the folders decide."""
        server = spot.place.partition(":")[0]
        if not self._signed_in_there(server):
            return
        volume = self._volume(spot.place)
        rows = [f for f in between(f"{server}:/", spot.place) if f in self.nodes or (volume and under(f, volume)) or f == spot.place]
        gates, numbers = self._pass(rows, f"host:{server}", spot, "here")
        facts = tuple(self.nodes[f] for f in rows if f in self.nodes)
        self.join.offer(Offer(server, (*gates, *spot.gates), spot.goal, spot.way or "nfs", f"opens {spot.place} on {server} itself", facts, numbers=self._all(numbers, spot.gates) if numbers else None))

    def _signed_in_there(self, server: str) -> bool:
        """A storage system about which no sign-in was read lets only its administrators in. That is said under `assumed`."""
        logins, computers = self.s.logins, self.s.computers
        if logins.rules[server] or logins.holes[server] or self.join.jobs.get(server) or server in self.s.shells:
            return True
        return computers.rows.get(server, {}).get("serves_files") is not True

    def _forged(self, spot: Spot, volume: str) -> None:
        """Root on a trusted computer can be any user number, and it can mount the folder itself: parents do not matter."""
        bottom = spot.place if under(spot.place, volume) else volume
        entries = self._entries(volume)
        server = volume.partition(":")[0]
        if entries is None:
            self.s.give((EVERYBODY,), spot.goal, spot.way or "nfs", f"mounts {bottom}", None, self.s.ask(f"Who may mount {volume}? The export rules were not read.", server, spot.way or "nfs"), *spot.gates)
            return
        folder = self.folder(bottom, f"host:{server}", spot.want)
        for squashed in {e.squashed for e in entries if e.trusts}:
            state = self._trust(volume, squashed, entries)
            if folder is None:
                gates = (self.s.ask(f"Who may enter {bottom}? {self._unread(bottom)}", server, spot.way or "nfs"),)
            elif not anybody(folder.node, squashed, spot.want):
                continue
            else:
                gates = ()
            facts = tuple(r for r in (self.nodes.get(bottom),) if r)
            self.s.give((state,), spot.goal, spot.way or "client_root", f"mounts {bottom} and says to be a user who may enter", *(facts or (None,)), *gates, *spot.gates)

    def _trust(self, volume: str, squashed: bool, entries: list) -> str:
        state = f"trusted:{volume}|{squashed}"
        if state not in self._trusted:
            self._trusted.add(state)
            server = volume.partition(":")[0]
            for entry in (e for e in entries if e.trusts and e.squashed == squashed):
                key = self._rule(server, entry.row)
                for host, number in self.s.computers.order.items():
                    if (entry.sure | entry.maybe) >> number & 1:
                        some = Some(self.s.names.real if entry.sure >> number & 1 else 0, self.s.names.all, entry.open)
                        self.s.give((f"root:{host}",), state, "client_root", f"is root on {host}, which {volume} trusts", entry.row, switch(key, some))
                for question in entry.strangers:
                    gate = switch(key, Some(0, self.s.names.all, (question,)))
                    self.s.give((EVERYBODY,), state, "client_root", f"puts a computer where {volume} trusts it", entry.row, gate)
        return state
