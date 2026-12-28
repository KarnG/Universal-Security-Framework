"""The answer to one question: who can reach the important data although they should not, as far as we asked."""
from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime, timedelta

from usvaf.reach.names import GIVEN, Question, key_of
from usvaf.reach.rights import READ
from usvaf.reach.sources import KIND_WAY, Sources
from usvaf.reach.tables import Row, Tables, declared, tidy
from usvaf.reach.targets import Targets, under
from usvaf.reach.walk import Said, Walk

GOOD_FOR = timedelta(days=7)
ANSWER_HOLDS = timedelta(days=366)      # then the owner is asked again
MOST_SHOWN, MOST_QUESTIONS, MOST_TRIED, LONGEST_PLAN, MOST_LOOSE = 12, 40, 400, 30, 50
OF_THE_DATA = {"nfs", "smb", "snapshot", "copy", "storage_admin"}        # asked about the data's own servers, not about any computer
BROUGHT_BY = {"nfs": {"export", "mount"}, "smb": {"share"}, "snapshot": {"volume", "copy"}, "copy": {"copy"}, "backup": {"copy", "runs"}, "storage_admin": {"admin", "runs"}, "client_root": {"becomes", "admin"},
              "sudo_keys": {"becomes", "key_login"}, "job": {"job"}, "open_service": {"open"}, "account_change": {"may_change"}, "hypervisor": {"runs"}, "management_controller": {"runs"}, "config_server": {"runs"}}
EVERYTHING = {"*", "all", "everything"}
ASSUMED = [
    "People inside the company reach every sign-in service. Which network reaches which computer was not looked at.",
    "Everybody knows the own password and holds the own keys. Nobody uses the running session or the ticket of somebody else.",
    "Whoever may enter a folder can read what lies in it. The rights of single files were not looked at.",
    "On Windows only the folder with the data decides, not those above it: every account has the right to pass them (bypass traverse checking), unless somebody took it away.",
    "Sudo rules and keys that allow only certain commands give no shell. Such a command may still be a way out.",
    "File servers take the word of a computer only from programs that root has started there.",
    "Passwords that somebody could guess, and faults in programs, are not part of this answer.",
]


def _breadth(repair: str) -> tuple[int, int]:
    """Of two repairs that help equally, the one that touches less: one user before a group, a group before everybody, a deep folder before a high one."""
    kind = repair.partition(":")[0]
    return {"user": 0, "sudo": 0, "key": 0, "owner": 2, "close": 2}.get(kind, 1), -repair.count("/") if kind in ("user", "group", "owner", "close") else 0


def answer(facts: dict[str, list[dict]], wanted: dict, moment: datetime) -> dict:
    """Joins the facts of all systems. See facts.yaml for the tables and docs/design.md for `wanted` and the result."""
    return _Answer(facts, wanted, moment).result()


class _Answer:
    def __init__(self, facts: dict[str, list[dict]], wanted: dict, moment: datetime):
        self.tables, self.moment = Tables(facts), moment
        self.data = [self._entry(d) for d in wanted.get("data") or ()]
        self.answers = [{**row, "over": moment - row["on"] > ANSWER_HOLDS} for row in wanted.get("answers") or ()]
        self.none_here = frozenset(wanted.get("none_here") or ())
        for word in self.none_here - set(declared()["ways"]):
            self.tables.loose["unknown words"].add(f"none_here: {str(word)[:60]}")
        listed = {"administrators": list(wanted.get("administrators") or ())}
        for d in self.data:
            listed |= {d["id"]: d["may"], f"/places/{d['id']}": d["places"]}
        self.sources = Sources(self.tables, listed, self.none_here)
        for d in self.data:
            d["places"] = [self.sources.computers.place(p) for p in d["places"]]
        self.names, admins = self.sources.names, self.sources.listed(listed["administrators"])
        lists = {d["id"]: self.sources.listed(d["may"]) for d in self.data}
        self.admins, self.allowed = admins.sure, {name: some.sure for name, some in lists.items()}
        self.excused = {name: some.maybe | admins.maybe for name, some in lists.items()}          # nobody knows for certain that these are outside
        self.who_is_listed = {name: (*some.open, *admins.open) for name, some in lists.items()}
        self.targets = self._join()
        self.kinds = self._kinds()
        self.walk = self._walk()

    def _entry(self, data: dict) -> dict:
        places = [tidy(str(p)) for p in data.get("places") or ()]
        for text, place in zip(data.get("places") or (), places):
            if place is None:
                self.tables.loose["places that are none"].add(f"{data['id']}: {str(text)[:100]}")
        return {"id": str(data["id"]), "title": str(data.get("title") or data["id"]), "owner": data.get("owner"), "places": [p for p in places if p],
                "may": list(data.get("may") or ()), "seen": (data.get("seen") or {}).get("people"), "broken": None in places or not places}

    def _join(self) -> Targets:
        self.sources.read()
        targets = Targets(self.sources)
        for d in self.data:
            for place in d["places"]:
                targets.reach(f"data:{d['id']}", place)
            if d["broken"]:
                self.sources.give(("everybody",), f"data:{d['id']}", "", "", None, self.sources.ask(f"Where does {d['title']} lie? A place is missing or has a wrong form.", d["id"]))
        for place in sorted({self.sources.computers.place(r["place"]) for r in self.tables.rows["secret"] if not r["locked"] and (r.get("fingerprint") or r.get("opens"))}):
            targets.reach(f"file:{place}", place, READ)
        return targets

    # ---- what was asked ----

    def _kinds(self) -> dict[str, dict[str, str]]:
        """data -> kind -> asked, none here, not asked. A kind that says "asked" but brought no fact counts as not asked."""
        out = {}
        brought = self._brought()
        for d in self.data:
            out[d["id"]] = {way: self._kind(d, way, way in brought) for way in declared()["ways"]}
        for way, about in self.sources.asked:
            if way not in declared()["ways"]:
                self.tables.loose["unknown words"].add(f"asked: way {way[:40]}")
            elif not self._known(about):
                self.tables.loose["asked about something that nobody has read"].add(f"{way}: {about[:100]}")
        return out

    def _brought(self) -> set[str]:
        """Kinds of ways of which at least one fact arrived."""
        rows, runs = self.tables.rows, {r["kind"] for r in self.tables.rows["runs"]}
        copies = {r["kind"] for r in rows["copy"]}
        has = {"nfs": rows["export"] or rows["mount"], "smb": rows["share"], "copy": copies - {"snapshot", "backup"}, "client_root": rows["becomes"] or rows["admin"],
               "snapshot": "snapshot" in copies or any(r.get("snapshots_visible") is not None for r in rows["volume"]), "backup": "backup" in copies or "backup" in runs,
               "sudo_keys": rows["becomes"] or rows["key_login"], "job": rows["job"], "open_service": rows["open"], "account_change": rows["may_change"]}
        has |= {KIND_WAY[k]: True for k in runs if KIND_WAY.get(k) not in (None, "job", "backup")}
        return {way for way, any_ in has.items() if any_}

    def _known(self, about: str) -> bool:
        s = self.sources
        words = EVERYTHING | set(s.computers.order) | set(s.names.dirs) | {s.computers.find(r["system"]) for t in ("runs", "admin") for r in s.rows[t]}
        words |= {d[k].lower() for d in self.data for k in ("id", "title")} | {r["scheduler"].lower() for r in s.rows["job"]}
        words |= {c.lower() for r in s.rows["export"] for c in r["clients"]} | {self._server(p) for d in self.data for p in d["places"]}
        return about in words or (":/" in about and tidy(about) is not None)

    @staticmethod
    def _server(place: str) -> str:
        return place.partition(":")[0]

    def _kind(self, data: dict, way: str, brought: bool) -> str:
        states = {about: state for (w, about), state in self.sources.asked.items() if w == way and self._concerns(data, way, about)}
        everywhere = [state for about, state in states.items() if about in EVERYTHING]
        if way in self.none_here or (states and set(states.values()) == {"none"} and (everywhere or way in OF_THE_DATA)):
            if not brought:
                return "none here"
            if way in self.none_here:
                self.tables.loose["said to be none here, but facts arrived"].add(way)
            return "asked" if states and "no" not in states.values() else "none here" if way in OF_THE_DATA and states else "not asked"
        if not states or "no" in states.values():
            return "not asked"
        if not brought and set(states.values()) == {"none"}:
            return "asked"
        if not brought:
            self.tables.loose["asked, but no fact arrived"].add(f"{way}: when there is none, the answer has to say so")
            return "not asked"
        return "asked"

    def _concerns(self, data: dict, way: str, about: str) -> bool:
        if about in EVERYTHING:
            return True
        if way not in OF_THE_DATA:
            network = any(about == c.lower() for r in self.tables.rows["export"] for c in r["clients"]) and about not in self.sources.computers.order
            return self._known(about) and not (way == "client_root" and network)
        place = tidy(about) if ":/" in about else None
        return about in (data["id"].lower(), data["title"].lower()) or any(about == self._server(p) or (place and (under(p, place) or under(place, p))) for p in data["places"])

    # ---- the walk ----

    def _walk(self) -> Walk:
        steps = self.sources.join.finish()
        silent = {way for way in declared()["ways"] if all(kinds[way] != "asked" for kinds in self.kinds.values())}
        spoken = {w for (w, _), state in self.sources.asked.items() if state == "asked"} - self.none_here
        ghosts = self.names.all & ~self.names.real
        used, perhaps = self.sources.logins.in_use()
        awake = self.names.awake
        return Walk(steps, (awake & used, awake & perhaps | ghosts), [f"data:{d['id']}" for d in self.data], frozenset(silent - spoken), self._said(), awake & ~used)

    def _said(self) -> Said:
        texts = {word: frozenset(row["question"] for row in self.answers if row["answer"] is word and not row["over"]) for word in (True, False)}
        return Said(texts[True] - texts[False], texts[False] - texts[True])

    def _answered(self) -> list[dict]:
        """The owner's answers, those too that changed nothing here: a question that nobody asks any more, or an answer that is too old."""
        return [{"key": key_of(row["question"]), "question": row["question"], "answer": "yes" if row["answer"] else "no", "by": row["by"], "on": row["on"].date().isoformat(),
                 "counts": not row["over"] and row["question"] in self.walk.came_up, "over": row["over"]} for row in self.answers]

    def result(self) -> dict:
        self.first = self.walk.first()
        self.reached = {d["id"]: (self.walk.have[0].get(f"data:{d['id']}", 0), self.walk.have[1].get(f"data:{d['id']}", 0)) for d in self.data}
        self.outside = {n: sure & ~self.excused[n] for n, (sure, _) in self.reached.items()}
        self.maybe = {n: maybe & ~self.outside[n] & ~self.allowed[n] & ~self.admins for n, (_, maybe) in self.reached.items()}
        given = self.walk.if_given() if self.names.password["no"] else {}
        self.locked = {n: given.get(f"data:{n}", 0) & ~sure & ~self.excused[n] & ~self.maybe[n] & ~self.allowed[n] & ~self.admins for n, (sure, _) in self.reached.items()}
        self.ways = {d["id"]: self._ways(self.first, d["id"], self.outside[d["id"]]) for d in self.data}
        repairs = self._repairs()
        self._loose()
        return {"data": [self._one(d, repairs) for d in self.data], "repairs": [r for r, _ in repairs], "plan": self._plan([r for r, _ in repairs]),
                "answered": self._answered(), "assumed": self._assumed(), "loose_ends": self._loose_ends()}

    def _ways(self, order: dict, name: str, people: int) -> list[tuple[int, tuple[int, ...]]]:
        """Shortest ways, those of most people first. The same steps are told once."""
        same: dict[tuple[int, ...], int] = defaultdict(int)
        for who, steps in self.walk.ways(order, f"data:{name}", people) if people else ():
            same[steps] |= who
        return sorted(((who, steps) for steps, who in same.items()), key=lambda w: (-w[0].bit_count(), len(w[1]), w[1]))

    def _one(self, data: dict, repairs: list[tuple[dict, dict[str, int]]]) -> dict:
        name = data["id"]
        sure, maybe = self.reached[name]
        allowed, outside, possible = self.allowed[name], self.outside[name], self.maybe[name]
        open_ = self.walk.open_questions(f"data:{name}", possible) if possible else {}
        for realm, bits in self.names.password["unknown"].items() if possible else ():
            open_ |= {q: bits & possible for q in self.names.with_password(realm).open if bits & possible and q not in open_}
        if possible and not open_ and not self.who_is_listed[name]:        # accounts of a list that nobody has read, and nothing else is in doubt
            open_ = {Question(f"Who has these accounts: {', '.join(self.names.list(possible)[:3])}? They were not read.", ""): possible}
        kinds = self.kinds[name] | {q.way: "not asked" for q in open_ if q.way and self.kinds[name][q.way] == "asked"}
        seen = data["seen"]
        return {"id": name, "title": data["title"], "owner": data["owner"], "verdict": "open" if outside else "possible" if possible else "none found",
                "people": self.names.list(outside), "possible": self.names.list(possible), "if_given": self.names.list(self.locked[name]),
                "ways": [self._way(name, who, steps, repairs) for who, steps in self.ways[name][:MOST_SHOWN]],
                "unread": [place for place in data["places"] if self._unread(place)],
                "kinds": kinds, "asked": sum(state != "not asked" for state in kinds.values()), "questions": self._questions(name, open_),
                "administrators": self.names.list(sure & self.admins & ~allowed),
                "newcomers": [] if seen is None else [p for p in self.names.list(allowed) if p not in seen],
                "allowed": self.names.list(sure & allowed),
                "listed_without_access": self.names.list(allowed & ~maybe), "good_until": (self.moment + GOOD_FOR).isoformat()}

    def _way(self, name: str, who: int, steps: tuple[int, ...], repairs: list) -> dict:
        shown = [self.walk.steps[i] for i in steps]
        best = next((r["id"] for r, cut in repairs if cut[name] & who == who), next((r["id"] for r, cut in repairs if cut[name] & who), ""))
        return {"people": self.names.list(who), "steps": [self._step(s.text, s.facts) for s in shown if s.text], "repair": best}

    @staticmethod
    def _step(text: str, facts: tuple[Row, ...]) -> dict:
        def tell(row: Row) -> str:
            parts = [(k, f"{v:04o}" if k == "mode" else v) for k, v in row.items() if k not in ("from", "asked_as", "gap") and (k != "at" or "how" in row and "place" in row) and v is not None and v != []]
            return ", ".join(f"{k} {v}" for k, v in parts)[:300]
        clean = lambda t: "".join(c if c.isprintable() else "?" for c in t)  # noqa: E731
        return {"text": clean(text), "seen": clean("; ".join(tell(r) for r in facts))[:1200], "asked": clean("; ".join(dict.fromkeys(r["asked_as"] for r in facts if r["asked_as"])))[:600],
                "at": clean(", ".join(dict.fromkeys(r["from"] for r in facts if r["from"])))[:300]}

    def _questions(self, name: str, open_: dict[Question, int]) -> list[dict]:
        """How many people would be proven if this one answer were a bad one, then how many hang on it at all."""
        near = sorted(open_.items(), key=lambda q: (-q[1].bit_count(), q[0]))[:MOST_QUESTIONS]
        told = []
        for question, who in near:
            if question not in self._settled:
                self._settled[question] = self.walk.if_bad(question)
            more = self._settled[question].get(f"data:{name}", 0) & ~self.reached[name][0] & self.maybe[name]
            told.append((more.bit_count(), who.bit_count(), question))
        told += [((self.maybe[name] & self.reached[name][0]).bit_count(),) * 2 + (q,) for q in self.who_is_listed[name] if self.maybe[name] & self.reached[name][0]]
        return [{"key": key_of(q.text), "question": q.text, "at": q.at, "settles": n, "plain": q.plain} for n, _, q in sorted(told, key=lambda t: (-t[0], -t[1], t[2]))]

    # ---- repairs ----

    def _candidates(self, ways: dict[str, list]) -> list[str]:
        """A repair that stops somebody stops every way, so also the shortest one: only the repairs on those are tried."""
        weight: Counter = Counter()
        for many in ways.values():
            for who, steps in many:
                for repair in {r for i in steps for g in self.walk.steps[i].gates for r in g.repairs if r in self.sources.repairs}:
                    weight[repair] += who.bit_count()
        return [r for r, _ in sorted(weight.items(), key=lambda w: (-w[1], w[0]))]

    def _repairs(self) -> list[tuple[dict, dict[str, int]]]:
        self._settled: dict[Question, dict[str, int]] = {}
        tried = self._candidates(self.ways)
        if len(tried) > MOST_TRIED:
            self.tables.loose["repairs that were not tried"].add(f"{len(tried) - MOST_TRIED} of {len(tried)}, each concerns fewer people than those shown")
        out = []
        for repair in tried[:MOST_TRIED]:
            after = self.walk.without([repair])
            left = {d["id"]: after.get(f"data:{d['id']}", 0) for d in self.data}
            if any(left[n] & ~self.reached[n][0] for n in left):
                continue
            cut = {n: self.outside[n] & ~left[n] for n in left}
            also = self.names._join(self.allowed[n] & self.reached[n][0] & ~left[n] for n in left)
            if any(cut.values()):
                out.append(({"id": repair, "text": self.sources.repairs[repair]["text"], "cuts": {n: self.names.list(b) for n, b in cut.items() if b}, "cuts_also": self.names.list(also),
                             "breaks": self.sources.repairs[repair]["breaks"], "system": self.sources.repairs[repair]["system"]}, cut))
        return sorted(out, key=lambda r: (-sum(b.bit_count() for b in r[1].values()), len(r[0]["cuts_also"]), r[0]["id"]))

    def _plan(self, singles: list[dict]) -> list[dict]:
        """Repairs after which nobody outside is left, best first. None of them can be left out, but a shorter list may exist."""
        chosen: list[str] = []
        left = self._left(chosen)
        while any(left.values()) and len(chosen) < LONGEST_PLAN:
            order = self.walk.first(chosen)
            ways = {n: self._ways(order, n, who) for n, who in left.items()}
            tries = [r for r in self._candidates(ways) if r not in chosen][:MOST_SHOWN]
            scored = [(self._count(self._left([*chosen, r])), self._lost([*chosen, r]), _breadth(r), i, r) for i, r in enumerate(tries)]
            scored = [s for s in scored if s[0] <= self._count(left)]
            if not scored:
                break
            chosen.append(min(scored)[-1])
            left = self._left(chosen)
        end = self._count(left)
        for repair in list(chosen):
            if self._count(self._left([r for r in chosen if r != repair])) <= end:
                chosen.remove(repair)
        return [{"id": r, "text": self.sources.repairs[r]["text"], "left": self._count(self._left(chosen[:i + 1]))} for i, r in enumerate(chosen)]

    def _left(self, repairs: list[str]) -> dict[str, int]:
        after = self.walk.without(repairs) if repairs else self.walk.have[0]
        return {d["id"]: after.get(f"data:{d['id']}", 0) & ~self.excused[d["id"]] for d in self.data}

    def _lost(self, repairs: list[str]) -> int:
        """How many people on the lists can no longer reach their own data."""
        after = self.walk.without(repairs)
        return sum((self.allowed[n] & self.reached[n][0] & ~after.get(f"data:{n}", 0)).bit_count() for n in self.reached)

    @staticmethod
    def _count(left: dict[str, int]) -> int:
        return sum(bits.bit_count() for bits in left.values())

    # ---- what does not fit, and what is taken for granted ----

    def _assumed(self) -> list[str]:
        s, out = self.sources, list(ASSUMED)
        hosts = [h for h in s.computers.order if not s.names.account.get(f"host:{h}")]
        if len(s.names.dirs) == 1 and hosts:
            out.append(f"{len(hosts)} computers whose accounts were not read use the directory {s.names.dirs[0]}: {', '.join(hosts[:5])}{' ...' if len(hosts) > 5 else ''}")
        closed = sorted({self._server(p) for p in self.targets.used if not self.targets._signed_in_there(self._server(p))})
        if closed:
            out.append(f"Nobody but administrators can sign in on these file servers, because no rules for signing in were read there: {', '.join(closed[:20])}")
        return out

    def _loose(self) -> None:
        s = self.sources
        known, loose = s.computers.order, self.tables.loose
        for table in self.tables.rows:
            for row in self.tables.rows[table]:
                for name in {row.get("host") or "", row.get("server") or "", self._server(row.get("place") or "")} - {""}:
                    if s.computers.find(name) not in known and table != "netgroup":
                        loose["computers without a row of their own"].add(f"{name} ({table})")
        for d in self.data:
            for place in d["places"]:
                if self._unread(place):
                    loose["data places that nobody has read"].add(f"{d['id']}: {place}")

    def _unread(self, place: str) -> bool:
        return not any(under(place, v) or under(v, place) for v in self.targets.volumes) and place not in self.targets.nodes and place not in self.targets.lists

    def _loose_ends(self) -> dict[str, list[str]]:
        return {kind: sorted(many)[:MOST_LOOSE] + ([f"and {len(many) - MOST_LOOSE} more"] if len(many) > MOST_LOOSE else []) for kind, many in sorted(self.tables.loose.items()) if many}
