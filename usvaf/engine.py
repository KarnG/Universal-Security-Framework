"""One run: every approved target is asked, judged, and joined into one result."""

from __future__ import annotations

import datetime as dt
import getpass
import ipaddress
import secrets
import socket
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, replace
from pathlib import Path

from . import __version__, cage, known_holes, outside, passwords, policy, reach
from .audit import AuditLog
from .config import DEPTHS, SETS, Approval, Config, Target, all_sets
from .evidence import Evidence
from .gateway import Gateway, Session, port_of
from .judging import Judge, about
from .leaks import homes, open_places
from .manifest import Adapter, load
from .transports import NotReached, SignInFailed
from .truth import FAIL, NOT_APPLICABLE, NOT_PROVED, PASS, TO_CONFIRM, Verdict, decide, finding_key
from .util import Denied, UsvafError, iso, load_yaml, now, plain
from .vault import Vault

AT_ONCE = 4
WITHOUT_LOGIN = {"service": 0, "tool": 1, "places": 2, "passwords": 3}       # and their order: a tool only gets ports that our own look found open
MOST_ROUNDS = 1000
BUILT_IN = Path(__file__).resolve().parent.parent / "checks"
Say = Callable[[str], None]


@dataclass
class Part:
    """What one product's questions brought on one target. `why` says what is missing."""

    adapter: str
    title: str
    state: str = "assessed"      # assessed, not assessed, left out (nobody gave us a login, or a tool is not here: no failure)
    why: str = ""
    asked: int = 0
    checks: dict[str, Verdict] = field(default_factory=dict)
    facts: list[tuple[str, dict]] = field(default_factory=list)
    ways: dict[str, str] = field(default_factory=dict)
    broken: dict[str, str] = field(default_factory=dict)
    quiet: list[str] = field(default_factory=list)      # checks of a foreign tool that saw nothing, which proves nothing
    old: bool = False        # judged from a file that is too old to show that something is fine


@dataclass
class Seen:
    target: Target
    parts: list[Part] = field(default_factory=list)
    ports: list[dict] = field(default_factory=list)             # for the page
    closed: list[list[int]] = field(default_factory=list)       # ports that said no, to tell a closed one from a silent one later
    open_ports: list[dict] = field(default_factory=list)        # for the tools
    answers: dict = field(default_factory=dict)                 # of the look from outside, for the look into open places
    address: str = ""                                           # where it was signed in to
    key: str = ""                                               # its SSH host key
    places: list[dict] = field(default_factory=list)            # what was visited there, without anything private
    first_passwords: list[dict] = field(default_factory=list)   # which accounts got the maker's first password, and what came of it

    @property
    def assessed(self) -> bool:
        return any(part.state == "assessed" for part in self.parts) and all(part.state != "not assessed" for part in self.parts)


def adapters(folders: Iterable[Path] = (BUILT_IN,)) -> dict[str, Adapter]:
    found = {}
    for folder in folders:
        for path in sorted(folder.glob("*/adapter.yaml")):
            adapter = load(path.parent)
            if adapter.name in found:
                raise UsvafError("two_products", f"{path.parent} calls itself {adapter.name}, and there is one of that name already. A set adds, it never replaces")
            found[adapter.name] = adapter
    return found


def in_use(config: Config) -> dict[str, Adapter]:
    """Our own products, and those of the sets that the owner switched on. Nothing of the other sets is even loaded."""
    return adapters((BUILT_IN, *(SETS / name for name in config.sets)))


def about_set(name: str) -> dict:
    """What a set says about itself: title, says, class."""
    return load_yaml(SETS / name / "set.yaml")


GENERAL = {"server", "other"}        # for systems that no product of ours knows: they only get the look from outside


def known_classes() -> set[str]:
    """Every word that means something behind --class, also those of sets that are switched off."""
    ours = {word for adapter in adapters().values() for word in adapter.serves} | {word for product in passwords.published() for word in product.classes}
    return (ours | {word for name in all_sets() for word in about_set(name)["class"]} | GENERAL) - {"any"}


def _set_for(classes: Iterable[str]) -> str:
    """A hint for a target whose class belongs to a set."""
    names = [name for name in all_sets() if set(classes) & set(about_set(name)["class"])]
    return f". The set {names[0]} does, switch it on with: usvaf admin sets --on {names[0]}" if names else ""


class Run:
    def __init__(self, config: Config, log: AuditLog, known: dict[str, Adapter], *, vault: Vault | None = None, depth: str = "standard", only: set[str] | None = None, say: Say = lambda text: None, attended: bool = False):
        self.config, self.log, self.known, self.depth, self.only, self.say = config, log, known, depth, only or set(), say
        self.name = f"{now():%Y%m%d-%H%M%S}-{secrets.token_hex(2)}"
        self.attended = attended        # a person sits at the terminal. Nobody means: no first password is tried, unless the approval allows that
        self.whole_lists: dict[str, str] = {}        # all known holes of a target, as a file beside the report
        self.began = now()
        self.elsewhere = places_elsewhere(config)      # folders of important data on servers that live inside a storage system
        self.gateway = Gateway(config, log, self.name, vault)
        self.has_vault, self._vault = vault is not None, vault

    # ---- what would be done ----

    def plan(self, targets: list[Target]) -> list[dict]:
        """For --dry-run: every question, and every refusal, without sending anything."""
        out = []
        for target in targets:
            for adapter in self._adapters(target):
                action = "file" if adapter.over == "file" else "open-places" if adapter.over == "places" else passwords.ACTION if adapter.over == "passwords" else "services" if adapter.over in WITHOUT_LOGIN else "login"
                row = {"target": target.name, "adapter": adapter.name, "over": adapter.over, "refused": "", "questions": []}
                try:
                    if adapter.over == "file":
                        Evidence(target, adapter, self.depth, self.config.folder, self.began)
                    else:
                        policy.address_of(target, passwords.allowed(self.config, target, self.attended) if adapter.over == "passwords" else policy.permit(self.config, target, action, self.depth))
                    if action == "login" and not target.login:
                        raise Denied("no_credential", "no credential is named for this target (`login`)")
                    row["questions"] = [q.line for q in adapter.questions.values() if not q.only or q.only & set(target.classes)]
                except Denied as error:
                    row["refused"] = error.message
                out.append(row)
        return out

    def refused(self, target: Target) -> str:
        """Why nothing at all may be asked there, or nothing. A file that somebody collected needs no approval."""
        if not target.at:
            return ""
        try:
            policy.permit(self.config, target, "services")
        except Denied as error:
            return error.message if error.code in ("stopped", "not_approved", "approval_over", "approvals_unclear") else ""
        return ""

    def _adapters(self, target: Target) -> list[Adapter]:
        fits = [a for a in self.known.values() if "any" in a.serves or set(a.serves) & set(target.classes)]
        fits = [a for a in fits if (not self.only or a.name in self.only) and (a.over in WITHOUT_LOGIN) == ("any" in a.serves) and (target.file if a.over == "file" else target.at)]
        return sorted(fits, key=lambda a: WITHOUT_LOGIN.get(a.over, 4))

    # ---- doing it ----

    def go(self, targets: list[Target]) -> dict:
        self.log.write("run begins", run=self.name, by=getpass.getuser(), detail={"targets": [t.name for t in targets], "depth": self.depth, "version": __version__, "locked": cage.probe().ok})
        try:
            with ThreadPoolExecutor(AT_ONCE) as pool:
                seen = list(pool.map(self._target, targets))
        finally:
            self.gateway.close()
        result = self._result(seen)
        self.log.write("run ends", run=self.name, detail={"findings": len(result["findings"]), "not_assessed": [t["name"] for t in result["targets"] if not t["assessed"]]})
        result["log"] = self.log.head()
        return result

    def _target(self, target: Target) -> Seen:
        seen, no = Seen(target), self.refused(target)
        if no:          # one line and no steps, so that nobody thinks something was asked
            self.say(f"{target.name}: not asked. {no}")
            self.log.write("refused", run=self.name, target=target.name, outcome="not_approved")
            seen.parts.append(Part("", "", "not assessed", no))
        for adapter in self._adapters(target):
            if no and adapter.over != "file":
                continue
            self.say(f"{target.name}: {adapter.title}")
            part = Part(adapter.name, adapter.title)
            try:
                {"service": self._outside, "tool": self._tool, "places": self._places, "passwords": self._first_passwords, "file": self._file}.get(adapter.over, self._inside)(seen, adapter, part)
            except UsvafError as error:
                part.state, part.why = "not assessed", error.message
            except Exception as error:  # noqa: BLE001 - one target must not end the run
                part.state, part.why = "not assessed", f"the program stumbled ({type(error).__name__}); please report this"
            seen.parts.append(part)
        hint = _set_for(target.classes)
        everything = not self.only or self.only == set(self.known)
        if not seen.parts or everything and (target.login or hint or not set(target.classes) & known_classes()) and not any(set(a.serves) & set(target.classes) for a in self.known.values()):       # somebody expects more than open ports
            seen.parts.append(Part("", "", "not assessed", f"no product knows the class {', '.join(target.classes)}, so nobody looked inside{hint}"))
        return seen

    def _about(self, target: Target, ports: Iterable[dict] = ()) -> dict:
        return about(target.name, target.classes, target.tags, self.began, places=places_on(self.config, target.name), ports=list(ports),
                     elsewhere=self.elsewhere)

    def _outside(self, seen: Seen, adapter: Adapter, part: Part) -> None:
        target = seen.target
        approval = policy.permit(self.config, target, "services", self.depth)
        address = policy.address_of(target, approval)
        self.log.write("look from outside", run=self.name, target=target.name, address=address, adapter=adapter.name, approval=approval.id, detail={"depth": self.depth})
        try:
            found = outside.look(target, address, self.depth, stop=self._over(approval))
        finally:
            policy.permit(self.config, target, "services", self.depth)      # a stop in the middle is named as what it is, and half an answer is not judged
        seen.answers, seen.closed = found, outside.closed(found)
        seen.ports, seen.open_ports, part.asked = outside.summary(found), outside.ports_for_tools(found), sum(bool(row.get("sent")) for row in found["answers"])
        if target.connect_only:
            part.why = "this machine only got a connect to its ports, so nothing was judged"
            part.state = "not assessed"
            return
        self._judge(target, adapter, part, outside.raw_answers(adapter, found), set())

    def _over(self, approval: Approval) -> Callable[[], bool]:
        return lambda: not policy.holds(self.config, approval)

    def _places(self, seen: Seen, adapter: Adapter, part: Part) -> None:
        """Goes into places that let everybody in, when the owner allowed that. A closed door stays closed."""
        target = seen.target
        try:
            approval = policy.permit(self.config, target, "open-places")
        except Denied as error:
            if error.code == "stopped":
                raise
            part.state, part.why = "left out", "nobody allowed it yet: usvaf approve NAME --may open-places"
            return
        if not seen.answers or target.connect_only:
            part.state, part.why = "left out", "it needs the look at the open ports first"
            return
        address = policy.address_of(target, approval)
        spots = open_places.spots(seen.answers)
        self.log.write("look into open places", run=self.name, target=target.name, address=address, adapter=adapter.name, approval=approval.id, detail={"at": [f"{s['service']} {s['port']}" for s in spots]})
        rows = open_places.look(target, address, seen.answers, self._over(approval))
        part.asked = sum(row["opened"] for row in rows)
        self.log.write("looked into open places", run=self.name, target=target.name, approval=approval.id,
                       detail=[{key: row[key] for key in ("label", "state", "names", "opened", "bytes")} | {"secrets": len(row["secrets"]), "private": len(row["private"])} for row in rows])
        if (private := open_places.private_result(target, approval, rows)) and (self.config.folder / "keys" / "seal.pub").exists():
            homes.store(self.config.folder, private, self._vault)
        seen.places = [{**row, "private": len(row["private"])} for row in rows]
        self._judge(target, adapter, part, open_places.raw_answers(rows), set())

    def _first_passwords(self, seen: Seen, adapter: Adapter, part: Part) -> None:
        """Tries what the maker published, when the owner allowed that for this very target. See usvaf/passwords."""
        target = seen.target
        try:
            address = policy.address_of(target, passwords.allowed(self.config, target, self.attended))
            if not seen.answers:
                raise Denied("no_look", "it needs the look at the open ports first")
            rows = passwords.look(self.config, target, address, seen.answers, self.log, self.name, self.attended)
        except Denied as error:
            if error.code == "stopped":
                raise
            part.state = "left out"
            part.why = f"nobody allowed it yet: usvaf approve {target.name} --may default-passwords --by NAME" if error.code == "not_in_approval" else error.message
            return
        if not rows:
            part.state, part.why = "left out", "the list has no published password for what was seen here. That says nothing about its passwords"
            return
        part.asked = sum(row["tried"] for row in rows)
        seen.first_passwords = [{"label": row["label"], "over": row["over"], "says": passwords.told(row)} for row in rows]
        self._judge(target, adapter, part, passwords.raw_answers(rows), set())

    def _tool(self, seen: Seen, adapter: Adapter, part: Part) -> None:
        """A program of somebody else may add a finding "to confirm". It never says that something is fine."""
        if not any(row.get(question.where) for row in seen.open_ports for question in adapter.questions.values() if not question.where or question.name not in self._too_deep(adapter)):
            part.state, part.why = "left out", "no open port was of its kind" if self._too_deep(adapter) != set(adapter.questions) else f"it is only used at a deeper look (--depth {self._depth_of(adapter)})"
            return
        try:
            session = self.gateway.session(seen.target, adapter, self.depth, [row["port"] for row in seen.open_ports])
        except NotReached as error:         # not installed, or no lock: said once, and no failure of the target
            part.state, part.why = "left out", error.message
            return
        with Judge(adapter) as judge, session:
            part.broken = judge.self_test()
            answers = self._ask_all(seen.target, adapter, session, judge, part, seen.open_ports)
            if not any(_usable(raw) for raw in answers.values()):
                part.state, part.why = "left out", next((r["why"] for r in _flat(answers) if r["why"]), "it had no answer")
                return
            self._verdicts(seen.target, adapter, part, judge, answers, session.left_out(), seen.open_ports)
        asked = {name: verdict for name, verdict in part.checks.items() if not adapter.needs(adapter.checks[name]) & self._too_deep(adapter)}
        part.quiet = [name for name, verdict in asked.items() if verdict.verdict == PASS]
        part.checks = {name: replace(verdict, sure=TO_CONFIRM) for name, verdict in asked.items() if verdict.verdict in (FAIL, NOT_PROVED)}
        for table, row in part.facts:
            if table == "port" and "gap" not in row:
                for port in seen.ports:
                    if port["port"] == row["port"] and port["service"] == "unknown":
                        port["service"], port["says"] = plain(f"{row['service']} (Nmap)", 60), plain(row["says"], 120)
        part.facts = []

    def _too_deep(self, adapter: Adapter) -> set[str]:
        return {q.name for q in adapter.questions.values() if DEPTHS.index(q.depth) > DEPTHS.index(self.depth)}

    @staticmethod
    def _depth_of(adapter: Adapter) -> str:
        return min((q.depth for q in adapter.questions.values()), key=DEPTHS.index)

    def _inside(self, seen: Seen, adapter: Adapter, part: Part) -> None:
        target = seen.target
        if not target.login:
            part.state, part.why = "left out", "no credential is named for this target, so only the look from outside was done. Add one with: usvaf credential add"
            return
        try:
            session = self.gateway.session(target, adapter, self.depth)
        except SignInFailed as error:
            port = port_of(target, adapter)
            if error.code == "no_pin" and not target.via and seen.answers and any(row["port"] == port and row["state"] != "open" for row in seen.answers["ports"]):
                raise NotReached("not_reached", f"nothing answered at {target.at} port {port}: check the address, and that the port is open for this computer") from None
            raise
        with Judge(adapter) as judge, session:
            part.broken = judge.self_test()
            answers = self._ask_all(target, adapter, session, judge, part)
            seen.address, seen.key = session.address, session.pin if adapter.over == "ssh" else seen.key
            self._verdicts(target, adapter, part, judge, answers, session.left_out())

    def _file(self, seen: Seen, adapter: Adapter, part: Part) -> None:
        """Judges what somebody collected. Nothing is sent. An old file can still show a fault, but it cannot show that there is none."""
        file = Evidence(seen.target, adapter, self.depth, self.config.folder, self.began)
        self.log.write("read a file", run=self.name, target=seen.target.name, adapter=adapter.name, detail={"made": file.made.isoformat()})
        with Judge(adapter) as judge:
            part.broken = judge.self_test()
            answers = self._ask_all(seen.target, adapter, file, judge, part)
            self._verdicts(seen.target, adapter, part, judge, answers, file.left_out())
        part.why = f"from a file that was made on {file.made:%Y-%m-%d}"
        part.old = file.old
        if file.old:
            why = f"the file is {file.days} days old; collect it again"
            part.checks = {name: Verdict(NOT_PROVED, open=[why]) if verdict.verdict == PASS else verdict for name, verdict in part.checks.items()}
            part.ways = {way: missing or why for way, missing in part.ways.items()}

    def _ask_all(self, target: Target, adapter: Adapter, session: Session | Evidence, judge: Judge, part: Part, ports: Iterable[dict] = ()) -> dict:
        left_out, answers = session.left_out(), {}
        for question in adapter.questions.values():
            if question.name not in left_out and not question.each and not question.bill:
                answers[question.name] = session.ask(question.name, [question.line])[question.line]
                part.asked += 1
        for _ in range(MOST_ROUNDS):
            more = judge.follow(self._about(target, ports), answers, left_out)
            if not any(more.values()):
                break
            for name, lines in more["asks"].items():
                answers.setdefault(name, {}).update(session.ask(name, lines))
                part.asked += len(lines)
            for key, mark in more["pages"].items():
                name, _, line = key.partition("\n")
                before = answers[name][line] if line else answers[name]
                page = session.next(name, line or adapter.questions[name].line, before, mark)
                part.asked += 1
                if line:
                    answers[name][line] = page
                else:
                    answers[name] = page
            for name, made in more["bills"].items():
                part.asked += 1
                answers[name] = known_holes.compare(made["bill"], self.config.folder) if made["bill"] else {"state": "failed", "code": None, "bodies": [], "why": plain(made["why"], 200)}
                if answers[name]["state"] == "ok":
                    self.whole_lists[target.name] = known_holes.table(answers[name])
        return answers

    def _judge(self, target: Target, adapter: Adapter, part: Part, answers: dict, left_out: set[str]) -> None:
        with Judge(adapter) as judge:
            part.broken = judge.self_test()
            self._verdicts(target, adapter, part, judge, answers, left_out)

    def _verdicts(self, target: Target, adapter: Adapter, part: Part, judge: Judge, answers: dict, left_out: set[str], ports: Iterable[dict] = ()) -> None:
        if not any(_usable(raw) for raw in answers.values()):
            why = next((r["why"] for r in _flat(answers) if r["why"]), "no question had an answer")
            raise UsvafError("no_answers", why)
        got = judge.judge(self._about(target, ports), answers, left_out)
        for name, item in adapter.checks.items():
            if name in part.broken:
                part.checks[name] = Verdict(NOT_PROVED, open=[f"this check did not notice its own planted fault today, so it was not used: {part.broken[name]}"])
            elif name in got["checks"]:
                one = got["checks"][name]
                part.checks[name] = decide(one["opinions"], one["gaps"], grade=item["tried"]["grade"], empty=item.get("empty", ""), shown=one["shown"])
            else:
                part.checks[name] = Verdict(NOT_PROVED, open=[f"not asked at the depth {self.depth}"])
        part.facts, part.ways = got["facts"], got["ways"]

    # ---- one result ----

    def _result(self, seen: list[Seen]) -> dict:
        findings = [finding for one in seen for finding in self._findings(one)]
        order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        findings.sort(key=lambda f: (order[f["weight"]], f["sure"] != "proven", f["target"], f["check"], f["object"]))
        counts = Counter(v.verdict for one in seen for part in one.parts for v in part.checks.values())
        lock = cage.probe()
        return {
            "usvaf": __version__, "run": self.name, "began": iso(self.began), "ended": iso(), "depth": self.depth, "by": getpass.getuser(),
            "lock": {"ok": lock.ok, "why": lock.why, "advice": lock.advice},
            "targets": [self._told(one) for one in seen], "findings": findings,
            "counts": {word: counts.get(word, 0) for word in (FAIL, PASS, NOT_PROVED, NOT_APPLICABLE)},
            "reach": self._reach(seen),
        }

    def _findings(self, one: Seen) -> list[dict]:
        out: dict[str, dict] = {}
        for part in one.parts:
            for name, verdict in part.checks.items():
                item = self.known[part.adapter].checks[name]
                for bad in verdict.bad:
                    key = finding_key(one.target.name, item["class"], bad.object)
                    if key in out:
                        out[key]["also"].append(f"{part.adapter} {name}")
                        continue
                    out[key] = {"key": key, "target": one.target.name, "check": name, "adapter": part.adapter, "class": item["class"], "object": plain(bad.object, 300), "weight": item["weight"], "sure": verdict.sure,
                                "says": item["says"], "seen": bad.seen, "want": item["want"], "fix": item["fix"], "breaks": item["breaks"], "confirm": item["confirm"], "tried": item["tried"], "also": [],
                                "asked": sorted(self.known[part.adapter].questions[q].line for q in self.known[part.adapter].needs(item))}
        for finding in out.values():
            finding["accepted"] = self._accepted(finding["key"])
        return list(out.values())

    def _accepted(self, key: str) -> dict | None:
        for risk in self.config.accepted:
            if risk["key"] == key:
                return {"by": risk["by"], "reason": risk["reason"], "until": iso(risk["until"]), "over": risk["until"] <= self.began}
        return None

    def _told(self, one: Seen) -> dict:
        parts = []
        for part in one.parts:
            open_ = [{"check": name, "says": self.known[part.adapter].checks[name]["says"], "want": self.known[part.adapter].checks[name]["want"], "why": list(dict.fromkeys(v.open))[:5], "more": max(0, len(set(v.open)) - 5)}
                     for name, v in part.checks.items() if v.verdict == NOT_PROVED]
            passed = [{"check": name, "want": self.known[part.adapter].checks[name]["want"], "seen": v.good} for name, v in part.checks.items() if v.verdict == PASS]
            incomplete = [name for name, v in part.checks.items() if v.verdict == FAIL and v.open]
            parts.append({"adapter": part.adapter, "title": part.title, "state": part.state, "why": part.why, "asked": part.asked, "not_proved": open_, "passed": passed, "incomplete": incomplete, "quiet": len(part.quiet),
                          "does_not_apply": [name for name, v in part.checks.items() if v.verdict == NOT_APPLICABLE], "over": self.known[part.adapter].over if part.adapter in self.known else "", "old": part.old,
                          "counts": dict(Counter(v.verdict for v in part.checks.values()))})
        return {"name": one.target.name, "at": one.target.at or one.target.file, "classes": list(one.target.classes), "assessed": one.assessed, "ports": one.ports, "closed": one.closed, "places": one.places, "first_passwords": one.first_passwords, "parts": parts}

    def _reach(self, seen: list[Seen]) -> dict | None:
        if not self.config.data.get("data"):
            return None
        facts: dict[str, list[dict]] = defaultdict(list)
        for one in seen:
            for part in one.parts:
                for table, row in part.facts:
                    facts[table].append(row)
                opened = self._opened(one.target.name, part)
                facts["open"] += opened
                brought = {table.partition(".")[0] for table, _ in part.facts} | ({"open"} if opened else set())
                inside = {row["host"] for table, row in part.facts if table == "host" and row.get("names") is not None} | {one.target.name}     # a storage system holds several servers
                for way, why in part.ways.items():
                    state = "no" if why else "asked" if brought & reach.BROUGHT_BY[way] else "none"
                    facts["asked"] += [{"way": way, "about": about, "state": state, "why": why or None, "at": one.target.name} for about in sorted(inside)]
        return reach.answer(facts, self.config.data, self.began)


    def _opened(self, name: str, part: Part) -> list[dict]:
        """Every failed check that says what a stranger gets through a port is also a step for `reach`."""
        out = []
        for check, verdict in part.checks.items():
            item = self.known[part.adapter].checks[check]
            if "opens" in item:
                for bad in verdict.bad:
                    port = bad.object.rpartition("/")[2]
                    out.append({"host": name, "port": int(port) if port.isdigit() else 0, "service": item["each"], "gives": item["opens"], "seen": bad.seen or item["says"], "at": name, "asked": item["each"]})
        return out


def _where_met(rows: list[dict], seen: list[Seen]) -> list[dict]:
    """Adds to every computer what only this program knows: where it was asked, with which SSH host key, through which jump host.
    With that, `reach` notices one computer that was given as two targets, and two networks that use the same addresses."""
    met, out = {one.target.name: one for one in seen}, []
    for row in rows:
        one = met.get(row.get("at") or "")
        more: dict = {}
        if one:
            target = one.target
            more = {"zone": target.zone or None, "via": target.via or None}
            if row["host"] == target.name and row.get("names") is not None and not row.get("told"):
                more |= {"reached": one.address or (target.at if _is_address(target.at) else None), "key": one.key or None, "same_as": list(target.same_as) or None}
                more["names"] = [*row["names"], *([target.at] if target.at and not _is_address(target.at) else [])]
        out.append({**row, **{k: v for k, v in more.items() if v is not None}})
    return out


def _is_address(text: str) -> bool:
    try:
        return bool(ipaddress.ip_address(text))
    except ValueError:
        return False


def places_on(config: Config, name: str) -> list[str]:
    """The folders of important data on this target, and every folder above them: each one can keep people out."""
    return sorted(path for server, path in _all_places(config) if server == name.lower())


def places_elsewhere(config: Config) -> list[dict]:
    """The same for servers that are no targets themselves: a storage system finds its own ones among them by name or address."""
    known, address = {name.lower() for name in config.targets}, {}
    found = sorted((server, path) for server, path in _all_places(config) if server not in known)
    for server in {server for server, _ in found}:
        try:
            address[server] = str(socket.getaddrinfo(server, 2049, type=socket.SOCK_STREAM)[0][4][0])
        except (OSError, UnicodeError):
            address[server] = ""
    return [{"server": server, "path": path, "address": address[server]} for server, path in found]


def _all_places(config: Config) -> set[tuple[str, str]]:
    out = set()
    for data in config.data.get("data", ()):
        for place in data["places"]:
            server, slash, path = place.partition(":/")
            if slash:
                parts = [part for part in path.split("/") if part]
                out |= {(server.strip("[]").lower(), "/" + "/".join(parts[:n])) for n in range(1, len(parts) + 1)}
    return out


def _flat(answers: dict) -> list[dict]:
    return [raw for value in answers.values() for raw in ([value] if "state" in value else value.values())]


def _usable(value: dict) -> bool:
    """Something came back. When every single thing is "not there", the account is broken and not the product empty."""
    return any(raw["state"] in ("ok", "ended") for raw in ([value] if "state" in value else value.values()))


def exit_code(result: dict, moment: dt.datetime | None = None) -> int:
    """0 nothing found, 1 findings, 4 at least one target was not assessed: then the rest is not the whole truth."""
    if any(not target["assessed"] for target in result["targets"]) or not result["targets"]:
        return 4
    return 1 if any(not f["accepted"] or f["accepted"]["over"] for f in result["findings"]) else 0
