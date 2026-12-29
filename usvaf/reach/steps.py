"""Turns facts into steps: from who somebody is to what somebody gets.

An offer is one fact that gives something to certain accounts at a certain place. People take it as themselves, with an
account that they borrow (a hat), or after they joined a group that they may change.
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from itertools import combinations
from typing import NamedTuple

from usvaf.reach.doors import Logins
from usvaf.reach.names import NUMBER, Group, Look, Names, Some
from usvaf.reach.rights import ANY_NUMBER, Gate, matter
from usvaf.reach.tables import Row
from usvaf.reach.walk import EVERYBODY, Step

MOST_HATS = 20_000


class Hat(NamedTuple):
    """Accounts that a person may use without being them. `how`: password, key, or session (one computer only)."""
    state: str
    accounts: int
    how: str
    where: str = ""
    gates: tuple[Gate, ...] = ()     # what limits the accounts from the beginning


@dataclass(slots=True)
class Offer:
    where: str                       # "" for services on the network, a computer, or a window
    gates: tuple[Gate, ...]
    gives: str | Hat
    way: str
    text: str
    facts: tuple[Row, ...] = ()
    password: bool = False           # the person has to know the password of the account
    numbers: Gate | None = None      # who passes when the account may carry any user number
    also: tuple[str, ...] = ()       # what somebody needs besides
    mine: bool = False               # only for the own account, a borrowed one gives nothing here
    own: str = ""                    # the realm whose password opens it: whoever comes as themselves needs one that is not locked
    second: Gate | None = None       # stops borrowed passwords: a second factor, or nobody knows whether there is one


@dataclass(slots=True)
class Window:
    """The same folder seen from all computers that mount it in the same way."""
    key: str
    ticket: bool                     # the server wants a Kerberos ticket of the user
    hosts: dict[str, Gate]           # computer -> does the server let it mount


def joined(gate: Gate, groups: frozenset[Group]) -> Gate:
    """The same gate for somebody who has put themselves into these groups."""
    if not matter(groups, gate.groups):
        return gate
    return Gate(lambda look: gate.under(Look(groups, look.off)), gate.repairs)


def one_of(ways: list[tuple[Gate, ...]]) -> Gate:
    """Passes who passes all gates of at least one way."""
    def decide(look: Look) -> Some:
        sure, maybe, open_ = 0, 0, {}
        for gates in ways:
            s = m = -1
            for part in (g.under(look) for g in gates):
                s, m = s & part.sure, m & part.maybe
                open_.update(dict.fromkeys(part.open))
            sure, maybe = sure | s, maybe | m
        return Some(sure, maybe, tuple(open_))
    return Gate(decide, frozenset(r for gates in ways for g in gates for r in g.repairs), frozenset(x for gates in ways for g in gates for x in g.groups))


class Joiner:
    """Collects offers first. Then everybody takes them as themselves, and every hat that turns up takes them too."""

    def __init__(self, logins: Logins):
        self.logins = logins
        self.joinable: set[Group] = set()
        self.steps: list[Step] = []
        self.offers: dict[str, list[Offer]] = defaultdict(list)
        self.windows: dict[str, Window] = {}
        self.windows_of: dict[str, list[str]] = defaultdict(list)
        self.jobs: dict[str, list[tuple[Gate, str, Row]]] = defaultdict(list)      # computer -> who may start programs there, scheduler
        self.numbered: dict[str, int] = {}                                         # state -> the accounts whose number can be changed
        self.own_number: list[Gate] = []                                           # who may change the number in the own entry
        self.cluster: dict[str, set[str]] = defaultdict(set)                       # scheduler -> its computers
        self.hats: dict[str, Hat] = {}
        self._signs: dict[tuple[str, str], Gate] = {}
        self._joins: set[frozenset[Group]] = set()
        self._made: set[tuple[str, frozenset]] = set()

    def step(self, needs: tuple[str, ...], gives: str | Hat, way: str, text: str, facts: tuple[Row, ...] = (), gates: tuple[Gate, ...] = (), some: int | None = None) -> None:
        if isinstance(gives, Hat):
            self.hats.setdefault(gives.state, gives)
            gives = gives.state
        self.steps.append(Step(needs, gives, gates, way, text, facts, some))

    def offer(self, offer: Offer) -> None:
        self.offers[offer.where].append(offer)

    def window(self, window: Window) -> None:
        if window.key not in self.windows:
            self.windows[window.key] = window
            for host in window.hosts:
                self.windows_of[host].append(window.key)

    # ---- signing in ----

    def sign(self, host: str, how: str) -> Gate:
        """Who gets a program started on a computer: over SSH, or by a batch system that asks neither sshd nor its gate."""
        if (host, how) not in self._signs:
            ways = [(self.logins.gate(host, how),)]
            if how != "session":
                ways += [(gate,) for gate, _, _ in self.jobs.get(host, ())] if how != "key" else [
                    (gate, one_of([(self.logins.gate(h, "key"),) for h in sorted(self.cluster[s])])) for gate, s, _ in self.jobs.get(host, ())]
            self._signs[host, how] = one_of(ways) if len(ways) > 1 else ways[0][0]
        return self._signs[host, how]

    def _look(self, hosts, gates) -> list[frozenset[Group]]:
        """Which groups are worth joining here: up to three at once, and nobody has to join any."""
        if not self.joinable:
            return [frozenset()]
        near = {g for gate in gates for g in gate.groups} | {g for h in hosts for g in self.sign(h, "self").groups}
        useful = sorted(near & self.joinable)
        if ANY_NUMBER in near:         # a number that means nothing here still takes the old first group away, and with it what that group is denied
            useful += [g for g in sorted(self.joinable - near) if g[0] == NUMBER][:1]
        most = 3 if len(useful) <= 6 else 2 if len(useful) <= 20 else 1
        return [frozenset(c) for n in range(most + 1) for c in combinations(useful, n) if sum(r == NUMBER for r, _ in c) < 2]

    def _join(self, groups: frozenset[Group]) -> tuple[str, ...]:
        self._joins.add(groups)
        return tuple(f"join:{r}/{g}" for r, g in sorted(groups))

    def on(self, host: str, groups: frozenset[Group]) -> str:
        """The state "has a program running there as themselves", with the groups that the sign-in asks for."""
        needed = matter(groups, self.sign(host, "self").groups)
        state = f"on:{host}" + "".join(sorted(f"+{r}/{g}" for r, g in needed))
        if (state, needed) not in self._made:
            self._made.add((state, needed))
            rules = tuple(self.logins.rules[host][:1])
            self.step((EVERYBODY, *self._join(needed)), state, "", f"signs in on {host}" + self._after(needed), rules, (joined(self.logins.gate(host, "self"), needed),))
            for gate, scheduler, row in self.jobs.get(host, ()):
                text = f"runs a job on {host} through {row['queue']} of {scheduler}"
                self.step((EVERYBODY, *self._join(needed)), state, "job", text, (row,), (joined(gate, needed), *self._submits(scheduler, host, needed)))
                if self.logins.locked and len(self.cluster[scheduler]) > 1:
                    self.step((self._inside(scheduler, groups), *self._join(needed)), state, "job", text, (row,), (joined(gate, needed),))
        return state

    def _inside(self, scheduler: str, groups: frozenset[Group]) -> str:
        """The state "sits on some computer of this batch system": from there a job can go to all the others, also without a password for them."""
        state = f"inside:{scheduler}" + "".join(sorted(f"+{r}/{g}" for r, g in groups))
        if (state, groups) not in self._made:
            self._made.add((state, groups))
            for host in sorted(self.cluster[scheduler]):
                self.step((self.on(host, groups),), state, "job", "")
        return state

    def _submits(self, scheduler: str, host: str, groups: frozenset[Group]) -> tuple[Gate, ...]:
        """Who hands in a job: whoever has a password, or a key for one of the computers of the batch system."""
        if not self.logins.locked:
            return ()
        key = f"{scheduler}|{host}", "submits"
        if key not in self._signs:
            self._signs[key] = one_of([(self.logins.knows(f"host:{host}"),), *((self.logins.gate(h, "self"),) for h in sorted(self.cluster[scheduler]))])
        return (joined(self._signs[key], groups),)

    def _knows(self, realm: str) -> tuple[Gate, ...]:
        return (self.logins.knows(realm),) if realm and self.logins.locked else ()

    @staticmethod
    def _after(groups: frozenset[Group]) -> str:
        return f" after joining {', '.join(sorted(f'number {g}' if r == NUMBER else g for r, g in groups))}" if groups else ""

    def seen(self, window: Window, groups: frozenset[Group]) -> str:
        """The state "sits on a computer that has this folder mounted"."""
        state = f"seen:{window.key}" + "".join(sorted(f"+{r}/{g}" for r, g in groups))
        if (state, groups) not in self._made:
            self._made.add((state, groups))
            for host, gate in window.hosts.items():
                self.step((self.on(host, groups),), state, "nfs", "", (), (gate, *(self._knows(f"host:{host}") if window.ticket else ())))
        return state

    # ---- taking offers ----

    def finish(self) -> list[Step]:
        names = self.logins.names
        if "number:own" in self.numbered:
            self.joinable |= {(NUMBER, str(gid)) for gids in names.gids.values() for gid in gids}
        self._root_is_root(names)
        for offers in list(self.offers.values()):
            for offer in offers:
                self._oneself(offer)
        done: set[str] = set()
        while len(done) < len(self.hats):
            for state in [s for s in self.hats if s not in done]:
                done.add(state)
                self._borrowed(self.hats[state])
            if len(done) > MOST_HATS:
                raise ValueError("Too many accounts open other accounts. Ask for fewer computers at once.")
        for realm, name in sorted({g for groups in self._joins for g in groups}):
            if realm == NUMBER:
                self.step(("number:own",), f"join:{realm}/{name}", "account_change", f"takes {name} as the number of the own first group")
            else:
                self.step((f"join:{realm}/*",), f"join:{realm}/{name}", "account_change", f"joins the group {name}")
        return self.steps

    def _root_is_root(self, names: Names) -> None:
        """Whoever has a program under the user number 0 is root there, however it was started."""
        zero = names.by_uid.get(0, 0)
        for host in sorted({*names.computers.order, *self.jobs}):
            if zero & names.at(host).maybe:
                gate = Gate(lambda look: Some(zero & names.real, zero))
                self.offer(Offer(host, (gate,), f"root:{host}", "client_root", f"is root on {host}"))

    def _oneself(self, offer: Offer) -> None:
        window = self.windows.get(offer.where)
        hosts = window.hosts if window else [offer.where] if offer.where else []
        for groups in self._look(hosts, offer.gates):
            state = self.seen(window, groups) if window else self.on(offer.where, groups) if offer.where else EVERYBODY
            gates = (*(joined(g, groups) for g in offer.gates), *self._knows(offer.own))
            needs = (state, *self._join(groups), *offer.also)
            self.step(needs, offer.gives, offer.way, offer.text + self._after(groups), offer.facts, gates)
            if offer.numbers and "number:own" in self.numbered:
                self.step((*needs, "number:own"), offer.gives, "account_change", f"{offer.text} with a changed number", offer.facts, (joined(offer.numbers, groups), *self._knows(offer.own)))

    def _places(self, hat: Hat) -> list[str]:
        if hat.how == "session":
            return [hat.where, *self.windows_of.get(hat.where, ())]
        return ["", *(w for w in self.offers if w)] if hat.how == "password" else [w for w in self.offers if w]

    def _way_in(self, hat: Hat, where: str) -> tuple[Gate, ...]:
        """How somebody with this hat gets to where an offer counts."""
        if not where or where == hat.where:
            return hat.gates
        window = self.windows.get(where)
        if hat.how == "session":
            return (window.hosts[hat.where], *hat.gates)
        if not window:
            return (self.sign(where, hat.how), *hat.gates)
        key = f"{where}|{hat.how}", "ways"
        if key not in self._signs:
            self._signs[key] = one_of([(self.sign(h, hat.how), g) for h, g in window.hosts.items()])
        return (self._signs[key], *hat.gates)

    def _borrowed(self, hat: Hat) -> None:
        for where in self._places(hat):
            window = self.windows.get(where)
            if window and window.ticket and hat.how != "password":
                continue
            entry = self._way_in(hat, where)
            for offer in self.offers.get(where, ()):
                if offer.mine or offer.password and hat.how != "password":
                    continue
                gates = (*entry, *offer.gates, *((offer.second,) if offer.second else ()))
                self._wear(hat, offer, gates, (hat.state, *offer.also), hat.accounts)
                for state, accounts in self.numbered.items() if offer.numbers else ():
                    if state != "number:own" and accounts & hat.accounts:
                        self._wear(hat, offer, (*entry, offer.numbers), (hat.state, state), accounts & hat.accounts)
                if offer.numbers and hat.how == "password":
                    for gate in self.own_number:
                        self._wear(hat, offer, (*entry, offer.numbers, gate), (hat.state,), hat.accounts)
        if hat.how == "session":
            self._submit(hat)

    def _wear(self, hat: Hat, offer: Offer, gates: tuple[Gate, ...], needs: tuple[str, ...], accounts: int) -> None:
        maybe = accounts
        for gate in gates:
            maybe &= gate.now.maybe
        if maybe:
            self.step(needs, offer.gives, offer.way, offer.text, offer.facts, gates, accounts)

    def _submit(self, hat: Hat) -> None:
        """Whoever has a program as somebody on a computer of a cluster can start jobs as this account."""
        for host, jobs in self.jobs.items():
            for gate, scheduler, row in jobs:
                if hat.where in self.cluster[scheduler] and host != hat.where and gate.now.maybe & hat.accounts:
                    there = Hat(f"{hat.state}>{scheduler}/{row['queue']}@{host}", hat.accounts, "session", host, (*hat.gates, gate))
                    if hat.state.count(">") < 1:
                        self.step((hat.state,), there, "job", f"starts a job on {host} as this account", (row,), (gate, *hat.gates), hat.accounts)
