"""One walk for everybody. A step says: who has all of `needs` and passes every gate also has `gives`.

Nobody loses anything on the way, so walking forward until nothing changes finds everything that can be reached.
"""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field

from usvaf.reach.names import GIVEN, NOW, Look, Question
from usvaf.reach.rights import Gate
from usvaf.reach.tables import Row

EVERYBODY = "everybody"
MOST_WAYS = 5000


@dataclass(slots=True)
class Step:
    needs: tuple[str, ...]
    gives: str
    gates: tuple[Gate, ...]
    way: str                    # one of the fourteen kinds
    text: str
    facts: tuple[Row, ...] = ()
    some: int | None = None     # accounts that a person may borrow here: one of them must pass every gate


@dataclass(frozen=True)
class Said:
    """What the owner answered. `yes` lets through who was only possible, `no` closes this way."""
    yes: frozenset = frozenset()
    no: frozenset = frozenset()


def crosses(step: Step, look: Look, guess: bool, known: frozenset = frozenset(), quiet: frozenset = frozenset(), said: Said = Said()) -> int:
    """The people who may take this step, if they have what it needs. Questions of a `quiet` kind were never asked:
    the answer says so in one place, and nobody becomes "possible" through them."""
    out = -1 if step.some is None else step.some
    for gate in step.gates:
        part = gate.under(look)
        open_ = [q for q in part.open if q.text not in said.no]
        if part.open and not open_:
            out &= part.sure
            continue
        heard = guess and not (open_ and all(q.way in quiet for q in open_))
        out &= part.maybe if heard or (open_ and all(q in known or q.text in said.yes for q in open_)) else part.sure
    return out if step.some is None else -1 if out else 0


def doubts(step: Step, said: Said = Said()) -> set[Question]:
    return {q for gate in step.gates if gate.now.maybe & ~gate.now.sure for q in gate.now.open if q.text not in said.yes and q.text not in said.no}


@dataclass
class Walk:
    """`start` are all who begin with nothing but themselves: for certain, and with everybody whom nobody has read."""
    steps: list[Step]
    start: tuple[int, int]
    goals: list[str]
    quiet: frozenset = frozenset()
    said: Said = Said()
    locked: int = 0             # accounts without a password and without a key: they only start when somebody gives them one
    have: tuple[dict[str, int], dict[str, int]] = field(init=False)

    def __post_init__(self) -> None:
        self.came_up = {q.text for step in self.steps for q in doubts(step)}
        self._index()
        whole = self._forward(NOW, True)
        wider = self._forward(Look(off=frozenset({GIVEN})), True) if GIVEN in self.by_repair else whole      # what only locked accounts would use has to stay
        self.steps = self._useful(wider)
        self._index()
        self.have = self._forward(NOW, False), {s: b for s, b in whole.items() if s in self.gave or s == EVERYBODY}

    def _index(self) -> None:
        self.uses: dict[str, list[int]] = defaultdict(list)
        self.gave: dict[str, list[int]] = defaultdict(list)
        self.by_repair: dict[str, list[int]] = defaultdict(list)
        self.by_question: dict[Question, list[int]] = defaultdict(list)
        self.wide = [(crosses(s, NOW, False, said=self.said), crosses(s, NOW, True, quiet=self.quiet, said=self.said)) for s in self.steps]
        for i, step in enumerate(self.steps):
            self.gave[step.gives].append(i)
            for need in set(step.needs):
                self.uses[need].append(i)
            for repair in {r for g in step.gates for r in g.repairs}:
                self.by_repair[repair].append(i)
            for question in doubts(step, self.said):
                self.by_question[question].append(i)

    def _useful(self, whole: dict[str, int]) -> list[Step]:
        """Leave out what nobody can use and what leads to no goal. It changes no answer and saves time."""
        wanted, todo, keep, given = set(self.goals), list(self.goals), set(), set(self.by_repair.get(GIVEN, ()))
        while todo:
            for i in self.gave.get(todo.pop(), ()):
                if all(whole.get(n) for n in self.steps[i].needs) and (self.wide[i][1] or i in given):
                    keep.add(i)
                    new = [n for n in self.steps[i].needs if n not in wanted]
                    wanted.update(new)
                    todo += new
        return [self.steps[i] for i in sorted(keep)]

    def _forward(self, look: Look, guess: bool, only: set[str] | None = None, known: frozenset = frozenset()) -> dict[str, int]:
        """state -> all who can get there, each alone. With `only`, the other states keep what they have today."""
        special = {i for r in look.off for i in self.by_repair.get(r, ())} | {i for q in known for i in self.by_question.get(q, ())}
        wide = {i: crosses(self.steps[i], look, guess, known, self.quiet, self.said) for i in special}
        if only is None:
            have, todo = {EVERYBODY: self.start[guess] | (self.locked if GIVEN in look.off else 0)}, [EVERYBODY]
        else:
            have = {s: b for s, b in self.have[guess].items() if s not in only}
            todo = [s for s in {n for state in only for i in self.gave[state] for n in self.steps[i].needs} if s in have]
        queued, column = set(todo), int(guess)
        while todo:
            state = todo.pop()
            queued.discard(state)
            for i in self.uses.get(state, ()):
                step = self.steps[i]
                if only is not None and step.gives not in only:
                    continue
                who = wide[i] if i in wide else self.wide[i][column]
                for need in step.needs:
                    who &= have.get(need, 0)
                old = have.get(step.gives, 0)
                if who & ~old:
                    have[step.gives] = old | who
                    if step.gives not in queued:
                        queued.add(step.gives)
                        todo.append(step.gives)
        return have

    def _behind(self, steps: Iterable[int]) -> set[str]:
        """Every state that may change when these steps change."""
        seen = {self.steps[i].gives for i in steps}
        todo = list(seen)
        while todo:
            for i in self.uses.get(todo.pop(), ()):
                if self.steps[i].gives not in seen:
                    seen.add(self.steps[i].gives)
                    todo.append(self.steps[i].gives)
        return seen

    def without(self, repairs: Iterable[str], guess: bool = False) -> dict[str, int]:
        """Who gets where after these repairs. Only what lies behind them is walked again."""
        off = frozenset(repairs)
        return self._forward(Look(off=off), guess, self._behind(i for r in off for i in self.by_repair.get(r, ())))

    def if_given(self) -> dict[str, int]:
        """Who gets where when somebody gives a password or a key to the accounts that have none."""
        return self._forward(Look(off=frozenset({GIVEN})), False)

    def if_bad(self, question: Question) -> dict[str, int]:
        """Who gets where when the answer to one open question is a bad one."""
        return self._forward(NOW, False, self._behind(self.by_question.get(question, ())), frozenset([question]))

    def first(self, repairs: Iterable[str] = ()) -> dict[str, list[tuple[int, int]]]:
        """state -> (step, people who get there with it first). Round by round, so the first way is a shortest one."""
        look = Look(off=frozenset(repairs))
        touched = {i for r in look.off for i in self.by_repair.get(r, ())}
        wide = [crosses(self.steps[i], look, False, said=self.said) if i in touched else self.wide[i][0] for i in range(len(self.steps))]
        have, order, news = {EVERYBODY: self.start[0]}, defaultdict(list), [EVERYBODY]
        while news:
            more: dict[str, int] = {}
            for i in sorted({i for state in news for i in self.uses.get(state, ())}):
                step, who = self.steps[i], wide[i]
                for need in step.needs:
                    who &= have.get(need, 0)
                who &= ~(have.get(step.gives, 0) | more.get(step.gives, 0))
                if who:
                    order[step.gives].append((i, who))
                    more[step.gives] = more.get(step.gives, 0) | who
            for state, who in more.items():
                have[state] = have.get(state, 0) | who
            news = list(more)
        return order

    def ways(self, order: dict[str, list[tuple[int, int]]], goal: str, people: int) -> list[tuple[int, tuple[int, ...]]]:
        """One shortest way for each group of people that share it: (people, steps in reading order)."""
        if goal == EVERYBODY:
            return [(people, ())]
        out = []
        for i, who in order.get(goal, ()):
            parts = [(people & who, ())] if people & who else []
            for need in self.steps[i].needs if parts else ():
                parts = [(p, tuple(dict.fromkeys(steps + more))) for q, steps in parts for p, more in self.ways(order, need, q)][:MOST_WAYS]
            out += [(p, (*steps, i)) for p, steps in parts]
        return out

    def open_questions(self, goal: str, people: int) -> dict[Question, int]:
        """question -> the people whose possible way to the goal passes it."""
        found, seen, todo = defaultdict(int), {goal}, [goal]
        while todo:
            for i in self.gave.get(todo.pop(), ()):
                step, who = self.steps[i], self.wide[i][1] & people
                for need in step.needs:
                    who &= self.have[1].get(need, 0)
                if not who:
                    continue
                for question in doubts(step, self.said):
                    found[question] |= who
                new = [n for n in step.needs if n not in seen]
                seen.update(new)
                todo += new
        return found
