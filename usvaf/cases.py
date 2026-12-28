"""Derives test cases for every check from one healthy example and one planted fault.

The rule behind all of them: take something away from an answer, and the verdict may only become "not proved".
"""

from __future__ import annotations

import copy
import datetime as dt
from typing import Any

from .judging import Bench, about
from .manifest import Adapter, Question
from .truth import FAIL, NOT_APPLICABLE, NOT_PROVED, PASS, REAL, Opinion, decide

LOGIN_PAGE = "<html><head><title>Sign in</title></head><body><form>Please sign in</form></body></html>"
MOMENT = dt.datetime(2026, 12, 25, tzinfo=dt.timezone.utc)


def ok(body: str) -> dict:
    return {"state": "ok", "code": 0, "bodies": [body], "why": ""}


def none(question: Question) -> dict:
    """What this product answers when there is nothing: `~` in cases.yaml."""
    way = question.none_if
    if way is None:
        raise ValueError(f"{question.name} has no `none_if`, so ~ means nothing here")
    return {"state": "ended", "code": 1 if isinstance(way, str) else way[0] if isinstance(way, list) else way, "bodies": [""], "why": way if isinstance(way, str) else ""}


def target_of(adapter: Adapter) -> dict:
    return {**about("practice", adapter.serves[:1], [], MOMENT), **adapter.cases.get("target", {})}


def answers_of(adapter: Adapter, functions: dict, texts: dict) -> dict:
    """Raw answers from the texts in cases.yaml. For a loop the file names the value, the program needs the line."""
    out: dict[str, Any] = {name: none(adapter.questions[name]) if text is None else ok(text) for name, text in texts.items() if not isinstance(text, dict)}
    for question in adapter.questions.values():
        if question.each and isinstance(texts.get(question.name), dict):
            _loops(adapter, functions, question, {str(value): text for value, text in texts[question.name].items()}, out)
    return out


def _loops(adapter: Adapter, functions: dict, question: Question, texts: dict, out: dict) -> None:
    bench = Bench(adapter, functions, target_of(adapter), out)
    lines = {}
    for line, row, why in bench.loop(question):
        value: Any = row
        for part in question.values[question.names[-1]].of.split("."):
            value = value.get(part)
        if not why and str(value) in texts:
            text = texts[str(value)]
            lines[line] = none(question) if text is None else ok(text)
    out[question.name] = lines


def changed(texts: dict, change: dict) -> dict:
    """The healthy texts with one place replaced. A place that is not there is a mistake in the file."""
    out = dict(texts)
    for name, (old, new) in change.items():
        text = out[name]
        if text is None and old is None:
            out[name] = new
        elif isinstance(text, dict):
            if not any(old in t for t in text.values() if t is not None):
                raise ValueError(f"{old!r} is not in the healthy answer to {name}")
            out[name] = {value: t if t is None else t.replace(old, new) for value, t in text.items()}
        else:
            if text is None or old is None or old not in text:
                raise ValueError(f"{old!r} is not in the healthy answer to {name}")
            out[name] = text.replace(old, new)
    return out


def verdict(adapter: Adapter, functions: dict, check: str, answers: dict, note: Any = lambda *a: None, target: dict | None = None) -> str:
    """As if the check had been tried on the real product: the grade is not what is tested here."""
    item = adapter.checks[check]
    result = Bench(adapter, functions, target or target_of(adapter), answers, note=note).judge(check)["checks"][check]
    opinions = [Opinion(*one) for one in result["opinions"]]
    return decide(opinions, result["gaps"], grade=REAL, empty=item.get("empty", ""), shown=result["shown"]).verdict


def broken_checks(adapter: Adapter, functions: dict) -> dict[str, str]:
    """For the start of every run: does each check see its own planted fault here and now?"""
    out = {}
    for check, item in adapter.checks.items():
        try:
            got = verdict(adapter, functions, check, answers_of(adapter, functions, changed(adapter.cases["healthy"], item["broken_by"])))
            if got != FAIL:
                out[check] = f"its own planted fault gave '{got}'"
        except Exception as error:  # noqa: BLE001 - whatever goes wrong, this check is not used today
            out[check] = f"its self-test ended with {type(error).__name__}"
    return out


def problems(adapter: Adapter, functions: dict) -> tuple[int, list[str]]:
    """How many derived expectations were tried, and which do not hold."""
    tried, wrong = 0, []
    healthy = answers_of(adapter, functions, adapter.cases["healthy"])
    for check, item in adapter.checks.items():

        def look(what: str, answers: dict, wanted: set[str], target: dict | None = None) -> None:
            nonlocal tried
            tried += 1
            got = verdict(adapter, functions, check, answers, target=target)
            if got not in wanted:
                wrong.append(f"{check}: {what} gives '{got}'")

        read: set[tuple[str, str, int, str, bool]] = set()
        got = verdict(adapter, functions, check, healthy, lambda *a: read.add(a))
        tried += 1
        if item.get("never_pass"):      # it proves the fault only. What it can not see is a question to the owner
            if got != NOT_PROVED:
                wrong.append(f"{check}: may never pass, and the healthy example gives '{got}'")
        elif got != PASS and not (got == NOT_APPLICABLE and item.get("empty") == "na"):
            wrong.append(f"{check}: the healthy example gives '{got}'")
        try:
            look("its planted fault", answers_of(adapter, functions, changed(adapter.cases["healthy"], item["broken_by"])), {FAIL})
            for other in item.get("also", ()):
                texts = changed(adapter.cases["healthy"], other.get("change", {}))
                look(other["what"], answers_of(adapter, functions, texts), {other["want"]}, {**target_of(adapter), **other.get("target", {})})
        except ValueError as error:
            wrong.append(f"{check}: {error}")
        excuses = set(item.get("excused_by", ()))
        read = {one for one in read if one[0] not in excuses}
        harmless = {f"{name}.{_without_numbers(path)}" for name, _, _, path, needed in read if not needed} - {f"{n}.{_without_numbers(p)}" for n, _, _, p, needed in read if needed}
        if harmless != set(item.get("may_miss", ())):
            wrong.append(f"{check}: accepts that {sorted(harmless)} is missing, the manifest says {sorted(item.get('may_miss', []))}")
        if got == NOT_APPLICABLE:
            continue
        broken = answers_of(adapter, functions, changed(adapter.cases["healthy"], item["broken_by"])) if excuses else {}
        for name in excuses & set(adapter.questions):       # an excuse that nobody could read must not turn a fault into something good
            question = adapter.questions[name]
            for what, raw in _spoiled(question).items():
                look(f"{name}, {what}, with the planted fault,", {**broken, name: {line: raw for line in broken[name]} if question.each else raw}, {FAIL, NOT_PROVED})
        for name in adapter.needs(item) - excuses:
            question = adapter.questions[name]
            for what, raw in _spoiled(question).items():
                spoiled = {**healthy, name: {line: raw for line in healthy[name]} if question.each else raw}
                declared = {NOT_APPLICABLE, PASS} if isinstance(item.get("empty"), dict) else {NOT_APPLICABLE} if item.get("empty") or question.none_if is not None else set()
                look(f"{name}, {what},", spoiled, {NOT_PROVED} | (declared if what == "empty" else set()))
        tried += _fields(adapter, functions, check, healthy, read, wrong)
    return tried, wrong


def _without_numbers(path: str) -> str:
    return ".".join(part for part in path.split(".") if not part.isdigit())


def _spoiled(question: Question) -> dict[str, dict | None]:
    return {"empty": ok(""), "not asked": None, "refused": {"state": "refused", "code": 403, "bodies": [], "why": "refused"},
            "cut": {"state": "cut", "code": 0, "bodies": [], "why": "cut off"}, "a sign-in page": ok(LOGIN_PAGE)}


def _fields(adapter: Adapter, functions: dict, check: str, healthy: dict, read: set, wrong: list[str]) -> int:
    """Every value that the check needed is left out once and set to null once."""
    item, count = adapter.checks[check], 0
    for name, line, number, path, needed in sorted(read):
        if not needed or name not in adapter.questions or path.startswith("asked_for."):
            continue
        for how in ("left out", "null"):
            bench = Bench(adapter, functions, target_of(adapter), healthy)
            rows = bench.plain_rows[name]
            if number >= len(rows) or not _spoil(rows, number, path, how == "null"):
                continue
            count += 1
            _refresh(bench, name, rows)
            result = bench.judge(check)["checks"][check]
            got = decide([Opinion(*one) for one in result["opinions"]], result["gaps"], grade=REAL, empty=item.get("empty", ""), shown=result["shown"]).verdict
            if got != NOT_PROVED:
                wrong.append(f"{check}: without {name}.{_without_numbers(path)} ({how}) it gives '{got}'")
    return count


def _spoil(rows: list[dict], number: int, path: str, null: bool) -> bool:
    rows[number] = copy.deepcopy(rows[number])
    place: Any = rows[number]
    *way, last = path.split(".")
    for part in way:
        place = place[int(part)] if isinstance(place, list) else place.get(part)
        if place is None:
            return False
    if not isinstance(place, dict) or last not in place:
        return False
    if null:
        place[last] = None
    else:
        del place[last]
    return True


def _refresh(bench: Bench, name: str, rows: list[dict]) -> None:
    from .truth import Row

    bench.tables[name].rows = [Row(row, name) for row in rows]
