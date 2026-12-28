"""The judge: turns raw answers into rows and lets the checks look at them.

It runs as a process of its own, one for each target and product, in a cage without a network, without credentials and
without the owner's files. Whatever an answer does to it, it can only give a wrong opinion about that one target.
"""

from __future__ import annotations

import datetime as dt
import json
import os
import selectors
import subprocess
import sys
import time
import types
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any

from .manifest import BUILT_IN, PLACES, PORTS, Adapter, Question, build, dig, fact_function, function_of
from .masking import everywhere, masked
from .readers import READERS, Odd, from_json
from .truth import Judged, NotProved, Opinion, Row, See, Table
from .util import Denied, UsvafError, plain

MOST_ANSWER = 400_000_000
Note = Callable[[str, str, int, str, bool], None]  # question, line, number of the row, field, needed


# ---- inside the judge ------------------------------------------------------------------------------------------


class Bench:
    """Rows, tables and opinions for the answers of one target."""

    def __init__(self, adapter: Adapter, functions: dict[str, Any], target: dict, answers: dict, left_out: Iterable[str] = (), note: Note = lambda *a: None):
        self.adapter, self.functions, self.answers, self.note = adapter, functions, answers, note
        self.left_out, self.target = set(left_out), target
        self.plain_rows: dict[str, list[dict]] = {}
        places = [{"path": path} for path in target.get("places", ())]
        self.plain_rows[PLACES], self.plain_rows[PORTS] = places, list(target.get("ports", ()))
        self.tables: dict[str, Table] = {BUILT_IN: Table(BUILT_IN, [Row(target, BUILT_IN)]), PLACES: Table(PLACES, [Row(row, PLACES) for row in places]),
                                         PORTS: Table(PORTS, [Row(row, PORTS) for row in self.plain_rows[PORTS]])}
        for question in adapter.questions.values():
            self._question(question)

    def _question(self, question: Question) -> None:
        if question.name in self.tables:
            return
        table = self.tables[question.name] = Table(question.name)
        found = self.plain_rows[question.name] = []
        if question.each:
            if question.each not in (PLACES, PORTS):
                self._question(self.adapter.questions[question.each])
            base = self.tables[question.each]
            table.gaps += base.gaps
            for line, row, why in self.loop(question):
                if why:
                    table.gaps.append(why)
                else:
                    self._read(question, line, self.answers.get(question.name, {}).get(line), table, found, row)
        else:
            self._read(question, question.line, self.answers.get(question.name), table, found, None)

    def _read(self, question: Question, line: str, raw: dict | None, table: Table, found: list[dict], asked_for: dict | None) -> None:
        about = f"{question.name} for {plain(_filled(question, asked_for), 200)}" if asked_for else question.name
        rows, why = read(question, raw, self.functions)
        if why:
            table.gaps.append(f"{about}: {why}")
        for row in rows:
            row = {**row, "asked_for": asked_for} if asked_for else row
            number = len(found)
            found.append(row)
            table.rows.append(Row(row, about, lambda path, needed, number=number: self.note(question.name, line, number, path, needed)))

    def loop(self, question: Question) -> list[tuple[str, dict, str]]:
        """One line for every row of the earlier answer, or why that row cannot be asked about."""
        rows = [row for row in self.plain_rows[question.each] if not question.where or row.get(question.where)]
        if question.at:
            rows = [{**row, "place": place["path"]} for row in rows for place in self.target.get("elsewhere", ()) if _is(place, row.get(question.at))]
        out = []
        for row in rows[: question.most]:
            try:
                out.append((question.fill(row), row, ""))
            except Denied as error:
                out.append(("", row, error.message))
        if len(rows) > question.most:
            out.append(("", {}, f"{question.name}: {len(rows) - question.most} of {len(rows)} were not asked, the limit is {question.most}"))
        return out

    def follow(self) -> dict:
        """What has to be asked next: lines for loops, and links to further pages."""
        asks, pages, bills = {}, {}, {}
        for question in self.adapter.questions.values():
            if question.name in self.left_out or question.bill:
                continue
            given = self.answers.get(question.name)
            if question.each:
                given = given or {}
                asks[question.name] = [line for line, _, why in self.loop(question) if not why and line not in given]
                pages |= {f"{question.name}\n{line}": link for line, raw in given.items() if (link := next_page(question, raw))}
            elif link := next_page(question, given):
                pages[question.name] = link
        asks = {name: lines for name, lines in asks.items() if lines}
        if not asks and not pages:
            for question in self.adapter.questions.values():
                if question.bill and question.name not in self.left_out and question.name not in self.answers:
                    bills[question.name] = self._bill(question)
        return {"asks": asks, "pages": pages, "bills": bills}

    def _bill(self, question: Question) -> dict:
        try:
            return {"bill": self.functions[f"bill_{question.name}"](See(self.tables)), "why": ""}
        except Exception as error:  # noqa: BLE001 - foreign text can break it in any way
            return {"bill": None, "why": _why(question.name, error, 0)}

    def judge(self, only: str = "") -> dict:
        """`only` one check, with the tables it needs, for the derived cases."""
        see = See(self.tables)
        wanted = {only: self.adapter.checks[only]} if only else self.adapter.checks
        for name, item in self.adapter.tables.items():
            if only and name not in self.adapter.tables_behind(wanted[only]):
                continue
            source = self.tables[item["each"]]
            table = self.tables[name] = Table(name, gaps=list(source.gaps))
            for number, row in enumerate(source.rows):
                try:
                    for made in _many(self.functions[name](row, see)):
                        table.rows.append(Row(made, name))
                except Exception as error:  # noqa: BLE001 - one odd row must not end the others
                    table.gaps.append(_why(name, error, number))
        checks = {name: self._check(name, item, see) for name, item in wanted.items() if not self.adapter.needs(item) & self.left_out}
        facts, asked = ([], {}) if only else self._facts(see)
        return {"checks": checks, "facts": facts, "ways": asked}

    def _check(self, name: str, item: dict, see: See) -> dict:
        table, judge = self.tables[item["each"]], self.functions[function_of(name)]
        out: list[Opinion] = []
        for number, row in enumerate(table.rows):
            thing = _object(item["object"], row)
            try:
                judged = judge(row, see)
                if judged is None:
                    continue
                if not isinstance(judged, Judged) or not isinstance(judged.good, bool):
                    raise TypeError("no opinion")
                out.append(Opinion(thing, judged.good, plain(masked(str(judged.seen)), 400)))
            except Exception as error:  # noqa: BLE001 - a check that stumbles has proven nothing
                out.append(Opinion(thing, None, why=masked(_why(name, error, number))))
        shown = item.get("empty")
        shown = isinstance(shown, dict) and bool(self.tables[shown["pass_if"]].rows) and not self.tables[shown["pass_if"]].gaps
        return {"opinions": [[o.object, o.good, o.seen, o.why] for o in out], "gaps": [plain(masked(gap), 300) for gap in table.gaps], "shown": shown}

    def _facts(self, see: See) -> tuple[list, dict]:
        out, at = [], str(self.target.get("name", ""))
        for name, item in self.adapter.facts.items():
            if self.adapter.needs(item) & self.left_out:
                continue
            table, source = name.split(".")[0], self.tables[item["each"]]
            own = {"asked": plain("; ".join(sorted(self.adapter.questions[q].line for q in self.adapter.needs(item))), 500)}
            gaps = list(source.gaps)
            for number, row in enumerate(source.rows):
                try:
                    out += [[table, {"at": at, **own, **everywhere(made)}] for made in _many(self.functions[fact_function(name)](row, see))]
                except Exception as error:  # noqa: BLE001
                    gaps.append(_why(name, error, number))
            # a computer is named in the gap, so that `reach` knows whom it is about
            out += [[table, {**own, "at": at, "host": at, "system": at, "gap": plain(masked(gap), 300)}] for gap in gaps]
        ways = {}
        for way, needs in self.adapter.ways.items():
            why = [self.tables[q].gaps[0] for q in needs if q not in self.left_out and self.tables[q].gaps] + [f"{q}: not asked" for q in needs if q in self.left_out]
            ways[way] = plain(masked(why[0]), 300) if why else ""
        return out, ways


def _is(place: dict, names: Any) -> bool:
    """Does this server inside the target answer to the name, or to the address, in front of an important folder?"""
    known = {str(name).lower() for name in names or ()}
    return place["server"].lower() in known or place.get("address", "") in known


def _filled(question: Question, row: dict) -> str:
    """What was asked about, as a gap names it: every value of the line. `See.part` reads it again."""
    return " ".join(str(dig(row, question.values[name].of)) for name in question.names)


def _many(made: Any) -> Iterable[dict]:
    if made is None:
        return ()
    return [made] if isinstance(made, dict) else made


def _why(name: str, error: Exception, number: int) -> str:
    """What NotProved says was written by us. Any other message may hold a piece of the answer."""
    return str(error) if isinstance(error, NotProved) else f"{name}: row {number + 1} is not what was expected ({type(error).__name__})"


def _object(pattern: str, row: Row) -> str:
    """Fills `{field}`. No format string: the pattern is ours, the values are not."""
    out, rest = "", pattern
    while "{" in rest:
        before, _, rest = rest.partition("{")
        path, _, rest = rest.partition("}")
        value = Row(row._data, "").maybe(path)
        out += before + ("?" if value is None or isinstance(value, (Row, list)) else plain(masked(str(value)), 200))
    return out + rest


def read(question: Question, raw: dict | None, functions: dict[str, Any]) -> tuple[list[dict], str]:
    """The rows of one raw answer, and why they may not be all of them."""
    if raw is None:
        return [], "not asked"
    if _says_none(question.none_if, raw):
        return [], ""
    if raw["state"] != "ok":
        return [], plain(raw.get("why") or raw["state"], 200)
    rows: list[dict] = []
    try:
        for body in raw["bodies"]:
            if question.reader == "json":
                where = question.pages["rows"] if isinstance(question.pages, dict) else question.where_rows
                rows += [] if _nothing_there(question, body) else from_json(body, where)
            else:
                rows += [dict(row) for row in (READERS.get(question.reader) or functions[f"read_{question.reader}"])(body)]
    except Odd as error:
        return [], f"an odd answer ({error})"
    except Exception as error:  # noqa: BLE001 - foreign text can break a reader in any way
        return [], f"an odd answer ({type(error).__name__})"
    if raw.get("cut") or next_page(question, raw):
        return rows, "the list was cut off"
    count = question.pages.get("count") if isinstance(question.pages, dict) else None
    if count:
        said = dig(json.loads(raw["bodies"][-1]), count)
        if "number" in question.pages and said is None and not rows:
            return [], ""
        if type(said) is not int or said < len(rows) or (len(raw["bodies"]) == 1 or {"number", "skip"} & set(question.pages)) and said != len(rows):
            return rows, "the list is not as long as the answer says"
    return rows, ""


def _says_none(none_if: Any, raw: dict) -> bool:
    """The product's own way to say "there is none": the number that a command ends with, or what it says then."""
    if none_if is None or raw["state"] not in ("ended", "absent"):
        return False
    return any(sign in raw["why"] if isinstance(sign, str) else raw["code"] == sign for sign in (none_if if isinstance(none_if, list) else [none_if]))


def next_page(question: Question, raw: dict | None) -> str:
    """The link or mark that leads to the next page, as the product wrote it. The gateway decides what it may be."""
    if not isinstance(question.pages, dict) or not raw or raw["state"] != "ok" or raw.get("cut"):
        return ""
    try:
        value: Any = json.loads(raw["bodies"][-1])
        if {"number", "skip"} & set(question.pages):
            return _next_number(question, raw["bodies"], value)
        for part in question.pages["next"].split("."):
            value = value.get(part) if isinstance(value, dict) else None
        return value if isinstance(value, str) else ""
    except (ValueError, RecursionError):
        return ""


def _next_number(question: Question, bodies: list[str], last: Any) -> str:
    """For a product that says how many rows there are, and numbers its pages or wants to know how many rows to skip. An empty page ends it, whatever the number says."""
    count, page = dig(last, question.pages["count"]), dig(last, question.pages["rows"])
    seen = sum(len(rows) for body in bodies if isinstance(rows := dig(json.loads(body), question.pages["rows"]), list))
    return str(seen if "skip" in question.pages else len(bodies) + 1) if page and type(count) is int and seen < count else ""


def _nothing_there(question: Question, body: str) -> bool:
    """With numbered pages: an empty object, or a count alone, stands where the list would be."""
    if not isinstance(question.pages, dict) or "number" not in question.pages:
        return False
    parent, _, name = question.pages["rows"].rpartition(".")
    try:
        around = dig(json.loads(body), parent)
    except (ValueError, RecursionError):
        return False
    return isinstance(around, dict) and name not in around and set(around) <= {question.pages["count"].rpartition(".")[2]}


def functions_of(source: str) -> dict[str, Any]:
    module = types.ModuleType("checks")
    module.__dict__["__file__"] = "checks.py"
    exec(compile(source, "checks.py", "exec"), module.__dict__)  # noqa: S102 - the owner's own code, held by its checksum
    return module.__dict__


def main() -> None:
    """One order on each line of standard input, one answer on each line of standard output."""
    out = os.fdopen(os.dup(1), "w", encoding="utf-8")
    os.dup2(2, 1)  # a print in a check must not look like an answer
    first = json.loads(sys.stdin.readline())
    adapter, functions = build(first["manifest"], first["source"], first["cases"]), functions_of(first["source"])
    for line in sys.stdin:
        order = json.loads(line)
        if order["do"] == "self-test":
            from .cases import broken_checks

            reply: dict = {"broken": broken_checks(adapter, functions)}
        else:
            bench = Bench(adapter, functions, order["target"], order["answers"], order["left_out"])
            reply = bench.follow() if order["do"] == "follow" else bench.judge()
        json.dump(reply, out, ensure_ascii=True, default=str)
        out.write("\n")
        out.flush()


# ---- the side that talks to it --------------------------------------------------------------------------------


# The folder above `usvaf` is not visible in the cage, so the package is loaded by its place.
START = """import sys
from importlib import import_module
from importlib.util import module_from_spec, spec_from_file_location
code, packages, module = sys.argv[1:]
sys.path.insert(0, packages)
spec = spec_from_file_location("usvaf", code + "/__init__.py", submodule_search_locations=[code])
sys.modules["usvaf"] = module_from_spec(spec)
spec.loader.exec_module(sys.modules["usvaf"])
import_module(module).main()"""


def alone(module: str) -> tuple[subprocess.Popen[bytes], bool]:
    """Starts `main` of one of our modules as a process that has nothing: no network, no credentials, no files of the owner. Where the
    cage does not work it is only an empty process of its own; the second value says which."""
    import yaml

    from . import cage

    code, packages = Path(__file__).resolve().parent, Path(yaml.__file__).resolve().parent.parent
    argv = [os.path.realpath(sys.executable), "-I", "-B", "-c", START, str(code), str(packages), module]
    if cage.probe().ok:
        return cage.start(argv, read=[place for place in (code, packages, sys.base_prefix) if not str(place).startswith("/usr")]), True
    return subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C.UTF-8"}, cwd="/"), False


class Judge:
    """One judge process. `locked` says whether it sits in the cage."""

    def __init__(self, adapter: Adapter, *, seconds: float = 120):
        self.adapter, self.seconds = adapter, seconds
        self._process, self.locked = alone("usvaf.judging")
        self._send({"manifest": adapter.manifest, "source": adapter.source, "cases": adapter.cases})

    def __enter__(self) -> Judge:
        return self

    def __exit__(self, *_: object) -> None:
        self._process.kill()
        self._process.wait()
        for pipe in (self._process.stdin, self._process.stdout):
            try:
                pipe.close()
            except OSError:
                pass

    def self_test(self) -> dict[str, str]:
        """Checks that do not see their own planted fault on this computer today, with the reason."""
        broken = self._ask({"do": "self-test"}).get("broken")
        if not isinstance(broken, dict):
            raise self._failed("gave an odd answer")
        return {name: plain(why) for name, why in broken.items() if name in self.adapter.checks}

    def follow(self, target: dict, answers: dict, left_out: Iterable[str]) -> dict:
        reply = self._ask({"do": "follow", "target": target, "answers": answers, "left_out": sorted(left_out)})
        if not (isinstance(reply.get("asks"), dict) and isinstance(reply.get("pages"), dict) and isinstance(reply.get("bills"), dict)):
            raise self._failed("gave an odd answer")
        return reply

    def judge(self, target: dict, answers: dict, left_out: Iterable[str]) -> dict:
        reply = self._ask({"do": "judge", "target": target, "answers": answers, "left_out": sorted(left_out)})
        try:
            checks = {}
            for name, item in reply["checks"].items():
                opinions = [Opinion(str(thing)[:500], good if isinstance(good, bool) else None, str(seen)[:500], str(why)[:500]) for thing, good, seen, why in item["opinions"]]
                if name in self.adapter.checks:
                    checks[name] = {"opinions": opinions, "gaps": [str(gap)[:500] for gap in item["gaps"]], "shown": item["shown"] is True}
            facts = [(str(table), dict(row)) for table, row in reply["facts"]]
            return {"checks": checks, "facts": facts, "ways": {str(k): str(v)[:500] for k, v in reply["ways"].items()}}
        except (KeyError, TypeError, ValueError, AttributeError):
            raise self._failed("gave an odd answer") from None

    def _failed(self, how: str) -> UsvafError:
        return UsvafError("judge_failed", f"the process that judges {self.adapter.name} {how}, so nothing is proved about this target")

    def _send(self, order: dict) -> None:
        try:
            self._process.stdin.write(json.dumps(order, ensure_ascii=True).encode() + b"\n")
            self._process.stdin.flush()
        except OSError:
            raise self._failed("ended early") from None

    def _ask(self, order: dict) -> dict:
        self._send(order)
        pipe, end, parts, size = self._process.stdout, time.monotonic() + self.seconds, [], 0
        with selectors.DefaultSelector() as ready:
            ready.register(pipe, selectors.EVENT_READ)
            while not (parts and parts[-1].endswith(b"\n")):
                if not ready.select(max(0.0, end - time.monotonic())):
                    raise self._failed(f"took longer than {self.seconds:.0f} seconds")
                data = os.read(pipe.fileno(), 1 << 20)
                size += len(data)
                if not data or size > MOST_ANSWER:
                    raise self._failed("ended early" if not data else "answered too much")
                parts.append(data)
        try:
            reply = json.loads(b"".join(parts))
        except (ValueError, RecursionError):
            raise self._failed("gave an odd answer") from None
        if not isinstance(reply, dict):
            raise self._failed("gave an odd answer")
        return reply


def about(name: str, classes: Iterable[str], tags: Iterable[str], moment: dt.datetime, **more: Any) -> dict:
    """The row `target` that every check can look up."""
    return {"name": name, "classes": list(classes), "tags": list(tags), "today": moment.date().isoformat(), "now": int(moment.timestamp()), **more}
