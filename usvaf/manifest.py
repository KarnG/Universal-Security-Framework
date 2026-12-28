"""One product: `adapter.yaml` says what is asked, word for word, and what is judged. `checks.py` holds the judges.

This side never runs `checks.py`. It reads the names of its functions and hands the text to the judge process.
"""

from __future__ import annotations

import ast
import re
import shlex
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import quote

from .readers import READERS
from .truth import EXAMPLE, REAL
from .util import Denied, UsvafError, digest, parse_yaml

OVER = {"ssh", "rest", "ldap", "aws", "cloudstack", "snmp", "service", "tool", "places", "passwords", "file"}
SIGN_IN = {"key", "password", "certificate", "basic", "bearer", "header", "session", "bind", "aws", "signed", "community", "snmpv3", "kubeconfig"}
WEIGHTS = ("critical", "high", "medium", "low")
DEPTHS = ("fast", "standard", "deep")
TOP = {"adapter", "title", "for", "over", "sign_in", "pages", "calm", "values", "ask", "tables", "facts", "ways", "checks", "account", "notes", "session", "port"}
ASK = {"ask", "as", "each", "at", "where", "most", "only", "root", "none_if", "pages", "depth", "rows", "bill"}
CHECK = {"each", "object", "class", "weight", "says", "want", "fix", "breaks", "confirm", "tried", "broken_by"}
CHECK_MAY = {"from", "excused_by", "empty", "may_miss", "also", "depth", "refs", "opens", "never_pass"}
OPENS = {"root", "administration", "commands", "a desktop", "data", "files"}
BUILT_IN = "target"  # one row about the target itself: name, classes, tags, today
PORTS = "ports"    # the open ports of this target, as the look from outside found them: {port, NAME OF THE SERVICE: true, tls, unknown}
PLACES = "places"  # the folders on this target that hold important data, and those above them, as `data.yaml` names them
NAME = re.compile(r"[a-z][a-z0-9_]{0,40}")
CHECK_ID = re.compile(r"[A-Z][A-Z0-9]*(-[A-Z0-9]+)+")
SPAN = re.compile(r"(?:a-z|A-Z|0-9|a-f|A-F|[A-Za-z0-9_./:@=+,])*-?")  # a quote, a blank, a wildcard cannot be written here
# The core's own list. A manifest that asks for one of these is refused, whoever wrote it.
NEVER = re.compile(
    r"(^|[ /])(sh|bash|dash|zsh|ksh|env|xargs|awk|gawk|sed|perl|ruby|python\d?(\.\d+)?|tee|dd|rm|mv|cp|ln|chmod|chown|kill|pkill|mount|umount|reboot|shutdown|"
    r"su|scp|sftp|nc|ncat|socat|curl|wget|sbatch|srun|scancel|bsub|bkill|bmod|lmdown|lmreread|lmremove|crontab)( |$)"
    r"|(^|/)find .*-(exec|execdir|ok|okdir|delete|fprint0?|fprintf|fls)\b|(^|/)systemctl (?!show|is-|list-|status|cat)|(^|/)scontrol (--oneliner )?(?!show)[a-z]"
    r"|^(?!ls -ln? ).*/etc/(g?shadow|security/opasswd)|/secrets(/|\?|$)|/proxy(/|\?|$)|/exec(/|\?|$)|getUserKeys|GetSecretValue|GetPasswordData|GetParameter\b|action=(delete|set|edit)", re.I)


class Refused(UsvafError):
    def __init__(self, where: str, message: str):
        super().__init__("adapter_refused", f"{where}: {message}")


def _only(where: str, given: dict, allowed: set[str], needed: set[str] = frozenset()) -> None:
    if not isinstance(given, dict):
        raise Refused(where, "this has to be a list of names with values")
    if extra := set(given) - allowed - needed:
        raise Refused(where, f"unknown: {', '.join(sorted(map(str, extra)))}")
    if missing := needed - set(given):
        raise Refused(where, f"missing: {', '.join(sorted(missing))}")


def dig(value: Any, path: str) -> Any:
    for part in path.split("."):
        value = value.get(part) if isinstance(value, dict) else None
    return value


@dataclass(frozen=True)
class Value:
    """What may stand in place of `<name>`: which letters, how many. Read from an answer, so it is foreign text."""

    of: str
    first: str
    chars: str
    most: int
    encoded: bool = False

    @classmethod
    def read(cls, where: str, given: dict) -> Value:
        _only(where, given, {"encoded"}, {"of", "first", "chars", "most"})
        first, chars = str(given["first"]), str(given["chars"])
        if not first or first[0] == "-" or not SPAN.fullmatch(first) or not SPAN.fullmatch(chars):
            raise Refused(where, "only letters, digits and _ . / : @ = + , - may be allowed, and a value never begins with -")
        if type(given["most"]) is not int or not 0 < given["most"] <= 1024:
            raise Refused(where, "`most` is a number from 1 to 1024")
        return cls(str(given["of"]), first, chars, given["most"], bool(given.get("encoded")))

    def fits(self, value: str) -> bool:
        pattern = f"[{_escaped(self.first)}][{_escaped(self.chars)}]{{0,{self.most - 1}}}"
        return bool(re.fullmatch(pattern, value, re.A)) and ".." not in value


def _escaped(chars: str) -> str:
    """The minus at the end stands for itself."""
    return chars[:-1] + "\\-" if chars.endswith("-") else chars


class Question:
    """One line that may be sent, with at most one value in it for each `<name>`."""

    def __init__(self, name: str, given: Any, values: dict[str, Value], over: str, pages: Any):
        given = {"ask": given} if isinstance(given, str) else given
        _only(name, given, ASK, {"ask"})
        self.name, self.over, self.line = name, over, str(given["ask"])
        self.reader, self.where_rows = str(given.get("as", "json" if over in ("rest", "aws", "cloudstack", "service", "places", "passwords") else "ldif" if over == "ldap" else "text")), str(given.get("rows", ""))
        self.each, self.where, self.most = given.get("each"), given.get("where"), given.get("most", 100)
        self.at = given.get("at")      # once for each important folder on the server whose names and addresses are in this field
        self.only, self.root, self.none_if = set(given.get("only", ())), bool(given.get("root")), given.get("none_if")
        self.bill = bool(given.get("bill"))      # answered here by Trivy, from what `bill_NAME` in checks.py makes of the earlier answers
        self.pages, self.depth = given.get("pages", pages), given.get("depth", "fast")
        parts = re.split(r"<([a-z_]+)>", self.line)
        self.texts, self.names = parts[0::2], parts[1::2]
        if unknown := set(self.names) - set(values):
            raise Refused(name, f"<{sorted(unknown)[0]}> is not described under `values`")
        self.values = {n: values[n] for n in self.names}
        self._check(name)

    def _check(self, name: str) -> None:
        if not NAME.fullmatch(name) or name in (BUILT_IN, PLACES, PORTS):
            raise Refused(name, "a question has a short name of small letters, digits and _")
        if self.depth not in DEPTHS or type(self.most) is not int or not 0 < self.most <= 100_000:
            raise Refused(name, "`depth` is fast, standard or deep, `most` a number")
        if not self.line.isprintable() or NEVER.search(self.line):
            raise Refused(name, "the program never asks this")
        if bool(self.names) != bool(self.each):
            raise Refused(name, "a <value> needs `each`, and `each` needs a <value>")
        if self.at and self.each in (None, PLACES, PORTS):
            raise Refused(name, "`at` needs `each`: the question that lists the servers inside this system")
        if self.over == "tool" and (self.names != ["port"] or self.each != PORTS or "ADDRESS" not in self.line):
            raise Refused(name, "a tool gets one <port> for each of `ports`, and ADDRESS for the address")
        if self.over in ("ssh", "tool"):
            if len(self.names) > 1:
                raise Refused(name, "one <value> at most in a command")
            sample = re.sub(r"<[a-z_]+>", "a", self.line)
            if shlex.join(shlex.split(sample)) != sample:
                raise Refused(name, f"write it in plain quoting: {shlex.join(shlex.split(sample))}")
        if self.bill and (self.each or self.root or self.over != "ssh"):
            raise Refused(name, "`bill` stands alone")
        if self.root and self.over != "ssh":
            raise Refused(name, "`root` is for commands")

    def fill(self, row: dict) -> str:
        """The line for one row of an earlier answer. A value that does not fit is refused, not repaired."""
        out = self.texts[0]
        for name, text in zip(self.names, self.texts[1:]):
            value = dig(row, self.values[name].of)
            value = str(value) if isinstance(value, (str, int)) and not isinstance(value, bool) else ""
            if not self.values[name].fits(value):
                raise Denied("value_refused", f"{self.name}: a value for <{name}> has letters that are not allowed in a question")
            out += (quote(value, safe="") if self.values[name].encoded else value) + text
        return out

    def allows(self, line: str) -> bool:
        """The gateway's own look at a finished line, without trusting who filled it."""
        if not self.names:
            return line == self.line
        pattern = re.escape(self.texts[0])
        for name, text in zip(self.names, self.texts[1:]):
            value = self.values[name]
            pattern += (r"(?:[A-Za-z0-9_.~-]|%[0-9A-F]{2})+" if value.encoded else f"[{_escaped(value.first)}][{_escaped(value.chars)}]{{0,{value.most - 1}}}") + re.escape(text)
        return bool(re.fullmatch(pattern, line, re.A)) and ".." not in line


@dataclass
class Adapter:
    name: str
    title: str
    serves: list[str]
    over: str
    sign_in: list[str]
    questions: dict[str, Question]
    checks: dict[str, dict]
    tables: dict[str, dict]
    facts: dict[str, dict]
    ways: dict[str, list[str]]
    calm: dict
    manifest: dict
    source: str
    cases: dict = field(default_factory=dict)
    account: str = ""

    @property
    def digest(self) -> str:
        return digest({"manifest": self.manifest, "source": self.source})

    def needs(self, item: dict) -> set[str]:
        """All questions behind a check or a table, through tables that are made from tables."""
        out, todo = set(), [item["each"], *item.get("from", ())]
        while todo:
            name = todo.pop()
            if name in self.questions:
                if name not in out:
                    out.add(name)
                    todo += [self.questions[name].each] if self.questions[name].each else []
            elif name in self.tables:
                todo += [self.tables[name]["each"], *self.tables[name].get("from", ())]
        return out

    def tables_behind(self, item: dict) -> set[str]:
        out, todo = set(), [item["each"], *item.get("from", ())]
        while todo:
            if (name := todo.pop()) in self.tables and name not in out:
                out.add(name)
                todo += [self.tables[name]["each"], *self.tables[name].get("from", ())]
        return out


def _functions(source: str, where: str) -> set[str]:
    """Names that `checks.py` defines at its top, without running it."""
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError, RecursionError):
        raise Refused(where, "checks.py is not valid Python") from None
    out = {node.name for node in tree.body if isinstance(node, ast.FunctionDef)}
    for node in tree.body:
        if isinstance(node, ast.Assign):
            out |= {target.id for target in node.targets if isinstance(target, ast.Name)}
    return out


def function_of(check: str) -> str:
    return check.lower().replace("-", "_")


def fact_function(name: str) -> str:
    return "fact_" + name.replace(".", "_")


def load(folder: Path) -> Adapter:
    """Reads one product's folder and refuses what does not follow the rules."""
    folder = Path(folder)
    where = folder.name
    try:
        text = (folder / "adapter.yaml").read_text(encoding="utf-8")
        source = (folder / "checks.py").read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        raise Refused(where, "adapter.yaml or checks.py cannot be read") from None
    cases = parse_yaml((folder / "cases.yaml").read_text(encoding="utf-8"), f"{where}/cases.yaml") if (folder / "cases.yaml").exists() else {}
    return build(parse_yaml(text, f"{where}/adapter.yaml"), source, cases or {})


def build(given: dict, source: str, cases: dict) -> Adapter:
    where = str(given.get("adapter", "?")) if isinstance(given, dict) else "?"
    _only(where, given, TOP, {"adapter", "title", "for", "over", "sign_in", "pages", "ask"})
    if not NAME.fullmatch(where) or given["over"] not in OVER or set(given["sign_in"]) - SIGN_IN:
        raise Refused(where, "its name, `over` or `sign_in` is not one that this program knows")
    _session(where, given)
    values = {n: Value.read(f"{where}: value {n}", v) for n, v in given.get("values", {}).items()}
    questions = {n: Question(n, q, values, given["over"], given["pages"]) for n, q in given["ask"].items()}
    tables, facts, checks = given.get("tables", {}), given.get("facts", {}), given.get("checks", {})
    known, functions = set(questions) | {BUILT_IN, PLACES, PORTS}, _functions(source, where)
    for question in questions.values():
        if question.reader not in {*READERS, "json"} and f"read_{question.reader}" not in functions:
            raise Refused(question.name, f"nobody can read `as: {question.reader}`")
        if question.bill and f"bill_{question.name}" not in functions:
            raise Refused(question.name, f"checks.py has no bill_{question.name}")
        if question.each and question.each not in {*questions, PLACES, PORTS}:
            raise Refused(question.name, "`each` names no question")
    for name, item in tables.items():
        _only(name, item, {"from"}, {"each"})
        _known(name, item, known)
        if name in known or name not in functions:
            raise Refused(name, "a table needs a name of its own and a function of that name in checks.py")
        known.add(name)
    for name, item in facts.items():
        _only(name, item, {"from"}, {"each"})
        _known(name, item, known)
        if fact_function(name) not in functions:
            raise Refused(name, f"checks.py has no {fact_function(name)}")
    for name, item in checks.items():
        _check(name, item, known, functions)
    ways = given.get("ways", {})
    if any(set(needs) - set(questions) for needs in ways.values()):
        raise Refused(where, "`ways` names an unknown question")
    return Adapter(where, str(given["title"]), list(given["for"]), given["over"], list(given["sign_in"]), questions, checks, tables, facts, ways,
                   given.get("calm", {}), given, source, cases, str(given.get("account", "")))


def _session(where: str, given: dict) -> None:
    """A sign-in that opens a session. With a token it goes with the kind `session`, with a name and a password with the kind `basic`."""
    session, kinds = given.get("session"), given["sign_in"]
    if session is None:
        if "session" in kinds:
            raise Refused(where, "the kind `session` needs a `session`")
        return
    _only(f"{where}: session", session, {"end_with", "as", "use", "with"}, {"begin", "send", "get", "end"})
    if (session["send"] == "basic" or isinstance(session["send"], dict)) != ("session" not in kinds):
        raise Refused(where, "a `session` that begins with a token goes with the kind `session`, any other one with the kind `basic`")
    if session["get"].partition(".")[0] == "body" and "use" not in session or session.get("as", "json") not in ("json", "form"):
        raise Refused(where, "a mark that stands in the body needs `use`: the header for the later questions. `as` is json or form")


def _known(name: str, item: dict, known: set[str]) -> None:
    if unknown := {item["each"], *item.get("from", ())} - known:
        raise Refused(name, f"needs {', '.join(sorted(map(str, unknown)))}, which is not asked before")


def _check(name: str, item: dict, known: set[str], functions: set[str]) -> None:
    _only(name, item, CHECK_MAY, CHECK)
    _known(name, item, known)
    if not CHECK_ID.fullmatch(name) or function_of(name) not in functions:
        raise Refused(name, f"it needs a name like SSH-ROOT and a function {function_of(name)} in checks.py")
    if set(item.get("excused_by", ())) - set(item.get("from", ())):
        raise Refused(name, "what `excused_by` names has to stand under `from` too")
    if item["weight"] not in WEIGHTS or item.get("depth", "fast") not in DEPTHS:
        raise Refused(name, f"`weight` is one of {', '.join(WEIGHTS)}, `depth` one of {', '.join(DEPTHS)}")
    _only(f"{name}: tried", item["tried"], set(), {"on", "grade", "date"})
    if item["tried"]["grade"] not in (REAL, EXAMPLE):
        raise Refused(name, "a check that was tried on nothing is not used. `grade` is real or example")
    if item.get("opens", "data") not in OPENS:
        raise Refused(name, f"`opens` is one of {', '.join(sorted(OPENS))}")
    empty = item.get("empty", "")
    if empty not in ("", "na") and not (isinstance(empty, dict) and set(empty) == {"pass_if"} and empty["pass_if"] in known):
        raise Refused(name, "`empty` is na, or {pass_if: a question}")
