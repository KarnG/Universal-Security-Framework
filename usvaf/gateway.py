"""The only place where a question leaves this computer with a credential.

Before every question it looks again: is anything stopped, is the approval still valid, does this product ask this line, word
for word. Then the line goes into the log, and only then to the target. The answer is handed on unread.
"""

from __future__ import annotations

import json
import threading
import time
import urllib.parse
from collections.abc import Callable, Iterable
from typing import Any

from . import policy
from .audit import AuditLog
from .config import DEPTHS, Approval, Config, Target
from .manifest import Adapter, Question
from .transports import NotReached, SignInFailed, Way, answer, connect
from .util import Denied, UsvafError, plain
from .vault import Vault, secrets_of

PORT = {"ssh": 22, "rest": 443, "cloudstack": 443, "ldap": 636, "aws": 443, "snmp": 161}
MOST_PAGES = 400
LOGGED = 100  # lines of questions in one entry of the log
CALM = {"per_second": 10, "stop_after": 5}


class Session:
    """One target and one product. It ends for good when the sign-in fails, so that no account gets locked."""

    def __init__(self, gateway: Gateway, target: Target, adapter: Adapter, depth: str, open_ports: Iterable[int] = ()):
        self.gateway, self.target, self.adapter, self.depth = gateway, target, adapter, depth
        self._action = "services" if adapter.over == "tool" else "homes" if adapter.name == "homes" else "login"
        self.approval = gateway.permit(target, depth, self._action)
        self.address = gateway.address(target, self.approval)
        self._calm = {**CALM, **adapter.calm}
        self._last, self._failed, self._over = 0.0, 0, ""
        credential = gateway.vault_for(target).use(target, adapter.sign_in) if self._action != "services" else {}
        self._secrets = secrets_of(credential)
        self.pin = " ".join(credential.get("pins", {}).get(f"{target.name}/{adapter.over}", "").split()[:2])      # public: the key that the target has to show
        self._link = gateway.link(target, self.address, adapter, credential, frozenset(open_ports))

    def left_out(self) -> set[str]:
        """Questions that this target does not get, each a gap where a check needs it."""
        kinds, out = set(self.target.classes), set()
        for question in self.adapter.questions.values():
            if (question.only and not question.only & kinds) or DEPTHS.index(question.depth) > DEPTHS.index(self.depth) or question.each in out:
                out.add(question.name)
        return out

    def ask(self, name: str, lines: Iterable[str]) -> dict[str, dict]:
        """The answers to one question, one for each line of it."""
        question, lines, out = self.adapter.questions[name], list(dict.fromkeys(lines)), {}
        for start in range(0, len(lines), LOGGED):
            batch = lines[start:start + LOGGED]
            self._record("ask", name, batch)
            for line in batch:
                out[line] = self._one(question, line)
        return out

    def next(self, name: str, line: str, before: dict, mark: str) -> dict:
        """One more page of a list. The mark comes from the target: it may only lead to the same question."""
        if len(before["bodies"]) >= MOST_PAGES:
            return {**before, "cut": True}
        question = self.adapter.questions[name]
        try:
            further = follow_link(question, line, mark, self.target.base)
        except Denied as error:
            self._record("refused", name, [line], outcome=error.code)
            return {**before, "cut": True, "why": error.message}
        self._record("ask", name, [further])
        page = self._send(question, further)
        if page["state"] != "ok":
            return {**before, "cut": True, "why": page["why"]}
        return {**page, "bodies": before["bodies"] + page["bodies"]}

    def _one(self, question: Question, line: str) -> dict:
        if question.bill or question.name in self.left_out() or not question.allows(line):
            self._record("refused", question.name, [plain(line)], outcome="not a question of this product")
            raise Denied("not_in_the_list", f"{question.name}: this line is not in the list of {self.adapter.name}")
        return self._send(question, line)

    def _send(self, question: Question, line: str) -> dict:
        self.approval = self.gateway.permit(self.target, self.depth, self._action)
        policy.still_there(self.target, self.approval, self.address)
        if self._over:
            return answer("failed", why=self._over)
        time.sleep(max(0.0, self._last + 1 / self._calm["per_second"] - time.monotonic()))
        self._last = time.monotonic()
        try:
            reply = self._link.ask(question, line)
        except (SignInFailed, NotReached) as error:
            self._over = self._clean(error.message)
            self._record("lost", question.name, [line], outcome=error.code)
            return answer("failed", why=self._over)
        reply["why"] = self._clean(reply["why"])
        self._failed = self._failed + 1 if reply["state"] == "failed" else 0
        if self._failed >= self._calm["stop_after"]:
            self._over = f"{self._failed} questions in a row had no usable answer, so the rest was not asked"
        return reply

    def _clean(self, text: str) -> str:
        for secret in self._secrets:
            text = text.replace(secret, "[secret]")
        return text

    def _record(self, event: str, question: str, lines: list[str], **more: Any) -> None:
        self.gateway.log.write(event, run=self.gateway.run, target=self.target.name, address=self.address, adapter=self.adapter.name, question=question, lines=lines, approval=self.approval.id, **more)

    def close(self) -> None:
        self._link.close()

    def __enter__(self) -> Session:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()


class Gateway:
    def __init__(self, config: Config, log: AuditLog, run: str, vault: Vault | None = None, resolve: Callable[[str], list[str]] = policy.look_up):
        self.config, self.log, self.run, self._vault, self._resolve = config, log, run, vault, resolve
        self._jumps: dict[str, Any] = {}
        self._lock = threading.Lock()

    def permit(self, target: Target, depth: str, action: str = "login") -> Approval:
        return policy.permit(self.config, target, action, depth)

    def _ended(self, target: Target) -> bool:
        """For a program that runs for minutes: was everything stopped, or the approval ended?"""
        try:
            return not self.permit(target, "fast", "services")
        except Denied:
            return True

    def address(self, target: Target, approval: Approval) -> str:
        return policy.address_of(target, approval, self._resolve)

    def vault_for(self, target: Target) -> Vault:
        if self._vault is None:
            raise Denied("no_credential", f"{target.name} was not signed in to, because no credentials were opened")
        return self._vault

    def session(self, target: Target, adapter: Adapter, depth: str = "standard", open_ports: Iterable[int] = ()) -> Session:
        """Signs in, or gets a tool ready. Every refusal and every failure is in the log before the caller hears of it."""
        try:
            session = Session(self, target, adapter, depth, open_ports)
        except UsvafError as error:
            self.log.write("refused" if isinstance(error, Denied) else "not signed in", run=self.run, target=target.name, adapter=adapter.name, outcome=error.code)
            raise
        self.log.write("tool ready" if adapter.over == "tool" else "signed in", run=self.run, target=target.name, address=session.address, adapter=adapter.name, approval=session.approval.id)
        return session

    def link(self, target: Target, address: str, adapter: Adapter, credential: dict, open_ports: frozenset[int] = frozenset()) -> Any:
        if adapter.over == "tool":
            return connect("tool", Way(target.at, address, 0, adapter, seconds=adapter.calm.get("seconds", 120), options={"_home": self.config.folder, "_open": open_ports, "_stop": lambda: self._ended(target)}))
        port = port_of(target, adapter)
        options = dict(target.options)
        jump = None
        if target.via:
            through = self._through(self.config.targets[target.via])
            options["_jump_link"], jump = through.link, through.tunnel
        way = Way(target.at, address, port, adapter, credential, credential.get("pins", {}).get(f"{target.name}/{adapter.over}", ""), target.root, target.base, target.ca,
                  adapter.calm.get("seconds", 60), options, jump)
        return connect(adapter.over, way)

    def _through(self, jump: Target) -> Any:
        """The jump host is a target like any other: it has its own approval, its own credential and its own key."""
        with self._lock:
            if jump.name not in self._jumps:
                approval = self.permit(jump, "fast")
                address = self.address(jump, approval)
                credential = self.vault_for(jump).use(jump, ["key"])
                way = Way(jump.at, address, jump.ports.get("ssh", 22), None, credential, credential.get("pins", {}).get(f"{jump.name}/ssh", ""))
                self._jumps[jump.name] = connect("ssh", way)
                self.log.write("signed in", run=self.run, target=jump.name, address=address, adapter="jump", approval=approval.id)
            return self._jumps[jump.name]

    def close(self) -> None:
        for link in self._jumps.values():
            link.close()
        self._jumps = {}


def port_of(target: Target, adapter: Adapter) -> int:
    """What the owner wrote for this target, then the usual port of the product, then that of the protocol."""
    return target.ports.get(adapter.over) or adapter.manifest.get("port") or PORT[adapter.over]


def follow_link(question: Question, line: str, mark: str, base: str = "") -> str:
    """The line for the next page. A product names it as a link or as a mark that goes into one more parameter."""
    if len(mark) > 4000 or not mark.isprintable():
        raise Denied("odd_page", "the link to the next page is odd")
    how = question.pages.get("mark") or question.pages.get("number") or question.pages.get("skip")
    if question.over == "aws":
        service, operation, *rest = line.split(" ", 2)
        return f"{service} {operation} {json.dumps({**json.loads(rest[0] if rest else '{}'), str(how): mark})}"
    if how:
        return f"{line}{'&' if '?' in line else '?'}{how}={urllib.parse.quote(mark, safe='')}"
    ours, theirs = urllib.parse.urlsplit(line), urllib.parse.urlsplit(mark)
    path = theirs.path.removeprefix(base) if base else theirs.path
    if theirs.scheme or theirs.netloc or theirs.fragment or path != ours.path:
        raise Denied("odd_page", "the link to the next page leads somewhere else")
    mine, new = (urllib.parse.parse_qs(part.query, keep_blank_values=True) for part in (ours, theirs))
    if any(new.get(name, values) != values for name, values in mine.items() if name not in ("offset", "start", "page")):
        raise Denied("odd_page", "the link to the next page asks for something else")
    if extra := [name for name in new if name not in mine and not name.startswith(("start.", "start", "offset", "page", "continue", "limit"))]:
        raise Denied("odd_page", f"the link to the next page adds {plain(extra[0], 40)}")
    return f"{ours.path}?{theirs.query}"
