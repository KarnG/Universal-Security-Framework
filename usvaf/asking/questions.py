"""Finds out who is at a port and asks what fits. Nothing is sent before we have listened.

The questions themselves lie in the files that are imported here, one file for each family. Each registers itself.
"""

from __future__ import annotations

import re

from . import brokers, debug, directory, files, mail, products, remote, smb, ssh, stores, tls, udp, web  # noqa: F401
from .line import ANSWER_SECONDS, CertificateNeeded, Line, Pace, Trouble, Unusable
from .ports import TLS_FIRST, usual
from .registry import ALL, ODD
from .web import Page

UNKNOWN = "unknown"
_SHORT_WAIT = 1.0  # for a greeting where none is expected
_MOST_TEXT, _MOST_ITEMS = 200, 500
_MOST_SILENCES = 2  # after so many a port gets no further question
_WANTS_TLS = re.compile(rb"HTTPS (server|port)|SSL-enabled|requires TLS", re.IGNORECASE)


def ask(line: Line, name: str) -> dict:
    """One question, whatever happens. The row says what was sent, and never what an unexpected answer held."""
    fields: dict = {}
    note = ""
    line.begin()
    try:
        fields, state = ALL[name].ask(line), "answered"
    except CertificateNeeded as trouble:
        fields, state, note = {"client_certificate": "needed", "answers_without_login": False}, "answered", str(trouble)
    except Trouble as trouble:
        state, note = trouble.state, str(trouble)
        line.recognised = isinstance(trouble, Unusable)
    except ODD:
        state, note = "other", "the answer does not follow the rules of this service"
    except Exception as error:  # noqa: BLE001 a fault of ours must show itself and must not hide the other ports
        state, note = "failed", f"a fault in this program: {type(error).__name__}"
    finally:
        line.close()
    line.recognised |= state in ("answered", "failed")
    return row(line, name, state, note, fields)


def ask_by_packet(address: str, name: str, port: int, pace: Pace) -> dict:
    """UDP has no connection, so there is nothing to listen to first."""
    return ask(Line(address, port, pace), name)


def ask_port(line: Line, wanted: set[str] | None = None) -> list[dict]:
    """All that fits at one port, or only the wanted questions. At least one row comes back."""
    return _Visit(line, wanted).rows()


def row(line: Line, service: str, state: str, note: str = "", fields: dict | None = None) -> dict:
    return {"port": line.port, "service": service, "state": state, "fields": _clean(fields or {}), "sent": list(line.sent), "note": note}


def _clean(value):
    """Texts of strangers without signs that a terminal or a page could take for orders, and never too long."""
    if isinstance(value, dict):
        return {key: _clean(part) for key, part in value.items() if part is not None}
    if isinstance(value, list):
        return [_clean(part) for part in value[:_MOST_ITEMS]]
    if isinstance(value, str):
        return "".join(sign if sign.isprintable() else " " for sign in value[:_MOST_TEXT]).strip()
    return value


class _Visit:
    """One port, from the first listening to the last question."""

    def __init__(self, line: Line, wanted: set[str] | None):
        self.line, self.wanted = line, wanted
        self.found: list[dict] = []  # we know who is there
        self.missed: list[dict] = []  # it was somebody else, or nobody
        self.asked: set[tuple[str, bool]] = set()
        self.tls_tried = False
        by_number = usual(line.port)
        self.names = [name for name in by_number if name in ALL and self._may(name)] or sorted(wanted or ())
        self.name = next(iter(self.names or by_number), UNKNOWN)

    def rows(self) -> list[dict]:
        try:
            self._visit()
        except Trouble as trouble:
            self._miss(trouble.state, str(trouble))
        finally:
            self.line.close()
        if self.missed and all(answer["service"] == "tls" for answer in self.found):
            return [self._nobody(), *self.found]
        return self.found

    def _visit(self) -> None:
        if greeting := self.line.listen(self._patience()):
            self._greeted(greeting)
        elif not self.names and self.name != UNKNOWN:
            self._miss("not asked", "known by its number only, and we have no harmless question for it")
        elif self.line.port in TLS_FIRST:
            self._inside_tls() or self._plain()
        else:
            self._plain() or self._inside_tls() or self._last_try()

    def _patience(self) -> float:
        """Some servers look up our name before they greet."""
        greets = any(ALL[name].greeting for name in self.names) and self.line.tls == (self.line.port in TLS_FIRST)
        return ANSWER_SECONDS if greets else _SHORT_WAIT

    def _may(self, name: str) -> bool:
        return self.wanted is None or name in self.wanted

    def _miss(self, state: str, note: str, fields: dict | None = None) -> None:
        self.missed.append(row(self.line, self.name, state, note, fields))

    def _nobody(self) -> dict:
        """One row with everything that was tried, under the usual name of the port."""
        order = ("cut", "other", "silent", "closed", "not asked")
        best = min(self.missed, key=lambda answer: order.index(answer["state"]))
        return {**best, "service": self.name, "sent": [text for answer in self.missed for text in answer["sent"]]}

    # ---- the steps. Each says whether we now know who is there

    def _greeted(self, greeting: bytes) -> bool:
        """Who speaks first says who it is. When we do not understand it, the number of the port has the say."""
        greeters = {name: ALL[name].greeting for name in ALL if ALL[name].greeting and self._may(name)}
        ours = [name for name in self.names if name in greeters]
        name = next((name for name in [*ours, *greeters] if greeters[name].match(greeting)), None) or next(iter(ours), None)
        if name:
            return self._question(name)
        self._miss("other", "it speaks first, and we do not know its greeting", {"greeting": greeting.decode("utf-8", "replace")})
        return False

    def _plain(self) -> bool:
        """The usual questions of this port, then the shortest request of the web for everybody else."""
        for name in self.names:
            if self._web() if ALL[name].over == "http" else self._question(name):
                return True
        return self.wanted is None and self._any_answer()

    def _given_up(self) -> bool:
        return sum(answer["state"] == "silent" for answer in self.missed) >= _MOST_SILENCES

    def _question(self, name: str) -> bool:
        """Asks once. When somebody else answers with a voice that we know, that one is asked next."""
        if (name, self.line.tls) in self.asked or self._given_up():
            return False
        self.asked.add((name, self.line.tls))
        answer = ask(self.line, name)
        known = self.line.recognised
        (self.found if known else self.missed).append(answer)
        return known or self._follow()

    def _follow(self) -> bool:
        """Goes to the service whose voice was heard last. The web comes last, because some databases answer in its words too."""
        for name, question in sorted(ALL.items(), key=lambda item: item[0] == "web"):
            if self._may(name) and any(mark and mark.match(self.line.heard) for mark in (question.greeting, question.reply)):
                return self._web() if name == "web" else self._inside_tls() if name == "tls" else self._question(name)
        return False

    def _any_answer(self) -> bool:
        """Redis would take the line "Host:" of a longer request for an attack and say so in its log."""
        if self._given_up():
            return False
        self.line.begin()
        try:
            self.line.open()
            self.line.send(b"GET / HTTP/1.0\r\n\r\n")
            self.line.some()
            self._miss("other", "something answers, and no question of ours fits it")
        except Trouble as trouble:
            self._miss(trouble.state, str(trouble))
        finally:
            self.line.close()
        return self._follow()

    def _web(self) -> bool:
        """The start page, then the products that usually live on this port or that show themselves on the page."""
        names = [name for name in self.names if ALL[name].over == "http" and name != "web"]
        if self._may("web") and not self._question("web"):
            return False
        page = self.line.pages.get("/")
        if isinstance(page, Page) and self.wanted is None:
            if not self.line.tls and _wants_tls(page, self.line.port) and self._inside_tls():
                return True
            names += [name for name, question in ALL.items() if name not in names and question.page and question.page(page)]
        for name in names:
            self._product(name)
        return bool(self.found)

    def _product(self, name: str) -> bool:
        """The server around it is known already, so "other" only means that it is not this product."""
        answer = ask(self.line, name)
        (self.missed if answer["state"] == "other" else self.found).append(answer)
        return self.line.recognised

    def _inside_tls(self) -> bool:
        """The same steps inside of TLS, then the question about TLS itself."""
        if self.tls_tried or self._given_up():
            return False
        self.tls_tried = self.line.tls = True
        self.line.begin()
        greeting = b""
        try:
            self.line.open()
            greeting = self.line.listen(self._patience())
        except CertificateNeeded:
            pass  # whoever is there: each question gets the same refusal and says so
        except Trouble as trouble:
            self.line.tls = False
            self._miss(trouble.state, str(trouble))
            return False
        self.line.pages.clear()
        self._greeted(greeting) if greeting else self._plain()
        if self._may("tls"):
            self._product("tls")
        return True

    def _last_try(self) -> bool:
        """The database that hangs up on everything but its own first packet."""
        return self.wanted is None and self._question("postgresql")


def _wants_tls(page: Page, port: int) -> bool:
    """Web servers say it in words, or send us to the same port with https."""
    return page.status == 400 and bool(_WANTS_TLS.search(page.body[:2000])) or bool(re.match(rf"https://[^/]*:{port}(/|$)", page.redirect))
