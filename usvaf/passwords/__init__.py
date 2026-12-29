"""Does a system still take the password that its maker published for the first sign-in? CIS and PCI DSS 2.2.2 ask every company to look.

This is the only part of the program that tries a password, so it has the tightest rules:

- Only with an approval that names `default-passwords` for this very target. Never for machines that make or move things, never for a
  directory, never without a person at the terminal unless the approval says so.
- Only the pairs in `published.yaml`, which is part of the program. There is no option and no file for a list of one's own.
- At most 2 passwords for an account and 5 tries for a target in 24 hours, 2 tries for one account name over all targets in an hour.
  They are counted from the signed log, and each try stands in the log before it is made: a crash or a second run cannot exceed them.
- One at a time over all targets and all runs. The first success ends it for the account. Any sign of a lock, and any answer that is not
  clearly yes or no, ends it for the target.
- The session is not used and closed at once. The password stands in no report, no log and no error.
"""

from __future__ import annotations

import datetime as dt
import functools
import json
import re
import time
from dataclasses import dataclass
from pathlib import Path

from .. import policy
from ..asking.line import Trouble
from ..audit import AuditLog
from ..config import Approval, Config, Target
from ..locks import file_lock
from ..util import Denied, load_yaml, now, parse_time
from . import ways

ACTION, EVENT = "default-passwords", "first password tried"
PER_ACCOUNT, PER_TARGET, PER_NAME = 2, 5, 2
DAY, HOUR = dt.timedelta(hours=24), dt.timedelta(hours=1)
PAUSE = 2.0     # seconds after each try
QUEUE = 600     # seconds that another system or another run waits for its turn
# A wrong password there can lock a real person out, and its accounts are not local to one device.
DIRECTORIES = {"active-directory", "ad", "domain-controller", "ldap", "openldap", "389ds", "oud", "freeipa", "ipa", "kerberos", "kerberos-kdc", "kdc", "krb5", "windows"}
DIRECTORY_PORTS = {88, 389, 464, 636, 3268, 3269}
CENTRAL = "central-login"       # a tag for devices that ask a directory for every account name, `admin` too
ACCEPTED, REFUSED, UNCLEAR, LEFT = "accepted", "refused", "unclear", "not tried"


@dataclass(frozen=True)
class Pair:
    account: str
    password: str
    says: str
    about: str = ""

    def __repr__(self) -> str:
        return f"<a published pair for {self.account}>"      # a password must not reach a message by accident


@dataclass(frozen=True)
class Product:
    name: str
    classes: frozenset[str]
    seen: tuple[re.Pattern[str], ...]
    ways: tuple[dict, ...]
    pairs: tuple[Pair, ...]


# ---- the list


@functools.cache
def published() -> tuple[Product, ...]:
    """The one list. Its place is fixed on purpose."""
    return tuple(_product(row) for row in load_yaml(Path(__file__).resolve().parent / "published.yaml"))


def _product(row: dict) -> Product:
    """Refuses an entry that breaks a rule, so that a slip in the list cannot widen anything."""
    product = Product(row["product"], frozenset(row["classes"]), tuple(re.compile(text) for text in row.get("seen", ())), tuple(row["ways"]), tuple(Pair(**pair) for pair in row["pairs"]))
    accounts = [pair.account.lower() for pair in product.pairs]
    if any(accounts.count(name) > PER_ACCOUNT for name in accounts):
        raise ValueError(f"{product.name}: more than {PER_ACCOUNT} passwords for an account")
    if any(re.search(r"[@\\/]", name) for name in accounts) or product.classes & DIRECTORIES:
        raise ValueError(f"{product.name}: only accounts that are local to a device")
    if not all(pair.says.startswith("https://") for pair in product.pairs) or any(way["over"] not in ways.WAYS for way in product.ways):
        raise ValueError(f"{product.name}: each pair needs the page of its maker, and a way that this program knows")
    return product


def fitting(target: Target, seen: dict) -> list[Product]:
    """What the owner says it is comes first, then what the look from outside recognised."""
    marks = [mark for row in seen["answers"] for mark in _marks(row)]
    own = [p for p in published() if p.classes & set(target.classes)]
    return own + [p for p in published() if p not in own and any(form.fullmatch(mark) for form in p.seen for mark, _ in marks)]


def sends(way: dict) -> list[str]:
    """Every request of one way, first those that carry no password, for people who want to know before a run."""
    return [line.replace("PATH", way.get("path", "")) for line in ways.SENDS[way["over"]]]


def _marks(row: dict) -> list[tuple[str, int]]:
    """What one answer from outside says about the product, and at which port."""
    fields = row.get("fields") or {}
    if row["state"] != "answered":
        return []
    out = [f"web title: {fields.get('title')}", f"web server: {fields.get('server')}"] if row["service"] == "web" else [f"{row['service']}: {fields.get('product', '')}"]
    return [(mark, row["port"]) for mark in out]


def spots(target: Target, seen: dict, product: Product) -> list[ways.Spot]:
    """Where a pair can be tried: at the port that the owner named, or where the product was recognised, or at its usual ports, if one is open."""
    open_ports = {row["port"] for row in seen["ports"] if row["state"] == "open"}
    tls = {row["port"] for row in seen["answers"] if row["state"] == "answered" and (row["service"] == "tls" or (row.get("fields") or {}).get("tls") is True)}
    out = []
    for way in product.ways:
        if way["over"] == "snmp":
            lives = [row["port"] for row in seen["answers"] if row["service"] == "snmp" and row["state"] == "answered"]
            out += [ways.Spot(way, port, False, "") for port in lives[:1]]
            continue
        named = [target.ports[key] for key in (("ssh",) if way["over"] == "ssh" else ("web", "rest")) if key in target.ports]
        known = [] if way["over"] == "ssh" else [port for row in seen["answers"] for mark, port in _marks(row) if any(form.fullmatch(mark) for form in product.seen)]
        for port in dict.fromkeys([*named, *known, *way["ports"]]):
            if port in open_ports:
                out.append(ways.Spot(way, port, port in tls, target.base))
                break
    return out


# ---- who may


def allowed(config: Config, target: Target, attended: bool) -> Approval:
    """The approval for this very target, or Denied with the reason. Asked again before every single try."""
    approval = policy.permit(config, target, ACTION)
    if directory := DIRECTORIES & set(target.classes):
        raise Denied("directory", f"{target.name} is a directory or a member of one ({sorted(directory)[0]}): a wrong password there can lock a person out, so none is tried")
    if CENTRAL in target.tags:
        raise Denied("directory", f"{target.name} has the tag {CENTRAL}: it asks a directory for its accounts, so no password is tried")
    if not attended and not approval.unattended:
        raise Denied("nobody_there", f"nobody sits at the terminal, and {approval.id} does not say `unattended: true`, so no password was tried")
    return approval


def _same(one: str, other: str) -> bool:
    """One address can be written in many ways: 192.0.2.5 and ::ffff:192.0.2.5 are one computer."""
    try:
        return policy.inner(one) == policy.inner(other)
    except ValueError:
        return one == other


class Ledger:
    """Counts the tries in the signed log and writes the next one there, before it is made."""

    def __init__(self, log: AuditLog, run: str):
        self.log, self.run = log, run

    def take(self, target: Target, address: str, approval: Approval, account: str, spot: ways.Spot, product: str) -> str:
        """Writes the try down and returns "", or returns which cap forbids it. Raises when the log cannot be read or written: then there is no try."""
        moment = now()
        rows = [row for row in self.log.since(moment - DAY) if row["event"] == EVENT]
        here = [row for row in rows if row["target"] == target.name or _same(row["address"], address)]
        name = account.lower()
        if sum(row["detail"]["account"].lower() == name for row in here) >= PER_ACCOUNT:
            return f"{PER_ACCOUNT} passwords were tried for {account} within 24 hours, more are never tried"
        if len(here) >= PER_TARGET:
            return f"{PER_TARGET} tries were made here within 24 hours, more are never made"
        if sum(row["detail"]["account"].lower() == name and parse_time(row["ts"]) > moment - HOUR for row in rows) >= PER_NAME:
            return f"the account name {account} was tried {PER_NAME} times within an hour on all systems together, more is never done. Scan this one again in an hour"
        self.log.write(EVENT, run=self.run, target=target.name, address=address, adapter="passwords", approval=approval.id, detail={"account": account, "product": product, "over": spot.over, "port": spot.port})
        return ""

    def tell(self, target: Target, address: str, approval: Approval, account: str, answer: ways.Answer) -> None:
        self.log.write("first password answered", run=self.run, target=target.name, address=address, adapter="passwords", approval=approval.id, outcome=answer.state, detail={"account": account, "note": answer.note})


# ---- doing it


def look(config: Config, target: Target, address: str, seen: dict, log: AuditLog, run: str, attended: bool) -> list[dict]:
    """One row for each product and account: accepted, refused, unclear or not tried, and how many passwords were tried."""
    if DIRECTORY_PORTS & {row["port"] for row in seen["ports"] if row["state"] == "open"} or any(row["service"] == "ldap" and row["state"] == "answered" for row in seen["answers"]):
        raise Denied("directory", f"a directory answers on {target.name}: a wrong password there can lock a person out, so none is tried")
    ledger, out, ended = Ledger(log, run), [], ""
    for product in fitting(target, seen):
        places = spots(target, seen, product)
        for account in dict.fromkeys(pair.account for pair in product.pairs):
            pairs = [pair for pair in product.pairs if pair.account == account]
            row = {"product": product.name, "account": account, "port": places[0].port if places else 0, "over": places[0].says if places else "", "state": LEFT, "tried": 0, "of": len(pairs), "note": "", "about": []}
            out.append(row)
            if ended or not places:
                row["note"] = ended or "none of its usual ports is open"
                continue
            try:
                ended = _account(config, target, address, places, product, pairs, row, ledger, attended)
            except Denied as error:         # stopped, or the approval ended in the middle. What was found before stays
                ended = row["note"] = error.message
    for row in out:
        row["real"] = row["over"] in {ways.SAYS[name] for name in ways.REAL}
        row["label"] = f"the account {row['account']} of {row['product'].replace('/', ' ')}/{row['port']}"
    return out


def _account(config: Config, target: Target, address: str, places: list[ways.Spot], product: Product, pairs: list[Pair], row: dict, ledger: Ledger, attended: bool) -> str:
    """Tries the published passwords of one account. Returns why nothing more may be tried on this target, or "" when it may go on."""
    for pair in pairs:
        with file_lock(ledger.log.path.with_name("tries.lock"), QUEUE):
            policy.still_there(target, approval := allowed(config, target, attended), address)
            spot = _ready(address, target, places, pair, row)
            if row["state"] == ACCEPTED or not spot:
                return ""
            policy.still_there(target, approval := allowed(config, target, attended), address)       # the look before took time, and somebody may have ended it meanwhile
            if why := ledger.take(target, address, approval, pair.account, spot, product.name):
                row["state"], row["note"] = LEFT if not row["tried"] else UNCLEAR, why
                return ""
            row["tried"] += 1
            row["about"] += [pair.about] if pair.about else []
            row["state"], row["note"] = UNCLEAR, "the program ended during the try"
            answer = _send(address, target, spot, pair)
            row["state"], row["note"] = answer.state, answer.note
            ledger.tell(target, address, approval, pair.account, answer)
            time.sleep(PAUSE)
        if answer.state == ACCEPTED:
            return ""
        if answer.state != REFUSED:
            return "" if spot.over == "snmp" else f"stopped after {pair.account} at port {spot.port}: {answer.note}"
    return ""


def _ready(address: str, target: Target, places: list[ways.Spot], pair: Pair, row: dict) -> ways.Spot | None:
    """The first way that asks for a password now. This look sends none, so it is no try."""
    for spot in places:
        row["port"], row["over"] = spot.port, spot.says
        try:
            state = ways.WAYS[spot.over].ready(address, target.at, spot, pair.account)
        except (Trouble, *ways.ODD) as error:
            state = str(error) if isinstance(error, Trouble) else "an odd answer"
        if state == ways.READY:
            return spot
        if state == ways.OPEN:
            row["state"], row["note"] = ACCEPTED, "it wants no password at all"
            return None
        row["note"] = f"no password was sent: {state}"
    return None


def _send(address: str, target: Target, spot: ways.Spot, pair: Pair) -> ways.Answer:
    """Whatever goes wrong here, no text of the other side and no password gets out."""
    try:
        return ways.WAYS[spot.over].send(address, target.at, spot, pair.account, pair.password)
    except Trouble as error:
        return ways.Answer(UNCLEAR, f"no clear answer after the password ({error})")
    except ways.ODD:
        return ways.Answer(UNCLEAR, "an odd answer after the password")


def raw_answers(rows: list[dict]) -> dict:
    return {"tried": {"state": "ok", "code": 0, "bodies": [json.dumps(rows)], "why": ""}}


def told(row: dict) -> str:
    """What happened with one account, for the page. It says how many were tried, because a refusal says nothing about any other password."""
    words = {ACCEPTED: "it takes the maker's first password" if row["tried"] else "it takes the account without any password", REFUSED: f"refused: {row['tried']} of {row['of']} published for it",
             UNCLEAR: f"no clear answer, {row['tried']} of {row['of']} tried", LEFT: "not tried"}[row["state"]]
    return "; ".join(part for part in (words, ", ".join(row["about"]), row["note"]) if part)

