"""Active Directory in the question that matters: who gets at the files because of what the directory lets them do. The answers come from a
practice domain on Samba. Hostile bytes, long lists and a big domain are made here."""

from __future__ import annotations

import base64
import random
import struct
import time
import uuid
from pathlib import Path
from types import SimpleNamespace

import pytest

from tests.test_storage import MOMENT, facts_of
from usvaf.judging import Bench, functions_of
from usvaf.manifest import load
from usvaf.reach import answer
from usvaf.transports.ldap import Ldap
from usvaf.truth import NotProved

NAME = "active_directory"
AD = load(Path(__file__).resolve().parent.parent / "checks" / NAME)
F = functions_of(AD.source)
HEAD = b"\x01\x05\0\0\0\0\0\x05"
BASE = "DC=corp,DC=example"
NO_HELPDESK = {"groups": [("member: CN=jonas,OU=Staff,DC=corp,DC=example\n", "")], "accounts": [("memberOf: CN=helpdesk,OU=Groups,DC=corp,DC=example\n", "")]}


def sid(rid: int, domain: tuple = (21, 7, 8, 9)) -> bytes:
    return HEAD + struct.pack("<5I", *domain, rid)


def ace(who: bytes, mask: int, what: str = "", child: str = "", flags: int = 0, kind: int | None = None) -> bytes:
    kind = (5 if what or child else 0) if kind is None else kind
    body = struct.pack("<I", mask)
    if kind in (5, 6):
        body += struct.pack("<I", bool(what) | bool(child) << 1) + b"".join(uuid.UUID(g).bytes_le for g in (what, child) if g)
    body += who
    return struct.pack("<BBH", kind, flags, 4 + len(body)) + body


def descriptor(*aces: bytes, owner: bytes = sid(512), control: int = 0x8004) -> str:
    acl = struct.pack("<BBHHH", 4, 0, 8 + sum(map(len, aces)), len(aces), 0) + b"".join(aces)
    return base64.b64encode(struct.pack("<BBHIIII", 1, 0, control, 20, 0, 0, 20 + len(owner)) + owner + acl).decode()


def files(change: dict | None = None, may: tuple = ("account:mara",), **more) -> dict:
    """A file server of the domain with one folder, open to the group project-alpha (number 3001)."""
    facts, ways = facts_of(NAME, change)
    at = {"at": "files"}
    facts["host"].append({**at, "host": "files", "names": [], "addresses": ["192.0.2.10"], "serves_files": True, "asks": ["dir:dc=corp,dc=example"]})
    facts["account"].append({**at, "realm": "host:files", "name": "root", "uid": 0, "gid": 0, "person": False, "shell": True})
    facts["ssh_rule"].append({**at, "host": "files", "password": True, "key": True, "root": "no"})
    facts["volume"].append({**at, "place": "files:/data"})
    facts["rights"].append({**at, "place": "files:/data", "uid": 0, "gid": 3001, "mode": 0o2770})
    facts["asked"] += [{"way": way, "about": "files", "state": "none"} for way in ("sudo_keys", "client_root")]
    facts["asked"] += [{"way": way, "about": "dir:dc=corp,dc=example", "state": "no" if why else "asked", "why": why or None} for way, why in ways.items()]
    for table, rows in more.items():
        facts[table] += rows
    wanted = {"data": [{"id": "plans", "places": ["files:/data"], "may": list(may)}], "administrators": ["group:administrators"]}
    return answer(facts, wanted, MOMENT)["data"][0]


def names(said: dict) -> list[str]:
    return [who.partition(" ")[0] for who in said["people"]]


# ---- ways in, and their end


def test_nobody_else_gets_in():
    said = files(NO_HELPDESK)
    assert said["people"] == [], said


def test_the_help_desk_gets_in_by_a_new_password_or_by_joining():
    said = files()
    assert names(said) == ["jonas"], said
    assert any("may change" in step["text"] for way in said["ways"] for step in way["steps"])


def test_a_group_in_a_group_counts():
    """The folder is open to all-projects. Mara is only in a group inside it, and only Jonas is on the list."""
    outer = {"groups": [*NO_HELPDESK["groups"], ("gidNumber: 3002", "gidNumber: 3009"), ("gidNumber: 3001", "gidNumber: 3002"), ("gidNumber: 3009", "gidNumber: 3001")]}
    said = files({**NO_HELPDESK, **outer}, may=("account:jonas",))
    assert names(said) == ["mara"], said
    apart = {**outer, "groups": [*outer["groups"], ("member: CN=project-alpha,OU=Groups,DC=corp,DC=example\n", ""), ("memberOf: CN=all-projects,OU=Groups,DC=corp,DC=example\n", "")]}
    assert files({**NO_HELPDESK, **apart}, may=("account:jonas",))["people"] == []


def test_a_certificate_in_any_name_opens_everything():
    planted = AD.checks["AD-CERT-NAME"]["broken_by"]
    said = files({**NO_HELPDESK, "templates": [tuple(planted["templates"])]})
    assert "jonas" in names(said) and "svc-build" in names(said), said
    asked_first = next(one for one in AD.checks["AD-CERT-NAME"]["also"] if "agree" in one["what"])["change"]["templates"]
    assert files({**NO_HELPDESK, "templates": [tuple(asked_first)]})["people"] == []


def test_whoever_copies_the_hashes_is_everybody():
    """The help desk may copy all hashes, and Jonas has moved from the group with the small rights into it."""
    facts, _ = facts_of(NAME, {"domain": [tuple(AD.checks["AD-COPY-HASHES"]["broken_by"]["domain"])]})
    hits = [row for row in facts["may_change"] if row["who"] == "helpdesk" and row.get("name") == "*"]
    assert {row["what"] for row in hits} == {"password", "group", "number"} and "hashes" in hits[0]["how"]


def test_an_old_sid_counts_as_membership():
    facts, _ = facts_of(NAME, {"accounts": [tuple(AD.checks["AD-SID-HISTORY"]["broken_by"]["accounts"])]})
    assert any(row["group"] == "domain admins" and row["who"] == "mara" for row in facts["member"])


def test_the_first_group_of_an_account_counts():
    facts, _ = facts_of(NAME)
    assert any(row["group"] == "domain users" and row["who"] == "mara" for row in facts["member"])


def test_an_account_that_is_switched_off_gets_nowhere():
    facts, _ = facts_of(NAME)
    active = {row["name"]: row["active"] for row in facts["account"]}
    assert active["krbtgt"] is False and active["mara"] is True


def test_rights_that_were_hidden_are_a_question():
    facts, _ = facts_of(NAME)
    adapter_row = facts["may_change"][0]
    from usvaf import cases

    texts = {**AD.cases["healthy"], "rights": {BASE: "\n".join(line for line in AD.cases["healthy"]["rights"][BASE].split("\n") if not line.startswith("nTSecurityDescriptor"))}}
    got = Bench(AD, F, cases.target_of(AD), cases.answers_of(AD, F, texts)).judge()
    gaps = [row for table, row in got["facts"] if table == "may_change" and row.get("gap")]
    assert adapter_row["realm"] == gaps[0]["realm"] and "hidden" in gaps[0]["gap"]


# ---- what the reach part learned for this


def test_a_name_with_a_domain_in_front_may_have_capital_letters():
    share = {"server": "files", "share": "data", "place": "files:/data", "who": "CORP\\Project-Alpha", "kind": "group", "allow": True, "may": "read"}
    said = files(NO_HELPDESK, share=[{**share, "at": "files"}])
    assert not any("Project-Alpha" in q["question"] for q in said["questions"]), said


def test_a_gap_that_names_a_group_is_no_question_about_the_others():
    row = {"at": "dc1", "realm": "dir:dc=corp,dc=example", "what": "password", "gap": "4,000 more"}
    before = files(NO_HELPDESK)["possible"]
    assert "jonas" not in before
    assert files(NO_HELPDESK, may_change=[{**row, "who": "backup operators", "kind": "group"}])["possible"] == before
    assert "jonas" in files(NO_HELPDESK, may_change=[{**row, "who": "jonas", "kind": "account"}])["possible"]
    assert "jonas" in files(NO_HELPDESK, may_change=[row])["possible"]


# ---- rights that lead to an account by a second step

HEALTHY = AD.cases["healthy"]["rights"][BASE]
NEAR_USER = ["SERVICE_NAME", "SWITCHES", "LOGON_NAME", "OTHER_NAME", "TERMINAL", "LOGON_SCRIPT", "PROFILE", "FIRST_PROGRAM", "LOGON_SET", "GENERAL_SET", "RESTRICTIONS_SET"]


def may_write(dn: str, what: str, rid: int, mask: int = 0x20) -> tuple[str, str]:
    """The change of the healthy example after which this member of the domain has one more right on this entry."""
    block = next(b for b in HEALTHY.split("\n\n") if b.startswith(f"dn: {dn}"))
    old = next(line for line in block.split("\n") if line.startswith("nTSecurityDescriptor"))
    own = base64.b64decode(next(line for line in block.split("\n") if line.startswith("objectSid")).split()[1])
    return block, block.replace(old, "nTSecurityDescriptor:: " + descriptor(ace(own[:-4] + struct.pack("<I", rid), mask, F[what]), owner=own[:-4] + struct.pack("<I", 512)))


def judged(check: str, pair: tuple[str, str], question: str = "rights") -> list[tuple[bool, str]]:
    from usvaf import cases

    texts = cases.changed(AD.cases["healthy"], {question: pair})
    got = Bench(AD, F, cases.target_of(AD), cases.answers_of(AD, F, texts)).judge(check)["checks"][check]
    assert not got["gaps"], got["gaps"]
    return [(bool(one[1]), one[2]) for one in got["opinions"]]


@pytest.mark.parametrize("what", NEAR_USER)
def test_who_writes_these_on_an_administrator_is_named(what):
    pair = may_write("CN=dana", what, 513)
    for check in ("AD-ADMIN-CHANGE", "AD-EVERYBODY-CHANGE"):
        assert any(not good for good, _ in judged(check, pair)), check
        assert all(good for good, _ in judged(check, (pair[0], pair[0])))


def test_a_validated_service_name_is_nothing_on_a_person():
    """[MS-ADTS] 3.1.1.5.3.1.1.4: the validated write works on computers only."""
    assert all(good for good, _ in judged("AD-ADMIN-CHANGE", may_write("CN=dana", "SERVICE_NAME", 513, 0x8)))


def test_a_harmless_attribute_stays_harmless():
    F["TELEPHONE"] = "bf967a49-0de6-11d0-a285-00aa003049e2"
    assert all(good for good, _ in judged("AD-ADMIN-CHANGE", may_write("CN=dana", "TELEPHONE", 513)))


def test_the_second_step_is_a_question_and_no_sure_way():
    facts, _ = facts_of(NAME, {**NO_HELPDESK, "rights": [may_write("CN=mara", "SERVICE_NAME", 513)]})
    rows = [row for row in facts["may_change"] if "service name" in row.get("gap", "")]
    assert len(rows) == 1 and rows[0]["who"] == "domain users" and "mara" in rows[0]["gap"], rows
    said = files({**NO_HELPDESK, "rights": [may_write("CN=mara", "SERVICE_NAME", 513)]})
    assert "jonas" not in names(said) and "jonas" in said["possible"], said["possible"]


@pytest.mark.parametrize("types,good", [(24, True), (16, True), (0x38, True), (32, False), (0x24, False), (0x80000, False)])
def test_only_the_bits_for_tickets_say_which_keys(types, good):
    from usvaf import cases

    texts = cases.changed(AD.cases["healthy"], {"accounts": ("msDS-SupportedEncryptionTypes: 24", f"msDS-SupportedEncryptionTypes: {types}")})
    got = Bench(AD, F, cases.target_of(AD), cases.answers_of(AD, F, texts)).judge("AD-ROAST")["checks"]["AD-ROAST"]
    assert all(one[1] for one in got["opinions"]) is good, got


# ---- security descriptors

DOMAIN_ADMINS, HELP, MARA = "S-1-5-21-7-8-9-512", "S-1-5-21-7-8-9-1109", "S-1-5-21-7-8-9-1102"
ONE = F["NEW_PASSWORD"]


def good_for(text: str, kind: str = "user") -> set[tuple[str, str]]:
    return {(who, good) for who, good, _ in F["powers"](text, kind)}


def test_what_single_rights_are_good_for():
    assert good_for(descriptor()) == {(DOMAIN_ADMINS, "all")}      # the owner
    assert (HELP, "password") in good_for(descriptor(ace(sid(1109), 0x100, ONE)))
    assert (HELP, "password") not in good_for(descriptor(ace(sid(1109), 0x100, "ab721a53-1e2f-11d0-9819-00aa0040529b")))      # needs the old password
    assert (HELP, "group") in good_for(descriptor(ace(sid(1109), 0x20, F["MEMBER"])), "group")
    assert (HELP, "all") in good_for(descriptor(ace(sid(1109), 0x40000)))
    assert good_for(descriptor(ace(sid(1109), 0x20094))) == {(DOMAIN_ADMINS, "all")}      # reading


def test_rights_that_do_not_count_here():
    assert not any(who == HELP for who, _ in good_for(descriptor(ace(sid(1109), 0xF01FF, flags=0x08))))      # only for entries below
    assert not any(who == HELP for who, _ in good_for(descriptor(ace(sid(1109), 0xF01FF, child=F["CLASS"]["computer"], flags=0x12))))      # for another class


def test_a_refusal_counts_only_in_front_and_for_the_same_name():
    yes, no = ace(sid(1109), 0xF01FF), ace(sid(1109), 0xF01FF, kind=1)
    assert not any(who == HELP for who, _ in good_for(descriptor(no, yes)))
    assert (HELP, "all") in good_for(descriptor(yes, no)) and (HELP, "all") in good_for(descriptor(ace(sid(1102), 0xF01FF, kind=1), yes))


def test_no_list_at_all_lets_everybody_in():
    text = base64.b64encode(struct.pack("<BBHIIII", 1, 0, 0x8004, 20, 0, 0, 0) + sid(512)).decode()
    assert good_for(text) == {("S-1-1-0", "all")}


@pytest.mark.parametrize("text", ["", "!!!", base64.b64encode(b"\x01").decode(), descriptor(control=0x8000), descriptor(ace(sid(1109), 1, kind=77))])
def test_what_it_does_not_understand_is_not_proved(text):
    with pytest.raises(NotProved):
        F["rights_of"](text)


def test_hostile_bytes_give_not_proved_and_never_a_stumble():
    whole = base64.b64decode(descriptor(ace(sid(1109), 0xF01FF), ace(sid(1102), 0x20, F["MEMBER"], F["CLASS"]["group"])))
    for end in range(len(whole)):
        with pytest.raises(NotProved):
            F["rights_of"](base64.b64encode(whole[:end]).decode())
    dice = random.Random(11)
    for _ in range(20_000):
        data = bytearray(whole)
        for _ in range(dice.randint(1, 4)):
            data[dice.randrange(len(data))] = dice.randrange(256)
        try:
            F["rights_of"](base64.b64encode(data).decode())
        except NotProved:
            pass


# ---- the transport: long lists come in pieces


def link(pieces: dict[str, dict]) -> SimpleNamespace:
    """Stands for a server that hands out the list of members in pieces."""
    self = SimpleNamespace(response=[], asked=[])

    def search(dn, wanted, scope, attributes, **more):
        self.asked.append(attributes[0])
        self.response = [{"type": "searchResEntry", "dn": dn, "raw_attributes": pieces[attributes[0]]}] if attributes[0] in pieces else []
    self.search = search
    return self


def pieces(first: dict, more: dict) -> tuple[bool, dict]:
    here = SimpleNamespace(_link=link(more), way=SimpleNamespace(seconds=5))
    return Ldap._pieces(here, "cn=big", first), first


def test_a_long_list_is_put_together():
    whole, got = pieces({"member;range=0-1": [b"a", b"b"]}, {"member;range=2-*": {"member;range=2-3": [b"c", b"d"]}, "member;range=4-*": {"member;range=4-*": [b"e"]}})
    assert whole and got == {"member": [b"a", b"b", b"c", b"d", b"e"]}


@pytest.mark.parametrize("more", [{}, {"member;range=2-*": {}}, {"member;range=2-*": {"member;range=0-*": [b"a"]}}, {"member;range=2-*": {"member;range=2-3": []}}])
def test_a_long_list_without_its_end_is_cut(more):
    whole, got = pieces({"member;range=0-1": [b"a", b"b"]}, more)
    assert not whole and got == {"member": [b"a", b"b"]}


# ---- a big domain


def test_a_big_domain_does_not_drown_the_answer():
    """8,000 people whom one group may give new passwords: 100 rows and one that says how many more, in a few seconds."""
    account = "dn: CN=u{0},OU=Staff,{1}\nsAMAccountName: u{0}\nsAMAccountType: 805306368\nobjectSid:: {2}\nuserAccountControl: 512\naccountExpires: 0\nprimaryGroupID: 513\n"
    right = "dn: CN=u{0},OU=Staff,{1}\nobjectClass: user\nsAMAccountName: u{0}\nobjectSid:: {2}\nnTSecurityDescriptor:: {3}\n"
    text = lambda rid: base64.b64encode(sid(rid)).decode()      # noqa: E731
    shared = descriptor(ace(sid(512), 0xF01FF), ace(sid(1109), 0x100, ONE), *[ace(sid(2000 + n), 0x20094) for n in range(40)])
    group = lambda name, rid, *inside: f"dn: CN={name},{BASE}\nsAMAccountName: {name}\nobjectSid:: {text(rid)}\n" + "".join(f"member: CN=u{n},OU=Staff,{BASE}\n" for n in inside)      # noqa: E731
    healthy = AD.cases["healthy"]
    ok = lambda body: {"state": "ok", "code": 0, "bodies": [body], "why": ""}      # noqa: E731
    texts = {"accounts": "\n".join(account.format(n, BASE, text(10_000 + n)) for n in range(8000)), "groups": "\n".join([group("Domain Admins", 512, 1), group("helpdesk", 1109, 2)]),
             "rights": "\n".join(right.format(n, BASE, text(10_000 + n), shared) for n in range(8000)),
             "domain": f"dn: {BASE}\nobjectClass: domainDNS\nobjectSid:: {base64.b64encode(HEAD[:1] + bytes([4]) + HEAD[2:] + struct.pack('<4I', 21, 7, 8, 9)).decode()}\nnTSecurityDescriptor:: {descriptor(ace(sid(512), 0xF01FF))}\n"}
    answers = {"root": ok(healthy["root"])}
    for question in AD.questions.values():
        if question.each:
            answers[question.name] = {question.fill({"base": BASE, "config": "CN=Configuration," + BASE}): ok(texts.get(question.name, ""))}
    began = time.monotonic()
    got = Bench(AD, F, {"name": "dc1", "now": int(MOMENT.timestamp()), "today": "2026-12-25"}, answers).judge()
    took = time.monotonic() - began
    rows = [row for table, row in got["facts"] if table == "may_change" and row.get("who") == "helpdesk"]
    assert len(rows) == F["MOST_NAMES"] + 1 and "7900 more" in rows[-1]["gap"], len(rows)
    assert took < 60, took
