"""Apache CloudStack: the signature, pages with numbers, and who gets at the disks of a file server that is a virtual machine of the cloud."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from urllib.parse import parse_qs, urlsplit

import pytest

import real
from test_gateway import HEAD, world  # noqa: F401 - `world` is a fixture
from test_storage import CHECKS, MOMENT, facts_of

from usvaf.judging import next_page, read
from usvaf.manifest import build, load
from usvaf.reach import answer
from usvaf.reach.tables import Tables
from usvaf.transports.rest import _signed

# From the maker's programmer guide, section "How to sign an API call with Python"
GUIDE = {"kind": "signed", "access_key": "plgWJfZK4gyS3mOMTVmjUVg-X-jlWlnfaUJ9GAbBbf9EdM-kAYMmAiLqzzq1ElZLYq_u38zCm0bewzGUdP66mg",
         "secret_key": "VDaACYb0LV9eNjTetIOElcVQkvJck_J_QljX_FcHRj87ZKiy0z0ty0ZsYBkoXkY9b7eq1EhwJaw7FF3akA3KBQ"}
PAGES = {"rows": "listusersresponse.user", "count": "listusersresponse.count", "number": "page"}
CLOUD = build({**HEAD, "over": "cloudstack", "sign_in": ["signed"], "pages": PAGES, "calm": {"per_second": 1000, "seconds": 5}, "ask": {"users": "/client/api?command=listUsers&listall=true", "hosts": "/client/api?command=listHosts"}}, "", {})


def test_the_signature_of_the_makers_guide():
    assert _signed("/client/api?command=listUsers", GUIDE).endswith("&signature=TTpdDq%2F7j%2FJ58XCRHomKoQXEQds%3D")


def test_a_signed_request_ends_after_ten_minutes_and_the_letters_are_those_of_java():
    line = _signed("/client/api?command=listUsers&name=a~b*c d", GUIDE, datetime(2026, 12, 25, 10, 0, tzinfo=timezone.utc))
    assert "expires=2026-12-25T10%3A10%3A00%2B0000" in line and "signatureVersion=3" in line and "name=a%7Eb*c%20d" in line
    names = [pair.partition("=")[0] for pair in line.partition("?")[2].split("&")]
    assert names == [*sorted(names[:-1]), "signature"]      # the server sorts like this, capital letters first


def test_no_key_is_sent_and_401_after_a_good_answer_is_a_missing_right(world, tmp_path):  # noqa: F811
    def cloud(handler):
        asked = parse_qs(urlsplit(handler.path).query)
        if asked["command"] == ["listHosts"]:
            return 401, {}, {"listhostsresponse": {"errorcode": 401, "errortext": "The given command 'listHosts' either does not exist, is not available for user."}}
        page = int(asked.get("page", ["1"])[0])
        return 200, {}, {"listusersresponse": {"count": 3, "user": [{"id": n} for n in ([1, 2], [3])[page - 1]]}}
    with real.https(tmp_path, cloud) as (port, pin, seen):
        gateway, target = world(CLOUD, port, GUIDE, pin)
        with gateway.session(target, CLOUD) as session:
            line = CLOUD.questions["users"].line
            first = session.ask("users", [line])[line]
            both = session.next("users", line, first, next_page(CLOUD.questions["users"], first))
            hosts = session.ask("hosts", ["/client/api?command=listHosts"])["/client/api?command=listHosts"]
            again = session.ask("users", [line])[line]
    rows, why = read(CLOUD.questions["users"], both, {})
    assert ([row["id"] for row in rows], why) == ([1, 2, 3], "") and hosts["state"] == "refused" and again["state"] == "ok"
    assert all(method == "GET" and GUIDE["secret_key"] not in path and "signature=" in path for method, path, _ in seen)


def test_a_wrong_key_is_said_as_such(world, tmp_path):  # noqa: F811
    with real.https(tmp_path, lambda h: (401, {}, {"listusersresponse": {"errorcode": 401, "errortext": "unable to verify user credentials and/or request signature"}})) as (port, pin, _):
        gateway, target = world(CLOUD, port, GUIDE, pin)
        with gateway.session(target, CLOUD) as session:
            line = CLOUD.questions["users"].line
            out = session.ask("users", [line])[line]
    assert out["state"] == "failed" and "did not accept" in out["why"]


@pytest.mark.parametrize("bodies, rows, said", [
    ([{}], 0, ""), ([{"count": 1, "user": [{"id": 1}]}], 1, ""),
    ([{"count": 2, "user": [{"id": 1}]}], 1, "cut off"),                    # page 2 was not asked
    ([{"count": 2, "user": [{"id": 1}]}, {}], 1, "not as long"),            # the list became shorter in between
    ([{"count": 2, "user": [{"id": 1}]}, {"count": 2}], 1, "not as long"), ([{"count": 5}], 0, "not as long"), ([{"other": []}], 0, "odd"), ([{"user": [{"id": 1}]}], 1, "not as long")])
def test_pages_with_numbers(bodies, rows, said):
    raw = {"state": "ok", "code": 200, "bodies": [json.dumps({"listusersresponse": body}) for body in bodies], "cut": False, "why": ""}
    got, why = read(CLOUD.questions["users"], raw, {})
    assert len(got) == rows and (said in why if said else why == ""), why


# ---- who gets at the file server files1, which is the machine m1 of the account design-lead

OURS = ("account:mara at cloud1", "account:dana")
PEOPLE = {"mara": 2001, "jonas": 2002, "dana": 2003, "ivo": 2004}


def office(change: dict | None = None, administrators: tuple = OURS, address: str = "10.20.0.31") -> dict:
    """The file server is known by its address alone. Project alpha belongs to the group alpha, in which Mara is."""
    facts, ways = facts_of("cloudstack", change)
    assert not {"rows that could not be used", "unknown tables"} & set(Tables(facts).loose)
    here, there = {"at": "nas-a"}, {"at": "dir1", "realm": "dir:dc=corp,dc=example"}
    facts["host"].append({**here, "host": "nas-a", "names": [], "addresses": [address], "serves_files": True})
    facts["account"] += [{**there, "name": n, "uid": u, "gid": 100, "person": True, "shell": True, "active": True} for n, u in PEOPLE.items()]
    facts["group"].append({**there, "name": "alpha", "gid": 3001})
    facts["member"].append({**there, "group": "alpha", "who": "mara", "kind": "account"})
    facts["ssh_rule"].append({**here, "host": "nas-a", "password": True, "key": True, "root": "no"})
    facts["rights"] += [{**here, "place": "nas-a:/projects", "uid": 0, "gid": 0, "mode": 0o755}, {**here, "place": "nas-a:/projects/alpha", "uid": 0, "gid": 3001, "mode": 0o2770}]
    facts["asked"] += [{"way": way, "about": "cloud1", "state": "no" if why else "asked", "why": why or None} for way, why in ways.items()]
    facts["asked"] += [{"way": way, "about": "nas-a", "state": "asked"} for way in ("sudo_keys", "client_root", "nfs", "hypervisor", "management_controller", "backup")]
    data = {"data": [{"id": "alpha", "places": ["nas-a:/projects/alpha"], "may": ["group:alpha"]}], "administrators": list(administrators)}
    return answer(facts, data, MOMENT)["data"][0]


def names(change: dict | None = None, **more) -> list[str]:
    return sorted(who.partition(" ")[0] for who in office(change, **more)["people"])


def test_nobody_else_gets_in():
    assert names() == []


def test_the_administrator_of_the_domain_gets_in_unless_the_owner_named_them():
    assert names(administrators=()) == ["dana"]      # Mara may read the project anyway


OPERATORS = '"rolename": "Operators", "rule": "stopVirtualMachine"'


@pytest.mark.parametrize("rule, gets_in", [("extractVolume", True), ("extract*", True), ("*", True), ("EXTRACTVOLUME", True), ("attachVolume", False), ("listVolumes", False)])
def test_a_role_that_opens_disks_opens_the_file_server(rule, gets_in):
    assert names({"permissions": [(OPERATORS, OPERATORS.replace("stopVirtualMachine", rule))]}) == (["ivo"] if gets_in else [])


def test_a_role_without_a_last_rule_gets_what_the_program_allows_by_itself():
    change = {"permissions": [('"rolename": "Operators", "rule": "*", "permission": "deny"', '"rolename": "Operators", "rule": "attachIso", "permission": "allow"')]}
    assert names(change) == ["ivo"]


def test_a_domain_administrator_stays_in_their_domain():
    change = {"machines": [('"account": "design-lead", "userid": "u4", "username": "dana", "domainid": "d2"', '"account": "admin", "userid": "u1", "username": "mara", "domainid": "d1"')]}
    assert names(change, administrators=OURS[:1]) == []


def test_the_owner_of_the_machine_gets_in():
    assert names({"machines": [('"account": "design-lead"', '"account": "chips"')]}) == ["jonas"]


def test_a_member_of_the_project_that_owns_the_machine_gets_in():
    change = {"machines": [('"account": "design-lead", ', '"projectid": "e1", "project": "alpha", ')], "members": [('"accountid": "c4", "account": "design-lead"', '"accountid": "c3", "account": "chips"')]}
    assert names(change) == ["jonas"]
    assert names({"machines": change["machines"]}) == []


def test_a_switched_off_user_does_not():
    change = {"machines": [('"account": "design-lead"', '"account": "chips"')], "users": [('"lastname": "Berg", "state": "enabled"', '"lastname": "Berg", "state": "disabled"')]}
    assert names(change) == []


def test_an_address_that_two_machines_have_names_neither():
    change = {"machines": [('"account": "design-lead"', '"account": "chips"'), ('"ipaddress": "10.20.5.8"', '"ipaddress": "10.20.0.31"')]}
    assert names(change) == []


def test_an_account_that_sees_only_a_part_of_the_cloud_proves_nothing():
    facts, _ = facts_of("cloudstack", {"root": [('"level": 0', '"level": 1')]})
    assert any(row.get("gap") for row in facts["admin"]) and any(row.get("gap") for row in facts["runs"])
    assert load(CHECKS / "cloudstack").checks["CS-PORT-OPEN"]["empty"] == {"pass_if": "root"}
