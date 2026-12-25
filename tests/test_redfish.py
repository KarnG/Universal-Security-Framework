"""Management controllers of servers: who rules the computer below, and that nothing but reading is sent."""

from __future__ import annotations

import base64
import re

import real
from test_gateway import world  # noqa: F401 - a fixture
from test_hypervisor import names, office
from test_storage import CHECKS, facts_of

from usvaf import cases
from usvaf.judging import Bench, functions_of
from usvaf.manifest import load

OURS = ("account:rack-emergency at bmc7", "group:server-admins")
EMERGENCY = '"RoleId": "Administrator", "UserName": "rack-emergency"'


def controller(change: dict | None = None, administrators: tuple = OURS) -> dict:
    """Jonas is in the group everybody of the directory, Dana in vm-admins. The controller knows the file server by its address."""
    return office("redfish", change=change, administrators=administrators)


def mapped(group: str, role: str) -> dict:
    return {"service": [('"RemoteGroup": "cn=everybody,ou=groups,dc=corp,dc=example", "LocalRole": "ReadOnly"', f'"RemoteGroup": "{group}", "LocalRole": "{role}"')]}


def test_nobody_else_gets_in():
    said = controller()
    assert said["people"] == [], said


def test_a_group_of_the_directory_that_administers_the_controller_reads_the_disks():
    assert names(controller(mapped("cn=vm-admins,ou=groups,dc=corp,dc=example", "Administrator"))) == ["dana"]


def test_the_smaller_role_is_enough_because_it_may_start_the_computer_from_another_disc():
    assert names(controller(mapped("cn=vm-admins,ou=groups,dc=corp,dc=example", "Operator"))) == ["dana"]


def test_a_directory_that_is_switched_off_lets_nobody_in():
    change = {"service": [*mapped("cn=vm-admins,ou=groups,dc=corp,dc=example", "Administrator")["service"], ('"AccountProviderType": "LDAPService", "ServiceEnabled": true', '"AccountProviderType": "LDAPService", "ServiceEnabled": false')]}
    assert controller(change)["people"] == []


def test_one_person_of_the_directory():
    change = {"service": [('"RemoteGroup": "cn=everybody,ou=groups,dc=corp,dc=example", "LocalRole": "ReadOnly"', '"RemoteUser": "CORP\\\\\\\\jonas", "LocalRole": "Administrator"')]}
    assert names(controller(change)) == ["jonas"]


def test_everybody_in_the_directory():
    facts, _ = facts_of("redfish", mapped("cn=Domain Users,cn=Users,dc=corp,dc=example", "Operator"))
    assert [row["kind"] for row in facts["admin"]] == ["account", "group", "everyone"]
    assert "jonas" in " ".join(names(controller(mapped("cn=Domain Users,cn=Users,dc=corp,dc=example", "Operator"))))


def test_a_local_account_that_nobody_named_and_the_same_one_switched_off():
    facts, _ = facts_of("redfish", {"account": [('"RoleId": "ReadOnly", "UserName": "scan"', '"RoleId": "Operator", "UserName": "scan"')]})
    assert [row["who"] for row in facts["admin"]] == ["rack-emergency", "scan", "server-admins"]
    facts, _ = facts_of("redfish", {"account": [('"Enabled": true, "Locked": false, "PasswordChangeRequired": false, ' + EMERGENCY, '"Enabled": false, "Locked": false, "PasswordChangeRequired": false, ' + EMERGENCY)]})
    assert [row["who"] for row in facts["admin"]] == ["server-admins"]


def test_a_right_of_the_maker_for_the_screen_counts_too():
    facts, _ = facts_of("redfish", {"role": [('"AssignedPrivileges": ["Login", "ConfigureSelf"], "OemPrivileges": []', '"AssignedPrivileges": ["Login", "ConfigureSelf"], "OemPrivileges": ["AccessVirtualMedia"]')]})
    assert [row["who"] for row in facts["admin"]] == ["rack-emergency", "scan", "server-admins", "everybody", "Reader"]


def test_a_controller_that_does_not_know_its_computer_says_so():
    facts, _ = facts_of("redfish", {"system": [('"HostName": "files1"', '"HostName": ""')], "card": [('"HostName": "files1", "FQDN": "files1.corp.example", "IPv4Addresses": [{"Address": "10.20.0.31", "SubnetMask": "255.255.255.0", "AddressOrigin": "Static", "Gateway": "10.20.0.1"}]', '"IPv4Addresses": []')]})
    assert [bool(row.get("gap")) for row in facts["runs"]] == [True]


def test_only_reading_and_no_session_left(world, tmp_path):  # noqa: F811
    """The whole way over HTTPS: a small controller gives the texts of the healthy example."""
    adapter = load(CHECKS / "redfish")
    functions, texts = functions_of(adapter.source), adapter.cases["healthy"]
    answers = cases.answers_of(adapter, functions, texts)
    known = {adapter.questions[name].line: given for name, given in answers.items() if "state" in given} | {line: raw for given in answers.values() if "state" not in given for line, raw in given.items()}
    expected = "Basic " + base64.b64encode(b"scan:pl4nted").decode()

    def reply(handler):
        if handler.headers.get("Authorization") != expected:
            return 401, {}, ""
        return (200, {}, known[handler.path]["bodies"][0]) if handler.path in known else (404, {}, "")

    with real.https(tmp_path, reply) as (port, pin, seen):
        gateway, target = world(adapter, port, {"kind": "basic", "user": "scan", "password": "pl4nted"}, pin)
        got: dict = {}
        with gateway.session(target, adapter) as session:
            for question in adapter.questions.values():
                if not question.each:
                    got[question.name] = session.ask(question.name, [question.line])[question.line]
            for _ in range(5):
                more = Bench(adapter, functions, cases.target_of(adapter), got).follow()["asks"]
                for name, lines in more.items():
                    got.setdefault(name, {}).update(session.ask(name, lines))
    assert {method for method, _, _ in seen} == {"GET"} and {path for _, path, _ in seen} == set(known)
    assert not any(re.search("Actions|Sessions", path) for _, path, _ in seen)
    assert all(raw["state"] == "ok" for given in got.values() for raw in ([given] if "state" in given else given.values()))


def test_a_source_of_accounts_that_does_not_say_whether_it_is_on_counts_as_on():
    """As in the DMTF's own mock-up. The accounts of the controller are known in any case."""
    change = {"provider": [('"ServiceEnabled": true, ', ""), ('"RemoteGroup": "Reader", "LocalRole": "ReadOnly"', '"RemoteGroup": "Reader", "LocalRole": "Operator"')]}
    assert [row["who"] for row in facts_of("redfish", change)[0]["admin"]] == ["rack-emergency", "server-admins", "Reader"]
    facts, _ = facts_of("redfish", {"provider": [('"RemoteRoleMapping"', '"Other"')]})
    assert [row.get("who") for row in facts["admin"]] == ["rack-emergency", None]
