"""Databases, asked through their own program on their own server. The texts are those of real servers, with invented names."""

from __future__ import annotations

import shlex

import pytest
from test_storage import CHECKS, facts_of

from usvaf import access, cases
from usvaf.judging import functions_of
from usvaf.manifest import load
from usvaf.reach.tables import Tables

PRODUCTS = [name for name in ("postgresql", "mysql") if (CHECKS / name).exists()]
PG_LOCAL = '"type" : "local", "database" : ["all"], "user" : ["all"], "address" : "none", "netmask" : "none", "method" : '
PG_NET = '"type" : "host", "database" : ["projects"], "user" : ["app"], "address" : "10.20.0.0", "netmask" : "255.255.255.0", "method" : "reject"'
MARA = ('"name" : "app", "superuser" : false', '"name" : "mara", "superuser" : true')


def becomes(name: str, change: dict | None = None) -> set[tuple]:
    facts, _ = facts_of(name, change)
    assert not Tables(facts).loose
    return {(row["who"], row["kind"], row["as"]) if "who" in row else row["gap"] for row in facts["becomes"]}


def verdict(name: str, check: str, change: dict) -> str:
    adapter = load(CHECKS / name)
    functions = functions_of(adapter.source)
    return cases.verdict(adapter, functions, check, cases.answers_of(adapter, functions, cases.changed(adapter.cases["healthy"], change)))


@pytest.mark.parametrize("name", PRODUCTS)
def test_no_question_can_write_or_ask_for_a_password(name):
    for question in load(CHECKS / name).questions.values():
        words = shlex.split(question.line)
        if words[0] == "psql":
            assert words[1] == "-XAtqw" and "options=-cdefault_transaction_read_only%3Don" in words[5] and words[-1].startswith("SELECT ")
        elif words[0] == "mysql":
            assert words[1] == "--no-defaults" and words[-1].startswith("SET SESSION sql_mode=TRADITIONAL; SET SESSION TRANSACTION READ ONLY; SELECT ")
        else:
            assert words[0] in ("ls", "getent")
        assert not question.root and words[-1].count(";") == (2 if words[0] == "mysql" else 0)


def test_the_administrator_reads_what_the_script_cannot_do():
    said = dict(access.others([load(CHECKS / name) for name in PRODUCTS]))
    assert "GRANT pg_read_all_settings TO usvaf;" in said["PostgreSQL"]


# ---- PostgreSQL: who becomes the user of the database


def test_postgresql_nobody_else_gets_in():
    facts, _ = facts_of("postgresql")
    assert not facts["becomes"] and not facts["open"]


def test_postgresql_a_superuser_of_the_same_name_becomes_the_user_of_the_database():
    assert becomes("postgresql", {"roles": [MARA]}) == {("mara", "account", "postgres")}


def test_postgresql_a_member_of_a_superuser_role_is_one_step_away():
    member = ('"name" : "app", "superuser" : false, "becomes_superuser" : false', '"name" : "mara", "superuser" : false, "becomes_superuser" : true')
    assert becomes("postgresql", {"roles": [member]}) == {("mara", "account", "postgres")}
    assert becomes("postgresql", {"roles": [(member[0], member[1].replace("true", "false"))]}) == set()


def test_postgresql_with_a_password_nobody_is_named():
    assert becomes("postgresql", {"roles": [MARA], "rules": [(PG_LOCAL + '"peer"', PG_LOCAL + '"scram-sha-256"')]}) == set()


def test_postgresql_trust_on_the_socket_lets_everybody_in():
    assert becomes("postgresql", {"rules": [(PG_LOCAL + '"peer"', PG_LOCAL + '"trust"')]}) == {("everyone", "everyone", "postgres")}


def test_postgresql_the_socket_is_closed_for_others():
    change = {"rules": [(PG_LOCAL + '"peer"', PG_LOCAL + '"trust"')], "sockets": [("srwxrwxrwx", "srwxrwx---")]}
    assert becomes("postgresql", change) == {("postgres", "group", "postgres")}


def test_postgresql_the_first_rule_decides():
    first = '"line" : "1", "type" : "local", "database" : ["all"], "user" : ["usvaf"]'
    assert becomes("postgresql", {"roles": [MARA], "rules": [(first, first.replace("usvaf", "mara")), ('"method" : "peer", "map" : "", "broken" : false}, {"line" : "2"', '"method" : "reject", "map" : "", "broken" : false}, {"line" : "2"')]}) == set()


def test_postgresql_a_rule_of_another_file_is_named_with_its_file():
    """Version 16 and newer: the rules come in the order of the server, and two files may each have a line 2."""
    line = ('"line" : "2", "type" : "local"', '"line" : "/etc/postgresql/more.conf:2", "type" : "local"')
    facts, _ = facts_of("postgresql", {"rules": [(PG_LOCAL + '"peer"', PG_LOCAL + '"trust"'), line]})
    assert {row["rule"].split(" lets")[0] for row in facts["becomes"]} == {"line 2 of /etc/postgresql/more.conf"}


def test_postgresql_a_map_and_a_group_are_open_questions():
    said = becomes("postgresql", {"roles": [MARA], "rules": [('"method" : "peer", "map" : ""', '"method" : "peer", "map" : "admins"')]})
    assert any("map admins" in text for text in said), said
    said = becomes("postgresql", {"roles": [MARA], "rules": [('"user" : ["all"]', '"user" : ["+staff"]')]})
    assert any("names a group" in text for text in said), said


@pytest.mark.parametrize("who,places", [('["app"]', None), ('["all"]', ["/var/lib/postgresql/16/main"])])
def test_postgresql_trust_from_the_network_is_an_open_service(who, places):
    facts, _ = facts_of("postgresql", {"rules": [(PG_NET, PG_NET.replace('"reject"', '"trust"').replace('["app"]', who))]})
    [row] = facts["open"]
    assert (row["port"], row["gives"], row.get("places")) == (5432, "data", places)


def test_postgresql_trust_that_nobody_can_use_is_no_way():
    change = {"rules": [(PG_NET, PG_NET.replace('"reject"', '"trust"'))], "server": [('"listen" : "10.20.0.11"', '"listen" : "127.0.0.1, ::1"')]}
    assert not facts_of("postgresql", change)[0]["open"]


def test_postgresql_a_second_server_that_does_not_answer_is_not_forgotten():
    adapter = load(CHECKS / "postgresql")
    healthy = adapter.cases["healthy"]
    healthy["sockets"] += "srwxrwxrwx 1 postgres postgres 0 Dec 25 14:26 .s.PGSQL.5433\n"
    functions = functions_of(adapter.source)
    said = {check: cases.verdict(adapter, functions, check, cases.answers_of(adapter, functions, healthy)) for check in adapter.checks}
    assert set(said.values()) == {"not proved"}, said


def test_postgresql_ipv6_and_odd_networks():
    six = PG_NET.replace('"10.20.0.0", "netmask" : "255.255.255.0"', '"::", "netmask" : "::"').replace("reject", "scram-sha-256")
    assert verdict("postgresql", "PG-ANYWHERE", {"rules": (PG_NET, six)}) == "fail"
    assert verdict("postgresql", "PG-ANYWHERE", {"rules": (PG_NET, six.replace('"netmask" : "::"', '"netmask" : "?"'))}) == "not proved"


# ---- MySQL and MariaDB: who reads the data without a password

APP = '"host": "10.20.0.%", "kind": "set", "user": "app"'
# What MariaDB 10.11.14 of Ubuntu 24.04 answered just after it was installed by hand, with one program and one administrator added
MARIADB = {
    "server": '{"version": "10.11.14-MariaDB-0ubuntu0.24.04.1", "comment": "Ubuntu 24.04", "me": "usvaf@localhost", "bind": "10.20.0.12", "port": 3306, "data": "/var/lib/mysql/", "name": "db2", "require_tls": "OFF", "local_infile": "ON", "tls": "DISABLED", "files": "", "for_everybody": ""}\n',
    "accounts": """{"user": "mariadb.sys", "host": "localhost", "plugin": "mysql_native_password", "all_tables": "N", "changes_all": "N", "files": "N", "super": "N", "makes_accounts": "N", "role": "N", "more": []}
{"user": "root", "host": "localhost", "plugin": "mysql_native_password", "all_tables": "Y", "changes_all": "Y", "files": "Y", "super": "Y", "makes_accounts": "Y", "role": "N", "more": []}
{"user": "PUBLIC", "host": "", "plugin": "", "all_tables": "N", "changes_all": "N", "files": "N", "super": "N", "makes_accounts": "N", "role": "Y", "more": []}
{"user": "", "host": "localhost", "plugin": "", "all_tables": "N", "changes_all": "N", "files": "N", "super": "N", "makes_accounts": "N", "role": "N", "more": []}
{"user": "lead", "host": "", "plugin": "", "all_tables": "N", "changes_all": "N", "files": "N", "super": "N", "makes_accounts": "Y", "role": "Y", "more": []}
{"user": "helper", "host": "10.20.0.%", "plugin": "mysql_native_password", "all_tables": "N", "changes_all": "N", "files": "N", "super": "N", "makes_accounts": "N", "role": "N", "more": []}
{"end": 1}
""",
    "passwords": """{"user": "mariadb.sys", "host": "localhost", "kind": "none", "locked": "Y"}
{"user": "root", "host": "localhost", "kind": "set", "locked": "N"}
{"user": "PUBLIC", "host": "", "kind": "role", "locked": "N"}
{"user": "", "host": "localhost", "kind": "none", "locked": "N"}
{"user": "lead", "host": "", "kind": "role", "locked": "N"}
{"user": "helper", "host": "10.20.0.%", "kind": "set", "locked": "N"}
{"end": 1}
""",
    "databases": """{"user": "PUBLIC", "host": "", "database": "test", "changes": true, "holds_accounts": false}
{"user": "PUBLIC", "host": "", "database": "test\\\\_%", "changes": true, "holds_accounts": false}
{"end": 1}
""",
    "roles": '{"user": "helper", "host": "10.20.0.%", "role": "lead", "role_host": ""}\n{"end": 1}\n',
    "rules": '{"end": 1}\n',
}


def test_mariadb_as_it_comes():
    adapter = load(CHECKS / "mysql")
    functions = functions_of(adapter.source)
    said = {check: cases.verdict(adapter, functions, check, cases.answers_of(adapter, functions, MARIADB)) for check in adapter.checks}
    fine = {"MY-NO-LIST", "MY-NO-PASSWORD", "MY-ANY-HOST", "MY-OLD-PLUGIN", "MY-OLD"}
    assert {check for check, verdict in said.items() if verdict == "pass"} == fine, said
    assert {verdict for check, verdict in said.items() if check not in fine} == {"fail"}, said


def opened(change: dict) -> list[tuple]:
    facts, _ = facts_of("mysql", change)
    assert not Tables(facts).loose
    return [(row["port"], row["seen"], row.get("places")) for row in facts["open"]]


def test_mysql_nobody_else_gets_in():
    assert opened({}) == []


def test_mysql_an_account_without_a_password_is_an_open_service():
    empty = (APP, APP.replace('"set"', '"none"'))
    assert opened({"passwords": [empty]}) == [(3306, "the account app@10.20.0.% has no password", None)]
    all_tables = ('"user": "app", "files": "N", "super": "N", "plugin": "caching_sha2_password", "all_tables": "N"', '"user": "app", "files": "N", "super": "N", "plugin": "caching_sha2_password", "all_tables": "Y"')
    assert opened({"passwords": [empty], "accounts": [all_tables]})[0][2] == ["/var/lib/mysql"]


@pytest.mark.parametrize("closed", [{"passwords": [(APP, APP.replace('"set"', '"none"')), ('"user": "app", "locked": "N"', '"user": "app", "locked": "Y"')]},
                                    {"passwords": [(APP, APP.replace('"set"', '"none"'))], "server": [('"bind": "10.20.0.12"', '"bind": "127.0.0.1"')]}], ids=["locked", "only from here"])
def test_mysql_the_way_is_closed(closed):
    assert opened(closed) == []


def test_mysql_without_its_list_everybody_reads_everything():
    assert opened({"server": [('"me": "usvaf@localhost"', '"me": "@"')]}) == [(3306, "started with skip-grant-tables", ["/var/lib/mysql"])]


def test_mysql_a_list_without_its_end_proves_nothing():
    adapter = load(CHECKS / "mysql")
    functions = functions_of(adapter.source)
    texts = {**adapter.cases["healthy"], "passwords": adapter.cases["healthy"]["passwords"].replace('{"end": 1}\n', "")}
    assert cases.verdict(adapter, functions, "MY-NO-PASSWORD", cases.answers_of(adapter, functions, texts)) == "not proved"


HELPER = '"helper", "host": "10.20.0.%", "plugin": "mysql_native_password", "all_tables": "N", "changes_all": '
PUBLIC = '{"user": "PUBLIC", "host": "", "plugin": "", "all_tables": "N", "changes_all": "N", "files": '


@pytest.mark.parametrize(("old", "new", "want"), [("", "", "pass"), (PUBLIC + '"N"', PUBLIC + '"Y"', "fail"), (HELPER + '"N"', HELPER + '"Y"', "fail")], ids=["as it was", "FILE for PUBLIC", "INSERT everywhere"])
def test_mariadb_what_everybody_may_do_counts_for_each_account(old, new, want):
    adapter = load(CHECKS / "mysql")
    functions, weak = functions_of(adapter.source), '"super": "N", "makes_accounts": "Y", "role": "Y"'
    assert weak in MARIADB["accounts"] and old in MARIADB["accounts"]
    texts = {**MARIADB, "accounts": MARIADB["accounts"].replace(weak, weak.replace('"Y"', '"N"', 1)).replace(old or "nothing", new)}
    assert cases.verdict(adapter, functions, "MY-ADMIN-FROM-NETWORK", cases.answers_of(adapter, functions, texts)) == want


@pytest.mark.parametrize(("roles", "want"), [("`chief`@`%`", "fail"), ("reader@%", "pass"), ("nobody_knows@%", "not proved"), ("a b @@ c,", "not proved")])
def test_mysql_roles_that_everybody_has(roles, want):
    first = '{"host": "%", "more": [], "role": "N", "user": "reader"'
    chief = '{"host": "%", "more": [], "role": "N", "user": "chief", "files": "Y", "super": "Y", "plugin": "caching_sha2_password", "all_tables": "N", "changes_all": "N", "makes_accounts": "N"}'
    locked = '{"host": "%", "kind": "set", "user": "chief", "locked": "Y"}'
    assert verdict("mysql", "MY-ADMIN-FROM-NETWORK", {"server": ('"for_everybody": ""', f'"for_everybody": "{roles}"'), "accounts": (first, f"{chief}\n{first}"),
                                                      "passwords": ('{"host": "%", "kind"', f'{locked}\n{{"host": "%", "kind"')}) == want


def test_the_questions_read_the_right_to_insert_and_the_roles_of_everybody():
    adapter = load(CHECKS / "mysql")
    assert "Insert_priv" in adapter.questions["accounts"].line and "@@mandatory_roles" in adapter.questions["server"].line
