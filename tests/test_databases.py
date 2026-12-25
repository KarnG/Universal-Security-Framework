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
            assert words[1] == "--no-defaults" and "SET SESSION TRANSACTION READ ONLY; SELECT " in words[-1]
        else:
            assert words[0] in ("ls", "getent")
        assert not question.root and ";" not in words[-1].replace("READ ONLY; SELECT", "", 1).replace("ANSI; SET", "", 1)


def test_the_administrator_reads_what_the_script_cannot_do():
    said = dict(access.others([load(CHECKS / name) for name in PRODUCTS]))
    assert "GRANT pg_read_all_settings TO usvaf;" in said["PostgreSQL"]


# ---- PostgreSQL: who becomes the user of the database


def test_postgresql_nobody_else_gets_in():
    facts, _ = facts_of("postgresql")
    assert not facts["becomes"] and not facts["open"]


def test_postgresql_a_superuser_of_the_same_name_becomes_the_user_of_the_database():
    assert becomes("postgresql", {"roles": [MARA]}) == {("mara", "account", "postgres")}


def test_postgresql_with_a_password_nobody_is_named():
    assert becomes("postgresql", {"roles": [MARA], "rules": [(PG_LOCAL + '"peer"', PG_LOCAL + '"scram-sha-256"')]}) == set()


def test_postgresql_trust_on_the_socket_lets_everybody_in():
    assert becomes("postgresql", {"rules": [(PG_LOCAL + '"peer"', PG_LOCAL + '"trust"')]}) == {("everyone", "everyone", "postgres")}


def test_postgresql_the_socket_is_closed_for_others():
    change = {"rules": [(PG_LOCAL + '"peer"', PG_LOCAL + '"trust"')], "sockets": [("srwxrwxrwx", "srwxrwx---")]}
    assert becomes("postgresql", change) == {("postgres", "group", "postgres")}


def test_postgresql_the_first_rule_decides():
    first = '"line" : 1, "type" : "local", "database" : ["all"], "user" : ["usvaf"]'
    assert becomes("postgresql", {"roles": [MARA], "rules": [(first, first.replace("usvaf", "mara")), ('"method" : "peer", "map" : "", "broken" : false}, {"line" : 2', '"method" : "reject", "map" : "", "broken" : false}, {"line" : 2')]}) == set()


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
