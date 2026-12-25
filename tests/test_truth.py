"""The rules that keep a result honest."""

from __future__ import annotations

import pytest

from usvaf.manifest import Refused, build
from usvaf.truth import EXAMPLE, REAL, NotProved, Opinion, Row, See, Table, decide, finding_key

GOOD, BAD, UNSURE = Opinion("a", True, "x"), Opinion("b", False, "y"), Opinion("c", None, why="no value")


@pytest.mark.parametrize(("opinions", "gaps", "grade", "empty", "shown", "want"), [
    ([GOOD], [], REAL, "", False, "pass"),
    ([GOOD, BAD], [], REAL, "", False, "fail"),
    ([BAD], ["cut off"], REAL, "", False, "fail"),
    ([GOOD, UNSURE], [], REAL, "", False, "not proved"),
    ([GOOD], ["cut off"], REAL, "", False, "not proved"),
    ([GOOD], [], EXAMPLE, "", False, "not proved"),
    ([BAD], [], EXAMPLE, "", False, "fail"),
    ([], [], REAL, "", False, "not proved"),
    ([], [], REAL, "na", False, "does not apply"),
    ([], ["refused"], REAL, "na", False, "not proved"),
    ([], [], REAL, {"pass_if": "q"}, False, "not proved"),
    ([], [], REAL, {"pass_if": "q"}, True, "pass"),
])
def test_verdicts(opinions, gaps, grade, empty, shown, want) -> None:
    assert decide(opinions, gaps, grade=grade, empty=empty, shown=shown).verdict == want


def test_a_fault_seen_only_by_an_untried_check_has_to_be_confirmed() -> None:
    assert decide([BAD], [], grade=EXAMPLE).sure == "to confirm"
    assert decide([BAD], [], grade=REAL).sure == "proven"


def test_a_row_gives_out_no_missing_value() -> None:
    row = Row({"a": None, "b": {"c": 0}, "l": [{"x": 1}, {}]}, "q")
    assert row["b.c"] == 0 and row["l"][0]["x"] == 1 and row.maybe("a") is None
    for path in ("a", "z", "b.z", "b.c.d"):
        with pytest.raises(NotProved):
            row[path]
    with pytest.raises(NotProved):
        row["l"][1]["x"]
    assert not hasattr(row, "get")


def test_looking_up_in_an_incomplete_list_proves_nothing() -> None:
    row = Row({"name": "n"}, "t")
    whole, cut = See({"t": Table("t", [row])}), See({"t": Table("t", [row], ["cut off"])})
    assert whole.one("t", name="n") is row and whole.all("t", name="m") == []
    assert cut.some("t", name="n") == [row]
    for look in (lambda: cut.all("t", name="m"), lambda: cut.one("t", name="n"), lambda: whole.one("t", name="m"), lambda: whole.all("t", other=1)):
        with pytest.raises(NotProved):
            look()


def test_keys_tell_things_apart() -> None:
    assert finding_key("a", "b", "c") == finding_key("a", "b", "c")
    assert len({finding_key(*k) for k in (("a|b", "c", "d"), ("a", "b|c", "d"), ("a", "b", "c|d"), ("a", "b", "c"))}) == 4


def product(over="ssh", **change) -> dict:
    ask = change.pop("ask", {"users": {"ask": "getent passwd", "as": "passwd"}})
    return {"adapter": "x", "title": "X", "for": ["x"], "over": over, "sign_in": ["key"], "pages": "none", "ask": ask, **change}


VALUES = {"user": {"of": "name", "first": "a-z", "chars": "a-z0-9_-", "most": 8}}


@pytest.mark.parametrize("ask", [
    "rm -rf /tmp/x", "sh -c id", "cat /etc/shadow", "sudo sh", "cat a;id", "cat $HOME", "ls 'a' b  c", "find / -name x -delete", "systemctl stop nginx",
    "python3 -c 1", "scontrol update x", "cat <user>", {"ask": "id <user>"}, {"ask": "id <who>", "each": "users"}, {"ask": "id", "each": "users"}, {"ask": "id", "run": 1},
])
def test_a_manifest_cannot_ask_for_harm(ask) -> None:
    with pytest.raises(Refused):
        build(product(ask={"users": {"ask": "getent passwd", "as": "passwd"}, "q": ask}, values=VALUES), "", {})


@pytest.mark.parametrize("value", [{"first": ".*"}, {"first": "^"}, {"chars": "a-z ;"}, {"chars": "a-z'"}, {"first": "-a"}, {"first": ""}, {"chars": "!-~"}, {"chars": "a-z\\"}, {"chars": "]"}, {"most": 0}, {"most": 9999}])
def test_a_value_cannot_open_the_question(value) -> None:
    with pytest.raises(Refused):
        build(product(values={"user": {**VALUES["user"], **value}}), "", {})


def test_the_gateway_knows_its_lines() -> None:
    a = build(product(ask={"users": {"ask": "getent passwd", "as": "passwd"}, "q": {"ask": "sudo-list -U <user>", "each": "users"}}, values=VALUES), "", {})
    q = a.questions["q"]
    assert q.allows(q.fill({"name": "asha-1"}))
    for bad in ("Asha", "-x", "a b", "a;b", "a\nb", "a" * 9, "a..b", "", None, 5, ["a"], "а"):
        with pytest.raises(Exception, match="not allowed"):
            q.fill({"name": bad})
    for line in ("sudo-list -U a;id", "sudo-list -U ", "sudo-list -U a b", "getent passwd", "sudo-list -U a\n"):
        assert not q.allows(line)
    assert a.questions["users"].allows("getent passwd") and not a.questions["users"].allows("getent passwd ")


def test_a_value_inside_a_path_is_encoded() -> None:
    values = {"path": {"of": "nas.path", "first": "/", "chars": "A-Za-z0-9_./-", "most": 50, "encoded": True}}
    a = build(product("rest", ask={"v": "/api/v", "r": {"ask": "/api/r/<path>?x=1", "each": "v"}}, values=values), "", {})
    line = a.questions["r"].fill({"nas": {"path": "/vol/hr"}})
    assert line == "/api/r/%2Fvol%2Fhr?x=1" and a.questions["r"].allows(line)
    assert not a.questions["r"].allows("/api/r/x/y?x=1") and not a.questions["r"].allows("/api/r/a?b=c?x=1")
