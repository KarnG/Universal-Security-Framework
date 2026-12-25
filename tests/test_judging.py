"""The judge process: odd, hostile and endless answers, and checks that do wrong, never become a pass."""

import json
import os
import time

import pytest

from usvaf import cage
from usvaf.judging import Bench, Judge, about, functions_of, next_page, read
from usvaf.manifest import build
from usvaf.util import UsvafError, now

HEAD = {
    "adapter": "sample", "title": "Sample", "for": ["sample"], "over": "rest", "sign_in": ["basic"],
    "pages": {"rows": "records", "next": "next", "count": "total"},
    "values": {"id": {"of": "id", "first": "a-z", "chars": "a-z0-9-", "most": 20}},
    "ask": {
        "shares": {"ask": "/shares"},
        "rules": {"ask": "/shares/<id>/rules", "each": "shares", "most": 3},
    },
    "checks": {
        "SMP-RULE": {
            "each": "rules", "object": "{asked_for.id}/{who}", "class": "files.open", "weight": "high", "says": "open", "want": "closed", "fix": "close it",
            "breaks": "nothing", "confirm": "look", "tried": {"on": "nothing", "grade": "example", "date": "2026-12-25"},
            "broken_by": {"rules": ["ops", "everyone"]},
        },
    },
}
GOOD = "def smp_rule(row, see):\n    return Judged(row['who'] != 'everyone', row['who'])\n"
SOURCE = "from usvaf.truth import Judged\n" + GOOD
TARGET = about("box", ["sample"], [], now())


def adapter(source=SOURCE, **change):
    return build({**HEAD, **change}, source, {})


def page(*rows, total=None, more=None):
    return json.dumps({"records": list(rows), "total": len(rows) if total is None else total, "next": more})


def ok(*bodies):
    return {"state": "ok", "code": 200, "bodies": list(bodies)}


def judge_in_process(kind, answers, left_out=()):
    with Judge(kind, seconds=5) as judge:
        return judge.judge(TARGET, answers, left_out)["checks"]["SMP-RULE"]


def bench(answers, kind=None):
    kind = kind or adapter()
    return Bench(kind, functions_of(kind.source), TARGET, answers)


def test_the_process_judges_and_names_the_object():
    out = judge_in_process(adapter(), {"shares": ok(page({"id": "a"})), "rules": {"/shares/a/rules": ok(page({"who": "everyone"}, {"who": "ops"}))}})
    assert [(o.object, o.good) for o in out["opinions"]] == [("a/everyone", False), ("a/ops", True)]
    assert out["gaps"] == []


def test_a_loop_asks_for_each_row_and_says_what_it_left_out():
    rows = [{"id": name} for name in ("a", "b", "c", "d")]
    it = bench({"shares": ok(page(*rows))})
    assert it.follow()["asks"] == {"rules": ["/shares/a/rules", "/shares/b/rules", "/shares/c/rules"]}
    assert any("1 of 4 were not asked" in gap for gap in it.tables["rules"].gaps)


@pytest.mark.parametrize("name", ["../admin", "a/b", "a?x=1", "A", "", "a" * 21, "a\nb", "-a", None, 7.5, {"x": 1}])
def test_a_foreign_name_never_becomes_part_of_a_question(name):
    it = bench({"shares": ok(page({"id": name}))})
    assert it.follow()["asks"] == {}
    assert any("not allowed" in gap for gap in it.tables["rules"].gaps)


@pytest.mark.parametrize("raw,why", [
    (None, "not asked"),
    ({"state": "refused", "code": 403, "bodies": [], "why": "403"}, "403"),
    (ok("not json"), "odd answer"),
    (ok("[" * 100_000), "odd answer"),
    (ok('{"records": 5, "total": 0}'), "odd answer"),
    (ok('{"total": 0}'), "odd answer"),
    (ok(page({"id": "a"}, total=9)), "not as long"),
    (ok(page({"id": "a"}, total="1")), "not as long"),
    (ok(page({"id": "a"}, more="/shares?page=2")), "cut off"),
])
def test_an_answer_that_is_not_whole_is_a_gap(raw, why):
    kind = adapter()
    assert why in read(kind.questions["shares"], raw, {})[1]


def test_two_pages_are_one_list():
    kind = adapter()
    rows, why = read(kind.questions["shares"], ok(page({"id": "a"}, total=2, more="/x"), page({"id": "b"}, total=2)), {})
    assert [row["id"] for row in rows] == ["a", "b"] and not why
    assert next_page(kind.questions["shares"], ok(page(more="/x"))) == "/x"


ANSWERS = {"shares": ok(page({"id": "a"})), "rules": {"/shares/a/rules": ok(page({"who": "ops"}))}}


@pytest.mark.parametrize("body", ["return True", "return 1", "raise ValueError('secret answer text')", "return Judged(1, 'x')", "return Judged(None, 'x')", "return row['missing']"])
def test_a_check_that_does_wrong_proves_nothing(body):
    out = judge_in_process(adapter("from usvaf.truth import Judged\ndef smp_rule(row, see):\n    " + body + "\n"), ANSWERS)
    assert [o.good for o in out["opinions"]] == [None]
    assert "secret" not in out["opinions"][0].why


def test_what_a_check_prints_is_no_answer():
    out = judge_in_process(adapter(SOURCE.replace("    return", "    print('{\"checks\": {}}')\n    return")), ANSWERS)
    assert [o.good for o in out["opinions"]] == [True]


@pytest.mark.parametrize("body,said", [("while True: pass", "longer than"), ("import os; os._exit(0)", "ended early"), ("import os; os.write(3, b'[1]\\n'); os._exit(0)", "odd answer")])
def test_a_judge_that_hangs_or_dies_is_told(body, said):
    begun = time.monotonic()
    with Judge(adapter("def smp_rule(row, see):\n    " + body + "\n"), seconds=2) as judge, pytest.raises(UsvafError, match=said) as told:
        judge.judge(TARGET, ANSWERS, ())
    assert told.value.code == "judge_failed" and time.monotonic() - begun < 20


@pytest.mark.skipif(not cage.probe().ok, reason="no lock on this computer")
@pytest.mark.parametrize("act", [
    "assert 'root' in open('/etc/passwd').read()",
    "open('/tmp/usvaf-judge-was-here', 'w')",
    "__import__('socket').create_connection(('127.0.0.1', 22), 1)",
    "__import__('subprocess').run(['/usr/bin/id'])",
    "__import__('os').listdir('/root')",
    "assert len([p for p in __import__('os').listdir('/proc') if p.isdigit()]) > 5",
])
def test_the_lock_holds_a_hostile_check(act):
    source = f"from usvaf.truth import Judged\ndef smp_rule(row, see):\n    {act}\n    return Judged(True, 'it worked')\n"
    out = judge_in_process(adapter(source), ANSWERS)
    assert [o.good for o in out["opinions"]] == [None], act
    assert not os.path.exists("/tmp/usvaf-judge-was-here")


def test_the_judge_has_no_secret_in_its_surroundings(monkeypatch):
    monkeypatch.setenv("USVAF_PASSPHRASE", "leak")
    source = "from usvaf.truth import Judged\nimport os\ndef smp_rule(row, see):\n    return Judged('USVAF_PASSPHRASE' not in os.environ, 'x')\n"
    assert [o.good for o in judge_in_process(adapter(source), ANSWERS)["opinions"]] == [True]


def test_the_core_does_not_believe_a_strange_reply():
    kind = adapter()
    with Judge(kind) as judge:
        judge._ask = lambda order: {"checks": {"SMP-RULE": {"opinions": [["x", "yes", "", ""]], "gaps": [], "shown": "yes"}, "OTHER-CHECK": {"opinions": [], "gaps": [], "shown": True}}, "facts": [], "ways": {}}
        out = judge.judge(TARGET, {}, ())["checks"]
        assert out["SMP-RULE"]["opinions"][0].good is None and out["SMP-RULE"]["shown"] is False and "OTHER-CHECK" not in out
        judge._ask = lambda order: {"checks": {"SMP-RULE": {"opinions": [["x"]]}}}
        with pytest.raises(UsvafError):
            judge.judge(TARGET, {}, ())
