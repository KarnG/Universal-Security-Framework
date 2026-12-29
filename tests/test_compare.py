"""Two runs side by side. The question behind every test: can something count as repaired although nobody proved it?"""

from __future__ import annotations

import copy
import datetime as dt
import json
import re

import pytest

from test_evidence import whole

from proving import company
from usvaf import cli, outside
from usvaf.reach import BROUGHT_BY, answer
from usvaf.report import change_words, compare, events, metrics, page
from usvaf.report.change import last_of_each
from usvaf.report.feeds import EVENTS, FIELDS
from usvaf.report.page import _proof, _seen
from usvaf.truth import finding_key
from usvaf.util import UsvafError

MOMENT = dt.datetime(2026, 12, 25, tzinfo=dt.timezone.utc)
HOSTILE = 'x"} 1\nusvaf_systems 99 # \\ <script>alert(1)</script>\u2028\u202e'


def part(adapter: str = "linux", over: str = "ssh", **more) -> dict:
    return {"adapter": adapter, "title": adapter, "state": "assessed", "why": "", "asked": 3, "not_proved": [], "passed": [], "incomplete": [], "quiet": 0, "counts": {}, "does_not_apply": [], "over": over, "old": False} | more


def target(name: str = "a", *parts: dict, **more) -> dict:
    return {"name": name, "at": "192.0.2.1", "classes": ["linux"], "assessed": True, "ports": [], "closed": [], "places": [], "parts": list(parts) or [part()]} | more


def fault(check: str = "LNX-SUDO", thing: str = "mara", name: str = "a", adapter: str = "linux", **more) -> dict:
    cls = more.pop("cls", "sudo.everybody")
    return {"key": finding_key(name, cls, thing), "target": name, "check": check, "adapter": adapter, "class": cls, "object": thing, "weight": "high", "sure": "proven", "says": "a sudo rule is too wide", "seen": "SEEN-AND-SECRET",
            "want": "w", "fix": "f", "breaks": "b", "confirm": "c", "tried": {"on": "x", "grade": "real", "date": "2026-12-25"}, "also": [], "asked": ["ASKED"], "accepted": None} | more


def result(number: int, *findings: dict, targets: tuple = (), depth: str = "standard", data: list | None = None) -> dict:
    return {"usvaf": "1", "run": f"2026120{number}-000000-aaaa", "began": f"2026-12-0{number}T00:00:00Z", "ended": f"2026-12-0{number}T01:00:00Z", "depth": depth, "by": "x", "lock": {"ok": True, "why": "", "advice": ""},
            "targets": list(targets) or [target()], "findings": list(findings), "counts": {"fail": len(findings), "pass": 0, "not proved": 0, "does not apply": 0},
            "reach": None if data is None else {"data": data, "plan": [], "assumed": [], "loose_ends": {}}}


def data(people=(), **more) -> dict:
    kinds = more.pop("kinds", {"nfs": "asked", "sudo_keys": "asked"})
    return {"id": "projects", "title": "the files", "verdict": "open" if people else "none found", "people": list(people), "possible": [], "ways": [], "unread": [], "kinds": kinds, "asked": sum(v != "not asked" for v in kinds.values()),
            "questions": [], "administrators": [], "allowed": []} | more


PASSED = [{"check": "LNX-SUDO", "want": "w", "seen": 3}]


def after(new: dict, old: dict | None = None) -> tuple[str, str]:
    """What became of the one fault of the older run."""
    got = compare(old or result(1, fault()), new)
    found = [(name, row.get("why", "")) for name in ("repaired", "open", "unknown") for row in got[name]]
    assert len(found) == 1, got
    return found[0]


def test_still_there_new_and_repaired():
    assert after(result(2, fault()))[0] == "open"
    assert after(result(2, targets=(target("a", part(passed=PASSED)),))) == ("repaired", "the check passes now")
    assert after(result(2, targets=(target("a", part(does_not_apply=["LNX-SUDO"])),))) == ("repaired", "the thing is not there any more")
    got = compare(result(1, targets=(target("a", part(passed=PASSED)),)), result(2, fault()))
    assert [row["why"] for row in got["opened"]] == [""] and not got["no_longer_proven"]


def test_the_check_still_fails_for_somebody_else():
    got = compare(result(1, fault()), result(2, fault(thing="nils")))
    assert [row["object"] for row in got["repaired"]] == ["mara"] and [row["object"] for row in got["opened"]] == ["nils"]
    assert after_two(part(incomplete=["LNX-SUDO"])) == "unknown"


def after_two(one: dict) -> str:
    got = compare(result(1, fault()), result(2, fault(thing="nils"), targets=(target("a", one),)))
    return "repaired" if got["repaired"] else "unknown"


@pytest.mark.parametrize(("new", "why"), [
    (result(2, targets=(target("b"),)), "not part of that run"),
    (result(2, targets=(target("a", part(state="not assessed", why="no answer")),)), "no answer"),
    (result(2, targets=(target("a", part(state="left out", why="no credential")),)), "no credential"),
    (result(2, targets=(target("a", part("services", "service")),)), "linux was not asked"),
    (result(2, targets=(target("a", part(not_proved=[{"check": "LNX-SUDO", "want": "w", "why": ["refused"], "more": 0}])),)), "refused"),
    (result(2), "does not say"),
    (result(2, targets=(target("a", {key: value for key, value in part().items() if key != "does_not_apply"}),)), "does not say"),
    (result(2, targets=(target("a", part(passed=PASSED, old=True)),)), "too old"),
    (result(2, targets=(target("a", part(passed=PASSED)),), depth="fast"), "less deep"),
    (result(2, targets=(target("a", part(passed=PASSED), at="192.0.2.99"),)), "another address"),
])
def test_silence_is_never_a_repair(new, why):
    state, said = after(new)
    assert state == "unknown" and why in said


def test_a_check_that_was_only_tried_on_an_example_repairs_nothing_by_silence():
    old = result(1, fault(sure="to confirm"))
    assert after(result(2, targets=(target("a", part(does_not_apply=["LNX-SUDO"])),)), old)[0] == "unknown"
    assert after(result(2, targets=(target("a", part(passed=PASSED)),)), old)[0] == "repaired"


def test_programs_of_others_never_repair():
    imported = result(1, fault(adapter="import", check="Nessus: 1"))
    assert after(result(2, targets=(target("a", part(passed=PASSED)),)), imported)[0] == "unknown"
    tool = result(1, fault(adapter="nmap", check="NMP-X", also=[]), targets=(target("a", part("nmap", "tool")),))
    assert after(result(2, targets=(target("a", part("nmap", "tool", does_not_apply=["NMP-X"], quiet=1)),)), tool)[0] == "unknown"
    both = result(1, fault(also=["services SVC-X"]))
    assert after(result(2, targets=(target("a", part(passed=PASSED), part("services", "service", not_proved=[{"check": "SVC-X", "want": "", "why": ["no answer"], "more": 0}])),)), both)[0] == "unknown"


@pytest.mark.parametrize(("ports", "closed", "thing", "state"), [
    ([], [[1, 9000]], "tcp/6379", "repaired"), ([], [], "tcp/6379", "unknown"), ([], [[1, 6378], [6380, 9000]], "tcp/6379", "unknown"),
    ([{"port": 6379, "service": "redis", "says": ""}], [], "tcp/6379", "repaired"), ([], [[1, 9000]], "udp/161", "unknown"), ([], [[1, 9000]], "/srv/open for *", "unknown")])
def test_a_port_that_says_nothing_is_not_a_closed_port(ports, closed, thing, state):
    old = result(1, fault("SVC-X", thing, adapter="services"), targets=(target("a", part("services", "service")),))
    new = result(2, targets=(target("a", part("services", "service", does_not_apply=["SVC-X"]), ports=ports, closed=closed),))
    assert after(new, old)[0] == state


def test_the_closed_ports_are_written_down_short():
    states = {1: "closed", 2: "closed", 3: "open", 4: "silent", 5: "closed", 7: "closed", 8: "closed"}
    assert outside.closed({"ports": [{"port": port, "state": state} for port, state in states.items()]}) == [[1, 2], [5, 5], [7, 8]]


def test_what_passed_before_and_is_not_asked_now_is_told():
    old = result(1, targets=(target("a", part(passed=PASSED)), target("b", part(passed=PASSED))))
    got = compare(old, result(2, targets=(target("a", part(state="left out", why="no credential")),)))
    assert [(row["target"], row["why"]) for row in got["no_longer_proven"]] == [("a", "no credential"), ("b", "the system was not part of that run")]
    assert got["left_out"] == ["b"] and "Passed before and not decided now: 2 checks" in "\n".join(change_words(got))


def test_a_fault_that_the_older_run_could_not_see_is_not_called_new_without_a_word():
    got = compare(result(1, targets=(target("b"),)), result(2, fault()))
    assert "perhaps not new" in got["opened"][0]["why"]


def test_the_order_of_the_runs():
    for old, new in ((result(2), result(1)), (result(1), result(1))):
        with pytest.raises(UsvafError):
            compare(old, new)


# ---- who can reach the data ----

def people(old: dict, new: dict, **more) -> dict:
    return compare(result(1, data=[old]), result(2, data=[new], **more))["reach"][0]


def test_people_who_came_and_left():
    got = people(data(["mara", "nils"]), data(["nils", "olga"]))
    assert [(row["who"], row["why"]) for row in got["came"]] == [("olga", "")] and [row["who"] for row in got["left"]] == ["mara"] and not got["unknown"]


def test_somebody_who_is_on_the_list_now_did_not_leave():
    got = people(data(["mara"]), data(allowed=["mara"], administrators=["olga"]))
    assert got["changed"] == [{"who": "mara", "before": "should not", "now": "allowed"}] and got["came"] == [{"who": "olga", "now": "administrator", "why": ""}]


@pytest.mark.parametrize(("new", "more"), [
    (data(unread=["a:/srv"]), {}), (data(kinds={"nfs": "asked", "sudo_keys": "not asked"}), {}), (data(possible=["mara"]), {}), (data(possible=["accounts of host:b that were not read"]), {}),
    (data(), {"depth": "fast"}), (data(), {"targets": (target("a", part(state="not assessed", why="no answer"), ),)}), (data(), {"targets": (target("b"),)})])
def test_nobody_left_only_because_nobody_looked(new, more):
    got = people(data(["mara"]), new, **more)
    assert not got["left"] and [row["who"] for row in got["unknown"]] == ["mara"] and got["unknown"][0]["why"]


def test_somebody_who_came_was_perhaps_there_before():
    assert "answer was missing" in people(data(possible=["mara"]), data(["mara"]))["came"][0]["why"]
    assert "not asked" in people(data(kinds={"nfs": "asked", "sudo_keys": "not asked"}), data(["mara"]))["came"][0]["why"]


def test_data_that_is_new_on_the_list_says_nothing_about_people():
    got = compare(result(1), result(2, data=[data(["mara"])]))["reach"][0]
    assert not got["came"] and "not on your list" in got["why"]


def test_foreign_text_stays_text_on_the_page():
    got = compare(result(1, data=[data()]), new := result(2, fault(thing=HOSTILE, says=HOSTILE), data=[data([HOSTILE])]))
    html = page(new, got)
    assert "<script" not in html and "What changed since" in html and "\u202e" not in html


# ---- events and numbers ----

def lines(*results: dict) -> list[dict]:
    out = events(list(results))
    assert all(line.isascii() and "\n" not in line and list(json.loads(line)) == list(FIELDS) for line in out)
    return [json.loads(line) for line in out]


def said(*results: dict) -> list[tuple]:
    return [(row["event"], row["target"]) for row in lines(*results)]


def test_the_life_of_a_fault_as_events():
    one, two, three = result(1, fault()), result(2, fault()), result(3, targets=(target("a", part(passed=PASSED)),))
    assert said(one) == [("finding_opened", "a"), ("run_ended", None)] and said(one, two)[0] == ("finding_open", "a") and said(one, two, three)[0] == ("finding_repaired", "a")
    assert lines(one, two)[0]["first_seen"] == one["ended"] and lines(one, two)[0]["belongs_to"]["pci"]
    again = lines(one, three, result(4, fault()))[0]
    assert (again["event"], again["first_seen"]) == ("finding_opened", "2026-12-04T01:00:00Z")


def test_a_run_of_one_system_does_not_close_what_is_open_on_another():
    b_only = result(2, targets=(target("b"),))
    assert said(result(1, fault()), b_only) == [("run_ended", None)]
    assert said(result(1, fault()), b_only, result(3, fault()))[0] == ("finding_open", "a")


def test_a_system_without_an_answer():
    silent = result(2, targets=(target("a", part(state="not assessed", why="no answer"), assessed=False),))
    assert said(result(1, fault()), silent) == [("finding_unknown", "a"), ("system_not_assessed", "a"), ("run_ended", None)]
    assert lines(silent)[-1]["counts"]["not_assessed"] == 1


def test_events_are_the_same_each_time_and_hold_no_answer():
    runs = result(1, fault(thing=HOSTILE)), result(2, fault(thing=HOSTILE), fault())
    assert events(list(runs)) == events(copy.deepcopy(list(runs))) and len({row["id"] for row in lines(*runs)}) == 3
    assert "SEEN-AND-SECRET" not in "".join(events(list(runs))) and "ASKED" not in "".join(events(list(runs)))
    assert {row["event"] for row in lines(*runs)} <= set(EVENTS)


SAMPLE = re.compile(r'(usvaf_[a-z_]+)(?:\{((?:[a-z]+="(?:[^"\\\n]|\\["\\n])*",?)+)\})? (\d+)')


def numbers(one: dict) -> dict[str, int]:
    text = metrics(one)
    assert text.endswith("\n") and "\r" not in text
    out = {}
    for line in text.splitlines():
        if not line.startswith("#"):
            found = SAMPLE.fullmatch(line)
            assert found and line.rpartition(" ")[0] not in out, line
            out[line.rpartition(" ")[0]] = int(found[3])
    return out


def test_the_numbers():
    accepted = {"by": "x", "reason": "x", "until": "2027-01-01T00:00:00Z", "over": False}
    got = numbers(result(1, fault(), fault(thing="nils", accepted=accepted), targets=(target("a"), target("b", assessed=False)), data=[data(["mara"], possible=["nils", "olga"])]))
    assert got['usvaf_findings{weight="high",sure="proven"}'] == 1 and got["usvaf_findings_accepted"] == 1 and got['usvaf_findings{weight="low",sure="to confirm"}'] == 0
    assert got["usvaf_systems_not_assessed"] == 1 and got['usvaf_system_assessed{target="b"}'] == 0 and got["usvaf_last_run_timestamp_seconds"] == 1796086800
    assert got['usvaf_data_people{data="projects",state="proven"}'] == 1 and got['usvaf_data_people{data="projects",state="possible"}'] == 2


def test_nobody_knows_is_not_zero_people():
    for blind in (data(unread=["a:/srv"]), data(kinds={"nfs": "not asked"})):
        got = numbers(result(1, data=[blind]))
        assert got['usvaf_data_known{data="projects"}'] == 0 and not any("data_people" in name for name in got)


def test_a_hostile_name_adds_no_number():
    got = numbers(result(1, targets=(target(HOSTILE), target(HOSTILE + "\u200b"))))
    assert got["usvaf_systems"] == 2 and sum("system_assessed" in name for name in got) in (1, 2)


# ---- the command ----

def home(tmp_path, *results: dict):
    (tmp_path / "keys").mkdir(mode=0o700)
    tmp_path.chmod(0o700)
    for one in results:
        folder = tmp_path / "results" / one["run"]
        folder.mkdir(parents=True)
        (folder / "result.json").write_text(json.dumps(one), encoding="utf-8")
    return tmp_path


def run(folder, *words: str) -> int:
    return cli.main(["--home", str(folder), "report", *words])


def test_the_command(tmp_path, capsys):
    one, two = result(1, fault()), result(2, targets=(target("a", part(passed=PASSED)),))
    folder = home(tmp_path, one, two)
    assert run(folder, "--since") == 0 and "0 new, 1 repaired" in capsys.readouterr().out
    assert (folder / "results" / two["run"] / f"since-{one['run']}.html").stat().st_mode & 0o077 == 0
    assert run(folder, "--since", one["run"], "--json") == 0 and json.loads(capsys.readouterr().out)["repaired"][0]["key"] == fault()["key"]
    assert run(folder, "--events") == 0 and '"finding_repaired"' in capsys.readouterr().out
    assert run(folder, one["run"], "--metrics") == 0 and 'sure="proven"} 1' in capsys.readouterr().out
    assert run(folder, "--standard", "pci") == 0 and "no certification" in capsys.readouterr().out
    for wrong in (("--since", "nothing"), (one["run"], "--since"), (one["run"], "--since", two["run"]), ("../../etc", "--metrics")):
        assert run(folder, *wrong) == 2


def test_each_system_is_compared_with_the_last_run_that_had_it(tmp_path, capsys):
    """The run before was about another server. Compared with that one alone, every fault would look new."""
    one = result(1, fault(), fault("LNX-OLD", cls="old", thing="x"), targets=(target("a", part(passed=PASSED)),))
    other = result(2, fault(name="b"), targets=(target("b"),))
    new = result(3, fault("LNX-OLD", cls="old", thing="x"), targets=(target("a", part(passed=PASSED)),))
    folder = home(tmp_path, one, other, new)
    assert run(folder, "--since") == 0
    told = capsys.readouterr().out
    assert "0 new, 1 repaired, 1 still there, 0 unclear" in told
    assert last_of_each([one, other], new)["targets"][0]["run"] == one["run"]
    assert last_of_each([other], new) is None
    (folder / "results" / one["run"] / "result.json").unlink()
    assert run(folder, "--since") == 2 and "nothing to compare" in capsys.readouterr().err


def test_a_run_of_the_same_depth_goes_first():
    deep, fast = result(1, fault(), depth="deep"), result(2, depth="fast")
    assert last_of_each([deep, fast], result(3, depth="deep"))["targets"][0]["run"] == deep["run"]
    assert last_of_each([deep, fast], result(3, depth="standard"))["targets"][0]["run"] == fast["run"]


def test_a_run_that_asked_less_is_not_taken_when_there_is_a_whole_one():
    whole_one, part_only = result(1, fault(), targets=(target("a", part(), part("packages")),)), result(2, targets=(target("a", part("packages")),))
    assert last_of_each([whole_one, part_only], result(3, targets=(target("a", part(), part("packages")),)))["targets"][0]["run"] == whole_one["run"]


def test_a_result_of_another_release_is_named_and_not_guessed(tmp_path, capsys):
    old = result(1, fault())
    del old["targets"][0]["parts"][0]["passed"]
    assert run(home(tmp_path, old, result(2)), "--since") == 2 and "another release" in capsys.readouterr().err


# ---- with real answers of the program ----

def test_two_runs_of_the_program_itself(tmp_path):
    old, _ = whole(tmp_path, "transport input telnet\n")
    new, _ = whole(tmp_path, "transport input ssh\n")
    old["began"], old["run"] = "2026-01-01T00:00:00Z", "20260101-000000-aaaa"
    got = compare(old, new)
    assert [row["check"] for row in got["repaired"]] == ["SW-TELNET"] and not got["unknown"] and new["targets"][0]["closed"] == []
    stale, one = whole(tmp_path, "transport input ssh\n", days=45)
    assert one["old"] and one["over"] == "file" and not compare(old, stale)["repaired"]


@pytest.mark.parametrize("seed", range(30))
def test_in_an_invented_company_nobody_leaves_because_a_question_was_not_asked(seed):
    """The company stays as it is, and each time the newer run does not ask for one kind of way."""
    world = company.some_world(seed)
    facts, wanted, truth = company.facts(world), company.wanted(world), company.truth(world)
    before, wrong = answer(facts, wanted, MOMENT)["data"], []
    for way in sorted({row["way"] for row in facts["asked"]}):
        less = {table: [row for row in rows if table != "asked" or row["way"] != way] for table, rows in facts.items() if table not in BROUGHT_BY[way]}
        after_ = answer(less, wanted, MOMENT)["data"]
        for one in compare(result(1, data=before), result(2, data=after_))["reach"]:
            wrong += [(way, one["id"], row["who"]) for row in one["left"] if row["who"] in truth[one["id"]]]
    assert not wrong


@pytest.mark.parametrize(("where", "seen", "shown"), [
    ("mara: (root) NOPASSWD: /usr/bin/less /var/log/a", "(root) NOPASSWD: /usr/bin/less /var/log/a: one opens a shell", " one opens a shell"), ("tcp/22", "publickey, password", " publickey, password"),
    ("mara: (root) ALL", "(root) ALL", ""), ("/srv/open for *", "*, sec=sys", " *, sec=sys")])
def test_the_page_says_nothing_twice(where, seen, shown):
    assert _seen({"object": where, "seen": seen}) == shown


def test_a_step_without_a_proof_of_its_own_shows_no_empty_box():
    assert _proof({"seen": "", "at": "", "asked": ""}) == "" and "<code>mode 0755" in _proof({"seen": "mode 0755", "at": "a", "asked": "stat"})
