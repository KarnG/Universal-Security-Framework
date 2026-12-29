"""Who can reach the data: compared with invented companies whose truth is worked out in another way, and with small worlds by hand."""

import random
from dataclasses import replace
from datetime import datetime, timezone

import pytest

from proving import company
from usvaf.reach import answer
from usvaf.report.words import data_line

MOMENT = datetime(2026, 12, 25, tzinfo=timezone.utc)


@pytest.mark.parametrize("seed", range(60))
def test_invented_companies(seed):
    world = company.some_world(seed)
    truth, told = company.truth(world), answer(company.facts(world), company.wanted(world), MOMENT)
    for data, said in zip(world.data, told["data"], strict=True):
        right = truth[data["id"]] - company.on_list(world, data)
        missed = right - set(said["people"])
        assert not missed - set(said["possible"]), "somebody was missed without a word"
        assert not set(said["people"]) - right, "somebody was named who cannot reach it"
        given = company.if_given(world)[data["id"]] - company.on_list(world, data)
        assert not set(said["if_given"]) - given, "a locked account was named that could not reach it with a password either"
        assert said["possible"] or not given - set(said["if_given"]), "a locked account was forgotten"


@pytest.mark.parametrize("seed", range(60))
def test_accounts_of_which_nobody_knows_whether_they_are_locked(seed):
    world = company.some_world(seed)
    truth, told = company.truth(world), answer(company.forget_locks(company.facts(world), random.Random(seed)), company.wanted(world), MOMENT)
    for data, said in zip(world.data, told["data"], strict=True):
        right = truth[data["id"]] - company.on_list(world, data)
        assert not right - set(said["people"]) - set(said["possible"]) and not set(said["people"]) - right
        assert said["questions"] or not said["possible"], "somebody is possible, and nobody says why"


@pytest.mark.parametrize("seed", [251, 553, 718, 944, 1118, 1157, 1164, 1343, 1577, 1624, *range(40)])
def test_a_list_of_accounts_that_ends_too_early_never_ends_in_nobody(seed):
    """Whoever is missing in the list may have any first group, may fit a pattern of sshd, and may be named elsewhere, by an administration page for example."""
    world = company.some_world(seed)
    truth, facts = company.truth(world), company.facts(world)
    for row in facts["account"]:
        if not row["realm"].startswith("dir:"):
            continue
        gap = {"realm": row["realm"], "at": "practice", "asked": "a question", "gap": "The answer ended too early."}
        told = answer({**facts, "account": [gap if one is row else one for one in facts["account"]]}, company.wanted(world), MOMENT)
        for data, said in zip(world.data, told["data"], strict=True):
            assert said["verdict"] != "none found" or said["asked"] < 14 or said["unread"] or not truth[data["id"]] - company.on_list(world, data), row["name"]


@pytest.mark.parametrize("seed", range(150))
def test_something_that_nobody_could_read(seed):
    world = company.some_world(seed)
    truth = company.truth(world)
    facts, gone = company.take_away(company.facts(world), random.Random(seed))
    for data, said in zip(world.data, answer(facts, company.wanted(world), MOMENT)["data"], strict=True):
        assert said["verdict"] != "none found" or said["asked"] < 14 or said["unread"] or not truth[data["id"]] - company.on_list(world, data), gone


def test_the_invented_companies_have_locked_accounts_that_matter():
    worlds = [company.some_world(seed) for seed in range(60)]
    assert sum(any(company.if_given(w).values()) for w in worlds) > 10 and sum(company.truth(w) != company.truth(replace(w, locked=set())) for w in worlds) > 10


def test_the_invented_companies_have_windows_servers_that_matter():
    """Without people who get in, and without people whom only a denial stops, the comparison would prove nothing about access lists."""
    worlds = [company.some_world(seed) for seed in range(60)]
    ours = [w for w in worlds if w.windows]
    assert len(ours) > 20 and sum(bool(company.truth(w)["pay"]) for w in ours) > 10
    assert any(not e.allow for w in ours for rows in w.windows["win01"].folders.values() for e in rows)


def small(**more):
    """One file server with one folder, open to the group staff, and three people."""
    facts = {
        "host": [{"host": "files", "names": ["files"], "addresses": ["192.0.2.10"], "serves_files": True, "own_accounts_only": True}],
        "account": [{"realm": "host:files", "name": n, "uid": u, "gid": 100, "person": True, "shell": True} for n, u in (("mara", 2001), ("jonas", 2002), ("nils", 2003))],
        "group": [{"realm": "host:files", "name": "staff", "gid": 3001}],
        "member": [{"realm": "host:files", "group": "staff", "who": "mara", "kind": "account"}, {"realm": "host:files", "group": "staff", "who": "jonas", "kind": "account"}],
        "ssh_rule": [{"host": "files", "password": True, "key": True, "root": "no"}],
        "volume": [{"place": "files:/data"}],
        "rights": [{"place": "files:/data", "uid": 0, "gid": 3001, "mode": 0o2770}],
        "asked": [{"way": "sudo_keys", "about": "files", "state": "none"}, {"way": "client_root", "about": "files", "state": "none"}],
    }
    for table, rows in more.items():
        facts[table] = [*facts.get(table, []), *rows]
    return facts


def ask(facts, may=("account:mara",)):
    return answer(facts, {"data": [{"id": "plans", "places": ["files:/data"], "may": list(may)}]}, MOMENT)["data"][0]


def test_a_member_who_is_not_on_the_list():
    said = ask(small())
    assert said["people"] == ["jonas at files"] and said["verdict"] == "open"


def test_nobody_else_is_named():
    said = ask(small(), may=["group:staff"])
    assert said["people"] == [] and said["verdict"] == "none found"


def test_a_sudo_rule_opens_the_folder():
    said = ask(small(becomes=[{"host": "files", "who": "nils", "kind": "account", "as": "root", "password": True, "full": True, "rule": "nils: (ALL) ALL"}],
                     asked=[{"way": "sudo_keys", "about": "files", "state": "asked"}]), may=["group:staff"])
    assert said["people"] == ["nils at files"]
    assert any("sudo rule" not in step["text"] and "root" in step["text"] for step in said["ways"][0]["steps"])


def locked(*names, word="no", **more):
    facts = small(**more)
    facts["account"] = [{**row, "password": word} if row["name"] in names else row for row in facts["account"]]
    return facts


def test_a_locked_account_without_a_key_reaches_nothing_and_is_told_apart():
    said = ask(locked("jonas"))
    assert said["people"] == [] and said["possible"] == [] and said["if_given"] == ["jonas at files"] and said["verdict"] == "none found"


def test_a_locked_account_with_a_key_signs_in():
    key = {"host": "files", "account": "jonas", "fingerprint": "SHA256:j"}
    assert ask(locked("jonas", key_login=[key]))["people"] == ["jonas at files"]
    only_keys = [{"host": "files", "password": False, "key": True, "root": "no"}]
    assert ask({**locked("jonas"), "ssh_rule": only_keys})["people"] == [] and ask({**locked("jonas"), "ssh_rule": only_keys})["if_given"] == ["jonas at files"]


def test_sudo_that_asks_for_a_password_gives_nothing_to_a_locked_account_with_a_key():
    key, rule = {"host": "files", "account": "nils", "fingerprint": "SHA256:n"}, {"host": "files", "who": "nils", "kind": "account", "as": "root", "password": True, "full": True, "rule": "nils: ALL"}
    assert ask(locked("nils", key_login=[key], becomes=[rule]), may=["group:staff"])["people"] == []
    assert ask(locked("nils", key_login=[key], becomes=[{**rule, "password": False}]), may=["group:staff"])["people"] == ["nils at files"]


def test_somebody_who_may_reset_the_password_of_a_locked_account_can_use_it():
    said = ask(locked("jonas", may_change=[{"realm": "host:files", "who": "nils", "kind": "account", "what": "password", "name": "jonas", "how": "a role"}]))
    assert said["people"] == ["nils at files"] and said["if_given"] == ["jonas at files"]


def test_a_password_that_was_written_down_opens_no_locked_account():
    note = {"place": "files:/open/note", "kind": "password", "locked": False, "opens": "account:jonas at files"}
    more = {"volume": [{"place": "files:/open"}], "rights": [{"place": "files:/open", "uid": 0, "gid": 0, "mode": 0o755}, {"place": "files:/open/note", "uid": 0, "gid": 0, "mode": 0o755}], "secret": [note]}
    assert ask(small(**more))["people"] == ["jonas at files", "nils at files"] and ask(locked("jonas", **more))["people"] == []


@pytest.mark.parametrize("facts", [locked("jonas", word="unknown"),
                                   {**locked("jonas"), "ssh_rule": [{"host": "files", "password": True, "key": True, "root": "no", "elsewhere": "a certificate"}]},
                                   locked("jonas", key_login=[{"host": "files", "gap": "the homes were not readable"}])])
def test_when_nobody_could_read_how_somebody_signs_in_it_stays_possible_with_a_question(facts):
    said = ask(facts)
    assert said["people"] == [] and "jonas at files" in said["possible"] and said["questions"] and said["if_given"] == []


def test_a_missing_list_is_a_question_and_not_a_clean_answer():
    facts = small()
    facts["ssh_rule"] = [{"host": "files", "gap": "sshd -T was refused"}]
    said = ask(facts)
    assert said["verdict"] == "possible" and said["questions"] and said["people"] == []


def test_a_kind_of_way_without_an_answer_counts_as_not_asked():
    kinds = ask(small())["kinds"]
    assert kinds["smb"] == kinds["hypervisor"] == "not asked" and kinds["sudo_keys"] == "asked"


def test_a_group_of_computers_with_an_empty_place_lets_everybody_mount():
    export = {"server": "files", "export": "/data", "order": 0, "clients": ["@builders"], "read": ["sys"], "write": ["sys"], "root": False}
    named = {"realm": "dir:corp", "netgroup": "builders", "host": "files"}
    volume = [{"place": "files:/data", "export": "/data"}]
    closed = answer(small(volume=volume, export=[export], netgroup=[named]), {"data": [{"id": "plans", "places": ["files:/data"], "may": ["group:staff"]}]}, MOMENT)["data"][0]
    open_ = answer(small(volume=volume, export=[export], netgroup=[named, {**named, "host": "*"}]), {"data": [{"id": "plans", "places": ["files:/data"], "may": ["group:staff"]}]}, MOMENT)["data"][0]
    assert len(open_["questions"]) > len(closed["questions"])


def test_a_run_without_the_computer_of_the_data_promises_nothing():
    """Somebody scans one other server. Its answers must not sound as if they were about the data."""
    from usvaf.report.words import data_line

    facts, wanted = small(), {"data": [{"id": "hr", "places": ["other:/srv/hr"], "may": ["group:staff"]}]}
    data = answer(facts, wanted, MOMENT)["data"][0]
    assert data["verdict"] == "none found" and data["asked"] == 2 and data["unread"] == ["other:/srv/hr"]
    assert data_line(data).startswith("Nobody knows yet who can reach hr: nobody read other:/srv/hr")
    assert data_line({**data, "unread": []}).startswith("No way found")


# ---- answers of the owner


def with_a_network():
    export = {"server": "files", "export": "/data", "order": 0, "clients": ["10.77.0.0/24"], "read": ["sys"], "write": ["sys"], "root": False}
    return small(volume=[{"place": "files:/data", "export": "/data"}], export=[export], asked=[{"way": "nfs", "about": "files", "state": "asked"}, {"way": "client_root", "about": "files", "state": "asked"}])


def answered(word, day="2026-12-20", text="Can somebody connect an own computer and get an address in 10.77.0.0/24? An NFS export trusts every computer with such an address."):
    wanted = {"data": [{"id": "plans", "places": ["files:/data"], "may": ["group:staff"]}], "answers": [{"question": text, "answer": word, "by": "Ana Example", "on": datetime.fromisoformat(day + "T00:00+00:00")}] if word is not None else []}
    return answer(with_a_network(), wanted, MOMENT)


def test_the_headline_names_the_people_who_are_possible_and_the_question_and_where_to_answer():
    data = answered(None)["data"][0]
    line, first = data_line(data), data["questions"][0]
    assert data["people"] == [] and data["possible"] == ["nils at files"] and first["plain"]
    assert "1 person perhaps: Can somebody connect an own computer and get an address in 10.77.0.0/24?" in line and f"usvaf data answer {first['key']} yes (or no)" in line


def test_no_closes_the_way_and_yes_proves_it():
    no, yes = answered(False), answered(True)
    assert no["data"][0]["possible"] == no["data"][0]["people"] == [] and no["data"][0]["verdict"] == "none found"
    assert yes["data"][0]["people"] == ["nils at files"] and yes["data"][0]["possible"] == [] and yes["plan"]
    assert no["answered"] == [{"key": no["answered"][0]["key"], "question": no["answered"][0]["question"], "answer": "no", "by": "Ana Example", "on": "2026-12-20", "counts": True, "over": False}]


def test_an_old_answer_and_one_to_another_question_change_nothing():
    old, other = answered(False, "2025-12-01"), answered(False, text="Is the moon round?")
    assert old["data"][0]["possible"] == other["data"][0]["possible"] == ["nils at files"]
    assert old["answered"][0]["over"] and not old["answered"][0]["counts"] and not other["answered"][0]["counts"]


def test_locked_accounts_are_not_in_the_headline_number():
    facts = locked("jonas", "nils", becomes=[{"host": "files", "who": "nils", "kind": "account", "as": "root", "password": True, "full": True, "rule": "nils: ALL"}])
    line = data_line(ask(facts))
    assert line.startswith("No way found") and "Not counted: 2 locked accounts that could too, if somebody gives them a password or key." in line
    assert data_line(ask(locked("nils", becomes=facts["becomes"]))).startswith("1 person who should not can reach plans. Not counted: 1 locked account")


# Each of these numbers once gave a wrong answer: "none found" where somebody gets in, or a way that was missed
@pytest.mark.parametrize("seed", [364, 4413, 4927, 8898, 12887, 20448, 22783, 23000, 25145, 25372, 25459, 28528, 44282, 44335, 46562, 60962, 78387, 96629, 101626])
def test_companies_that_were_once_judged_wrong(seed):
    world = company.some_world(seed)
    facts, truth = company.facts(world), company.truth(world)
    cut, _ = company.take_away(facts, random.Random(seed))
    for data, whole, part in zip(world.data, *(answer(one, company.wanted(world), MOMENT)["data"] for one in (facts, cut)), strict=True):
        right = truth[data["id"]] - company.on_list(world, data)
        assert set(whole["people"]) <= right <= set(whole["people"]) | set(whole["possible"])
        assert not right or part["verdict"] != "none found" or part["asked"] < 14 or part["unread"]


@pytest.mark.parametrize("modes", [(0o2770, 0o2775), (0o2775, 0o2770)])
def test_a_folder_that_was_read_twice_with_different_rights_decides_nothing(modes):
    facts = small()
    facts["rights"] = [{**facts["rights"][0], "mode": mode} for mode in modes]
    told = answer(facts, {"data": [{"id": "d", "title": "D", "owner": "o", "places": [facts["rights"][0]["place"]], "may": []}], "administrators": ["account:root"], "none_here": []}, MOMENT)["data"][0]
    assert told["verdict"] != "none found" and not told["people"] and any("read twice" in q["question"] for q in told["questions"])
