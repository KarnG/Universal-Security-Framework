"""Who can reach the data: compared with invented companies whose truth is worked out in another way, and with small worlds by hand."""

from datetime import datetime, timezone

import pytest

from proving import company
from usvaf.reach import answer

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
