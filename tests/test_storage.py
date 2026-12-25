"""Storage systems in the question that matters: who gets to the files. The answers have the form of the makers' descriptions, with invented names."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

import pytest

from usvaf import cases
from usvaf.judging import Bench, functions_of
from usvaf.manifest import load
from usvaf.reach import answer
from usvaf.reach.tables import Tables

CHECKS = Path(__file__).resolve().parent.parent / "checks"
MOMENT = datetime(2026, 12, 25, tzinfo=timezone.utc)
ALL = sorted(p.parent.name for p in CHECKS.glob("*/adapter.yaml"))


def facts_of(name: str, change: dict | None = None, target: dict | None = None) -> tuple[dict, dict]:
    adapter = load(CHECKS / name)
    functions, texts = functions_of(adapter.source), adapter.cases["healthy"]
    for question, pairs in (change or {}).items():
        for old, new in pairs:
            texts = cases.changed(texts, {question: (old, new)})
    adapter.cases = {**adapter.cases, "target": {**adapter.cases.get("target", {}), **(target or {})}}
    got = Bench(adapter, functions, cases.target_of(adapter), cases.answers_of(adapter, functions, texts)).judge()
    out = defaultdict(list)
    for table, row in got["facts"]:
        out[table].append(row)
    return out, got["ways"]


@pytest.mark.parametrize("name", ALL)
def test_every_fact_of_the_healthy_example_can_be_used(name):
    facts, _ = facts_of(name)
    facts.pop("port", None)       # that one is for the report, not for `reach`
    assert not {"rows that could not be used", "unknown tables"} & set(Tables(facts).loose)


def office(name: str, server: str, **more) -> dict:
    """Two people on one computer that mounts the projects. Mara is in the group of project alpha, Jonas is not."""
    change = more.pop("change", None)
    facts, ways = facts_of(name, change)
    for part in more.pop("also", ()):
        for table, rows in part.items():
            facts[table] += rows
    desk = {"at": "desk1"}
    facts["host"].append({**desk, "host": "desk1", "names": [], "addresses": ["10.20.4.5"]})
    facts["account"] += [{"at": "dir1", "realm": "dir:dc=corp,dc=example", "name": n, "uid": u, "gid": 100, "person": True, "shell": True, "active": True} for n, u in (("mara", 2001), ("jonas", 2002))]
    facts["group"].append({"at": "dir1", "realm": "dir:dc=corp,dc=example", "name": "alpha", "gid": 3001})
    facts["member"].append({"at": "dir1", "realm": "dir:dc=corp,dc=example", "group": "alpha", "who": "mara", "kind": "account"})
    facts["ssh_rule"].append({**desk, "host": "desk1", "password": True, "key": True, "root": "no"})
    facts["mount"].append({**desk, "host": "desk1", "at": "/projects", "place": f"{server}:/projects", "how": "always"})
    asked = [{"way": way, "about": host["host"], "state": "no" if why else "asked", "why": why or None} for way, why in ways.items() for host in facts["host"] if host.get("at") == cases.target_of(load(CHECKS / name))["name"]]
    asked += [{"way": way, "about": "desk1", "state": "asked"} for way in ("sudo_keys", "nfs")] + [{"way": "client_root", "about": about, "state": "none"} for about in ("desk1", "10.20.0.0/16")]
    facts["asked"] += asked
    for table, rows in more.items():
        facts[table] += rows
    return answer(facts, {"data": [{"id": "alpha", "places": [f"{server}:/projects/alpha"], "may": ["group:alpha"]}], "administrators": ["account:admin at store1", "account:deploy at store1", *PURE_ADMINS]}, MOMENT)["data"][0]


NO_MIRROR = {"mirrors_out": [('{"source": {"path": "svm1:projects"}, "destination": {"path": "svm9:projects_dr"}}', "")]}


def test_ontap_nobody_else_gets_in():
    said = office("ontap", "nas1", change=NO_MIRROR)
    assert said["people"] == [], said


def test_ontap_root_on_a_client_says_to_be_somebody():
    rule = {"at": "desk1", "host": "desk1", "who": "jonas", "kind": "account", "as": "root", "password": True, "full": True, "rule": "jonas: (ALL) ALL"}
    said = office("ontap", "nas1", change=NO_MIRROR, becomes=[rule])
    assert [who.partition(" ")[0] for who in said["people"]] == ["jonas"]


def test_ontap_kerberos_stops_that():
    rule = {"at": "desk1", "host": "desk1", "who": "jonas", "kind": "account", "as": "root", "password": True, "full": True, "rule": "jonas: (ALL) ALL"}
    change = {**NO_MIRROR, "policies": [('"10.20.0.0/16"}], "protocols": ["nfs"], "ro_rule": ["sys"], "rw_rule": ["sys"]', '"10.20.0.0/16"}], "protocols": ["nfs"], "ro_rule": ["krb5p"], "rw_rule": ["krb5p"]')]}
    assert office("ontap", "nas1", change=change, becomes=[rule])["people"] == []


def test_ontap_a_mirror_in_a_system_that_nobody_read_is_a_question():
    said = office("ontap", "nas1")
    assert said["people"] == [] and "jonas" in " ".join(said["possible"]) and any("copy" in q["question"].lower() for q in said["questions"]), said


OTHER = {"host": [{"host": "svm9", "names": [], "addresses": ["10.20.0.99"], "serves_files": True, "at": "store9"}],
         "volume": [{"place": "svm9:/dr", "export": "dr", "known_as": "svm9:projects_dr", "at": "store9", "snapshots_visible": False}],
         "export": [{"server": "svm9", "export": "dr", "order": 1, "clients": ["0.0.0.0/0"], "read": ["sys"], "write": ["never"], "root": False, "at": "store9"}],
         "rights": [{"place": "svm9:/dr", "uid": 0, "gid": 0, "mode": 0o755, "at": "store9"}, {"place": "svm9:/dr/alpha", "uid": 0, "gid": 3001, "mode": 0o775, "at": "store9"}],
         "copy": [{"of": "svm1:projects", "to": "svm9:projects_dr", "kind": "mirror", "copy": "svm9:/dr", "gap": "its other end is in a storage system that was not read", "at": "store9"}],
         "mount": [{"host": "desk1", "at": "/dr", "place": "svm9:/dr", "how": "always"}]}


def test_ontap_the_mirror_is_open_where_the_original_is_not():
    said = office("ontap", "nas1", also=[OTHER])
    assert [who.partition(" ")[0] for who in said["people"]] == ["jonas"], said


def test_ontap_a_mirror_that_is_mounted_nowhere_is_no_way():
    hidden = {"copy": [{"of": "svm1:projects", "to": "svm9:projects_dr", "kind": "mirror", "mounted": False, "gap": "it is mounted nowhere", "at": "store9"}]}
    said = office("ontap", "nas1", also=[hidden])
    assert not any("copy of" in q["question"] for q in said["questions"]), said


ROOT_BY_SUDO = {"at": "desk1", "host": "desk1", "who": "jonas", "kind": "account", "as": "root", "password": True, "full": True, "rule": "jonas: (ALL) ALL"}
PURE_CLIENT = {"nfs_lists": [("10.30.0.0/16", "10.20.0.0/16")], "mirrors": [('"local_file_system": {"name": "projects"}', '"local_file_system": {"name": "scratch"}')]}
FOLDERS = [{"place": "blade1:/projects", "uid": 0, "gid": 0, "mode": 0o755, "at": "desk1"}, {"place": "blade1:/projects/alpha", "uid": 0, "gid": 3001, "mode": 0o2770, "at": "desk1"}]
PURE_ADMINS = ["account:pureuser at blade1", "account:pureuser at array1", "account:mara", "account:dana", "group:storage-admins"]


def test_flashblade_nobody_else_gets_in():
    said = office("flashblade", "blade1", change=PURE_CLIENT, rights=FOLDERS)
    assert said["people"] == [], said


def test_flashblade_root_on_a_client_says_to_be_somebody():
    said = office("flashblade", "blade1", change=PURE_CLIENT, rights=FOLDERS, becomes=[ROOT_BY_SUDO])
    assert [who.partition(" ")[0] for who in said["people"]] == ["jonas"], said


def test_flashblade_the_same_folder_by_another_server():
    """The door that is watched is closed. The second server on the same system has a list of its own."""
    change = {**PURE_CLIENT, "nfs_lists": [("10.30.0.0/16", "10.99.0.0/16"), ('"client": "10.31.0.0/16", "permission": "ro", "security": ["krb5p"]', '"client": "10.20.0.0/16", "permission": "ro", "security": ["sys"]')]}
    said = office("flashblade", "blade1", change=change, rights=FOLDERS, becomes=[ROOT_BY_SUDO])
    assert [who.partition(" ")[0] for who in said["people"]] == ["jonas"], said
    shut = {**change, "nfs_lists": [("10.30.0.0/16", "10.99.0.0/16")]}
    assert office("flashblade", "blade1", change=shut, rights=FOLDERS, becomes=[ROOT_BY_SUDO])["people"] == []


def test_flasharray_a_share_of_a_folder_inside_an_export_is_the_same_folder():
    """NFS lets only one other computer in. The share `alpha` is the folder /projects/alpha, whose rights let everybody read."""
    closed = {"nfs_rules": [("10.40.0.0/16", "10.99.0.9")]}
    open_folder = [{**FOLDERS[0], "place": "array1:/projects"}, {**FOLDERS[1], "place": "array1:/projects/alpha", "mode": 0o755}]
    said = office("flasharray", "array1", change=closed, rights=open_folder)
    assert "jonas" in " ".join(said["people"] + said["possible"]), said
    shut = [open_folder[0], {**open_folder[1], "mode": 0o2770}]
    said = office("flasharray", "array1", change=closed, rights=shut)
    assert said["people"] == [], said


def test_flasharray_nobody_and_somebody():
    fit = {"nfs_rules": [("10.40.0.0/16", "10.20.0.0/16")]}
    folders = [{**one, "place": one["place"].replace("blade1", "array1")} for one in FOLDERS]
    assert office("flasharray", "array1", change=fit, rights=folders)["people"] == []
    said = office("flasharray", "array1", change=fit, rights=folders, becomes=[ROOT_BY_SUDO])
    assert [who.partition(" ")[0] for who in said["people"]] == ["jonas"], said
