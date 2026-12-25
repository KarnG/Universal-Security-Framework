"""Batch systems in the question that matters: a job is a way to files on computers where a person may not sign in."""

from __future__ import annotations

import pytest

from tests.test_storage import MOMENT, facts_of
from usvaf.reach import answer

PEOPLE = {"mara": 2001, "jonas": 2002, "dana": 2003, "pavel": 2004, "guest": 2005, "oldboy": 2007}
HERE = {"slurm": "login1", "lsf": "login1"}


def farm(name: str, node: str, change: dict | None = None, **more) -> dict:
    """Everybody is in the group that may open the folder. Only one node mounts it, and nobody may sign in there, so a job is the one way."""
    facts, ways = facts_of(name, change)
    facts["host"] += [{"host": "files", "names": [], "addresses": ["192.0.2.20"], "serves_files": True, "own_accounts_only": True}, {"host": node, "names": [], "addresses": ["192.0.2.30"]},
                      {"host": HERE[name], "names": [], "addresses": ["192.0.2.40"]}]
    facts["account"] += [{"realm": "dir:dc=corp,dc=example", "name": n, "uid": u, "gid": 3002, "person": True, "shell": True, "active": True} for n, u in PEOPLE.items()]
    facts["group"] += [{"realm": "dir:dc=corp,dc=example", "name": "staff", "gid": 3001}, {"realm": "dir:dc=corp,dc=example", "name": "members", "gid": 3002}]
    facts["member"] += [{"realm": "dir:dc=corp,dc=example", "group": "staff", "who": n, "kind": "account"} for n in PEOPLE]
    facts["ssh_rule"] += [{"host": h, "password": False, "key": False, "root": "no"} for h in (node, "files", HERE[name])]
    facts["volume"] += [{"place": "files:/data", "export": "data"}]
    facts["export"] += [{"server": "files", "export": "data", "order": 1, "clients": ["192.0.2.30"], "read": ["sys"], "write": ["sys"], "root": False}]
    facts["mount"] += [{"host": node, "at": "/data", "place": "files:/data", "how": "always"}]
    facts["rights"] += [{"place": "files:/data", "uid": 0, "gid": 3001, "mode": 0o2770}]
    facts["asked"] += [{"way": way, "about": HERE[name], "state": "no" if why else "asked", "why": why or None} for way, why in ways.items()]
    facts["asked"] += [{"way": way, "about": "*", "state": "none"} for way in ("sudo_keys",)] + [{"way": "client_root", "about": about, "state": "none"} for about in (node, "files", "192.0.2.30")]
    for table, rows in more.items():
        facts[table] += rows
    return answer(facts, {"data": [{"id": "plans", "places": ["files:/data"], "may": ["account:mara"]}]}, MOMENT)["data"][0]


def names(said: dict) -> list[str]:
    return sorted({who.partition(" ")[0] for who in said["people"]})


def test_slurm_the_people_of_a_partition_get_to_the_files():
    """The same people whose jobs a real Slurm took: a group, and the first group of pavel."""
    said = farm("slurm", "node02", {"partitions": [("AllowGroups=alpha,root", "AllowGroups=root")]})
    assert names(said) == ["jonas", "pavel"], said
    assert any("runs a job on node02" in step["text"] for way in said["ways"] for step in way["steps"])


def test_slurm_a_partition_limited_to_accounts_and_those_below():
    assert names(farm("slurm", "fat01", {"partitions": [("AllowGroups=alpha,root", "AllowGroups=root")]})) == ["dana", "jonas", "oldboy"]


def test_slurm_nobody_else_gets_in_when_the_partition_is_closed():
    said = farm("slurm", "node02", {"partitions": [("AllowGroups=members", "AllowGroups=root"), ("AllowGroups=alpha,root", "AllowGroups=root")]})
    assert names(said) == [], said


def test_slurm_without_the_accounting_a_limit_to_accounts_is_none():
    assert names(farm("slurm", "fat01", {"config": [("= associations,limits,qos", "= none")]})) == ["dana", "guest", "jonas", "oldboy", "pavel"]


def test_slurm_an_administrator_opens_every_partition():
    change = {"partitions": [("AllowGroups=members", "AllowGroups=root"), ("AllowGroups=alpha,root", "AllowGroups=root")], "users": [("dana|Operator|", "dana|Administrator|")]}
    assert names(farm("slurm", "node02", change)) == ["dana"]


def test_slurm_root_on_the_controller_is_everybody():
    change = {"partitions": [("AllowGroups=members", "AllowGroups=root"), ("AllowGroups=alpha,root", "AllowGroups=root")]}
    rule = {"host": "head1", "who": "guest", "kind": "account", "as": "root", "password": True, "full": True, "rule": "guest: (ALL) ALL"}
    more = {"host": [{"host": "head1", "names": [], "addresses": ["192.0.2.1"]}], "becomes": [rule], "ssh_rule": [{"host": "head1", "password": True, "key": True, "root": "no"}], "asked": [{"way": "sudo_keys", "about": "head1", "state": "asked"}]}
    assert "guest" in names(farm("slurm", "node02", change, **more))


@pytest.mark.parametrize("change", [{"dbd": [("PrivateData            = jobs,usage", "PrivateData            = jobs,users")]}, {"nodes": [("NodeName=node02", "NodeName=node02x"), ("NodeHostName=node02", "NodeAddr=node02")]}])
def test_slurm_what_nobody_could_read_is_a_question(change):
    said = farm("slurm", "node02", change)
    assert "jonas" in " ".join(said["possible"] + said["people"]) and said["questions"], said


SHUT = {"queues": [("USERS: chem/ jonas", "USERS: mara")]}


def test_lsf_the_people_of_a_queue_get_to_the_files():
    said = farm("lsf", "node02")
    assert names(said) == ["jonas", "oldboy"], said


def test_lsf_nobody_else_gets_in_when_the_queue_is_for_mara():
    said = farm("lsf", "node02", SHUT)
    assert names(said) == [], said


def test_lsf_a_queue_that_is_closed_or_elsewhere_is_no_way():
    assert names(farm("lsf", "node02", {"queues": [("Open:Active", "Closed:Active")]})) == []
    assert names(farm("lsf", "node02", {"queues": [("nodes/ fat01+2", "all ~nodes/")]})) == []


def test_lsf_a_group_that_the_operating_system_knows():
    assert names(farm("lsf", "node02", {"queues": [("USERS: chem/ jonas", "USERS: members/")]})) == ["dana", "guest", "jonas", "oldboy", "pavel"]


def test_lsf_all_but_one():
    said = farm("lsf", "node02", {"queues": [("USERS: chem/ jonas", "USERS: all ~guest")]})
    assert {"jonas", "dana"} <= set(names(said)) and "guest" not in names(said) and "pavel" in " ".join(said["possible"]), said


def test_lsf_lsrun_goes_around_the_queues():
    assert names(farm("lsf", "node02", {**SHUT, "config": [("    LSF_DISABLE_LSRUN=Y\n", "")]})) == ["dana", "guest", "jonas", "oldboy", "pavel"]


def test_lsf_the_administrators():
    """The first one rules the computers of the cluster, a further one may only use every queue. Both get in, nobody else does."""
    said = farm("lsf", "node02", {**SHUT, "cluster_file": [("= lsfadmin", "= dana pavel")]})
    assert names(said) == ["dana", "pavel"], said


def test_lsf_a_group_of_computers_that_nobody_knows_is_a_question():
    said = farm("lsf", "node02", {"host_groups": [("nodes  ", "other  ")]})
    assert "jonas" in " ".join(said["possible"] + said["people"]) and said["questions"], said
