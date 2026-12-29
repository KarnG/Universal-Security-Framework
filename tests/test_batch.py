"""Batch systems in the question that matters: a job is a way to files on computers where a person may not sign in."""

from __future__ import annotations

import re

import pytest

from tests.test_storage import CHECKS, MOMENT, facts_of
from usvaf import cases
from usvaf.judging import functions_of
from usvaf.manifest import load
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


# ---- further files with programs that Slurm starts


def _files(**settings) -> dict[str, dict]:
    adapter = load(CHECKS / "slurm")
    raw = adapter.cases["healthy"]["config"]
    for name, value in settings.items():
        raw = re.sub(rf"(?m)^{name}(\s*)= .*$", lambda m, n=name, v=value: f"{n}{m[1]}= {v}", raw)
    return {row["path"]: row for row in functions_of(adapter.source)["read_files"](raw)}


def test_slurm_files_that_name_programs_for_root_are_looked_at():
    assert not any(row["names"] for row in _files().values())
    assert _files(BurstBufferType="burst_buffer/lua")["/etc/slurm/burst_buffer.lua"]["needed"]
    assert "InitScript" in _files(NamespaceType="namespace/tmpfs")["/etc/slurm/job_container.conf"]["names"]
    assert "user_ns_script" in _files(NamespaceType="namespace/linux")["/etc/slurm/namespace.yaml"]["names"]
    assert _files(NodeFeaturesPlugins="node_features/helpers")["/etc/slurm/helpers.conf"]["names"] == "Helper"


def test_slurm_the_helpers_that_the_controller_lists_are_looked_at():
    lines = "\nNode Features Configuration:\nBootTime                = 300\nFeature                 = a1 Helper=/opt/site/helper.sh\n"
    adapter = load(CHECKS / "slurm")
    raw = re.sub(r"(?m)^NodeFeaturesPlugins\s*= .*$", "NodeFeaturesPlugins     = node_features/helpers", adapter.cases["healthy"]["config"])
    raw = raw.replace("\n\nCgroup Support", "\n" + lines + "\nCgroup Support")
    found = {row["path"]: row for row in functions_of(adapter.source)["read_files"](raw)}
    assert found["/opt/site/helper.sh"]["use"] == "root" and "/opt/site" in found and not found["/etc/slurm/helpers.conf"]["names"]


@pytest.mark.parametrize("answer,want", [("644 0 0 f /etc/slurm/job_container.conf\n", "not proved"), ("646 0 0 f /etc/slurm/job_container.conf\n", "fail"), (None, "not proved")])
def test_slurm_programs_that_nobody_saw_are_a_question(answer, want):
    adapter = load(CHECKS / "slurm")
    texts = dict(adapter.cases["healthy"])
    for name in ("config", "files"):
        if name in texts:
            texts[name] = re.sub(r"(?m)^NamespaceType(\s*)= .*$", r"NamespaceType\1= namespace/tmpfs", texts[name])
    texts["stats"] = {**texts["stats"], "/etc/slurm/job_container.conf": answer}
    functions = functions_of(adapter.source)
    assert cases.verdict(adapter, functions, "SLURM-WRITABLE", cases.answers_of(adapter, functions, texts)) == want


@pytest.mark.parametrize(("line", "paths"), [
    ("/opt/lsf/check.sh > /tmp/check.log 2>&1", ["/opt", "/opt/lsf", "/opt/lsf/check.sh"]), ("/bin/sh /home/jonas/check.sh", ["/bin", "/bin/sh", "/home", "/home/jonas", "/home/jonas/check.sh"]),
    ("env LIST=/srv/a.txt /opt/b.sh -x '/srv/c d'", ["/opt", "/opt/b.sh", "/srv", "/srv/a.txt", "/srv/c", "env"])])
def test_lsf_every_file_in_a_line_of_a_queue_counts(line, paths):
    adapter = load(CHECKS / "lsf")
    queues = adapter.cases["healthy"]["queues"].replace("/opt/lsf/scripts/check.sh > /tmp/check.log 2>&1", line)
    assert line in queues
    assert sorted(row["path"] for row in functions_of(adapter.source)["read_scripts"](queues)) == paths
