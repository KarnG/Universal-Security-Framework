"""The machines below the machines: who rules a hypervisor, a backup or a management controller reads the files of a server that stands on it."""

from __future__ import annotations


import pytest

from test_storage import CHECKS, MOMENT, facts_of

from usvaf import cases
from usvaf.manifest import load
from usvaf.reach import answer
from usvaf.reach.tables import Tables

ADDRESS = "10.20.0.31"      # of the file server, which every healthy example knows as one of its machines
SMITH = {"mara": 2001, "jonas": 2002, "dana": 2003}


def office(name: str, *, server: str = "nas-a", address: str = ADDRESS, change: dict | None = None, ways: dict | None = None, administrators: tuple = (), **more) -> dict:
    """A file server with the projects, known to the others by its address alone. Mara may read project alpha, Jonas and Dana may not. Dana looks after the hypervisor."""
    facts, asked_ways = facts_of(name, change)
    assert not {"rows that could not be used", "unknown tables"} & set(Tables(facts).loose)
    system = cases.target_of(load(CHECKS / name))["name"]
    here = {"at": server}
    facts["host"].append({**here, "host": server, "names": [], "addresses": [address], "serves_files": True})
    facts["account"] += [{"at": "dir1", "realm": "dir:dc=corp,dc=example", "name": n, "uid": u, "gid": 100, "person": True, "shell": True, "active": True} for n, u in SMITH.items()]
    facts["group"] += [{"at": "dir1", "realm": "dir:dc=corp,dc=example", "name": n, "gid": g} for n, g in (("alpha", 3001), ("vm-admins", 3002), ("everybody", 3003))]
    facts["member"] += [{"at": "dir1", "realm": "dir:dc=corp,dc=example", "group": g, "who": w, "kind": "account"} for g, w in (("alpha", "mara"), ("vm-admins", "dana"), ("everybody", "jonas"), ("everybody", "dana"), ("everybody", "mara"))]
    facts["ssh_rule"].append({**here, "host": server, "password": True, "key": True, "root": "no"})
    facts["rights"] += [{**here, "place": f"{server}:/projects", "uid": 0, "gid": 0, "mode": 0o755}, {**here, "place": f"{server}:/projects/alpha", "uid": 0, "gid": 3001, "mode": 0o2770}]
    facts["asked"] += [{"way": way, "about": system, "state": "no" if why else "asked", "why": why or None} for way, why in asked_ways.items()]
    facts["asked"] += [{"way": way, "about": server, "state": "asked"} for way in ("sudo_keys", "client_root", "nfs", "hypervisor", "management_controller", "backup")]
    for table, rows in more.items():
        facts[table] += rows
    return answer(facts, {"data": [{"id": "alpha", "places": [f"{server}:/projects/alpha"], "may": ["group:alpha"]}], "administrators": list(administrators)}, MOMENT)["data"][0]


def names(said: dict) -> list[str]:
    return sorted(who.partition(" ")[0] for who in said["people"])


# ---- Proxmox VE

OURS = ("account:root@pam at pve1", "account:mara@pve at pve1")


def reads_as(role: str, *more: tuple) -> dict:
    return {"acl": [('"ugid": "jonas@corp", "roleid": "PVEAuditor"', f'"ugid": "jonas@corp", "roleid": "{role}"'), *more]}


def test_proxmox_nobody_else_gets_in():
    said = office("proxmox", administrators=OURS)
    assert said["people"] == [], said


def test_proxmox_whoever_rules_the_machine_reads_its_files():
    said = office("proxmox", change=reads_as("PVEVMAdmin"), administrators=OURS)
    assert names(said) == ["jonas"] and "10.20.0.31" not in str(said["people"]), said


def test_proxmox_a_person_with_the_smaller_role_reads_files_through_the_agent():
    assert names(office("proxmox", change=reads_as("PVEVMUser"), administrators=OURS)) == ["jonas"]


def test_proxmox_whoever_may_fill_groups_makes_himself_an_administrator():
    assert names(office("proxmox", change=reads_as("PVEUserAdmin"), administrators=OURS)) == ["jonas"]


def test_proxmox_a_group_of_the_directory():
    change = {"users": [('"groups": "", "realm-type": "ad"', '"groups": "admins", "realm-type": "ad"')], "acl": [(', {"path": "/", "type": "user", "ugid": "jonas@corp", "roleid": "PVEAuditor", "propagate": 1}', "")]}
    assert names(office("proxmox", change=change, administrators=OURS)) == ["jonas"]


def test_proxmox_an_entry_for_the_person_counts_before_the_group():
    change = {"users": [('"groups": "", "realm-type": "ad"', '"groups": "admins", "realm-type": "ad"')]}
    assert office("proxmox", change=change, administrators=OURS)["people"] == []


@pytest.mark.parametrize("path, gets_in", [("/vms/100", True), ("/pool/prod", True), ("/vms/101", False), ("/pool/test", False), ("/storage", False)])
def test_proxmox_rights_over_one_machine_open_that_machine_only(path, gets_in):
    extra = f'{{"data": [{{"path": "{path}", "type": "user", "ugid": "jonas@corp", "roleid": "PVEVMAdmin", "propagate": 1}}, '
    said = office("proxmox", change={"acl": [('{"data": [', extra)]}, administrators=OURS)
    assert names(said) == (["jonas"] if gets_in else []), said


def test_proxmox_no_access_on_the_machine_closes_the_way():
    extra = '{"data": [{"path": "/vms/100", "type": "user", "ugid": "jonas@corp", "roleid": "NoAccess", "propagate": 1}, '
    said = office("proxmox", change=reads_as("PVEVMAdmin", ('{"data": [', extra)), administrators=OURS)
    assert said["people"] == [], said


def test_proxmox_an_account_that_is_switched_off_or_ended():
    for old, new in (('"userid": "jonas@corp", "enable": 1', '"userid": "jonas@corp", "enable": 0'), ('"userid": "jonas@corp", "enable": 1, "expire": 0', '"userid": "jonas@corp", "enable": 1, "expire": 1700000000')):
        assert office("proxmox", change={**reads_as("PVEVMAdmin"), "users": [(old, new)]}, administrators=OURS)["people"] == []


def test_proxmox_the_bridge_inside_a_guest_is_nobody_elses_address():
    """The guest has a docker0 with 172.17.0.1, like many other computers."""
    said = office("proxmox", address="172.17.0.1", change=reads_as("PVEVMAdmin"), administrators=OURS)
    assert said["people"] == [], said


def test_proxmox_a_guest_that_does_not_say_its_address_is_a_question():
    said = office("proxmox", change={**reads_as("PVEVMAdmin"), "agents": [('"ip-address": "10.20.0.31"', '"ip-address": "fe80::1"')]}, administrators=OURS)
    assert said["people"] == [] and "jonas" in " ".join(said["possible"]), said


def test_proxmox_root_on_one_node_rules_the_guests_of_the_others():
    rule = {"at": "pve-b", "host": "pve-b", "who": "jonas", "kind": "account", "as": "root", "password": True, "full": True, "rule": "jonas: (ALL) ALL"}
    login = {"at": "pve-b", "host": "pve-b", "password": True, "key": True, "root": "no"}
    said = office("proxmox", administrators=OURS, becomes=[rule], ssh_rule=[login], host=[{"at": "pve-b", "host": "pve-b", "names": [], "addresses": ["10.20.0.12"]}])
    assert names(said) == ["jonas"], said
