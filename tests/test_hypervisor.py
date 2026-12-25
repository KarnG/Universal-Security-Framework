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

def test_proxmox_a_role_that_nobody_knows_is_a_question_and_not_silence():
    """The list of roles is there but does not name one that somebody has. Then nobody knows who rules the machines."""
    said = office("proxmox", change=reads_as("Night shift"), administrators=OURS)
    assert said["people"] == [] and "jonas" in " ".join(said["possible"]), said


# ---- VMware vCenter

VC = ("account:Administrator@vsphere.local at vc1", "group:vm-admins")


def test_vcenter_nobody_else_gets_in_but_global_permissions_stay_a_question():
    said = office("vcenter", administrators=VC)
    assert said["people"] == [] and any("Global permissions" in q["question"] for q in said["questions"]), said


def test_vcenter_the_administrators_are_named_when_they_stand_on_no_list():
    assert names(office("vcenter", administrators=VC[:1])) == ["dana"]


def test_vcenter_everybody_of_a_folder_with_a_strong_role():
    """The file server lies in the folder `storage`. The developers rule the folder `test` only."""
    strong = [('"group": true, "roleId": 501', '"group": true, "roleId": 502'), ("CORP\\\\developers", "CORP\\\\everybody")]
    said = office("vcenter", change={"on_folder": strong}, administrators=VC)
    assert said["people"] == [], said
    moved = {"in_folder": [('[{"memory_size_MiB": 8192, "vm": "vm-32", "name": "wiki"', '[{"memory_size_MiB": 8192, "vm": "vm-31", "name": "files1", "power_state": "POWERED_ON", "cpu_count": 4}, {"memory_size_MiB": 8192, "vm": "vm-32", "name": "wiki"')]}
    said = office("vcenter", change={"on_folder": strong, **moved}, administrators=VC)
    assert names(said) == ["jonas"], said


def test_vcenter_a_weak_role_opens_nothing():
    weak = {"on_folder": [("CORP\\\\developers", "CORP\\\\everybody")], "in_folder": [('"vm": "vm-32", "name": "wiki"', '"vm": "vm-31", "name": "files1"')]}
    assert office("vcenter", change=weak, administrators=VC)["people"] == []


@pytest.mark.parametrize("table", ["on_vm", "on_host", "on_cluster", "on_datacenter"])
def test_vcenter_rights_on_any_step_of_the_way_count(table):
    entry = '[{"entity": {"type": "x", "value": "x"}, "principal": "CORP\\\\everybody", "group": true, "roleId": 502, "propagate": true}]'
    said = office("vcenter", change={table: [("[]", entry)]}, administrators=VC)
    assert names(said) == ["jonas"], said


def test_vcenter_the_nearest_entry_for_the_same_name_decides():
    """The group rules everything from the top, and has no access to the folder that holds the file server. The way over the host stays open, so it is closed there too."""
    top = {"on_root": [("CORP\\\\scan\", \"group\": false, \"roleId\": -2", "CORP\\\\everybody\", \"group\": true, \"roleId\": 502")]}
    assert names(office("vcenter", change=top, administrators=VC)) == ["jonas"]
    shut = '[{"entity": {"type": "x", "value": "x"}, "principal": "CORP\\\\everybody", "group": true, "roleId": -5, "propagate": true}]'
    assert names(office("vcenter", change={**top, "on_vm": [("[]", shut)]}, administrators=VC)) == []


def test_vcenter_a_card_that_the_machine_makes_for_itself_is_no_address():
    said = office("vcenter", address="172.18.0.1", administrators=VC[:1])
    assert said["people"] == [], said


def test_vcenter_the_second_card_of_the_file_server_counts():
    assert names(office("vcenter", address="10.21.0.31", administrators=VC[:1])) == ["dana"]


def test_vcenter_a_machine_without_tools_is_a_question():
    silent = {"guests": [("10.20.0.31", "127.0.0.1")], "cards": [("10.20.0.31", "127.0.0.1"), ("10.21.0.31", "127.0.0.1")]}
    said = office("vcenter", change=silent, administrators=VC[:1])
    assert said["people"] == [] and "dana" in " ".join(said["possible"]), said


# ---- KVM with libvirt


def kvm(members: tuple = (), **more) -> dict:
    """The server kvm1, where Jonas and Dana may sign in like everybody else."""
    here = {"at": "kvm1"}
    group = [{**here, "realm": "host:kvm1", "name": "libvirt", "gid": 114}]
    rows = {"host": [{**here, "host": "kvm1", "names": [], "addresses": ["10.20.0.12"]}], "ssh_rule": [{**here, "host": "kvm1", "password": True, "key": True, "root": "no"}], "group": group,
            "member": [{**here, "realm": "host:kvm1", "group": "libvirt", "who": who, "kind": "account"} for who in members], "asked": [{"way": way, "about": "kvm1", "state": "asked"} for way in ("sudo_keys", "client_root")]}
    return office("libvirt", **rows, **more)


def test_libvirt_nobody_else_gets_in():
    said = kvm()
    assert said["people"] == [], said


def test_libvirt_whoever_is_in_its_group_reads_every_machine():
    assert names(kvm(("jonas",))) == ["jonas"]


def test_libvirt_a_door_for_everybody():
    assert names(kvm(change={"sockets": [("770 libvirt libvirt-sock", "777 root libvirt-sock")]})) == ["dana", "jonas"]


def test_libvirt_polkit_lets_the_group_of_its_rule_in():
    change = {"sockets": [("770 libvirt libvirt-sock", "777 root libvirt-sock")], "settings": [('auth_unix_rw = "none"', 'auth_unix_rw = "polkit"')]}
    assert names(kvm(("jonas",), change=change)) == ["jonas"] and kvm(change=change)["people"] == []
    said = kvm(change={**change, "rules": [('subject.isInGroup("libvirt")) {', "subject.active) {")]})
    assert said["people"] == [] and "jonas" in " ".join(said["possible"]), said


def test_libvirt_an_open_port_without_a_password_lets_the_whole_network_in():
    port = [("127.16.0.20:5900", "10.20.0.12:16509")]
    assert kvm(change={"listening": port})["people"] == []
    assert names(kvm(change={"listening": port, "settings": [('auth_unix_rw = "none"', 'auth_unix_rw = "none"\n/etc/libvirt/libvirtd.conf:auth_tcp = "none"')]})) == ["dana", "jonas"]
