"""Faults that an attacker's review of the newer parts found: each of these said "fine" or "nobody" while somebody got in."""

from __future__ import annotations

import re
import time

import pytest
import test_hypervisor as hypervisor
import test_network as network
import test_windows as windows
from test_aws import CODE
from test_kube import EXEC, GROUP, LOOKS, STARTS, facts_of, names, office
from test_storage import CHECKS

from usvaf.configs import Mask, lets_everybody
from usvaf.judging import functions_of
from usvaf.reach.names import Computers
from usvaf.reach.tables import Tables
from usvaf.readers import Odd
from usvaf.truth import NotProved

RUN = '"verbs":["create","patch","delete"],"apiGroups":["apps"],"resources":["deployments"]'


def cluster(rules: str) -> list[dict]:
    """The interns get these rules in the whole cluster. What follows for them?"""
    old = '"rules":[{' + RUN
    facts, _ = facts_of("kubernetes", {"cluster_roles": [(old, f'"rules":[{rules},{{"verbs":["get"],"apiGroups":[""],"resources":["pods"]')],
                                       "cluster_bindings": [(f'{GROUP}"platform"}}],"roleRef":{{"apiGroup":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"cluster-admin"', f'{GROUP}"interns"}}],"roleRef":{{"apiGroup":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"run-programs"')]}, {"name": "kube1"})
    return [row for row in facts["admin"] if row["who"] == "interns"]


# ---- Kubernetes: rules for single objects


@pytest.mark.parametrize("verbs", ['"get","patch"', '"*"'])
def test_whoever_changes_one_deployment_starts_any_program_with_it(verbs):
    one = [(RUN, f'"verbs":[{verbs}],"apiGroups":["apps"],"resources":["deployments"],"resourceNames":["report"]')]
    assert names(office({"bindings": [STARTS], "cluster_roles": one})["people"]) == ["jonas"]
    looks = [(RUN, one[0][1].replace(verbs, '"get","create"'))]       # a name is not known yet when something is made, so this gives nothing
    assert office({"bindings": [STARTS], "cluster_roles": looks})["people"] == []


@pytest.mark.parametrize(("rules", "system"), [
    ('{"verbs":["bind"],"apiGroups":["rbac.authorization.k8s.io"],"resources":["clusterroles"],"resourceNames":["cluster-admin"]},{"verbs":["create"],"apiGroups":["rbac.authorization.k8s.io"],"resources":["clusterrolebindings"]}', "kube1"),
    ('{"verbs":["bind"],"apiGroups":["rbac.authorization.k8s.io"],"resources":["clusterroles"],"resourceNames":["view"]},{"verbs":["create"],"apiGroups":["rbac.authorization.k8s.io"],"resources":["clusterrolebindings"]}', None),
    ('{"verbs":["impersonate"],"apiGroups":[""],"resources":["serviceaccounts"],"resourceNames":["clusterrole-aggregation-controller"]}', "kube1"),
    ('{"verbs":["impersonate"],"apiGroups":[""],"resources":["users"],"resourceNames":["kube-apiserver-kubelet-client"]}', "kube1"),
    ('{"verbs":["impersonate"],"apiGroups":[""],"resources":["users"],"resourceNames":["petra"]}', None),
    ('{"verbs":["escalate","update"],"apiGroups":["rbac.authorization.k8s.io"],"resources":["clusterroles"],"resourceNames":["run-programs"]}', "kube1"),
    ('{"verbs":["escalate"],"apiGroups":["rbac.authorization.k8s.io"],"resources":["clusterroles"],"resourceNames":["run-programs"]},{"verbs":["update"],"apiGroups":["rbac.authorization.k8s.io"],"resources":["clusterroles"],"resourceNames":["view"]}', None),
    ('{"verbs":["patch"],"apiGroups":["apps"],"resources":["statefulsets"],"resourceNames":["report-0"]}', "namespace beta of kube1"),
    ('{"verbs":["patch"],"apiGroups":["apps"],"resources":["statefulsets"],"resourceNames":["elsewhere"]}', None),
])
def test_a_right_on_one_name_in_the_whole_cluster(rules, system):
    assert [row["system"] for row in cluster(rules)] == ([system] if system else [])


# ---- lists of addresses on network devices


@pytest.mark.parametrize(("entries", "everybody"), [
    (["permit tcp 10.0.0.0/24 any eq 22", "deny ip any 10.9.0.0/16", "permit ip any any"], True),       # the refusal is about one target only
    (["permit tcp host 10.0.0.1 any", "deny ip any host 10.1.1.1", "permit tcp any any eq 22"], True),
    (["permit tcp 10.0.0.0/24 any eq 22", "deny ip any any log", "permit ip any any"], False),
    (["permit icmp any any", "permit tcp any any established", "permit tcp 10.0.0.0/24 any eq 22", "deny ip any any"], False),       # ping and answers sign nobody in
    (["permit udp any any eq snmp"], True),
])
def test_a_list_is_read_as_the_device_reads_it(entries, everybody):
    assert lets_everybody(entries) is everybody


def test_a_password_for_one_level_is_hidden():
    assert "Planted" not in Mask().line("enable password level 15 Planted1") and "Planted" not in Mask().line("enable secret level 5 0 Planted2")
    text = network.healthy("cisco_ios").replace("\nend", "\nenable password level 15 Planted1\nend")
    assert network.verdict("cisco_ios", "IOS-PASSWORD-READABLE", text) == "fail"


def _judge(name: str, text: str) -> str:
    check = {"junos": "JUN-FROM-EVERYWHERE", "arista_eos": "EOS-FROM-EVERYWHERE"}[name]
    return str(network.judged(name, text)["checks"][check])


def test_a_filter_for_ipv4_does_not_close_ipv6():
    juniper = network.healthy("junos")
    six = juniper.replace("            family inet {\n                address 10.10.0.1/24;\n            }\n", "            family inet {\n                address 10.10.0.1/24;\n            }\n            family inet6 {\n                address 2001:db8::1/64;\n            }\n")
    assert six != juniper and "no filter on lo0" not in _judge("junos", juniper) and "no filter on lo0" in _judge("junos", six)
    arista = network.healthy("arista_eos")
    six = arista.replace("   ip address 10.99.0.15/24\n", "   ip address 10.99.0.15/24\n   ipv6 address 2001:db8::15/64\n")
    assert six != arista and "over IPv6" not in _judge("arista_eos", arista) and "over IPv6" in _judge("arista_eos", six)
    shut = six.replace("   ip access-group MANAGE vrf MGMT in\n", "   ip access-group MANAGE vrf MGMT in\n   ipv6 access-group SIX in\n   ipv6 access-group SIX vrf MGMT in\n")
    shut = shut.replace("      ip access-group MANAGE\n", "      ip access-group MANAGE\n      ipv6 access-group SIX\n").replace("ip access-list standard WATCH", "ipv6 access-list SIX\n   10 permit tcp 2001:db8:99::/64 any eq ssh\n!\nip access-list standard WATCH")
    assert "over IPv6" not in _judge("arista_eos", shut)


# ---- AWS: conditions that name nobody


def _trust(function: str, **row) -> str:
    class Row(dict):
        maybe = dict.get
    try:
        return "good" if CODE[function](Row({"keys": [limit[1] for limit in row["limits"]], **row}), None).good else "bad"
    except NotProved:
        return "not proved"


@pytest.mark.parametrize(("limit", "want"), [
    (["StringEquals", "aws:principalorgid", "o-abc"], "good"), (["ArnLike", "aws:principalarn", "arn:aws:iam::111122223333:role/*"], "good"), (["ForAnyValue:StringLike", "aws:principalorgpaths", "o-abc/r-1/*"], "good"),
    (["ArnLike", "aws:principalarn", "arn:aws:iam::*:role/deploy"], "not proved"),        # anybody makes a role with this name in an account of their own
    (["ForAllValues:StringEquals", "aws:principalorgid", "o-abc"], "not proved"),          # fits when the caller is in no organization at all
    (["StringLike", "aws:principalorgid", "o-*"], "not proved"),
])
def test_a_role_for_everybody_with_a_condition(limit, want):
    assert _trust("aws_trust_anybody", kind="anybody", who="*", limits=[limit]) == want


def test_an_external_id_that_may_be_anything():
    row = {"kind": "foreign", "who": "arn:aws:iam::444455556666:root"}
    assert _trust("aws_trust_foreign", **row, limits=[["StringEquals", "sts:externalid", "example-7311"]]) == "good"
    assert _trust("aws_trust_foreign", **row, limits=[["StringLike", "sts:externalid", "*"]]) == "bad"
    assert _trust("aws_trust_foreign", **row, limits=[["Bool", "aws:multifactorauthpresent", "false"]]) == "bad"


@pytest.mark.parametrize(("operator", "value", "want"), [
    ("StringLike", "repo:acme/*", "good"), ("StringEquals", "repo:acme/x:ref:refs/heads/main", "good"),
    ("StringLike", "repo:acme*", "bad"), ("StringLike", "repo:acme*/deploy:*", "bad"),        # acme-evil/deploy
    ("StringNotEquals", "repo:acme/x:ref:refs/heads/main", "not proved"), ("Null", "false", "not proved"),
])
def test_a_token_of_a_sign_in_system_for_the_whole_world(operator, value, want):
    host = "token.actions.githubusercontent.com"
    assert _trust("aws_trust_token", kind="sign-in system", who=f"arn:aws:iam::111122223333:oidc-provider/{host}", limits=[[operator, f"{host}:sub", value]]) == want


# ---- names and addresses that two products write in two ways


@pytest.mark.parametrize("who", ["CORP/jonas", "CORP/Jonas", "CORP/JONAS"])
def test_windows_writes_names_with_capitals_and_the_directory_does_not(who):
    joined = '{"group": "Administrators", "group_sid": "S-1-5-32-544", "who": "WinNT://%s", "sid": "S-1-5-21-700-800-900-2002", "kind": "User"},\n' % who
    assert windows.names(windows.office({**windows.CLOSED, "members": [(windows.MEMBER, joined + windows.MEMBER)]})["people"]) == {"jonas"}


def _found(hosts: list[dict], name: str) -> tuple[str, Tables]:
    tables = Tables({"host": [{"names": [], "at": one["host"], **one} for one in hosts]})
    return Computers(tables).find(name), tables


def test_a_cloud_writes_an_ipv6_address_in_the_long_way():
    hosts = [{"host": "db1", "addresses": ["2001:db8::5", "10.0.0.5"]}, {"host": "vm-7", "addresses": ["2001:0DB8:0:0:0:0:0:5"], "told": True}]
    assert _found(hosts, "vm-7")[0] == "db1" and _found(hosts[:1], "2001:0DB8:0::5")[0] == "db1" and _found(hosts[:1], "::ffff:10.0.0.5")[0] == "db1"


def test_an_address_that_moves_between_two_servers_hides_neither_from_the_hypervisor():
    """10.0.0.100 was on db1 when db1 was read, and on db2 a minute later. The cloud says the same about the second machine."""
    read = [{"host": "db1", "addresses": ["10.0.0.5", "10.0.0.100"]}, {"host": "db2", "addresses": ["10.0.0.6", "10.0.0.100"]}]
    assert _found([*read, {"host": "vm-2", "addresses": ["10.0.0.6", "10.0.0.100"], "told": True}], "vm-2")[0] == "db2"
    found, tables = _found([*read, {"host": "vm-3", "addresses": ["10.0.0.5", "10.0.0.6"], "told": True}], "vm-3")
    assert found == "vm-3" and "addresses that two machines have" in tables.loose       # nobody knows which one it is, and that is said


def test_a_second_cluster_with_the_same_name_for_a_node_changes_nothing_that_was_read():
    read = {"host": "node1", "addresses": ["10.0.0.11"], "own_accounts_only": True}
    tables = Tables({"host": [{"at": "node1", "names": [], **read}, {"at": "kube2", "host": "node1", "names": [], "addresses": ["10.9.0.11"], "told": True}]})
    computers = Computers(tables)
    assert computers.rows["node1"]["own_accounts_only"] is True and computers.find("10.9.0.11") == "node1"
    assert "names that two computers claim" in tables.loose and "node1" in computers.doubtful


# ---- vCenter, and the two files that somebody else writes


@pytest.mark.parametrize("right", ["VApp.Export", "VirtualMachine.Provisioning.GetVmFiles"])
def test_vcenter_rights_that_hand_out_the_disks(right):
    """Exporting a machine, and downloading its files, are rights of their own. What counts on the storage is in test_weak_points."""
    weak = {"on_folder": [("CORP\\\\developers", "CORP\\\\everybody")], "in_folder": [('"vm": "vm-32", "name": "wiki"', '"vm": "vm-31", "name": "files1"')]}
    given = {**weak, "roles": [('"System.View", "VirtualMachine.Interact.PowerOn", "VirtualMachine.Interact.Reset"]', f'"System.View", "{right}"]')]}
    assert "jonas" not in hypervisor.names(hypervisor.office("vcenter", change=weak, administrators=hypervisor.VC))
    assert "jonas" in hypervisor.names(hypervisor.office("vcenter", change=given, administrators=hypervisor.VC))


def test_a_remark_without_an_end_does_not_hold_up_the_reader():
    with pytest.raises(Odd, match="not closed"):
        network.FUNCTIONS["junos"]["read_config"](network.healthy("junos") + "\n" + "/* " * 20_000)       # took minutes with a larger one before


def test_the_windows_script_opens_no_path_on_another_computer():
    script = (network.CHECKS.parent / "scripts" / "windows-evidence.ps1").read_text(encoding="utf-8")
    pattern = re.search(r"if \(\$Path -match '([^']+)'\)", script)[1]
    assert all(re.search(pattern, path) for path in ("\\\\files\\x", "//files/x", "\\/files\\x", "\\??\\UNC\\files\\x", "\\\\?\\UNC\\files\\x")) and not re.search(pattern, "C:\\Windows")


ROOT_IN_REPORT = ('"image":"registry.example/report:1.0"', '"image":"registry.example/report:1.0","securityContext":{"runAsUser":0}')
INSIDE = {"bindings": [LOOKS], "roles": [EXEC]}      # interns may open a shell in the pod of beta


@pytest.mark.parametrize("change", [
    {"pods": [ROOT_IN_REPORT], "volumes": [('"namespace":"beta","name":"files"', '"namespace":"beta","name":"older"')]},
    {"pods": [ROOT_IN_REPORT, ('"volumes":[{"name":"files","persistentVolumeClaim":{"claimName":"files"}},{"name":"kube', '"volumes":[{"name":"files","ephemeral":{"volumeClaimTemplate":{"spec":{}}}},{"name":"kube')]}])
def test_a_folder_that_a_pod_has_open_and_nobody_can_name_is_a_question(change):
    """The pod runs with a folder, but none of the volumes says that it belongs to it."""
    said = office({**INSIDE, **change}, "beta")
    assert names(said["possible"]) == ["jonas"], said


def test_a_folder_that_a_pod_makes_for_itself_is_followed_to_its_volume():
    own = [('"volumes":[{"name":"files","persistentVolumeClaim":{"claimName":"files"}},{"name":"kube', '"volumes":[{"name":"files","ephemeral":{"volumeClaimTemplate":{"spec":{}}}},{"name":"kube')]
    said = office({**INSIDE, "pods": [ROOT_IN_REPORT, *own], "volumes": [('"namespace":"beta","name":"files"', '"namespace":"beta","name":"report-0-files"')]}, "beta")
    assert names(said["people"]) == ["jonas"], said


def test_a_long_release_number_does_not_hold_up_the_judge():
    long = "25.05.1" + "a" * 26 + "!"
    begun = time.monotonic()
    with pytest.raises(NotProved):
        functions_of((CHECKS / "slurm" / "checks.py").read_text())["slurm_version"]({"SLURM_VERSION": long}, None)
    assert time.monotonic() - begun < 1


def test_many_spaces_do_not_hold_up_the_reader_of_settings():
    begun = time.monotonic()
    read = functions_of((CHECKS / "libvirt" / "checks.py").read_text())["read_settings"]
    assert read(f'/etc/libvirt/libvirtd.conf:auth_tcp = "{" " * 30000}none"  \n')[0]["value"].strip() == "none"
    assert time.monotonic() - begun < 1
