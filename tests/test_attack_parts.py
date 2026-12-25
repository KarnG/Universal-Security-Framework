"""Faults that an attacker's review of the newer parts found: each of these said "fine" or "nobody" while somebody got in."""

from __future__ import annotations

import pytest
import test_network as network
from test_aws import CODE
from test_kube import GROUP, STARTS, facts_of, names, office

from usvaf.configs import Mask, lets_everybody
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
