"""Faults that an attacker's review of the newer parts found: each of these said "fine" or "nobody" while somebody got in."""

from __future__ import annotations

import pytest
from test_kube import GROUP, STARTS, facts_of, names, office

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
