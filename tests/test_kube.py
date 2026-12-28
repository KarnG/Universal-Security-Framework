"""Kubernetes in the question that matters: who gets at files and nodes through pods. The answers are those of a real API server with invented objects."""

from __future__ import annotations

import json
import re

import pytest
import yaml
from test_storage import CHECKS, MOMENT, facts_of

from usvaf.judging import functions_of
from usvaf.manifest import load
from usvaf.reach import answer
from usvaf.reach.tables import Tables

GROUP = '"kind":"Group","apiGroup":"rbac.authorization.k8s.io","name":'
REPORT = '"subjects":[{"kind":"ServiceAccount","name":"report","namespace":"beta"}],"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"Role","name":"look"}'
STARTS = (REPORT, f'"subjects":[{{{GROUP}"interns"}}],"roleRef":{{"apiGroup":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"run-programs"}}')      # interns may start pods in beta
LOOKS = (REPORT, f'"subjects":[{{{GROUP}"interns"}}],"roleRef":{{"apiGroup":"rbac.authorization.k8s.io","kind":"Role","name":"look"}}')
EXEC = ('"verbs":["get","list"],"apiGroups":[""],"resources":["pods","pods/log"]', '"verbs":["create"],"apiGroups":[""],"resources":["pods/exec"]')
BETA = '"pod-security.kubernetes.io/enforce":"baseline"'
WEBHOOK = ('"namespaceSelector":{"matchLabels":{"images":"checked"}}', '"namespaceSelector":{}')
EVERYWHERE = '"rules":[{"verbs":["*"],"apiGroups":["*"],"resources":["*"]},{"verbs":["*"],"nonResourceURLs":["*"]}]'


def office(change: dict | None = None, data: str = "alpha", also: dict | None = None) -> dict:
    """The storage `nas1` lets only the two nodes of the cluster mount the projects. Mara is in the group alpha, Jonas is an intern."""
    facts, ways = facts_of("kubernetes", change, {"name": "kube1"})
    corp, store = {"at": "dir1", "realm": "dir:dc=corp,dc=example"}, {"at": "nas1"}
    facts["host"] += [{"at": "kube1", "host": "kube1", "names": [], "addresses": ["10.20.0.10"]}, {**store, "host": "nas1", "names": [], "addresses": ["10.20.0.5"], "serves_files": True}]
    facts["account"] += [{**corp, "name": n, "uid": u, "gid": 100, "person": True, "shell": True, "active": True} for n, u in (("mara", 2001), ("jonas", 2002), ("petra", 2003))]
    facts["group"] += [{**corp, "name": n, "gid": g} for n, g in (("alpha", 3001), ("interns", 3002), ("platform", 3003))]
    facts["member"] += [{**corp, "group": g, "who": w, "kind": "account"} for g, w in (("alpha", "mara"), ("interns", "jonas"), ("platform", "petra"))]
    facts["volume"].append({**store, "place": "nas1:/projects", "export": "projects", "snapshots_visible": False})
    facts["export"].append({**store, "server": "nas1", "export": "projects", "order": 1, "clients": ["10.20.0.11", "10.20.0.12"], "read": ["sys"], "write": ["sys"], "root": False})
    facts["rights"] += [{**store, "place": f"nas1:/projects{p}", "uid": 0, "gid": g, "mode": m} for p, g, m in (("", 0, 0o755), ("/alpha", 3001, 0o2770), ("/beta", 3009, 0o2770))]
    facts["asked"] += [{"way": way, "about": about, "state": "no" if why else "asked", "why": why or None} for way, why in ways.items() for about in ("kube1", "node1", "node2")]
    facts["asked"] += [{"way": way, "about": about, "state": "none"} for about in ("kube1", "node1", "node2", "nas1", "10.20.0.11", "10.20.0.12") for way in ("client_root", "sudo_keys", "nfs")]
    for table, rows in (also or {}).items():
        facts[table] += rows
    return answer(facts, {"data": [{"id": data, "places": [f"nas1:/projects/{data}"], "may": ["group:alpha"]}], "administrators": ["group:platform", "account:system:masters at kube1"]}, MOMENT)["data"][0]


def names(many: list[str]) -> list[str]:
    return [who.partition(" ")[0] for who in many]


def test_the_facts_can_be_used():
    facts, ways = facts_of("kubernetes")
    assert not Tables(facts).loose and not any(ways.values())


def test_nobody_else_gets_in():
    said = office()
    assert said["people"] == [] and said["possible"] == [], said
    assert "petra" in names(said["administrators"]), said      # the cluster holds the nodes, and the nodes may mount the files


def test_whoever_starts_pods_in_a_namespace_has_its_volumes():
    said = office({"bindings": [(f'{GROUP}"alpha"', f'{GROUP}"interns"')]})
    assert names(said["people"]) == ["jonas"], said
    assert office({"bindings": [(f'{GROUP}"alpha"', f'{GROUP}"interns"')], "cluster_roles": [('"verbs":["create","patch","delete"]', '"verbs":["get"]')]})["people"] == []


def test_baseline_does_not_stop_a_volume_over_nfs():
    """The folder of alpha belongs to another namespace. A pod in beta may still name it, because the storage only knows the node."""
    assert names(office({"bindings": [STARTS]})["people"]) == ["jonas"]
    said = office({"bindings": [STARTS], "namespaces": [(BETA, BETA.replace("baseline", "restricted"))]})
    assert said["people"] == [] and said["possible"] == [], said


def test_root_on_the_node_through_a_privileged_pod():
    """No pod uses the folder of alpha here, so only root on the node leads there."""
    elsewhere = [('"nfs":{"server":"nas1","path":"/projects/alpha"}', '"nfs":{"server":"nas9","path":"/other"}')]
    strong = {"bindings": [STARTS], "volumes": elsewhere, "namespaces": [(BETA, BETA.replace("baseline", "privileged"))]}
    assert names(office(strong)["people"]) == ["jonas"]
    said = office({**strong, "namespaces": [("," + BETA, "")], "validating": [WEBHOOK]})     # no label, and a webhook that may refuse such pods
    assert said["people"] == [] and names(said["possible"]) == ["jonas"], said
    said = office({**strong, "namespaces": [(BETA, BETA.replace("baseline", "restricted"))]})
    assert said["people"] == [] and said["possible"] == [], said


def test_a_program_in_a_running_pod_opens_what_the_pod_opens():
    into = {"bindings": [LOOKS], "roles": [EXEC]}
    said = office(into, "beta")
    assert said["people"] == [] and names(said["possible"]) == ["jonas"], said       # the image decides which user it is
    root = {**into, "pods": [('"image":"registry.example/report:1.0"', '"image":"registry.example/report:1.0","securityContext":{"runAsUser":0}')]}
    assert names(office(root, "beta")["people"]) == ["jonas"]
    assert office(root, "alpha")["people"] == []
    assert office({"bindings": [LOOKS]}, "beta")["people"] == []


def test_a_part_of_a_volume_is_only_this_part():
    part = {"bindings": [LOOKS], "roles": [EXEC], "pods": [('"image":"registry.example/report:1.0"', '"image":"registry.example/report:1.0","securityContext":{"runAsUser":0}'), ('"mountPath":"/files"', '"mountPath":"/files","subPath":"public"')]}
    facts, _ = facts_of("kubernetes", part)
    assert [row["places"] for row in facts["runs"] if row["system"].endswith("(running pods)")] == [["nas1:/projects/beta/public"]]


def test_a_folder_of_the_node_may_be_a_mounted_one():
    pod = {"bindings": [LOOKS], "roles": [EXEC], "pods": [('"image":"registry.example/report:1.0"', '"image":"registry.example/report:1.0","securityContext":{"runAsUser":0}'),
           ('"volumes":[{"name":"files","persistentVolumeClaim":{"claimName":"files"}},{"name":"kube', '"volumes":[{"name":"files","hostPath":{"path":"/data/alpha","type":""}},{"name":"kube')]}
    assert office(pod)["people"] == []
    mounted = {"mount": [{"host": "node2", "at": "/data", "place": "nas1:/projects", "how": "always"}]}
    assert names(office(pod, also=mounted)["people"]) == ["jonas"]


CSI = '"csi":{"driver":"nfs.csi.k8s.io","volumeHandle":"nas1#projects/beta#","volumeAttributes":{"server":"nas1","share":"/projects/beta"}}'


def _nodes(change: dict) -> list[dict]:
    facts, _ = facts_of("kubernetes", change, {"name": "kube1"})
    return [row for row in facts["runs"] if "beta" in row["system"] and row["hosts"]]


@pytest.mark.parametrize("path,level,sure", [("/", "baseline", True), ("/etc/", "baseline", True), ("/", "restricted", False), ("/mnt/data", "restricted", None), ("/var/lib/rancher/k3s/storage/pvc-39526677-db52-4a30-9f14-f2ec1cc73bd3_beta_files", "restricted", None)])
def test_who_starts_pods_gets_the_node_through_a_claim(path, level, sure):
    """`baseline` stops a pod that names a folder of the node itself. It lets a claim through, whatever lies behind it."""
    rows = [row for row in _nodes({"bindings": [STARTS], "volumes": [(CSI, f'"hostPath":{{"path":"{path}","type":""}}')], "namespaces": [(BETA, BETA.replace("baseline", level))]}) if "over NFS" not in row.get("gap", "")]
    assert [("gap" not in row) for row in rows] == ([] if sure is None else [sure]), rows


def test_a_program_in_a_running_pod_gets_the_node_through_a_claim():
    change = {"bindings": [LOOKS], "roles": [EXEC], "volumes": [(CSI, '"hostPath":{"path":"/","type":""}')], "pods": [('"image":"registry.example/report:1.0"', '"image":"registry.example/report:1.0","securityContext":{"runAsUser":0}')]}
    assert [(row["hosts"], "gap" in row) for row in _nodes(change)] == [(["node2"], False)]
    assert _nodes({**change, "volumes": [(CSI, '"local":{"path":"/mnt/disks/ssd1"}')]}) == []


def _judged(check: str, change: dict, spaces: str = "") -> str:
    from usvaf import cases

    adapter = load(CHECKS / "kubernetes")
    texts = adapter.cases["healthy"]
    for question, pair in change.items():
        texts = cases.changed(texts, {question: pair})
    if spaces:
        texts = {name: raw.replace('"namespace":"beta"', f'"namespace":"{spaces}"').replace('"name":"beta"', f'"name":"{spaces}"') for name, raw in texts.items()}
    functions = functions_of(adapter.source)
    return cases.verdict(adapter, functions, check, cases.answers_of(adapter, functions, texts))


STRONG = ('"name":"report","image"', '"name":"report","securityContext":{"privileged":true},"image"')
OPENSHIFT = ('"name":"apps"', '"name":"config.openshift.io"')


@pytest.mark.parametrize("space,more,want", [("cattle-mine", {}, "fail"), ("cattle-monitoring-system", {}, "pass"), ("openshift-mine", {}, "fail"), ("openshift-ingress", {"groups": OPENSHIFT}, "pass")])
def test_a_name_that_only_begins_like_a_part_of_the_cluster_is_none(space, more, want):
    assert _judged("K8S-POD-ROOT", {"pods": STRONG, **more}, space) == want


def test_a_file_with_keys_that_nobody_can_read_is_a_question():
    assert _judged("K8S-SECRETS-PLAIN", {}) == "not proved"


def test_a_volume_that_does_not_say_where_it_lies_is_a_question():
    """Many makers of storage only write a number of their own. Nobody may take that for nothing."""
    maker = [('"csi":{"driver":"nfs.csi.k8s.io","volumeHandle":"nas1#projects/beta#","volumeAttributes":{"server":"nas1","share":"/projects/beta"}}', '"csi":{"driver":"csi.trident.netapp.io","volumeHandle":"pvc-1","volumeAttributes":{"protocol":"file"}}')]
    closed = [(BETA, BETA.replace("baseline", "restricted"))]
    said = office({"bindings": [STARTS], "volumes": maker, "namespaces": closed})
    assert said["people"] == [] and names(said["possible"]) == ["jonas"] and any("csi.trident.netapp.io" in q["question"] for q in said["questions"]), said
    disk = [(maker[0][0], maker[0][1].replace("csi.trident.netapp.io", "ebs.csi.aws.com"))]
    assert office({"bindings": [STARTS], "volumes": disk, "namespaces": closed})["possible"] == []


def test_a_volume_with_a_folder_of_its_own():
    made = [('"volumeAttributes":{"server":"nas1","share":"/projects/beta"}', '"volumeAttributes":{"server":"nas1","share":"/","subDir":"projects/beta"}')]
    assert names(office({"bindings": [STARTS], "volumes": made, "namespaces": [(BETA, BETA.replace("baseline", "restricted"))]}, "beta")["people"]) == ["jonas"]


def test_the_account_of_a_program_leads_further():
    """Interns may start pods in alpha, and a program there has the whole cluster."""
    chain = {"bindings": [(f'{GROUP}"alpha"', f'{GROUP}"interns"')], "cluster_bindings": [(f'{GROUP}"platform"', '"kind":"ServiceAccount","name":"web","namespace":"alpha"')]}
    facts, _ = facts_of("kubernetes", chain, {"name": "kube1"})
    led = [row for row in facts["admin"] if row["system"] == "kube1" and row["who"] == "interns"]
    assert len(led) == 1 and "service account web" in led[0]["how"], facts["admin"]


@pytest.mark.parametrize(("rules", "leads"), [
    ('{"verbs":["get"],"apiGroups":[""],"resources":["nodes/proxy"]}', True), ('{"verbs":["create"],"apiGroups":[""],"resources":["pods/exec"]}', True), ('{"verbs":["get"],"apiGroups":[""],"resources":["pods/exec"]}', False),
    ('{"verbs":["create"],"apiGroups":[""],"resources":["serviceaccounts/token"]}', True), ('{"verbs":["impersonate"],"apiGroups":[""],"resources":["users"]}', True), ('{"verbs":["impersonate"],"apiGroups":[""],"resources":["users"],"resourceNames":["mara"]}', False),
    ('{"verbs":["escalate","patch"],"apiGroups":["rbac.authorization.k8s.io"],"resources":["clusterroles"]}', True), ('{"verbs":["escalate"],"apiGroups":["rbac.authorization.k8s.io"],"resources":["clusterroles"]}', False),
    ('{"verbs":["bind"],"apiGroups":["rbac.authorization.k8s.io"],"resources":["clusterroles"]},{"verbs":["create"],"apiGroups":["rbac.authorization.k8s.io"],"resources":["clusterrolebindings"]}', True),
    ('{"verbs":["*"],"apiGroups":["batch"],"resources":["*"]}', True), ('{"verbs":["*"],"apiGroups":["policy"],"resources":["*"]}', False), ('{"verbs":["get","list"],"apiGroups":["*"],"resources":["*"]}', True), ('{"verbs":["create","list"],"apiGroups":[""],"resources":["secrets"]}', True),
    ('{"verbs":["get","list"],"apiGroups":[""],"resources":["secrets"]}', False), ('{"verbs":["patch"],"apiGroups":["admissionregistration.k8s.io"],"resources":["mutatingwebhookconfigurations"]}', True),
    ('{"verbs":["update"],"apiGroups":[""],"resources":["*/ephemeralcontainers"]}', True), ('{"verbs":["create"],"apiGroups":["certificates.k8s.io"],"resources":["certificatesigningrequests"]}', False),
])
def test_what_leads_to_the_whole_cluster(rules, leads):
    """A role for the whole cluster with these rules. The last word on each has the page `Role Based Access Control Good Practices` of the maker."""
    facts, _ = facts_of("kubernetes", {"cluster_roles": [(EVERYWHERE, f'"rules":[{rules}]')]}, {"name": "kube1"})
    assert any(row["who"] == "platform" and row["system"] == "kube1" for row in facts["admin"]) == leads, facts["admin"]


def test_a_stranger_who_leads_the_cluster():
    stranger = {"cluster_bindings": [('"name":"platform"', '"name":"system:unauthenticated"')]}
    assert names(office(stranger)["people"]) == ["jonas"]
    assert office({**stranger, "pods": [('"--allow-privileged=true"', '"--anonymous-auth=false"')]})["people"] == []


def test_rights_that_the_cloud_gives_are_a_gap():
    _, ways = facts_of("kubernetes", {"nodes": [('"spec":{', '"spec":{"providerID":"azure:///x",')]})
    assert ways["config_server"] == ""      # the lists were read
    facts, _ = facts_of("kubernetes", {"nodes": [('"spec":{', '"spec":{"providerID":"azure:///x",')]})
    assert any("cloud" in row.get("gap", "") for row in facts["admin"])


def test_a_node_that_is_known_by_another_name():
    """The Linux server says its own name. The cluster calls it something else, with the same address."""
    own = {"host": [{"at": "web7", "host": "web7", "names": ["web7.corp.example"], "addresses": ["10.20.0.12"], "own_accounts_only": False}]}
    said = office(also=own)
    assert said["people"] == [] and "petra" in names(said["administrators"]), said


def test_the_role_fits_the_questions():
    """Everything that is asked can be read with the role in `account`, and the role gives nothing else."""
    adapter = load(CHECKS / "kubernetes")
    parts = list(yaml.safe_load_all("\n".join(line[4:] for line in adapter.account.split("\n") if line.startswith("    "))))
    rules = next(part for part in parts if part["kind"] == "ClusterRole")["rules"]
    given = {(group, resource) for rule in rules for group in rule["apiGroups"] for resource in rule["resources"]}
    asked = set()
    for question in adapter.questions.values():
        if found := re.fullmatch(r"/(?:api/v1|apis/([a-z0-9.]+)/v1)/([a-z]+)\?limit=\d+", question.line):
            asked.add((found[1] or "", found[2]))
        else:
            assert question.line in ("/version", "/apis")
    assert given == asked and {verb for rule in rules for verb in rule["verbs"]} == {"list"}
    assert not {"secrets", "configmaps", "*"} & {resource for _, resource in given}


def test_settings_of_programs_are_dropped_at_once():
    adapter = load(CHECKS / "kubernetes")
    raw = adapter.cases["healthy"]["pods"].replace('"image":"registry.example/web:4.2"', '"image":"registry.example/web:4.2","env":[{"name":"DB_PASSWORD","value":"not-for-you"}]')
    rows = functions_of(adapter.source)["read_pods"](raw)
    assert "not-for-you" in raw and "not-for-you" not in json.dumps(rows) and "DB_PASSWORD" not in json.dumps(rows)
