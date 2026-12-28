"""Judges and facts for Kubernetes. The readers keep only what is judged, so values in the settings of a program are dropped at once.

A value that Kubernetes leaves out of an answer has the default that its API description names. The readers fill these in, nobody else does.
"""

from __future__ import annotations

import datetime as dt
import json
import re
from functools import lru_cache

from usvaf.readers import Odd
from usvaf.shared import some
from usvaf.truth import Judged, NotProved

# From https://kubernetes.io/releases on this day. A newer version than these, or a list that is a year old, proves nothing.
LIST_OF = "2026-12-25"
ENDS = {38: "2028-02-28", 37: "2027-10-28", 36: "2027-06-28", 35: "2027-02-28"}

# Whole names only: anybody who may make a namespace may call it `cattle-mine`. Those of Rancher are from its PodSecurityConfiguration for 2.16
RANCHER = """cattle-alerting cattle-capi-system cattle-csp-adapter-system cattle-elemental-system cattle-epinio-system cattle-externalip-system cattle-fleet-local-system cattle-fleet-system cattle-gatekeeper-system
cattle-global-data cattle-global-nt cattle-impersonation-system cattle-logging cattle-logging-system cattle-monitoring-system cattle-neuvector-system cattle-prometheus cattle-provisioning-capi-system
cattle-resources-system cattle-scc-system cattle-sriov-system cattle-system cattle-turtles-system cattle-ui-plugin-system cattle-windows-gmsa-system""".split()
OF_THE_CLUSTER = {"kube-system", "kube-public", "kube-node-lease", "kube-flannel", "calico-system", "calico-apiserver", "tigera-operator", "longhorn-system", *RANCHER}
NOBODY, ANYBODY = {"system:anonymous", "system:unauthenticated"}, {"system:authenticated", "system:serviceaccounts"}
HOLDERS = {"system:masters", "kubeadm:cluster-admins"}      # nobody can list who has a certificate of these groups
WORKLOADS = [("", "replicationcontrollers"), ("apps", "deployments"), ("apps", "daemonsets"), ("apps", "statefulsets"), ("apps", "replicasets"), ("batch", "jobs"), ("batch", "cronjobs")]
PARTS = {"kube-apiserver-kubelet-client", "kube-apiserver"}      # the API server itself, as kubeadm and k3s let it speak to the nodes
RBAC, CHANGE = "rbac.authorization.k8s.io", {"update", "patch"}
HARMLESS_URLS = re.compile(r"/(api|apis|openapi|healthz|livez|readyz|version|\.well-known/openid-configuration|openid/v1/jwks)(/.*)?")
HARMLESS = {("authorization.k8s.io", "selfsubjectaccessreviews"), ("authorization.k8s.io", "selfsubjectrulesreviews"), ("authentication.k8s.io", "selfsubjectreviews"), ("certificates.k8s.io", "clustertrustbundles")}
STRONG_CAPABILITIES = {"ALL", "SYS_ADMIN", "SYS_PTRACE", "SYS_MODULE", "SYS_RAWIO", "DAC_READ_SEARCH", "BPF"}
RULES_THE_NODE = re.compile(r"/|/(etc|root|boot|dev|proc|usr|var|run|var/run|var/lib|var/lib/kubelet|var/lib/rancher|var/lib/docker|var/lib/containerd|run/containerd|run/k3s)(/.*)?|.*\.sock")
TOKEN_LIES_IN = "/var/run/secrets/kubernetes.io/serviceaccount"
# The same for a volume that somebody claimed, but only folders that rule the node for certain: `/var/lib/files` is a usual place for data.
# A folder that a program made for this one claim (local-path of k3s, hostpath of minikube) holds nothing else.
RULES_AS_VOLUME = re.compile(r"/|/(etc|root|boot|dev|proc|sys|usr|bin|sbin|lib|lib64|run)(/.*)?|/home|/var|/var/(lib|log|run|spool)|/var/run/.*|/var/spool/cron(/.*)?|/var/lib/(kubelet|rancher|docker|containerd|etcd|cloud|systemd)(/.*)?")
MADE_FOR_ONE = re.compile(r"/.+/pvc-[0-9a-f-]{36}(_[^/]*)?")
ONLY_LOGS = re.compile(r"/var/log(/.*)?")
# Volumes that are no folder of a file server: disks for one node at a time, and what the cluster itself puts into a pod.
DISKS = {"ebs.csi.aws.com", "pd.csi.storage.gke.io", "disk.csi.azure.com", "rbd.csi.ceph.com", "driver.longhorn.io", "csi.vsphere.vmware.com", "iscsi", "fc", "rbd", "awsElasticBlockStore", "gcePersistentDisk", "azureDisk", "cinder", "vsphereVolume"}
FROM_THE_CLUSTER = {"configMap", "secret", "emptyDir", "projected", "downwardAPI", "image", "gitRepo"}
ABOUT_A_VOLUME = {"accessModes", "capacity", "claimRef", "mountOptions", "nodeAffinity", "persistentVolumeReclaimPolicy", "storageClassName", "volumeAttributesClassName", "volumeMode"}
DASHBOARD = re.compile(r"dashboard|headlamp|kubeview|octant|weave-?scope", re.I)
OTHER_NETWORK_RULES = {"cilium.io", "crd.projectcalico.org", "projectcalico.org", "policy.networking.k8s.io"}
OTHER_POD_RULES = {"kyverno.io", "policies.kyverno.io", "constraints.gatekeeper.sh", "templates.gatekeeper.sh", "security.openshift.io", "policies.kubewarden.io"}


# ---- readers


def _items(raw: str) -> list[dict]:
    """The objects of a list. An answer that is no list, or an object without a name, is odd."""
    try:
        value = json.loads(raw)
        found = value["items"]
        if not str(value["kind"]).endswith("List") or not isinstance(found, list) or not all(isinstance(one["metadata"]["name"], str) for one in found):
            raise ValueError
    except (ValueError, KeyError, TypeError, RecursionError):
        raise Odd("no list of Kubernetes objects") from None
    return found


def _get(value: dict, path: str, default):
    """What stands there, or the default of the API when it was left out. Another kind of value than the default is odd."""
    for part in path.split("."):
        value = value.get(part) if isinstance(value, dict) else None
    if value is None:
        return default
    if type(value) is not type(default):
        raise Odd(f"{path.rpartition('.')[2]} is not what it should be")
    return value


def _base(one: dict) -> dict:
    return {"name": one["metadata"]["name"], "namespace": _get(one, "metadata.namespace", "")}


def _pairs(value: dict) -> list[list[str]]:
    return [[str(name), str(text)] for name, text in value.items()]


def read_namespaces(raw: str) -> list[dict]:
    return [{"name": one["metadata"]["name"], "labels": _pairs(labels), "enforce": labels.get("pod-security.kubernetes.io/enforce", "no label")} for one in _items(raw) for labels in (_get(one, "metadata.labels", {}),)]


def read_nodes(raw: str) -> list[dict]:
    out = []
    for one in _items(raw):
        told = _get(one, "status.addresses", [])
        out.append({"name": one["metadata"]["name"], "kubelet": _get(one, "status.nodeInfo.kubeletVersion", "") or None, "cloud": _get(one, "spec.providerID", "").partition(":")[0],
                    "addresses": [a["address"] for a in told if a["type"] in ("InternalIP", "ExternalIP")], "names": [a["address"] for a in told if a["type"] in ("Hostname", "InternalDNS")]})
    return out


def read_pods(raw: str) -> list[dict]:
    """The settings of a program may hold passwords as plain text, so `env` is never looked at."""
    out = []
    for one in _items(raw):
        spec, meta = one["spec"], one["metadata"]
        labels, owners = _get(one, "metadata.labels", {}), _get(one, "metadata.ownerReferences", [])
        workload = owners[0]["name"] if owners else meta["name"]
        if "pod-template-hash" in labels:
            workload = workload.removesuffix(f"-{labels['pod-template-hash']}")
        user = _user(_get(spec, "securityContext", {}), "image")
        programs = [_container(c, user, _get(spec, "securityContext", {})) for part in ("containers", "initContainers", "ephemeralContainers") for c in _get(spec, part, [])]
        out.append({**_base(one), "workload": workload, "node": _get(spec, "nodeName", ""), "account": _get(spec, "serviceAccountName", "") or "default", "token": _token(spec),
                    "over": _get(one, "status.phase", "") in ("Succeeded", "Failed"), "labels": _pairs(labels), "host_network": _get(spec, "hostNetwork", False), "host_pid": _get(spec, "hostPID", False), "host_ipc": _get(spec, "hostIPC", False),
                    "own_users": spec.get("hostUsers") is False, "containers": programs, "volumes": [_volume(v, meta["name"]) for v in _get(spec, "volumes", [])]})
    return out


def _token(spec: dict) -> bool:
    """Does the key of the service account lie in the pod? The server writes it into the list of volumes, whoever decided it."""
    sources = [source for volume in _get(spec, "volumes", []) for source in _get(volume, "projected.sources", [])]
    return any("serviceAccountToken" in source for source in sources) or any(m.get("mountPath") == TOKEN_LIES_IN for c in _get(spec, "containers", []) for m in _get(c, "volumeMounts", []))


def _user(context: dict, default: str) -> str:
    """The number, or `image`: the image decides, or `not root`: the image decides, but the node does not start it as root."""
    if context.get("runAsUser") is not None:
        return str(context["runAsUser"])
    return "not root" if context.get("runAsNonRoot") else default


def _container(one: dict, user: str, outer: dict) -> dict:
    context = _get(one, "securityContext", {})
    return {"name": one["name"], "image": _get(one, "image", ""), "words": [str(word) for word in _get(one, "command", []) + _get(one, "args", [])], "privileged": _get(context, "privileged", False), "user": _user(context, user),
            "host_process": _get(context, "windowsOptions.hostProcess", False) or _get(outer, "windowsOptions.hostProcess", False), "added": [str(c).upper().removeprefix("CAP_") for c in _get(context, "capabilities.add", [])], "dropped": [str(c).upper().removeprefix("CAP_") for c in _get(context, "capabilities.drop", [])],
            "mounts": [{"volume": m["name"], "inside": _get(m, "subPath", "") or _get(m, "subPathExpr", ""), "read_only": _get(m, "readOnly", False)} for m in _get(one, "volumeMounts", [])]}


def _volume(one: dict, pod: str = "") -> dict:
    """A pod may have a claim made for itself (`ephemeral`). The cluster names it after the pod and the volume."""
    kind = next((name for name in one if name != "name"), "emptyDir")
    if kind == "ephemeral":
        one = {"name": one["name"], (kind := "persistentVolumeClaim"): {"claimName": f"{pod}-{one['name']}"}}
    what = one.get(kind) or {}
    server, path = _of_driver(what) if kind == "csi" else (str(what.get("server", "")), str(what.get("path", "")))
    return {"name": one["name"], "kind": kind, "driver": str(what.get("driver", "")), "server": server, "path": path, "claim": str(what.get("claimName", "")), "options": [], "nodes": []}


def _of_driver(given: dict) -> tuple[str, str]:
    """csi-driver-nfs names server, share and subdir, and does not mind capital letters. Other drivers name nothing that this program knows."""
    said = {str(name).lower(): str(value) for name, value in _get(given, "volumeAttributes", {}).items()}
    share, inside = said.get("share", ""), said.get("subdir", "").strip("/")
    return said.get("server", ""), f"{share.rstrip('/')}/{inside}" if share and inside else share


def read_volumes(raw: str) -> list[dict]:
    """What lies behind a claim. Few drivers say on which server a volume lies, and in which folder."""
    out = []
    for one in _items(raw):
        spec = one["spec"]
        claim, kind = _get(spec, "claimRef", {}), next((name for name in spec if name not in ABOUT_A_VOLUME), "nothing")
        what = _volume({"name": "", kind: spec.get(kind)})
        nodes = [value for term in _get(spec, "nodeAffinity.required.nodeSelectorTerms", []) for rule in term.get("matchExpressions") or () if rule["key"] == "kubernetes.io/hostname" and rule["operator"] == "In" for value in rule["values"]]
        out.append({**_base(one), "claim": f"{claim.get('namespace')}/{claim.get('name')}" if claim else "", "kind": kind, "driver": what["driver"], "server": what["server"], "path": what["path"], "nodes": nodes, "options": [str(o) for o in _get(spec, "mountOptions", [])]})
    return out


def read_accounts(raw: str) -> list[dict]:
    return [_base(one) for one in _items(raw)]


def read_services(raw: str) -> list[dict]:
    return [{**_base(one), "type": _get(one, "spec.type", "ClusterIP"), "outside": bool(_get(one, "spec.externalIPs", [])), "selector": _pairs(_get(one, "spec.selector", {}))} for one in _items(raw)]


def _rules(given: list) -> list[dict]:
    return [{"groups": _get(rule, "apiGroups", []), "resources": _get(rule, "resources", []), "verbs": _get(rule, "verbs", []), "only": _get(rule, "resourceNames", []), "urls": _get(rule, "nonResourceURLs", [])} for rule in given]


def read_roles(raw: str) -> list[dict]:
    return [{**_base(one), "rules": _rules(_get(one, "rules", []))} for one in _items(raw)]


def read_bindings(raw: str) -> list[dict]:
    """A service account may be written as a user too. Both are the same one."""
    out = []
    for one in _items(raw):
        people = []
        for who in _get(one, "subjects", []):
            kind, name, space = who["kind"], who["name"], who.get("namespace") or _get(one, "metadata.namespace", "")
            if kind == "User" and name.startswith("system:serviceaccount:") and name.count(":") == 3:
                kind, (space, name) = "ServiceAccount", name.split(":")[2:]
            people.append({"kind": kind, "name": name, "namespace": space if kind == "ServiceAccount" else ""})
        out.append({**_base(one), "role_kind": one["roleRef"]["kind"], "role": one["roleRef"]["name"], "subjects": people})
    return out


def _selector(given: dict) -> dict:
    return {"labels": _pairs(_get(given, "matchLabels", {})), "terms": [{"key": t["key"], "operator": t["operator"], "values": _get(t, "values", [])} for t in _get(given, "matchExpressions", [])]}


def read_policies(raw: str) -> list[dict]:
    return [{**_base(one), "selects": _selector(_get(one, "spec.podSelector", {})), "incoming": "Ingress" in _get(one, "spec.policyTypes", ["Ingress"]), "opens_all": any(_opens_all(rule) for rule in _get(one, "spec.ingress", []))} for one in _items(raw)]


def _opens_all(rule: dict) -> bool:
    """A rule that lets every pod of the cluster come to every port. A list that is left out or empty stands for everybody, and for all ports."""
    ports, senders = _get(rule, "ports", []), _get(rule, "from", [])
    every_port = not ports or any(_get(p, "protocol", "TCP") == "TCP" and (p.get("port") is None or type(p["port"]) is int and p["port"] <= 1024 and _get(p, "endPort", 0) >= 60000) for p in ports)
    return every_port and (not senders or any(_is_all(peer) for peer in senders))


def _is_all(peer: dict) -> bool:
    if "ipBlock" in peer:
        return _get(peer, "ipBlock.cidr", "").endswith("/0")
    pods, spaces = _selector(_get(peer, "podSelector", {})), _selector(_get(peer, "namespaceSelector", {}))
    return peer.get("namespaceSelector") is not None and not any((*pods.values(), *spaces.values()))


def read_webhooks(raw: str) -> list[dict]:
    return [{"configuration": one["metadata"]["name"], "name": hook["name"], "failure": _get(hook, "failurePolicy", "Fail"), "spaces": _selector(_get(hook, "namespaceSelector", {})), "resources": sorted({r for rule in _get(hook, "rules", []) for r in _get(rule, "resources", [])})}
            for one in _items(raw) for hook in _get(one, "webhooks", [])]


# ---- who may do what


def _each(rows, make):
    """An odd row must not hide the others. The first trouble is told at the end."""
    trouble = None
    for row in rows:
        try:
            yield from make(row)
        except NotProved as error:
            trouble = trouble or error
    if trouble:
        raise trouble


def grants(version, see):
    """One row for each binding and each of its people: with the rules of the role, and where they hold. A role that does not exist gives nothing."""
    roles = {("", row["name"]): row for row in see.some("cluster_roles")} | {(row["namespace"], row["name"]): row for row in see.some("roles")}

    def make(binding) -> list[dict]:
        role = roles.get((binding["namespace"] if binding["role_kind"] == "Role" else "", binding["role"]))
        rules = [{part: rule[part] for part in ("groups", "resources", "verbs", "only", "urls")} for rule in role["rules"]] if role else []
        return [{"binding": f"{binding['namespace']}/{binding['name']}".lstrip("/"), "where": binding["namespace"], "role": binding["role"], "kind": who["kind"], "who": who["name"], "home": who["namespace"], "rules": rules} for who in binding["subjects"]]

    yield from _each((*see.some("cluster_bindings"), *see.some("bindings")), make)
    for name in ("cluster_bindings", "bindings", "cluster_roles", "roles"):
        see.all(name)


def _may(rules: list[dict], verbs: set[str], group: str, resource: str, name: str | None = None) -> bool:
    """`name`: enough when it holds for this one object. Without it the rule has to hold for all of them."""
    sub = f"*/{resource.partition('/')[2]}" if "/" in resource else "*"
    return any({"*", *verbs} & set(rule["verbs"]) and {"*", group} & set(rule["groups"]) and {"*", sub, resource} & set(rule["resources"]) and (not rule["only"] or name in rule["only"]) for rule in rules)


def _names(rules: list[dict], verbs: set[str], group: str, resource: str) -> set[str]:
    """The single objects for which a rule gives this right."""
    return {name for rule in rules for name in rule["only"] if _may([rule], verbs, group, resource, name)}


def _one_or_all(rules: list[dict], verbs: set[str], group: str, resource: str) -> bool:
    """One object is enough: whoever may change a single deployment starts any program with it."""
    return _may(rules, verbs, group, resource) or bool(_names(rules, verbs, group, resource))


def _gives_out(rules: list[dict]) -> bool:
    """May give out a role with which pods can be started, also when only the names of such roles are allowed."""
    return any(_may(rules, {"bind"}, RBAC, "clusterroles", name) for name in ("cluster-admin", "admin", "edit"))


def _fills(rules: list[dict], resource: str) -> bool:
    """May write rights into a role that it does not have itself: into every role, or into a named one."""
    both = _names(rules, {"escalate"}, RBAC, resource) | _names(rules, CHANGE, RBAC, resource)
    return any(_may(rules, {"escalate"}, RBAC, resource, name) and _may(rules, CHANGE, RBAC, resource, name) for name in (None, *both))


def _starts(rules: list[dict], space: str) -> str:
    """May start a pod in this namespace, by one way or the other. Whoever may give out all rights of the namespace may too."""
    if _may(rules, {"create"}, "", "pods"):
        return "may start pods"
    for group, kind in WORKLOADS:
        if _may(rules, {"create", *CHANGE}, group, kind) or kind != "jobs" and _names(rules, CHANGE, group, kind):      # the program of a job that is there cannot be changed
            return f"may start pods through {kind}"
    if _fills(rules, "roles") or _may(rules, {"create", *CHANGE}, RBAC, "rolebindings") and (_gives_out(rules) or _may(rules, {"bind"}, RBAC, "roles")):
        return "may give itself all rights there"
    return ""


def _enters(rules: list[dict], minor: int) -> str:
    """Before 1.35 the right to read `pods/exec` was enough to start a program."""
    if _one_or_all(rules, {"create"} | ({"get"} if minor < 35 else set()), "", "pods/exec"):
        return "may start programs in running pods"
    return "may put a program into running pods" if _one_or_all(rules, CHANGE, "", "pods/ephemeralcontainers") else ""


def _becomes(rules: list[dict]) -> str:
    """May get a token of every service account that these rules reach."""
    if _may(rules, {"create"}, "", "serviceaccounts/token"):
        return "may make tokens for service accounts"
    if _may(rules, {"impersonate"}, "", "serviceaccounts"):
        return "may act as service accounts"
    return "may make tokens for service accounts as secrets, and read them" if _may(rules, {"create"}, "", "secrets") and _may(rules, {"get", "list", "watch"}, "", "secrets") else ""


def _rules_all(rules: list[dict], minor: int) -> str:
    """What makes somebody the administrator of the whole cluster, when it holds in the whole cluster. After the maker's list of rights that lead further."""
    if _may(rules, {"*"}, "*", "*"):
        return "may do everything"
    if _fills(rules, "clusterroles"):
        return "may write all rights into a role"
    if _gives_out(rules) and _may(rules, {"create", *CHANGE}, RBAC, "clusterrolebindings"):
        return "may give everybody every role"
    if _may(rules, {"impersonate"}, "", "users"):
        return "may act as every user"
    if _may(rules, {"impersonate"}, "", "groups", "system:masters") and _names(rules, {"impersonate"}, "", "users"):
        return "may act as a member of system:masters"
    if _may(rules, {"get", "create"}, "", "nodes/proxy"):
        return "may start programs in every pod through nodes/proxy"
    if _may(rules, {"create"}, "certificates.k8s.io", "certificatesigningrequests") and _may(rules, CHANGE, "certificates.k8s.io", "certificatesigningrequests/approval") and _may(rules, {"approve"}, "certificates.k8s.io", "signers", "kubernetes.io/kube-apiserver-client"):
        return "may sign certificates for every user"
    if _may(rules, {"create", *CHANGE}, "admissionregistration.k8s.io", "mutatingwebhookconfigurations"):
        return "may change every new object through a webhook"
    wide = [rule for rule in rules if not rule["only"] or "bind" in rule["verbs"]]      # a rule for single objects counts where these are, see `_direct`
    for why in (_starts(wide, ""), _enters(wide, minor), _becomes(rules)):
        if why:
            return f"{why}, also in kube-system"
    return ""


def _minor(version) -> int:
    found = re.match(r"v1\.(\d+)\.", version["gitVersion"])
    if not found:
        raise NotProved("the version is not one that this program knows")
    return int(found[1])


class _Rights:
    """Everything that follows from the grants, also through service accounts: whoever starts a pod in a namespace may use every account in it."""

    def __init__(self, see):
        self.see, self.minor = see, _minor(see.one("version"))
        self.of: dict[tuple, dict[str, list[dict]]] = {}
        for row in see.some("grants"):
            self.of.setdefault((row["kind"], row["who"], row["home"]), {}).setdefault(row["where"], []).extend({**rule} for rule in row["rules"])
        self.spaces = {row["name"]: row["enforce"] for row in see.some("namespaces")}
        self.pods = [pod for pod in see.some("pods") if not pod["over"]]
        self.accounts: dict[str, set[str]] = {}
        for kind, name, home in self.of:
            if kind == "ServiceAccount":
                self.accounts.setdefault(home, set()).add(name)
        self.used: dict[str, set[str]] = {}
        for pod in self.pods:
            if pod["token"]:
                self.used.setdefault(pod["namespace"], set()).add(pod["account"])
        self.known: dict[tuple, dict] = {}
        self.running: dict[str, set[str]] = {}
        for pod in self.pods:
            self.running.setdefault(pod["namespace"], set()).update((pod["name"], pod["workload"]))

    def rules(self, who: tuple) -> dict[str, list[dict]]:
        """A service account is also in three groups."""
        out: dict[str, list[dict]] = {}
        kind, _, home = who
        for one in [who, *([("Group", name, "") for name in ("system:serviceaccounts", f"system:serviceaccounts:{home}", "system:authenticated")] if kind == "ServiceAccount" else [])]:
            for where, rules in self.of.get(one, {}).items():
                out.setdefault(where, []).extend(rules)
        return out

    def _direct(self, who: tuple) -> dict:
        given = self.rules(who)
        everywhere = given.get("", [])
        out = {"cluster": _rules_all(everywhere, self.minor), "starts": {}, "enters": {}, "becomes": {}, "others": []}
        named = {name for rule in everywhere for name in rule["only"]}
        for space in dict.fromkeys([*filter(None, given), *(space for space, names in self.running.items() if names & named), *(space for space, names in self.accounts.items() if names & named)]):
            here = self.running.get(space, set()) | self.accounts.get(space, set())
            rules = given.get(space, []) + [rule for rule in everywhere if not rule["only"] or here & set(rule["only"]) or {"bind", "*"} & set(rule["verbs"]) or "namespaces" in rule["resources"]]
            if why := _starts(rules, space):
                out["starts"][space] = why
                if _may(rules, CHANGE, "", "namespaces", space) and not out["cluster"]:
                    out["cluster"] = f"may start pods in {space} and take the limits for pods off this namespace"
                elif _may(rules, {"create"}, "", "persistentvolumes") and not out["cluster"]:
                    out["cluster"] = f"may make volumes of any folder of a node, and start pods in {space} that open them"
            if why := _enters(rules, self.minor):
                out["enters"][space] = why
            if why := _becomes(rules):
                out["becomes"][space] = (why, self.accounts.get(space, set()))
            elif names := _names(rules, {"impersonate"}, "", "serviceaccounts") | _names(rules, {"create"}, "", "serviceaccounts/token"):
                out["becomes"][space] = ("may act as service accounts", names)
        if users := _names(everywhere, {"impersonate"}, "", "users"):
            out["others"] = [("User", name, "") for name in users] + [("Group", name, "") for name in _names(everywhere, {"impersonate"}, "", "groups")]
        return out

    def powers(self, who: tuple) -> dict:
        """The whole of it: the own rights, and those of all service accounts that follow."""
        if who in self.known:
            return self.known[who]
        out, todo, seen = {"cluster": "", "starts": {}, "enters": {}}, [(who, "")], {who}
        while todo:
            one, through = todo.pop(0)
            mine = self._direct(one)
            if mine["cluster"] and not out["cluster"]:
                out["cluster"] = f"{through}{mine['cluster']}"
            ways = [(space, why, self.accounts.get(space, set())) for space, why in mine["starts"].items()]
            ways += [(space, why, self.used.get(space, set())) for space, why in mine["enters"].items()] + [(space, *way) for space, way in mine["becomes"].items()]
            for kind in ("starts", "enters"):
                for space, why in mine[kind].items():
                    out[kind].setdefault(space, f"{through}{why}")
            for other in sorted(set(mine["others"]) - seen):
                seen.add(other)
                todo.append((other, f"{through}may act as {other[1]}, who "))
            for space, why, names in ways:
                for name in sorted(names):
                    if (other := ("ServiceAccount", name, space)) not in seen:
                        seen.add(other)
                        todo.append((other, f"{through}{why} in {space}, and the service account {name} there "))
        self.known[who] = out
        return out


@lru_cache(maxsize=2)
def _rights(see) -> _Rights:
    return _Rights(see)


def people(version, see):
    """One row for each user, group and service account that some binding names, with what follows from all its bindings."""
    rights = _rights(see)
    for kind, name, home in rights.of:
        got, everywhere = rights.powers((kind, name, home)), rights.rules((kind, name, home)).get("", [])
        yield {"kind": kind, "name": name, "home": home, "label": f"{home}/{name}" if home else name, "part": _part(kind, name, home, see), "cluster": got["cluster"], "all": _may(everywhere, {"*"}, "*", "*"),
               "starts": [{"namespace": space, "why": why} for space, why in got["starts"].items()], "enters": [{"namespace": space, "why": why} for space, why in got["enters"].items()],
               "secrets": _may(everywhere, {"get", "list", "watch"}, "", "secrets")}
    for table in ("grants", "namespaces", "pods"):
        see.all(table)
    if more := _others_decide(version, see):
        raise NotProved(more)


def _others_decide(version, see) -> str:
    """Some clouds give rights in the cluster from their own lists, and nothing in the cluster shows them."""
    if re.search(r"-eks-|-gke\.", version["gitVersion"]) or any(node["cloud"] == "azure" for node in see.all("nodes")):
        return "the cloud also gives rights in this cluster from its own list, which the cluster does not show"
    if any("Webhook" in dict(row["flags"]).get("authorization-mode", "") for row in see.all("api_servers")):
        return "another program also decides who may do what, and the cluster does not show its rules"
    return ""


def _of_the_cluster(space: str, see) -> bool:
    """A namespace that came with the cluster. The beginning of a name proves nothing by itself: only OpenShift keeps `openshift-` for its own parts."""
    openshift = any(row["name"] == "config.openshift.io" for row in see.all("groups"))
    return space in OF_THE_CLUSTER or openshift and space.startswith("openshift-")


def _part(kind: str, name: str, home: str, see) -> bool:
    """A part of the cluster itself, not a person and not a program of somebody."""
    if kind == "ServiceAccount":
        return _of_the_cluster(home, see)
    if kind == "User" and name in PARTS:
        return True
    return name.startswith("system:") and name not in NOBODY | ANYBODY | HOLDERS and not name.startswith("system:serviceaccounts:")


# ---- pods


def api_servers(pod, see) -> dict | None:
    """How the API server was started, when it runs as a pod of its own (kubeadm, RKE2)."""
    if pod["namespace"] != "kube-system":
        return None
    for one in pod["containers"]:
        words = one["words"]
        if words and words[0].rpartition("/")[2] == "kube-apiserver" or one["name"] == "kube-apiserver":
            return {"pod": pod["name"], "flags": [list(word.lstrip("-").partition("=")[::2]) for word in words if word.startswith("--")]}
    return None


def starts(version, see):
    """The API servers whose start options can be seen. None: nobody can say, and that is said."""
    found = see.all("api_servers")
    if not found:
        raise NotProved("the API does not show how its server was started. Look at the start options on the control plane, or ask who runs it")
    yield from ({**row} for row in found)


def _rules_the_node(volume) -> bool:
    """Does this volume, which a claim stands for, hold a folder that leads to the node itself?"""
    path = f"/{volume['path'].strip('/')}"
    return volume["kind"] in ("hostPath", "local") and bool(RULES_AS_VOLUME.fullmatch(path)) and not MADE_FOR_ONE.fullmatch(path)


def _strong(pod, claims: dict) -> list[str]:
    """What takes away the wall between the pod and its node, also when a claim stands before the folder."""
    out = [f"{name} of the node" for name, on in (("the network", pod["host_network"]), ("the processes", pod["host_pid"]), ("the shared memory", pod["host_ipc"])) if on]
    for one in pod["containers"]:
        out += ["a process of the node"] if one["host_process"] else []
        out += ["privileged"] if one["privileged"] else [f"the right {name}" for name in one["added"] if name in STRONG_CAPABILITIES]
    behind = [claims[name] for v in pod["volumes"] if v["kind"] == "persistentVolumeClaim" and (name := f"{pod['namespace']}/{v['claim']}") in claims]
    return list(dict.fromkeys(out + [f"the folder {v['path']} of the node" for v in (*(v for v in pod["volumes"] if v["kind"] == "hostPath"), *filter(_rules_the_node, behind))]))


def workloads(version, see):
    """One row for everything that runs, however many pods it has."""
    out: dict[tuple, dict] = {}
    claims = {v["claim"]: v for v in see.some("volumes") if v["claim"]}

    def add(pod) -> tuple:
        if not pod["over"]:
            row = out.setdefault((pod["namespace"], pod["workload"]), {"namespace": pod["namespace"], "workload": pod["workload"], "strong": [], "images": [], "words": [], "labels": pod["labels"]})
            row["strong"] = list(dict.fromkeys(row["strong"] + _strong(pod, claims)))
            row["images"] += [one["image"] for one in pod["containers"]]
            row["words"] += [word for one in pod["containers"] for word in one["words"]]
        return ()
    trouble = None
    try:
        list(_each(see.some("pods"), add))
    except NotProved as error:
        trouble = error
    yield from out.values()
    see.all("pods"), see.all("volumes")
    if trouble:
        raise trouble


def dashboards(row, see) -> dict | None:
    return {**row} if any(DASHBOARD.search(image) for image in row["images"]) else None


def carried(account, see) -> dict | None:
    """Service accounts whose token lies in running pods, and whether it opens anything."""
    see.all("grants"), see.all("namespaces")
    pods = [pod["name"] for pod in see.all("pods") if not pod["over"] and pod["namespace"] == account["namespace"] and pod["account"] == account["name"] and pod["token"]]
    rules = [rule for many in _rights(see).rules(("ServiceAccount", account["name"], account["namespace"])).values() for rule in many]
    return {"namespace": account["namespace"], "name": account["name"], "pods": pods, "rights": bool(_beyond(rules))} if pods else None


# ---- facts


def _me(see) -> str:
    return see.one("target")["name"]


def fact_host(node, see) -> dict:
    """The computer may be known by its own name already. This row only adds to it."""
    return {"host": node["name"], "names": node["names"], "addresses": node["addresses"], "told": True}


def fact_account(version, see) -> list[dict]:
    """The certificates that came with the cluster. Everybody who has a copy of one is an administrator, and no list says who that is."""
    names = ["system:masters", *(row["name"] for row in see.some("people") if row["name"] in HOLDERS - {"system:masters"} and row["cluster"])]
    return [{"realm": f"host:{_me(see)}", "name": name, "shell": False} for name in names]


def _level(space: str, see) -> str:
    """Which pods a namespace lets in: privileged, baseline, restricted, or `unknown`. Without a label the API server decides, and only its start options say how."""
    row = see.one("namespaces", name=space)
    label = row["enforce"]
    if label in ("baseline", "restricted"):
        return label
    others = {row["name"] for row in see.all("groups")} & OTHER_POD_RULES or [hook["name"] for name in ("validating", "mutating") for hook in see.all(name) if {"pods", "*", "*/*", "pods/*"} & set(hook["resources"]) and _fits(row["labels"], hook["spaces"])]
    if others:
        return "unknown"
    if label == "privileged":
        return label
    if label != "no label":
        return "unknown"
    servers = see.all("api_servers")
    return "privileged" if servers and not any("admission-control-config-file" in dict(row["flags"]) for row in servers) else "unknown"


def _fits(labels: list, selector) -> bool:
    have = dict(labels)
    if any(have.get(name) != value for name, value in selector["labels"]):
        return False
    for term in selector["terms"]:
        there, how = term["key"] in have, term["operator"]
        good = {"In": there and have.get(term["key"]) in term["values"], "NotIn": not there or have[term["key"]] not in term["values"], "Exists": there, "DoesNotExist": not there}
        if how not in good:
            raise NotProved("a rule selects by a word that this program does not know")
        if not good[how]:
            return False
    return True


def _path(server: str, path: str, inside: str = "") -> str:
    return f"{server}:/{path.strip('/')}{'/' + inside.strip('/') if inside else ''}"


def _behind(volume, node: str) -> tuple[list[str], str]:
    """The folders behind a volume, and why somebody may not get at them after all. A volume that does not say where it lies is a doubt, not nothing."""
    if volume["kind"] in ("nfs", "csi") and volume["server"] and volume["path"].startswith("/"):
        kerberos = any("sec=krb5" in option for option in volume["options"])
        return [_path(volume["server"], volume["path"])], "it is mounted with Kerberos, and whose ticket counts was not read" if kerberos else ""
    if volume["kind"] in ("hostPath", "local"):
        return [_path(one, volume["path"]) for one in volume["nodes"] or [node] if one], ""
    if volume["kind"] in DISKS | FROM_THE_CLUSTER or volume["driver"] in DISKS:
        return [], ""
    return [], f"the volume {volume['name']} of the kind {volume['driver'] or volume['kind']} does not say in which folder of which server it lies"


def _claimed(space: str, see) -> list[tuple[str, str]]:
    """(folder, doubt) of all volumes that belong to a namespace. An empty folder: nobody knows which."""
    return [(place, doubt) for volume in see.some("volumes") if volume["claim"].startswith(f"{space}/") for places, doubt in (_behind(volume, ""),) for place in places or ([""] if doubt else [])]


def _shared(see) -> list[tuple[str, str]]:
    """(folder, doubt) of every NFS folder that the nodes mount for somebody. Whoever may start a pod with a volume of its own can mount it too, as any user."""
    out = [found for volume in see.some("volumes") if volume["claim"] and volume["kind"] in ("nfs", "csi") for places, doubt in (_behind(volume, ""),) for found in ((place, doubt) for place in places)]
    out += [(place, "") for pod in _rights(see).pods for v in pod["volumes"] if v["kind"] in ("nfs", "csi") for place in _behind(v, "")[0]]
    return list(dict.fromkeys(out))


def _open_in(pod, see) -> tuple[bool, list[str], bool, str]:
    """What a program in a running pod gets: root on the node, folders, whether both are certain, and why not."""
    root, places, sure, doubt = False, [], True, ""
    volumes = {v["name"]: v for v in pod["volumes"]}
    claims = {v["claim"]: v for v in see.some("volumes")}
    for one in pod["containers"]:
        free = one["user"] == "0" and "ALL" not in one["dropped"] and not pod["own_users"] or one["privileged"] and one["user"] == "0"
        hits = one["privileged"] or one["host_process"] or pod["host_pid"] and bool({"SYS_ADMIN", "SYS_PTRACE", "ALL"} & set(one["added"]))
        for mount in one["mounts"]:
            volume = volumes.get(mount["volume"])
            if volume is None or volume["kind"] in FROM_THE_CLUSTER:
                continue
            if volume["kind"] == "hostPath":
                found, why = _behind(volume, pod["node"])
                hits = hits or bool(RULES_THE_NODE.fullmatch(volume["path"])) and not ONLY_LOGS.fullmatch(volume["path"]) and not mount["read_only"]
            elif volume["kind"] == "persistentVolumeClaim":
                claim = claims.get(f"{pod['namespace']}/{volume['claim']}")
                hits = hits or bool(claim) and _rules_the_node(claim) and not mount["read_only"]
                found, why = _behind(claim, pod["node"]) if claim else ([], f"{pod['name']} has the claim {volume['claim']} open, and no volume says that it belongs to it" if pod["node"] else "")
            else:
                found, why = _behind(volume, pod["node"])
            inside = mount["inside"] if "$" not in mount["inside"] else ""
            places += [_path(*place.split(":", 1), inside) for place in found]
            doubt = doubt or why
            if found and not free:
                sure, doubt = False, doubt or f"{pod['name']} has {some(found)} open as {'the user ' if one['user'].isdigit() else ''}{one['user'] if one['user'] != 'image' else 'the user of its image'}, and what this user may read was not followed"
        if hits:
            root = True
            if not free:
                sure, doubt = False, doubt or f"{pod['name']} has rights on its node, and it runs as {one['user'] if one['user'] != 'image' else 'the user of its image'}"
    return root, places, sure and not doubt, doubt


def _runs(system: str, hosts: list[str], places: list[str], gap: str = "") -> list[dict]:
    """Nothing in its hands: no row. Only a gap: it may be anything."""
    return [{"system": system, "kind": "configuration", "hosts": sorted(set(hosts)), "places": sorted(set(places) - {""}), **({"gap": gap} if gap else {})}] if hosts or places or gap else []


def _pods_in(space: str, me: str, running: bool = False) -> str:
    return f"namespace {space} of {me}{' (running pods)' if running else ''}"


def fact_runs(version, see) -> list[dict]:
    """The cluster holds its nodes. Whoever may start pods in one namespace, or a program in its running pods, holds less: that is a system of its own here."""
    me, nodes = _me(see), [node["name"] for node in see.all("nodes")]
    shared = _shared(see)
    everything = shared + [found for volume in see.all("volumes") if volume["claim"] and volume["kind"] in ("hostPath", "local") for found in ((place, "") for place in _behind(volume, "")[0])]
    out = _runs(me, nodes, [place for place, _ in everything])
    for doubt in sorted({doubt for volume in see.all("volumes") if volume["claim"] for places, doubt in (_behind(volume, ""),) if doubt and not places}):
        out += _runs(me, [], [], doubt)
    persons = [row for row in see.some("people") if _person(row) and not row["cluster"]]
    for space in sorted({one["namespace"] for row in persons for one in row["starts"]}):
        out += _runs_started(_pods_in(space, me), space, nodes, shared, see)
    for space in sorted({one["namespace"] for row in persons for one in row["enters"]}):
        out += _runs_running(_pods_in(space, me, True), space, see)
    return out


def _runs_started(system: str, space: str, nodes: list[str], shared: list[tuple[str, str]], see) -> list[dict]:
    """`baseline` stops privileged pods and folders of the node. It does not stop a volume over NFS, `restricted` does."""
    level, own = _level(space, see), _claimed(space, see)
    ruled = [volume for volume in see.some("volumes") if volume["claim"].startswith(f"{space}/") and _rules_the_node(volume)]
    there = sorted({node for volume in ruled for node in volume["nodes"] or nodes})      # no rule for pods looks behind a claim. Without a name in the volume it is the folder of whichever node runs the pod
    folders = own + (shared if level in ("privileged", "baseline") else [])
    out = _runs(system, nodes if level == "privileged" else [], [place for place, doubt in folders if not doubt])
    if there:
        out += _runs(system, there, [], f"pods in {space} open the folder {ruled[0]['path']} of the node through a claim, but not as root" if level == "restricted" else "")
    for doubt in sorted({doubt for _, doubt in folders if doubt}):
        out += _runs(system, [], [place for place, why in folders if why == doubt], doubt)
    if level == "baseline":
        out += _runs(system, nodes, [], f"pods in {space} may mount any folder over NFS that trusts the nodes, as any user")
    if level == "unknown":
        out += _runs(system, nodes, [place for place, _ in shared], f"which pods the namespace {space} lets in was not shown, so root on the nodes is perhaps possible")
    return out


def _runs_running(system: str, space: str, see) -> list[dict]:
    out = []
    for pod in _rights(see).pods:
        if pod["namespace"] == space:
            root, places, sure, doubt = _open_in(pod, see)
            out += _runs(system, [pod["node"]] if root and pod["node"] else [], places, "" if sure else doubt)
    return out


def _person(row) -> bool:
    """Somebody whom a list of people may know. What programs of the cluster may do counts through those who start them."""
    return row["kind"] in ("User", "Group") and not row["part"] and not row["name"].startswith("system:serviceaccounts")


def fact_admin(row, see) -> list[dict]:
    if not _person(row) or row["name"] == "system:masters":
        return []
    if row["name"] in NOBODY and _nobody_gets_in(see):
        return []
    me = _me(see)
    kind = "everyone" if row["name"] in NOBODY else "account" if row["kind"] == "User" or row["name"] in HOLDERS else "group"
    here = {"who": row["name"].removeprefix("oidc:"), "kind": kind}
    if row["cluster"]:
        return [{**here, "system": me, "how": row["cluster"]}]
    out = [{**here, "system": _pods_in(one['namespace'], me), "how": f"{one['why']} in {one['namespace']}"} for one in row["starts"]]
    return out + [{**here, "system": _pods_in(one['namespace'], me, True), "how": f"{one['why']} in {one['namespace']}"} for one in row["enters"]]


def fact_admin_holders(version, see) -> dict:
    return {"system": _me(see), "who": "system:masters", "kind": "account", "how": "holds a certificate of system:masters (super-admin.conf, k3s.yaml)"}


# ---- checks


def _beyond(rules) -> list[str]:
    """Rights that are more than to find out what the server is and what one may do."""
    out = []
    for rule in rules:
        out += [url for url in rule["urls"] if not HARMLESS_URLS.fullmatch(url)]
        if set(rule["only"]) == {"cluster-info"} and set(rule["verbs"]) == {"get"} and set(rule["resources"]) == {"configmaps"}:
            continue        # how a new node finds the cluster: its address and its certificate
        out += [f"{'/'.join(rule['verbs'][:3])} {resource}" for group in rule["groups"] for resource in rule["resources"] if (group, resource) not in HARMLESS]
    return list(dict.fromkeys(out))


def _nobody_gets_in(see) -> bool:
    servers = see.all("api_servers")
    return bool(servers) and all(dict(row["flags"]).get("anonymous-auth") == "false" for row in servers)


def _for_all(grant, names: set[str]) -> Judged:
    if grant["who"] not in names or grant["kind"] == "ServiceAccount":
        return Judged(True, "it names somebody else")
    more = _beyond(grant["rules"])
    return Judged(not more, f"{grant['who']}: {some(more)}" if more else "only what the server is")


def k8s_anonymous(grant, see) -> Judged:
    said = _for_all(grant, NOBODY)
    if _nobody_gets_in(see) and not said.good:
        return Judged(True, "the server takes nobody without a login")
    return said


def k8s_everybody(grant, see) -> Judged:
    if any(row["name"] == "config.openshift.io" for row in see.all("groups")) and not _for_all(grant, ANYBODY).good:
        raise NotProved(f"{grant['binding']}: OpenShift gives everybody some rights of its own, and this program does not know which are meant")
    return _for_all(grant, ANYBODY)


def k8s_default_account(grant, see) -> Judged:
    if not (grant["kind"] == "ServiceAccount" and grant["who"] == "default" or grant["who"].startswith("system:serviceaccounts:")):
        return Judged(True, "it names somebody else")
    more = _beyond(grant["rules"])
    return Judged(not more, f"{grant['who']} {grant['home']}: {some(more)}" if more else "only what the server is")


def k8s_admin_program(row, see) -> Judged:
    if row["kind"] != "ServiceAccount" or not row["cluster"]:
        return Judged(True, "no administrator" if not row["cluster"] else "no program")
    return Judged(row["part"], row["cluster"])


def k8s_admin_person(row, see) -> Judged:
    if row["kind"] != "User" or row["part"] or row["name"] in NOBODY or not row["all"]:
        return Judged(True, "a group, a program or a part of the cluster" if row["all"] else "no role of an administrator")
    return Judged(False, "may do everything")


def k8s_admin_detour(row, see) -> Judged:
    if not _person(row) or not row["cluster"] or row["all"]:
        return Judged(True, "no administrator" if not row["cluster"] else "a role of an administrator, or a program")
    return Judged(False, row["cluster"])


def k8s_secrets_readable(row, see) -> Judged:
    if not row["secrets"] or row["all"] or row["part"]:
        return Judged(True, "an administrator or a part of the cluster" if row["secrets"] else "not all secrets")
    return Judged(False, f"{row['label']} may read the secrets of all namespaces")


def k8s_pod_limits(space, see) -> Judged:
    who = [row["label"] for row in see.all("people") if not row["all"] and not row["part"] and any(one["namespace"] == space["name"] for one in row["starts"])]
    level = _level(space["name"], see)
    if level in ("baseline", "restricted") or not who:
        return Judged(True, level if who else "only administrators may start pods here")
    if level == "unknown":
        raise NotProved(f"{space['name']}: label {space['enforce']}, and whether something else stops strong pods was not shown. {some(who)} may start pods there")
    return Judged(False, f"{some(who)} may start pods that are root on the node")


def k8s_pod_root(row, see) -> Judged:
    known = _of_the_cluster(row["namespace"], see)
    if not row["strong"] or known:
        return Judged(True, "a part of the cluster" if row["strong"] else "no rights on the node")
    return Judged(False, some(row["strong"]))


def k8s_token_unused(row, see) -> Judged:
    known = _of_the_cluster(row["namespace"], see)
    return Judged(row["rights"] or known, f"in {some(row['pods'])}")


def k8s_network_open(space, see) -> Judged:
    pods = [pod for pod in see.all("pods") if pod["namespace"] == space["name"] and not pod["over"] and not pod["host_network"]]
    rules = [rule for rule in see.all("policies") if rule["namespace"] == space["name"] and rule["incoming"]]
    others = {row["name"] for row in see.all("groups")} & OTHER_NETWORK_RULES
    if not pods or _of_the_cluster(space["name"], see):
        return Judged(True, "a part of the cluster" if pods else "nothing runs here")
    closed, opened = [rule for rule in rules if not rule["opens_all"]], [rule for rule in rules if rule["opens_all"]]      # all rules for a pod add up, so one that opens everything decides
    free = sorted({pod["workload"] for pod in pods if any(_fits(pod["labels"], rule["selects"]) for rule in opened) or not any(_fits(pod["labels"], rule["selects"]) for rule in closed)})
    if free and others:
        raise NotProved(f"{space['name']}: there may be rules of {some(sorted(others))}, which were not read")
    return Judged(not free, f"every pod of the cluster reaches {some(free)}" if free else "every pod has rules")


def k8s_dashboard(row, see) -> Judged:
    if any(word.startswith(("--enable-skip-login", "--enable-insecure-login")) and not word.endswith("=false") for word in row["words"]):
        return Judged(False, "it lets people in without a login, or over a readable connection")
    outside = [one["name"] for one in see.all("services") if one["namespace"] == row["namespace"] and (one["type"] in ("NodePort", "LoadBalancer") or one["outside"]) and one["selector"] and _fits(row["labels"], {"labels": one["selector"], "terms": []})]
    return Judged(not outside, f"reachable from outside through {some(outside)}" if outside else "only inside the cluster")


def _supported(text: str, see) -> Judged:
    """By the dates of the maker. Distributions with dates of their own are not judged."""
    found = re.fullmatch(r"v1\.(\d+)\.\d+(?:\+(?:k3s|rke2r)\d+)?", text)
    if not found:
        raise NotProved(f"{text}: its maker has support dates of its own, or this program does not know this version")
    minor, today = int(found[1]), see.one("target")["today"]
    if minor < min(ENDS):
        return Judged(False, f"{text}, without repairs for a long time")
    if minor not in ENDS or today >= (dt.date.fromisoformat(LIST_OF) + dt.timedelta(days=365)).isoformat() and today <= ENDS[minor]:
        raise NotProved(f"{text}: the list of support dates in this program is from {LIST_OF}")
    return Judged(today <= ENDS[minor], f"{text}, repairs until {ENDS[minor]}")


def k8s_old(version, see) -> Judged:
    return _supported(version["gitVersion"], see)


def k8s_node_old(node, see) -> Judged:
    return _supported(node["kubelet"], see)


def k8s_no_log(row, see) -> Judged:
    flags = dict(row["flags"])
    good = bool(flags.get("audit-policy-file")) and bool(flags.get("audit-log-path") or flags.get("audit-webhook-config-file"))
    return Judged(good, "a log with rules" if good else "no rules for a log, or no place for it")


def k8s_secrets_plain(row, see) -> Judged:
    """The API never shows the file behind the option. When it names `identity` first, secrets are still written as they are."""
    if file := dict(row["flags"]).get("encryption-provider-config"):
        raise NotProved(f"Which provider stands first for secrets in {file[:100]} on the control plane? It has to be kms, secretbox, aescbc or aesgcm, and not identity. And were all secrets written again since?")
    return Judged(False, "no encryption is set")


def k8s_webhook_open(row, see) -> Judged:
    looks = {"pods", "pods/*", "*", "*/*", *(kind for _, kind in WORKLOADS)} & set(row["resources"])
    return Judged(not looks or row["failure"] == "Fail", f"for {some(sorted(looks))}: {row['failure']}" if looks else "not about pods")
