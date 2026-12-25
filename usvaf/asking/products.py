"""Products that speak HTTP and have no page for people: search, clusters, containers, monitoring, secrets.

Each asks at most four fixed paths, all of them for reading, and only after the port has shown that it speaks HTTP.
"""

from __future__ import annotations

import re

from .line import Line, NotThis
from .registry import extra, question
from .web import Page, dig, get, number_as_host

_REFUSED = {401, 403}


def _json(page: Page, status: int = 200):
    """The data of a page with this status. Any other status is not the answer that was asked for."""
    if page.status != status:
        raise NotThis("another status than this service gives")
    return page.json()


# ---- Elasticsearch and OpenSearch


def _is_elastic(page: Page) -> bool:
    realm = page.headers.get("www-authenticate", "")
    marks = (b"You Know, for Search", b"The OpenSearch Project")
    return any(mark in page.body for mark in marks) or 'realm="security"' in realm or 'realm="OpenSearch Security"' in realm


@question("elasticsearch", over="http", page=_is_elastic)
def elasticsearch(line: Line) -> dict:
    """The number of indices. Whoever may list them may read them."""
    page = get(line, "/")
    if page.status in _REFUSED and _is_elastic(page):
        return {"answers_without_login": False}
    about = _json(page)
    facts: dict = {"version": dig(about, "version", "number"), "product": "OpenSearch" if b"opensearch" in page.body.lower() else "Elasticsearch"}
    indices = get(line, "/_cat/indices?h=index")
    if indices.status == 200:
        facts["answers_without_login"] = f"the names of {len(indices.body.split())} indices"
    elif indices.status in _REFUSED:
        facts["answers_without_login"] = False
    return facts


# ---- etcd


@question("etcd", tried="etcd 3.7.5 and 3.4.30", over="http")
def etcd(line: Line) -> dict:
    """Whether the sign-in is switched on, and if not, the number of keys. No name and no value is asked for.

    The old path /v2/keys says nothing here: it has been off since release 3.4, on open servers too.
    """
    facts: dict = {"version": dig(_json(get(line, "/version")), "etcdserver")}
    ask = {"Content-Type": "application/json"}
    status = get(line, "/v3/auth/status", body=b"{}", headers=ask)
    if status.status == 200 and status.json().get("enabled") is True:
        return facts | {"answers_without_login": False}
    count = get(line, "/v3/kv/range", body=b'{"key":"AA==","range_end":"AA==","count_only":true}', headers=ask)
    if count.status in _REFUSED or count.status == 400 and b"user name is empty" in count.body:  # releases before 3.5 have no status
        return facts | {"answers_without_login": False}
    dig(_json(count), "header", kind=dict)
    return facts | {"answers_without_login": f"the number of its keys: {int(count.json().get('count', 0))}"}


# ---- Kubernetes


@question("kubernetes", over="http", page=lambda page: page.status in _REFUSED and bool(re.search(rb'"kind":\s?"Status"', page.body)))
def kubernetes(line: Line) -> dict:
    """What the user "system:anonymous" may read: the version, which is public in most clusters, and one namespace, which is not."""
    names = get(line, "/api/v1/namespaces?limit=1")
    answer = _json(names, names.status)
    kind = dig(answer, "kind")
    if kind not in ("NamespaceList", "Status") or dig(answer, "apiVersion") != "v1":
        raise NotThis("not the interface of Kubernetes")
    facts: dict = {}
    if kind == "NamespaceList":
        facts["answers_without_login"] = "the names of the namespaces"
    elif names.status in _REFUSED:
        facts["answers_without_login"] = False
    with extra():
        facts["version"] = dig(_json(get(line, "/version")), "gitVersion")
    return facts


@question("kubelet", over="http")
def kubelet(line: Line) -> dict:
    """The list of pods on this node. Only its first bytes are read, because it can hold settings with secrets."""
    page = get(line, "/pods", most=300)
    if page.status == 200 and re.match(rb'\s*{"kind":"PodList"', page.body):
        return {"answers_without_login": "the list of pods with their settings"}
    unknown_guest = page.status == 401 and page.body.strip() == b"Unauthorized" and "www-authenticate" not in page.headers
    if unknown_guest or page.status == 403 and page.body.startswith(b"Forbidden (user="):
        return {"answers_without_login": False}
    raise NotThis("not the interface of a kubelet")


# ---- containers


@question("docker", over="http", tried="Docker 29.10", page=lambda page: page.server.startswith("Docker/"))
def docker(line: Line) -> dict:
    """Docker knows no sign-in at all: who gets its settings controls it, and with it the whole computer."""
    about = _json(get(line, "/version"))
    dig(about, "ApiVersion")
    facts: dict = {"version": dig(about, "Version")}
    page = get(line, "/info")
    if page.status == 200:
        facts["answers_without_login"] = f"its settings, with {dig(page.json(), 'Containers', kind=int)} containers"
    elif page.status in _REFUSED:  # something in front of it lets only the version through
        facts["answers_without_login"] = False
    return facts


@question("registry", tried="docker-registry 2.8.2", over="http")
def registry(line: Line) -> dict:
    """The catalogue of images. Many images hold passwords that somebody forgot in them."""
    first = get(line, "/v2/")
    mark = first.headers.get("docker-distribution-api-version", "").startswith("registry/2.0")
    if first.status == 401 and (mark or "/v2/" in first.headers.get("www-authenticate", "") or "service=" in first.headers.get("www-authenticate", "")):
        return {"answers_without_login": False}
    if first.status != 200 or not (mark or first.body.strip() == b"{}"):
        raise NotThis("not a registry for images")
    names = get(line, "/v2/_catalog?n=1000")
    if names.status in _REFUSED:
        return {"answers_without_login": False}
    return {"answers_without_login": f"the names of {len(dig(_json(names), 'repositories', kind=list))} images"}


# ---- HashiCorp


@question("consul", over="http", page=lambda page: page.redirect.startswith("/ui/") or b"Consul Agent" in page.body)
def consul(line: Line) -> dict:
    """The settings of the agent, which need a right as soon as access rules are on."""
    if not re.fullmatch(rb'\s*"[\w.:\[\]-]{0,100}"\s*', get(line, "/v1/status/leader").body):
        raise NotThis("not the interface of Consul")
    page = get(line, "/v1/agent/self")
    if page.status in _REFUSED:
        return {"answers_without_login": False}
    return {"version": dig(_json(page), "Config", "Version"), "answers_without_login": "the settings of the agent"}


@question("vault", over="http", page=lambda page: page.redirect.startswith("/ui/"))
def vault(line: Line) -> dict:
    """Public by design: sealed or not, and whether it was ever set up. A Vault that was not belongs to whoever comes first."""
    status = _json(get(line, "/v1/sys/seal-status"))
    ready = dig(status, "initialized", kind=bool)
    return {
        "version": dig(status, "version"),
        "initialized": ready,
        "sealed": dig(status, "sealed", kind=bool),
        "answers_without_login": False if ready else "the setup, which makes the first administrator",
    }


# ---- monitoring and notebooks


@question("prometheus", over="http", page=lambda page: page.title.startswith("Prometheus Time Series") or page.redirect in ("/graph", "/query"))
def prometheus(line: Line) -> dict:
    """The number of watched jobs. Its pages show the names and the load of all watched computers."""
    version = dig(_json(get(line, "/api/v1/status/buildinfo")), "data", "version")
    jobs = dig(_json(get(line, "/api/v1/label/job/values")), "data", kind=list)
    return {"version": version, "answers_without_login": f"the names of {len(jobs)} watched jobs"}


@question("grafana", over="http", page=lambda page: page.title == "Grafana" or "grafana_session" in page.headers.get("set-cookie", ""))
def grafana(line: Line) -> dict:
    """The organisation that a guest belongs to. Without the guest access of Grafana the answer is a refusal."""
    health = _json(get(line, "/api/health"))
    dig(health, "database")
    facts = {"version": str(health.get("version", ""))}
    page = get(line, "/api/org")
    if page.status in _REFUSED:
        return facts | {"answers_without_login": False}
    dig(_json(page), "name")
    return facts | {"answers_without_login": "its panels, as a guest"}


@question("jupyter", over="http", page=lambda page: page.redirect in ("/lab", "/tree", "/login") and "Tornado" in page.server)
def jupyter(line: Line) -> dict:
    """The number of running kernels. Who may see them may run any code there."""
    facts = {"version": dig(_json(get(line, "/api")), "version")}
    page = get(line, "/api/kernels")
    if page.status in _REFUSED:
        return facts | {"answers_without_login": False}
    if not isinstance(kernels := _json(page), list):
        raise NotThis("not the interface of Jupyter")
    return facts | {"answers_without_login": f"its {len(kernels)} running kernels"}


# ---- web servers and consoles

_TOMCAT = re.compile(rb"Apache Tomcat/(\d[\w.-]{0,30})")


@question("tomcat", over="http", page=lambda page: bool(_TOMCAT.search(page.body)))
def tomcat(line: Line) -> dict:
    """Its release, and whether its manager, which can install programs, is there. No password is tried."""
    found = _TOMCAT.search(get(line, "/").body)
    page = get(line, "/manager/html")
    if not found and "Tomcat Manager" not in page.headers.get("www-authenticate", ""):
        raise NotThis("not Tomcat")
    facts: dict = {"version": found[1].decode() if found else ""}
    open_to_all = page.status == 200 and b"Tomcat Web Application Manager" in page.body
    facts["manager"] = {200: "open" if open_to_all else "", 401: "asks for a password", 403: "refuses this address", 404: "absent"}.get(page.status, "")
    if facts["manager"]:
        facts["answers_without_login"] = "the manager, which installs programs" if open_to_all else False
    return facts


@question("node_debug", over="http", tried="Node 22", page=lambda page: page.body.startswith(b"WebSockets request was expected"))
def node_debug(line: Line) -> dict:
    """The debugger of Node.js or of a browser. Whoever reaches it can run any code in that program.

    It answers only to a number as its own name, as a protection against web pages.
    """
    about = _json(get(line, "/json/version", host=number_as_host(line)))
    return {"version": dig(about, "Browser"), "protocol": dig(about, "Protocol-Version"), "answers_without_login": "the debugger"}


@question("winrm", over="http")
def winrm(line: Line) -> dict:
    """The ways to sign in to the remote management of Windows. "Basic" hands over the password itself."""
    page = get(line, "/wsman", body=b"", headers={"Content-Type": "application/soap+xml;charset=UTF-8"})
    ways = sorted({way.split()[0] for way in re.split(r",\s*", page.headers.get("www-authenticate", "")) if way and "=" not in way.split()[0]})
    if page.status != 401 or not ways or not page.server.startswith("Microsoft-HTTPAPI"):
        raise NotThis("not the remote management of Windows")
    return {"sign_in_with": ways, "password_in_clear_text": "Basic" in ways and not line.tls, "answers_without_login": False}


_CONSOLES = {
    "Dell iDRAC": r"idrac|/restgui/start\.html",
    "HPE iLO": r"hpe?-ilo-server|\bilo \d|integrated lights-out",
    "Supermicro BMC": r"supermicro",
    "Lenovo XClarity": r"xclarity controller|integrated management module",
    "Cisco IMC": r"cisco integrated management controller",
    "MegaRAC BMC": r"megarac",
    "OpenBMC": r"openbmc",
    "VMware ESXi": r"id_eesx_welcome|vmware esxi",
    "VMware vCenter": r"id_vc_welcome|vmware vsphere",
    "Proxmox VE": r"proxmox virtual environment",
    "Proxmox Backup": r"proxmox backup server",
    "Nutanix Prism": r"nutanix web console",
}
_HYPERVISORS = {"VMware ESXi", "VMware vCenter", "Proxmox VE", "Proxmox Backup", "Nutanix Prism"}


def _console(page: Page) -> str:
    """The product by its title, its server name, or where it sends us. Never by a word somewhere in the text."""
    marks = f"{page.title}\n{page.server}\n{page.redirect}".lower()
    return next((name for name, mark in _CONSOLES.items() if re.search(mark, marks)), "")


@question("console", over="http", page=lambda page: bool(_console(page)))
def console(line: Line) -> dict:
    """Product and release of a management controller or a hypervisor. Controllers tell theirs in a public page (Redfish, DSP0266)."""
    name = _console(get(line, "/"))
    if not name:
        raise NotThis("no console that we know")
    facts: dict = {"product": name, "kind": "hypervisor" if name in _HYPERVISORS else "management controller"}
    with extra():
        if name.startswith("VMware"):
            found = re.search(rb"<version>([\d.]{1,20})</version>", get(line, "/sdk/vimServiceVersions.xml").body)
            facts["version"] = f"interface {found[1].decode()}" if found else ""
        elif name.startswith("Proxmox"):
            found = re.search(rb"/(?:pvemanagerlib|proxmox-backup-gui)\.js\?ver=([\d.-]{1,20})", get(line, "/").body)
            facts["version"] = found[1].decode() if found else ""
        else:
            root = _json(get(line, "/redfish/v1/"))
            facts["version"] = f"{root.get('Product') or root.get('Name', '')}, Redfish {dig(root, 'RedfishVersion')}"
    return facts
