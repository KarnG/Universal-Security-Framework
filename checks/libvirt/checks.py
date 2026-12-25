"""Judges and facts for KVM with libvirt. Whoever may open its door for writing starts machines with any disk of the server, and so is root there."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET

from usvaf.readers import Odd, lines
from usvaf.shared import some
from usvaf.truth import Judged, NotProved

UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
DOORS = {"libvirt-sock": "libvirtd.conf", "virtqemud-sock": "virtqemud.conf"}      # the doors for writing, and the file with their settings
SHIPPED = re.compile(r'(?:if \()?(?:action\.id == "org\.libvirt\.unix\.manage" &&)?\s*(?:subject\.isInGroup\("([A-Za-z0-9_.-]+)"\)\)\s*\{?)?')
LOCAL = {"127.0.0.1", "::1", "localhost"}


def _tree(raw: str, name: str) -> ET.Element:
    """No own definitions inside: they can make a small text huge."""
    if "<!" in raw:
        raise Odd("definitions inside the XML")
    try:
        root = ET.fromstring(raw.strip())
    except (ET.ParseError, ValueError):
        raise Odd("no XML") from None
    if root.tag != name:
        raise Odd(f"no `{name}` in the answer")
    return root


def read_version(raw: str) -> list[dict]:
    found = re.search(r"^Running hypervisor: (\S+ \S+)$", raw, re.M)
    if not found:
        raise Odd("no version")
    return [{"running": found[1]}]


def read_machines(raw: str) -> list[dict]:
    out = [row["line"].strip() for row in lines(raw)]
    if not all(UUID.fullmatch(one) for one in out):
        raise Odd("a line that is no machine")
    return [{"uuid": one} for one in out]


def read_domain(raw: str) -> list[dict]:
    root = _tree(raw, "domain")
    screens = [{"kind": screen.get("type"), "port": screen.get("port"), "listen": [one.get("address") or one.get("network") or one.get("type") for one in screen.findall("listen")]} for screen in root.findall("devices/graphics")]
    return [{"name": root.findtext("name"), "uuid": root.findtext("uuid"), "cards": [card.get("address") for card in root.findall("devices/interface/mac")], "screens": screens}]


def read_blocks(raw: str) -> list[dict]:
    """`virsh domblklist --details`: type, device, target, source under a line of dashes."""
    head, dashes, body = raw.partition("\n---")
    if not dashes or head.split() != ["Type", "Device", "Target", "Source"]:
        raise Odd("no list of disks")
    out = []
    for row in lines(body.partition("\n")[2]):
        parts = row["line"].split(None, 3)
        if len(parts) != 4:
            raise Odd("a line that is no disk")
        out.append({"type": parts[0], "device": parts[1], "target": parts[2], "source": parts[3], "is_file": parts[0] == "file" and parts[1] == "disk"})
    return out


def read_disk_file(raw: str) -> list[dict]:
    fits = re.fullmatch(r"([-dlbcps])[-rwxsStT]{6}([-r])[-w][-xtT][+.@]?\s+\d+\s+(\d+)\s+(\d+)\s.*? (/.*)", raw.strip())
    if not fits or "\n" in raw.strip():
        raise Odd("a line that is no file")
    return [{"kind": fits[1], "everybody": fits[2] == "r", "uid": int(fits[3]), "path": fits[5]}]


def _some_lines(raw: str) -> list[dict]:
    """grep ends with 1 when it finds nothing. An empty text with a good end is something else."""
    if not raw.strip():
        raise Odd("grep found something and did not show it")
    return lines(raw)


def read_rules(raw: str) -> list[dict]:
    """`FILE:text`, as `grep -H` prints it."""
    out = [dict(zip(("file", "colon", "text"), row["line"].partition(":"))) for row in _some_lines(raw)]
    if not all(row["file"].startswith("/") and row["colon"] for row in out):
        raise Odd("a line that names no file")
    return out


def read_settings(raw: str) -> list[dict]:
    """`FILE:name = "value"`, as `grep -H` prints it."""
    out = []
    for row in _some_lines(raw):
        fits = re.fullmatch(r'\S*/([a-z]+\.conf):\s*(\w+)\s*=\s*(.*)', row["line"].rstrip())
        if not fits:
            raise Odd("a line that is no setting")
        out.append({"file": fits[1], "name": fits[2], "value": fits[3].strip('"')})
    return out


def read_secmodel(raw: str) -> list[dict]:
    host = _tree(raw, "capabilities").find("host")
    if host is None:
        raise Odd("nothing about the server")
    return [{"models": [one.text for one in host.findall("secmodel/model")]}]


# ---- tables


def _setting(file: str, name: str, usual: str, see) -> str:
    found = [row["value"] for row in see.all("settings", file=file, name=name)]
    return found[-1] if found else usual


def _by_rule(see) -> tuple[list[str], str]:
    """Groups that a rule of polkit lets in without a password, and why this may not be all. Only the rule that libvirt brings is understood."""
    files: dict[str, list[str]] = {}
    for row in see.all("rules"):
        files.setdefault(row["file"], []).append(row["text"].strip())
    groups = []
    for path, texts in files.items():
        if not any("org.libvirt" in text for text in texts):
            continue        # it is about something else
        fits = [SHIPPED.fullmatch(text) for text in texts if text != "return polkit.Result.YES;"]
        if not all(fits):
            return groups, f"the rule in {path.rsplit('/', 1)[-1][:60]} is not one that this program understands"
        groups += [fit[1] for fit in fits if fit[1]]
    return groups, ""


def doors(row, see) -> dict | None:
    """One row for each door for writing: whom the file lets through, and whom libvirt asks for more."""
    mode, group, name = row["w0"], row["w1"], row["w2"]
    if name not in DOORS:
        return None
    if not re.fullmatch(r"[0-7]{3,4}", mode):
        raise NotProved("the rights of the door are no number")
    others, members = int(mode[-1], 8) & 2 > 0, int(mode[-2], 8) & 2 > 0
    asks = _setting(DOORS[name], "auth_unix_rw", "polkit", see)
    if asks not in ("none", "polkit", "sasl"):
        raise NotProved("an unknown word for auth_unix_rw")
    groups, unknown = _by_rule(see)
    if asks != "polkit":
        groups, unknown = [group] if members and group != "root" else [], ""
    if asks == "polkit" and not others:
        groups = [one for one in groups if one == group and members]
    fine_grained = _setting(DOORS[name], "access_drivers", "", see).strip("[] \"") not in ("", "none")
    return {"socket": name, "everybody": others and asks == "none", "groups": [] if asks == "sasl" else groups, "asks": asks, "unknown": unknown, "limited": fine_grained}


def screens(machine, see) -> list[dict]:
    return [{"name": machine["name"], "kind": screen["kind"], "listen": screen["listen"]} for screen in machine["screens"]]


def tcp_ports(row, see) -> dict | None:
    if row["w0"] != "LISTEN":
        raise NotProved("a line that is no open port")
    port = row["w3"].rpartition(":")[2]
    return {"port": port, "address": row["w3"].rpartition(":")[0]} if port in ("16509", "16514") else None


# ---- facts


def fact_becomes(door, see) -> list[dict]:
    """The same as a sudo rule for everything: a machine can be started with the disk of the server itself."""
    here = {"host": see.one("target")["name"]}
    if door["unknown"] or door["limited"]:
        return [{**here, "gap": f"{door['socket']}: {door['unknown'] or 'rules of its own (access_drivers) limit what people may do there'}"}]
    rule = {**here, "as": "root", "password": False, "full": True}
    if door["everybody"]:
        return [{**rule, "who": "everybody", "kind": "everyone", "rule": f"{door['socket']} is open to every login"}]
    return [{**rule, "who": group, "kind": "group", "rule": f"the group {group} may open {door['socket']}"} for group in door["groups"]]


def fact_open(port, see) -> dict | None:
    """Without TLS and without a password everybody on the network is root here."""
    if port["port"] != "16509" or port["address"].startswith(("127.", "[::1]")):
        return None
    asks = {_setting(file, "auth_tcp", "sasl", see) for file in ("libvirtd.conf", "virtproxyd.conf")}
    return {"host": see.one("target")["name"], "port": 16509, "service": "libvirt", "gives": "root", "seen": "auth_tcp is none"} if "none" in asks else None


def fact_runs(version, see) -> list[dict]:
    known = {row["lladdr"].lower(): [] for row in see.some("neighbours") if row.maybe("lladdr")}
    for row in see.some("neighbours"):
        if row.maybe("lladdr") and not row["dst"].lower().startswith("fe80"):
            known[row["lladdr"].lower()].append(row["dst"])
    here, hosts, silent = {"system": see.one("target")["name"], "kind": "hypervisor"}, set(), []
    if len(see.all("details")) != len(see.all("machines")):
        raise NotProved("not every machine was described")
    for machine in see.all("details"):
        addresses = {ip for card in machine["cards"] for ip in known.get(card.lower(), ())}
        hosts |= {machine["name"], *addresses}
        silent += [] if addresses else [machine["name"]]
    return [{**here, "hosts": sorted(hosts)}] + ([{**here, "gap": f"no address was seen for {len(silent)} machines, so they are known by name only: {some(silent)}"}] if silent else [])


# ---- checks


def kvm_door_open(door, see) -> Judged:
    if door["everybody"]:
        return Judged(False, f"{door['socket']} is open to every login and asks for nothing")
    if door["unknown"]:
        raise NotProved(door["unknown"])
    return Judged(True, f"for {some(door['groups'])}" if door["groups"] else f"asks through {door['asks']}")


def kvm_network_open(row, see) -> Judged:
    return Judged(row["port"] == "16514", "TLS with certificates" if row["port"] == "16514" else f"{row['address']}:{row['port']} without TLS")


def kvm_console_open(screen, see) -> Judged:
    if any(one in ("none", "socket") for one in screen["listen"]):
        return Judged(True, "not on the network")
    if not screen["listen"]:
        raise NotProved("it is not said where the screen listens")
    wide = [one for one in screen["listen"] if one not in LOCAL and not one.startswith("127.")]
    return Judged(not wide, f"{screen['kind']} on {some(wide)}" if wide else "on this server only")


def kvm_disk_readable(file, see) -> Judged | None:
    if file["kind"] != "-":
        return None
    return Judged(not file["everybody"], "readable for everybody" if file["everybody"] else "closed")


def kvm_no_wall(row, see) -> Judged:
    found = [one for one in row["models"] if one in ("selinux", "apparmor")]
    if not row["models"]:
        raise NotProved("no model was named")
    return Judged(bool(found), found[0] if found else f"only {', '.join(row['models'])}")
