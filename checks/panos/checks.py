"""Judges and facts for the saved configuration of a Palo Alto Networks firewall with PAN-OS (running-config.xml).

The reader makes rows of a few kinds: device, access, admin, community, rule. None in a field means that the text does not say it.
A firewall that Panorama leads gets a part of its settings from there, and the exported file may not hold them: then what is missing is None too."""

from __future__ import annotations

import ipaddress
import re
from xml.etree import ElementTree

from usvaf.configs import Mask, prepared
from usvaf.readers import Odd
from usvaf.shared import some
from usvaf.truth import Judged, NotProved

DEEPEST, PIECE = 100, 65_536
SECRET = re.compile(r".*(password|phash|secret|pwd|passwd|passphrase|token|hash|community.*|key|cookie|credential.*)", re.I)
SIGN_IN = ("https", "http", "ssh", "telnet")
WEAK, GOOD = {"$1$"}, {"$5$", "$6$"}
DANGEROUS = {"any", "ssh", "telnet", "ms-rdp", "ms-ds-smb", "ms-ds-smb-base", "ms-ds-smbv1", "ms-ds-smbv2", "ms-ds-smbv3", "vnc", "vnc-base", "ftp", "nfs", "mysql", "mssql-db", "mssql-db-base", "oracle", "postgres", "rsh", "rlogin", "winrm", "msrpc", "msrpc-base"}
Node = ElementTree.Element


def _tree(text: str) -> Node:
    """No types of documents and no entities: a configuration has none, and they can blow up a reader."""
    if "<!DOCTYPE" in text or "<!ENTITY" in text:
        raise Odd("the file declares things that no configuration declares")
    parser, depth, root = ElementTree.XMLPullParser(["start", "end"]), 0, None
    try:
        for start in range(0, len(text), PIECE):
            parser.feed(text[start:start + PIECE])
            for event, node in parser.read_events():
                root = node if root is None else root
                depth += 1 if event == "start" else -1
                if depth > DEEPEST:
                    raise Odd("nested deeper than any configuration")
        parser.close()
    except ElementTree.ParseError:
        raise Odd("no whole XML: the file was cut off or changed") from None
    if root is None or depth:
        raise Odd("no whole XML: the file was cut off or changed")
    mask = Mask()
    for node in root.iter():
        if node.text and node.text.strip() and SECRET.fullmatch(node.tag):
            node.text = mask.words(["community" if "community" in node.tag else "password", node.text.strip()])[1]
    return root


def _text(node: Node | None, path: str) -> str | None:
    found = node.find(path) if node is not None else None
    return found.text.strip() if found is not None and found.text and found.text.strip() else None


def _members(node: Node, path: str) -> set[str]:
    return {member.text.strip() for member in node.findall(f"{path}/member") if member.text}


def _names(node: Node | None, path: str) -> list[str]:
    return [entry.get("name", "") for entry in node.findall(f"{path}/entry")] if node is not None else []


def read_config(raw: str) -> list[dict]:
    text = "\n".join(prepared(raw)).lstrip("\ufeff \n")
    root = _tree(text[text.find("<"):] if "<" in text else text)
    config = root if root.tag == "config" else root.find("result/config")
    device = config.find("devices/entry") if config is not None else None
    system, network = (device.find(path) for path in ("deviceconfig/system", "network")) if device is not None else (None, None)
    release = (config.get("detail-version") or config.get("version") or "") if config is not None else ""
    if system is None or network is None or device.find("vsys") is None or config.find("mgt-config/users") is None or not _text(system, "hostname") or not re.fullmatch(r"\d+\.\d+\.\d+[\w.-]{0,20}", release):
        raise Odd("no version, host name, administrators, network or vsys: this is not a whole configuration of a PAN-OS firewall")
    led = system.find("panorama") is not None or system.find("panorama-server") is not None
    outside = _outside(network)
    return [_device(config, system, network, release, led), *_access(system, network, outside, led), *_admins(config), *_community(system, network, led), *_rules(device, outside)]


def _outside(network: Node) -> set[str]:
    """Interfaces that the default route uses, and those that get it from a provider."""
    out = {name for router in network.findall("virtual-router/entry") for route in router.findall("routing-table/ip/static-route/entry") if _text(route, "destination") == "0.0.0.0/0" and (name := _text(route, "interface"))}
    for port in _ports(network):
        for kind in ("layer3/dhcp-client", "dhcp-client", "layer3/pppoe", "pppoe"):
            client = port.find(kind)
            if client is not None and _text(client, "create-default-route") == "yes" and _text(client, "enable") != "no":
                out.add(port.get("name", ""))
    return out


def _ports(network: Node) -> list[Node]:
    """Interfaces and their parts, of every kind."""
    out = []
    for kind in network.findall("interface/*"):
        out += [*kind.findall("entry"), *kind.findall("entry/layer3/units/entry"), *kind.findall("units/entry")]
    return out


def _limits(node: Node) -> bool:
    """Does the list of permitted addresses let everybody in? No list does."""
    names = _names(node, "permitted-ip")
    return not names or any(_wide(name) for name in names)


def _wide(name: str) -> bool:
    try:
        net = ipaddress.ip_network(name, strict=False)
        return net.prefixlen < (8 if net.version == 4 else 16)
    except ValueError:
        return True


def _access(system: Node, network: Node, outside: set[str], led: bool) -> list[dict]:
    """The management interface, and every interface whose management profile opens a sign-in."""
    off = {way: _text(system, f"service/disable-{way}") for way in SIGN_IN}
    clear = {way: None if off[way] is None else off[way] == "no" for way in ("telnet", "http")}
    everybody = _limits(system)
    out = [{"kind": "access", "name": "management", "signs": [way for way in ("https", "ssh") if off[way] != "yes"], "clear": None if None in clear.values() and not any(clear.values()) else sorted(way for way in clear if clear[way]),
            "everybody": None if everybody and led and not _names(system, "permitted-ip") else everybody, "outside": False}]
    profiles = {entry.get("name"): entry for entry in network.findall("profiles/interface-management-profile/entry")}
    for port in _ports(network):
        used = _text(port, "layer3/interface-management-profile") or _text(port, "interface-management-profile")
        if used is None:
            continue
        profile = profiles.get(used)
        signs = [] if profile is None else [way for way in SIGN_IN if _text(profile, way) == "yes"]
        name = port.get("name", "")
        out.append({"kind": "access", "name": name, "signs": None if profile is None else signs, "clear": None if profile is None else sorted(set(signs) & {"http", "telnet"}), "everybody": None if profile is None else _limits(profile),
                    "outside": name in outside if outside else None})
    return out


def _device(config: Node, system: Node, network: Node, release: str, led: bool) -> dict:
    name, domain = _text(system, "hostname"), _text(system, "domain")
    addresses = {address.split("/")[0] for port in _ports(network) for address in (*_names(port, "layer3/ip"), *_names(port, "ip"))} | {_text(system, "ip-address") or ""}
    logs = {member for entry in config.findall(".//log-settings/system/match-list/entry") for member in _members(entry, "send-syslog")}
    to_panorama = any(_text(entry, "send-to-panorama") == "yes" for entry in config.findall(".//log-settings/system/match-list/entry"))
    servers = {entry.get("name") for entry in config.findall(".//log-settings/syslog/entry") if entry.find("server/entry") is not None}
    clocks = len(system.findall("ntp-servers/*/ntp-server-address"))
    asks = _text(system, "authentication-profile") is not None or any(_text(user, "authentication-profile") for user in config.findall("mgt-config/users/entry"))
    return {
        "kind": "device", "names": [name, *([f"{name}.{domain}"] if domain else [])], "release": release, "addresses": sorted(address for address in addresses if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", address)),
        "asks": True if asks else None if led else False, "logs": True if logs & servers or to_panorama and led else None if led or logs else False, "time": True if clocks else None if led else False,
    }


def _admins(config: Node) -> list[dict]:
    out = []
    factors = {entry.get("name"): _text(entry, "multi-factor-auth/mfa-enable") == "yes" for entry in config.findall(".//authentication-profile/entry")}
    for user in config.findall("mgt-config/users/entry"):
        role, profile = user.find("permissions/role-based"), _text(user, "authentication-profile")
        found = re.fullmatch(r"hidden:\d+(?::(\S+))?", _text(user, "phash") or "")
        kinds = {node.tag for node in role} if role is not None else set()
        own = _text(role, "custom/profile") if role is not None else None
        leads = True if kinds & {"superuser", "deviceadmin", "vsysadmin"} else False if kinds & {"superreader", "devicereader", "vsysreader"} else None
        out.append({"kind": "admin", "name": user.get("name", ""), "leads": leads, "own_role": own or "", "form": "" if not _text(user, "phash") else found[1] if found else None, "by_server": profile is not None,
                    "second_factor": True if factors.get(profile) else None if profile else _text(user, "client-certificate-only") == "yes"})
    return out


def _community(system: Node, network: Node, led: bool) -> list[dict]:
    """One word for the whole firewall, when SNMP version 2c is set."""
    word = _text(system, "snmp-setting/access-setting/version/v2c/snmp-community-string")
    if word is None:
        return []
    everybody = _limits(system)
    return [{"kind": "community", "factory": word in ("public", "private"), "everybody": None if everybody and led and not _names(system, "permitted-ip") else everybody}]


def _rules(device: Node, outside: set[str]) -> list[dict]:
    out = []
    for vsys in device.findall("vsys/entry"):
        zones = {zone.get("name") for zone in vsys.findall("zone/entry") if any(_members(kind, ".") & outside for kind in zone.findall("network/*"))}
        # a zone of cables that only pass through (virtual wire), or one that the file does not describe, may well be the way in: no route says so
        inner = {zone.get("name") for zone in vsys.findall("zone/entry") if any(_members(zone, f"network/{kind}") for kind in ("layer3", "layer2"))} - zones
        for rule in vsys.findall("rulebase/security/rules/entry"):
            source, target, apps, service = (_members(rule, name) for name in ("source", "destination", "application", "service"))
            start = _members(rule, "from")
            if not (source and target and apps and service and start):
                raise Odd("a rule without its parts")
            every_service = "any" in service
            out.append({"kind": "rule", "name": f"{vsys.get('name')}/{rule.get('name')}", "on": _text(rule, "disabled") != "yes" and _text(rule, "action") == "allow", "any_source": "any" in source and _text(rule, "negate-source") != "yes",
                        "any_target": "any" in target, "any_service": "any" in apps and every_service, "outside": True if start & (zones | {"any"}) else False if zones and start <= inner else None,
                        "dangerous": sorted(name for name in apps if name in DANGEROUS and (name != "any" or every_service)), "unclear": "any" in apps and not every_service and bool(service - {"application-default", "service-http", "service-https"})})
    return out


# ---- facts


def _me(see) -> str:
    return see.one("target")["name"]


def fact_host(row, see) -> dict | None:
    return {"host": _me(see), "names": row["names"], "addresses": row["addresses"], "serves_files": False, "release": f"PAN-OS {row['release']}"} if row["kind"] == "device" else None


def fact_account(row, see) -> dict | None:
    return {"realm": f"host:{_me(see)}", "name": row["name"], "active": True, "shell": False} if row["kind"] == "admin" and not row["by_server"] else None


def fact_admin(row, see) -> dict | None:
    if row["kind"] != "admin":
        return None
    if row["own_role"]:
        raise NotProved(f"administrator {row['name']} has a role of the owner, whose rights this program did not follow")
    if not row["leads"]:
        return None
    factor = row.maybe("second_factor")
    return {"system": _me(see), "who": row["name"], "kind": "account", "how": "signs in through a server of the company" if row["by_server"] else "an account of the firewall", **({} if factor is None else {"second_factor": factor})}


# ---- checks


def _limit(row) -> str:
    return "any address may sign in" if row["everybody"] else "the addresses are named"


def pan_clear_text(row, see) -> Judged | None:
    if row["kind"] != "access":
        return None
    return Judged(not row["clear"], f"{row['name']} {'accepts ' + some(row['clear']) if row['clear'] else 'accepts no sign-in in plain text'}")


def pan_from_outside(row, see) -> Judged | None:
    if row["kind"] != "access" or row["name"] == "management":
        return None
    if not row["signs"]:
        return Judged(True, f"{row['name']} accepts no sign-in")
    if not row["outside"]:
        return Judged(True, f"{row['name']} does not lead to the internet")
    return Judged(not row["everybody"], f"{row['name']} leads to the internet and accepts {some(row['signs'])}: {_limit(row)}")


def pan_from_everywhere(row, see) -> Judged | None:
    if row["kind"] != "access":
        return None
    return Judged(not row["everybody"], f"{row['name']}: {_limit(row)}") if row["signs"] else Judged(True, f"{row['name']} accepts no sign-in")


def pan_second_factor(row, see) -> Judged | None:
    if row["kind"] != "admin":
        return None
    return Judged(row["second_factor"], f"administrator {row['name']} {'needs more than a password' if row['second_factor'] else 'needs a password only'}")


def pan_own_accounts(row, see) -> Judged | None:
    return Judged(row["asks"], "administrators sign in through a central server" if row["asks"] else "only the accounts on the firewall are known") if row["kind"] == "device" else None


def pan_password_weak(row, see) -> Judged | None:
    if row["kind"] != "admin" or row["form"] == "":
        return None
    if row["form"] not in WEAK | GOOD:
        raise NotProved(f"administrator {row['name']}: a password in a form that is not known")
    return Judged(row["form"] in GOOD, f"administrator {row['name']} has a password as {'a strong hash' if row['form'] in GOOD else 'MD5'}")


def pan_snmp_open(row, see) -> Judged | None:
    if row["kind"] != "community":
        return None
    if row["factory"]:
        return Judged(False, "the community is the name that everybody tries first")
    return Judged(not row["everybody"], f"SNMP version 2c: {'any computer may ask' if row['everybody'] else 'the computers are named'}")


def pan_open_inside(row, see) -> Judged | None:
    if row["kind"] != "rule" or not row["on"]:
        return None
    if not row["any_source"]:
        return Judged(True, f"{row['name']} names its sources")
    if row["unclear"] and row["outside"]:
        raise NotProved(f"{row['name']}: any application on ports of the owner, which were not followed")
    if not row["dangerous"]:
        return Judged(True, f"{row['name']} opens no administration, files or databases")
    return Judged(not row["outside"], f"{row['name']} lets {'the whole internet' if row['outside'] else 'an inner network'} reach {some(row['dangerous'])}")


def pan_any_any(row, see) -> Judged | None:
    if row["kind"] != "rule" or not row["on"]:
        return None
    wide = row["any_source"] and row["any_target"] and row["any_service"]
    return Judged(not wide, f"{row['name']} lets {'everything through' if wide else 'named things through'}")


def pan_no_log(row, see) -> Judged | None:
    return Judged(row["logs"], "system events go to a log server" if row["logs"] else "system events go nowhere") if row["kind"] == "device" else None


def pan_no_time(row, see) -> Judged | None:
    return Judged(row["time"], "a time server is set" if row["time"] else "no time server is set") if row["kind"] == "device" else None
