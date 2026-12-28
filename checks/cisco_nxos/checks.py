"""Judges and facts for the saved configuration of a Cisco device with NX-OS.

The reader makes rows of a few kinds: device, access, account, community. None in a field means that the text does not say it.
No row holds a line of the configuration, so no secret can reach a finding."""

from __future__ import annotations

import re

from usvaf.configs import Line, first, hits, indented, lets_everybody, prepared, server_keys, switch
from usvaf.readers import Odd
from usvaf.truth import Judged, NotProved

ADDRESS = r"\d{1,3}(?:\.\d{1,3}){3}"
WEAK, GOOD = {"$1$"}, {"$5$", "$6$", "$nx-pbkdf2$", "$nx-scrypt$", "$8$", "$9$"}
LEADS, LOOKS = {"network-admin", "vdc-admin", "dev-ops", "priv-15"}, {"network-operator", "vdc-operator", "priv-0", "priv-1"}


def read_config(raw: str) -> list[dict]:
    """NX-OS writes no last line of its own. `line vty` stands behind the interfaces, so a text without it was cut off."""
    top = indented(prepared(raw))
    version, name = first(top, r"version (\S+)(?: .*)?"), first(top, r"(?:hostname|switchname) (\S+)")
    interfaces, vty = list(hits(top, r"interface (\S+)")), [at for _, at in hits(top, r"line vty")]
    if not (version and name and interfaces and vty) or first(top, "end"):
        raise Odd("no version, host name, interface or `line vty`: this is not a whole running configuration of NX-OS")
    lists = _lists(top)
    return [_device(top, name[1], version[1], interfaces), *_access(top, lists, vty), *_accounts(top), *server_keys(top), *_communities(top, lists)]


def _lists(top: list[Line]) -> dict[str, bool | None]:
    return {found[1]: lets_everybody(line.text for line in at.below) for found, at in hits(top, r"(?:ip|ipv6) access-list (\S+)")}


def _device(top, name: str, release: str, interfaces) -> dict:
    domain, methods = first(top, r"ip domain-name (\S+)"), first(top, r"aaa authentication login default (.+)")
    return {
        "kind": "device", "name": name, "release": release, "names": [name, *([f"{name}.{domain[1]}"] if domain else [])],
        "addresses": sorted({found[1] for _, at in interfaces for found, _ in hits(at.below, rf"ip address ({ADDRESS})(?:/\d+| {ADDRESS})(?: .*)?")}),
        "telnet": switch(top, "feature telnet") is True, "http": _http(top), "asks": bool(methods) and methods[1].split()[0] == "group",
        "logs_to": len(list(hits(top, r"logging server \S+(?: .*)?"))), "time_from": len(list(hits(top, r"ntp (?:server|peer) .+"))),
    }


def _http(top) -> bool | None:
    """The programming interface over HTTP. When it is on and the text names no port, the release decides, so nobody knows it from here."""
    if switch(top, "feature nxapi") is not True:
        return False
    if first(top, r"nxapi http port \d+"):
        return True
    return False if first(top, r"no nxapi http") or first(top, r"nxapi https port \d+") else None


def _access(top, lists, vty: list[Line]) -> list[dict]:
    """A `line vty` that ends the text may have been longer."""
    said = [line for at in vty for line in at.below]
    access, limits6 = first(said, r"access-class (\S+) in"), first(said, r"ipv6 access-class (\S+) in")
    cut = not access and top[-1].text == "line vty"
    v6 = any(first(at.below, r"ipv6 address .*") for _, at in hits(top, r"interface .+"))
    return [{"kind": "access", "name": "vty", "list": access[1] if access else "", "everybody": None if cut else lists.get(access[1]) if access else True,
             "v6": v6, "list6": limits6[1] if limits6 else "", "everybody6": lists.get(limits6[1]) if limits6 else True}]


def _accounts(top) -> list[dict]:
    """The number in front of a password is 5 for every kind of hash, the hash itself says which one it is."""
    out: dict[str, dict] = {}
    for found, _ in hits(top, r"username (\S+)( .*)?"):
        rest, row = found[2] or "", out.setdefault(found[1], {"kind": "account", "name": found[1], "roles": [], "form": ""})
        row["roles"] += re.findall(r"\brole (\S+)", rest)
        if kept := re.search(r"\bpassword(?: (\d+))? hidden:\d+(?::(\S+))?", rest):
            row["form"] = kept[2] or ("plain" if kept[1] in (None, "0") else None)
    return list(out.values())


def _communities(top, lists) -> list[dict]:
    """One community stands on several lines: one for its role, one for each list."""
    out: dict[str, dict] = {}
    for found, _ in hits(top, r"snmp-server community (\S+)(?: (group|use-acl|use-ipv4acl|use-ipv6acl|ro|rw)(?: (\S+))?.*)?"):
        row = out.setdefault(found[1], {"kind": "community", "number": len(out) + 1, "factory": found[1].lower() in ("public", "private"), "role": "", "list": "", "everybody": True})
        if found[2] in ("ro", "rw"):
            row["role"] = "network-admin" if found[2] == "rw" else "network-operator"
        elif found[2] == "group":
            row["role"] = found[3]
        elif found[2] in ("use-acl", "use-ipv4acl"):
            row |= {"list": found[3], "everybody": lists.get(found[3])}
    return list(out.values())


# ---- facts


def _me(see) -> str:
    return see.one("target")["name"]


def _leads(roles: list[str], what: str) -> bool:
    if set(roles) & LEADS:
        return True
    if set(roles) - LOOKS:
        raise NotProved(f"{what} has a role whose rights this program does not know")
    return False


def fact_host(row, see) -> dict | None:
    return {"host": _me(see), "names": row["names"], "addresses": row["addresses"], "serves_files": False, "release": f"Cisco NX-OS {row['release']}"} if row["kind"] == "device" else None


def fact_account(row, see) -> dict | None:
    return {"realm": f"host:{_me(see)}", "name": row["name"], "active": True, "shell": False} if row["kind"] == "account" else None


def fact_admin(row, see) -> dict | None:
    if row["kind"] == "account" and _leads(row["roles"], f"account {row['name']}"):
        return {"system": _me(see), "who": row["name"], "kind": "account", "how": "an account of the device", "second_factor": False}
    if row["kind"] == "device" and row["asks"]:
        return {"system": _me(see), "gap": "its administrators come from a central server, and the file does not name them"}
    return None


# ---- checks


def _limit(name: str, everybody: bool) -> str:
    return (f"the list {name} lets everybody in" if name else "no list of addresses") if everybody else f"the list {name} names addresses"


def nx_telnet(row, see) -> Judged | None:
    return Judged(not row["telnet"], "feature telnet is on" if row["telnet"] else "feature telnet is off") if row["kind"] == "device" else None


def nx_http(row, see) -> Judged | None:
    return Judged(not row["http"], "NX-API answers over HTTP" if row["http"] else "NX-API does not answer over HTTP") if row["kind"] == "device" else None


def nx_from_everywhere(row, see) -> Judged | None:
    if row["kind"] != "access":
        return None
    if row["everybody"]:
        return Judged(False, f"line vty: {_limit(row['list'], True)}")
    if row["v6"] and row["everybody6"]:
        return Judged(False, f"line vty: IPv6 is in use, and over IPv6 {_limit(row['list6'], True)}")
    return Judged(True, f"line vty: {_limit(row['list'], False)}")


def nx_own_accounts(row, see) -> Judged | None:
    return Judged(row["asks"], "a central server is asked" if row["asks"] else "only the accounts on the device are known") if row["kind"] == "device" else None


def nx_server_key(row, see) -> Judged | None:
    if row["kind"] != "key":
        return None
    if row["form"] not in ("0", "6", "7"):
        raise NotProved(f"{row['name']}: a key in a form that is not known")
    return Judged(row["form"] == "6", f"{row['name']} has a key of type {row['form']}")


def nx_password_weak(row, see) -> Judged | None:
    if row["kind"] != "account" or row["form"] == "":
        return None
    if row["form"] not in WEAK | GOOD | {"plain"}:
        raise NotProved(f"username {row['name']}: a password in a form that is not known")
    return Judged(row["form"] in GOOD, f"username {row['name']} has a password as {'plain text' if row['form'] == 'plain' else 'MD5' if row['form'] in WEAK else 'a strong hash'}")


def nx_snmp_write(row, see) -> Judged | None:
    if row["kind"] != "community":
        return None
    writes = _leads([row["role"]] if row["role"] else [], f"community {row['number']}")
    return Judged(not writes, f"community {row['number']} may {'change the device' if writes else 'only read'}")


def nx_snmp_open(row, see) -> Judged | None:
    if row["kind"] != "community":
        return None
    if row["factory"]:
        return Judged(False, f"community {row['number']} is the name that everybody tries first")
    return Judged(not row["everybody"], f"community {row['number']}: {_limit(row['list'], row['everybody'])}")


def nx_no_log(row, see) -> Judged | None:
    return Judged(row["logs_to"] > 0, f"{row['logs_to']} log servers") if row["kind"] == "device" else None


def nx_no_time(row, see) -> Judged | None:
    return Judged(row["time_from"] > 0, f"{row['time_from']} time servers") if row["kind"] == "device" else None
