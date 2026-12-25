"""Judges and facts for the saved configuration of an Arista switch with EOS.

The reader makes rows of a few kinds: device, access, account, community. None in a field means that the text does not say it.
No row holds a line of the configuration, so no secret can reach a finding."""

from __future__ import annotations

import re

from usvaf.configs import first, hits, indented, last_word, lets_everybody, prepared, switch
from usvaf.readers import Odd
from usvaf.truth import Judged, NotProved

ADDRESS = r"\d{1,3}(?:\.\d{1,3}){3}"
WEAK, GOOD = {"$1$"}, {"$5$", "$6$", "$2a$", "$2b$", "$2y$"}


def read_config(raw: str) -> list[dict]:
    lines = prepared(raw)
    if last_word(lines) != "end":
        raise Odd("the last line is not `end`: this is not a whole running configuration of EOS")
    top = indented(lines)
    name, interfaces = first(top, r"hostname (\S+)"), list(hits(top, r"interface (\S+)"))
    release = re.search(r"(?m)^! device: .{0,200}\bEOS-([\w.]{1,40})\)", raw)      # EOS writes its release into a remark
    if not (name and interfaces and release):
        raise Odd("no remark `! device: ... EOS-...`, no host name or no interface: this is not a whole running configuration of EOS")
    lists = {found[1]: lets_everybody(line.text for line in at.below) for found, at in hits(top, r"(?:ip|ipv6) access-list (?:standard )?(\S+)")}
    return [_device(top, name[1], release[1], interfaces), *_access(top, lists), *_accounts(top), *_communities(top, lists)]


def _device(top, name: str, release: str, interfaces) -> dict:
    domain, methods = first(top, r"(?:ip domain-name|dns domain) (\S+)"), first(top, r"aaa authentication login default (.+)")
    return {
        "kind": "device", "name": name, "release": release, "names": [name, *([f"{name}.{domain[1]}"] if domain else [])],
        "addresses": sorted({found[1] for _, at in interfaces for found, _ in hits(at.below, rf"ip address ({ADDRESS})/\d+(?: secondary)?")}),
        "asks": bool(methods) and methods[1].split()[0] == "group",
        "logs_to": len(list(hits(top, r"logging (?:vrf \S+ )?host \S+(?: .*)?"))), "time_from": len(list(hits(top, r"ntp server .+"))),
    }


def _access(top, lists) -> list[dict]:
    """The ways to sign in. Each can be on in one VRF and off in another, so one that is on somewhere is on."""
    out = []
    v6 = any(first(at.below, r"ipv6 (address .*|enable)") for _, at in hits(top, r"interface .+"))
    for name, command, by_itself in (("SSH", "ssh", True), ("Telnet", "telnet", False), ("eAPI", "api http-commands", False)):
        said = [line for _, at in hits(top, f"management {command}") for line in at.below]
        inner = [(found[1], at.below) for found, at in hits(said, r"vrf (\S+)")]
        switched = switch(said, "shutdown")
        on = {"default": by_itself if switched is None else not switched}
        # the switch in front holds for every VRF that is named, unless the VRF says something else
        on |= {vrf: not own if (own := switch(lines, "shutdown")) is not None else on["default"] for vrf, lines in inner}
        limits, limits6 = _limits(said, inner, "ip"), _limits(said, inner, "ipv6")
        clear = name == "Telnet" or name == "eAPI" and switch(said, r"protocol http(?: port \d+)?(?: localhost)?") is True
        out += [{"kind": "access", "name": name if vrf == "default" else f"{name} in {vrf}", "way": name, "on": state, "clear": clear, "list": limits.get(vrf, ""), "everybody": lists.get(limits[vrf]) if vrf in limits else True,
                 "v6": v6, "list6": limits6.get(vrf, ""), "everybody6": lists.get(limits6[vrf]) if vrf in limits6 else True}
                for vrf, state in on.items()]
    return out


def _limits(said, inner, family: str) -> dict[str, str]:
    """VRF -> its list of addresses. IPv4 and IPv6 have one each."""
    out = {found[2] or "default": found[1] for found, _ in hits(said, rf"{family} access-group (\S+)(?: vrf (\S+))? in")} | {found[2]: found[1] for found, _ in hits(said, rf"{family} access-group (\S+) in vrf (\S+)")}
    return out | {vrf: found[1] for vrf, lines in inner for found, _ in hits(lines, rf"{family} access-group (\S+)(?: in)?")}


def _accounts(top) -> list[dict]:
    out: dict[str, dict] = {}
    for found, _ in hits(top, r"username (\S+)( .*)?"):
        rest = found[2] or ""
        if rest.startswith((" ssh-key", " sshkey")):
            continue
        row = out.setdefault(found[1], {"kind": "account", "name": found[1], "leads": False, "form": "", "open": False})
        row["leads"] |= "role network-admin" in rest or " privilege 15" in rest and " role " not in rest
        row["open"] |= "nopassword" in rest.split()
        if kept := re.search(r"\bsecret(?: (\S+))? hidden:\d+(?::(\S+))?", rest):
            row["form"] = kept[2] or ("plain" if kept[1] in (None, "0") else None)
    return list(out.values())


def _communities(top, lists) -> list[dict]:
    out = []
    for number, (found, _) in enumerate(hits(top, r"snmp-server community (\S+)( .*)?"), 1):
        words = re.sub(r" view \S+| ipv6 \S+", "", found[2] or "").split()
        named = [word for word in words if word not in ("ro", "rw")]
        out.append({"kind": "community", "number": number, "factory": found[1].lower() in ("public", "private"), "write": "rw" in words, "list": named[0] if named else "", "everybody": lists.get(named[0]) if named else True})
    return out


# ---- facts


def _me(see) -> str:
    return see.one("target")["name"]


def fact_host(row, see) -> dict | None:
    return {"host": _me(see), "names": row["names"], "addresses": row["addresses"], "serves_files": False, "release": f"Arista EOS {row['release']}"} if row["kind"] == "device" else None


def fact_account(row, see) -> dict | None:
    return {"realm": f"host:{_me(see)}", "name": row["name"], "active": True, "shell": False} if row["kind"] == "account" else None


def fact_admin(row, see) -> dict | None:
    if row["kind"] == "account" and row["leads"]:
        return {"system": _me(see), "who": row["name"], "kind": "account", "how": "an account of the device", "second_factor": False}
    if row["kind"] == "device" and row["asks"]:
        return {"system": _me(see), "gap": "its administrators come from a central server, and the file does not name them"}
    return None


# ---- checks


def _limit(name: str, everybody: bool) -> str:
    return (f"the list {name} lets everybody in" if name else "no list of addresses") if everybody else f"the list {name} names addresses"


def eos_login_none(row, see) -> Judged | None:
    return Judged(not row["open"], f"username {row['name']} {'has no password' if row['open'] else 'has a password or a key'}") if row["kind"] == "account" else None


def eos_telnet(row, see) -> Judged | None:
    return Judged(not row["on"], f"{row['name']} is {'on' if row['on'] else 'off'}") if row["kind"] == "access" and row["way"] == "Telnet" else None


def eos_http(row, see) -> Judged | None:
    if row["kind"] != "access" or row["way"] != "eAPI":
        return None
    return Judged(not (row["on"] and row["clear"]), f"{row['name']} {'answers' if row['on'] and row['clear'] else 'does not answer'} over HTTP")


def eos_from_everywhere(row, see) -> Judged | None:
    if row["kind"] != "access":
        return None
    if not row["on"]:
        return Judged(True, f"{row['name']} is off")
    if not row["everybody"] and row["v6"] and row["everybody6"]:
        return Judged(False, f"{row['name']}: IPv6 is in use, and over IPv6 {_limit(row['list6'], True)}")
    return Judged(not row["everybody"], f"{row['name']}: {_limit(row['list'], row['everybody'])}")


def eos_own_accounts(row, see) -> Judged | None:
    return Judged(row["asks"], "a central server is asked" if row["asks"] else "only the accounts on the device are known") if row["kind"] == "device" else None


def eos_password_weak(row, see) -> Judged | None:
    if row["kind"] != "account" or row["form"] == "":
        return None
    if row["form"] not in WEAK | GOOD | {"plain"}:
        raise NotProved(f"username {row['name']}: a password in a form that is not known")
    return Judged(row["form"] in GOOD, f"username {row['name']} has a password as {'plain text' if row['form'] == 'plain' else 'MD5' if row['form'] in WEAK else 'a strong hash'}")


def eos_snmp_write(row, see) -> Judged | None:
    return Judged(not row["write"], f"community {row['number']} may {'change the device' if row['write'] else 'only read'}") if row["kind"] == "community" else None


def eos_snmp_open(row, see) -> Judged | None:
    if row["kind"] != "community":
        return None
    if row["factory"]:
        return Judged(False, f"community {row['number']} is the name that everybody tries first")
    return Judged(not row["everybody"], f"community {row['number']}: {_limit(row['list'], row['everybody'])}")


def eos_no_log(row, see) -> Judged | None:
    return Judged(row["logs_to"] > 0, f"{row['logs_to']} log servers") if row["kind"] == "device" else None


def eos_no_time(row, see) -> Judged | None:
    return Judged(row["time_from"] > 0, f"{row['time_from']} time servers") if row["kind"] == "device" else None
