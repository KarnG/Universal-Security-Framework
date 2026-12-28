"""Judges and facts for the saved configuration of a Cisco device with IOS or IOS XE.

The reader makes rows of a few kinds: device, line, web, password, community, port. None in a field means that the text does not say it,
and a check that needs the field then says "not proved". No row holds a line of the configuration, so no secret can reach a finding."""

from __future__ import annotations

import re

from usvaf.configs import Line, first, hits, indented, last_word, lets_everybody, numbers, prepared, server_keys, switch
from usvaf.readers import Odd
from usvaf.shared import some
from usvaf.truth import Judged, NotProved

WEAK_SSH = re.compile(r"3des-cbc|aes\d+-cbc|hmac-md5.*|hmac-sha1-96|diffie-hellman-group1-sha1|diffie-hellman-group-exchange-sha1|ssh-dss|cbc")
ADDRESS = r"(?:\d{1,3}(?:\.\d{1,3}){3})"
READABLE, WEAK, GOOD = {"0", "7"}, {"4", "5"}, {"6", "8", "9"}
V2_BY_ITSELF = (17, 10)      # up to IOS XE 17.9 a device that is set to version 2 shows it; later releases may leave it out


def read_config(raw: str) -> list[dict]:
    lines = prepared(raw)
    if last_word(lines) != "end":
        raise Odd("the last line is not `end`: this is not a whole running configuration of IOS")
    top = indented(lines)
    version, name = first(top, r"version (\d+)\.(\d+)\S*"), first(top, r"(?:hostname|switchname) (\S+)")
    interfaces = list(hits(top, r"interface (\S+(?: \S+)?)"))
    if not (version and name and interfaces and first(top, r"line vty .*")):
        raise Odd("no version, host name, interface or `line vty`: this is not a whole running configuration of IOS")
    lists, release = _lists(top), (int(version[1]), int(version[2]))
    v6 = any(first(at.below, r"ipv6 (address .*|enable)") for _, at in interfaces)
    logins = {found[1]: found[2].split() for found, _ in hits(top, r"aaa authentication login (\S+) (.+)")}
    return [_device(top, name[1], release, interfaces, logins), *_lines(top, lists, logins, v6), *_web(top, lists), *_passwords(top), *server_keys(top), *_communities(top, lists), *_ports(top, interfaces)]


def _lists(top: list[Line]) -> dict[str, bool | None]:
    """Name of a list -> does it let everybody in?"""
    entries: dict[str, list[str]] = {}
    for found, _ in hits(top, r"access-list (\d+) (.+)"):
        entries.setdefault(found[1], []).append(found[2])
    for found, at in hits(top, r"(?:ip access-list (?:standard|extended|role-based)|ipv6 access-list) (\S+)"):
        entries.setdefault(found[1], []).extend(line.text for line in at.below)
    return {name: lets_everybody(rules) for name, rules in entries.items()}


def _device(top, name: str, release: tuple[int, int], interfaces, logins) -> dict:
    ssh = first(top, r"ip ssh version (\d)")
    older = True if release < V2_BY_ITSELF else None
    weak = sorted({word for found, _ in hits(top, r"ip ssh server algorithm \S+ (.+)") for word in found[1].split() if WEAK_SSH.fullmatch(word)})
    domain = first(top, r"ip domain[- ]name (?:vrf \S+ )?(\S+)")
    routed = switch(top, "ip source-route")
    return {
        "kind": "device", "name": name, "release": f"{release[0]}.{release[1]}", "names": [name, *([f"{name}.{domain[1]}"] if domain else [])],
        "addresses": sorted({found[1] for _, at in interfaces for found, _ in hits(at.below, rf"ip address ({ADDRESS}) {ADDRESS}(?: secondary)?")}),
        "ssh1": ssh[1] == "1" if ssh else older, "ssh_said": bool(ssh), "ssh_weak": weak,
        "logs_to": len(list(hits(top, rf"logging (?:host (?:ipv6 )?\S+|{ADDRESS})(?: .*)?"))), "time_from": len(list(hits(top, r"s?ntp (?:server|peer) .+"))),
        "smart_install": True if first(top, r"vstack.*") else switch(top, "vstack"), "is_switch": _is_switch(interfaces),
        "source_route": True if routed is None else routed,      # it is on unless the text says no
        "central": [method for methods in logins.values() for method in methods if _asks(methods)],
    }


def _asks(methods: list[str]) -> bool:
    """A list of methods that asks a server before it looks at the device's own accounts."""
    own = {"local", "local-case", "enable", "line", "none"}
    return bool(methods) and methods[0] not in own


def _lines(top, lists, logins, v6: bool) -> list[dict]:
    out, aaa = [], switch(top, "aaa new-model") is True
    for found, at in hits(top, r"line ((con|vty|aux)\b.*)"):
        said, access = first(at.below, r"transport input (.+)"), first(at.below, r"access-class (\S+) in(?: .*)?")
        limits6 = first(at.below, r"ipv6 access-class (\S+) in(?: .*)?")
        by = first(at.below, r"login authentication (\S+)")
        methods = logins.get(by[1] if by else "default", None if by else ["local"]) if aaa else ["local"] if first(at.below, "login local") else ["none"] if first(at.below, "no login") else ["line"]
        out.append({
            "kind": "line", "name": found[1], "remote": found[2] == "vty", "closed": bool(said) and said[1] == "none", "telnet": bool({"telnet", "all"} & set(said[1].split())) if said else None,
            "list": access[1] if access else "", "everybody": lists.get(access[1]) if access else True, "v6": v6, "list6": limits6[1] if limits6 else "", "everybody6": lists.get(limits6[1]) if limits6 else True,
            "asks": None if methods is None else _asks(methods), "nobody_asked": None if methods is None else methods[0] == "none" and found[2] != "con",
            "forever": bool(first(at.below, r"no exec-timeout|exec-timeout 0(?: 0)?")), "leads": bool(first(at.below, "privilege level 15")),
        })
    return out


def _web(top, lists) -> list[dict]:
    """`ip http access-class` holds for both servers."""
    access = first(top, r"ip http access-class (?:ipv4 )?(\S+)")
    return [{"kind": "web", "name": command, "on": switch(top, command), "clear": command == "ip http server", "list": access[1] if access else "", "everybody": lists.get(access[1]) if access else True}
            for command in ("ip http server", "ip http secure-server")]


def _passwords(top) -> list[dict]:
    """One row for each account, for `enable` and for each line. `form` is the number in front of the password."""
    out: dict[str, dict] = {}
    for found, _ in hits(top, r"username (\S+)(?: (.*))?"):
        rest = found[2] or ""
        row = out.setdefault(f"username {found[1]}", {"kind": "password", "name": f"username {found[1]}", "account": found[1], "leads": False, "form": "", "open": False})
        row["leads"] |= "privilege 15" in rest
        row["open"] |= "nopassword" in rest.split()
        if kept := re.search(r"\b(?:secret|password)(?: (\d+))? hidden:\S+", rest):
            row["form"] = kept[1] or "0"
        elif re.search(r"\b(secret|password)\b", rest):
            row["form"] = None
    for found, _ in hits(top, r"enable (?:secret|password)(?: level \d+)?(?: (\d+))? hidden:\S+"):
        out.setdefault("enable" if not found[1] else f"enable, type {found[1]}", {"kind": "password", "name": "enable", "account": "", "leads": False, "form": found[1] or "0", "open": False})
    for line, at in hits(top, r"line (.+)"):
        if kept := first(at.below, r"password(?: (\d+))? hidden:\S+"):
            out[f"line {line[1]}"] = {"kind": "password", "name": f"line {line[1]}", "account": "", "leads": False, "form": kept[1] or "0", "open": False}
    return list(out.values())


def _communities(top, lists) -> list[dict]:
    out = []
    for number, (found, _) in enumerate(hits(top, r"snmp-server community (\S+)( .*)?"), 1):
        words = re.sub(r" view \S+| ipv6 \S+", "", found[2] or "").split()
        rights = [word.lower() for word in words if word.lower() in ("ro", "rw")]
        named = [word for word in words if word.lower() not in ("ro", "rw")]
        out.append({"kind": "community", "number": number, "factory": found[1].lower() in ("public", "private"), "write": rights == ["rw"], "list": named[-1] if named else "",
                    "everybody": lists.get(named[-1]) if named else True})
    return out


def _is_switch(interfaces) -> bool:
    return any(first(at.below, r"switchport .*") for _, at in interfaces)


def _ports(top, interfaces) -> list[dict]:
    """The ports where people plug in: no trunk, no address, not part of a bundle, not shut."""
    if not _is_switch(interfaces):
        return []
    templates = {found[1]: at.below for found, at in hits(top, r"template (\S+)")}
    snooped, inspected = (_vlans(top, what) for what in ("ip dhcp snooping", "ip arp inspection"))
    snooping, dot1x = switch(top, "ip dhcp snooping") is True, first(top, r"dot1x system-auth-control") is not None
    guard, fast = first(top, r"spanning-tree portfast (?:edge )?bpduguard default") is not None, first(top, r"spanning-tree portfast (?:edge )?default") is not None
    out = []
    for found, at in interfaces:
        used = first(at.below, r"source template (\S+)")
        said = [*at.below, *templates.get(used[1], ())] if used else at.below
        if not re.match(r"(Fast|Gigabit|TwoGigabit|FiveGigabit|TenGigabit)?Ethernet\d|Gi\d|Fa\d", found[1]) or first(said, r"shutdown|no switchport|switchport mode (trunk|private-vlan.*|dot1q-tunnel)|channel-group .*|ip address .*"):
            continue
        blind = bool(used) and used[1] not in templates
        vlan = first(said, r"switchport access vlan (\d+)")
        vlan = int(vlan[1]) if vlan else 1
        quick = fast or first(said, r"spanning-tree portfast(?: edge)?") is not None
        out.append({"kind": "port", "name": found[1],
                    "guarded": None if blind else first(said, r"spanning-tree bpduguard enable") is not None or guard and quick and first(said, r"spanning-tree bpduguard disable") is None,
                    "snooped": None if blind else snooping and vlan in snooped and first(said, r"ip dhcp snooping trust") is None,
                    "inspected": None if blind else vlan in inspected and first(said, r"ip arp inspection trust") is None,
                    "asks": None if blind else dot1x and first(said, r"(authentication|dot1x|access-session) port-control auto") is not None})
    return out


def _vlans(top, command: str) -> set[int]:
    return {number for found, _ in hits(top, rf"{command} vlan ([\d,\- ]+)") for number in numbers(found[1])}


# ---- facts


def _me(see) -> str:
    return see.one("target")["name"]


def fact_host(row, see) -> dict | None:
    if row["kind"] != "device":
        return None
    return {"host": _me(see), "names": row["names"], "addresses": row["addresses"], "serves_files": False, "release": f"Cisco IOS {row['release']}"}


def fact_account(row, see) -> dict | None:
    return {"realm": f"host:{_me(see)}", "name": row["account"], "active": True, "shell": False} if row["kind"] == "password" and row["account"] else None


def fact_admin(row, see) -> dict | None:
    """Accounts on the device with every right. A password of the device never asks for a second factor."""
    if row["kind"] == "password" and row["account"] and row["leads"]:
        return {"system": _me(see), "who": row["account"], "kind": "account", "how": "an account of the device", "second_factor": False}
    if row["kind"] == "device" and row["central"]:
        return {"system": _me(see), "gap": "its administrators come from a central server, and the file does not name them"}
    return None


# ---- checks


def _of(row, kind: str) -> bool:
    return row["kind"] == kind



def ios_login_none(row, see) -> Judged | None:
    if _of(row, "password") and row["account"]:
        return Judged(not row["open"], f"{row['name']} {'has no password' if row['open'] else 'has a password or a key'}")
    if not _of(row, "line") or not row["remote"] or row["closed"]:
        return None
    return Judged(not row["nobody_asked"], f"line {row['name']} {'asks nobody for a name' if row['nobody_asked'] else 'asks who it is'}")


def ios_telnet(row, see) -> Judged | None:
    if not _of(row, "line") or not row["remote"]:
        return None
    return Judged(not row["telnet"], f"line {row['name']} {'accepts Telnet' if row['telnet'] else 'accepts no Telnet'}")


def ios_http(row, see) -> Judged | None:
    if not _of(row, "web") or not row["clear"]:
        return None
    return Judged(not row["on"], "the web server without encryption is on" if row["on"] else "the web server without encryption is off")


def ios_from_everywhere(row, see) -> Judged | None:
    """The lists of the lines, and of the web servers. A list that is named but not written down proves nothing."""
    if _of(row, "web"):
        return Judged(not row["everybody"], f"{row['name']}: {_limit(row['list'], row['everybody'])}") if row["on"] else Judged(True, f"{row['name']} is off")
    if not _of(row, "line") or not row["remote"]:
        return None
    if row["closed"]:
        return Judged(True, f"line {row['name']} is closed")
    if row["everybody"]:
        return Judged(False, f"line {row['name']}: {_limit(row['list'], True)}")
    if row["v6"] and row["everybody6"]:
        return Judged(False, f"line {row['name']}: IPv6 is in use, and over IPv6 {_limit(row['list6'], True)}")
    return Judged(True, f"line {row['name']}: {_limit(row['list'], False)}")


def _limit(name: str, everybody: bool) -> str:
    return (f"the list {name} lets everybody in" if name else "no list of addresses") if everybody else f"the list {name} names addresses"


def ios_own_accounts(row, see) -> Judged | None:
    if not _of(row, "line") or not row["remote"] or row["closed"]:
        return None
    return Judged(row["asks"], f"line {row['name']} {'asks a central server' if row['asks'] else 'knows only what is stored on the device'}")


def ios_password_readable(row, see) -> Judged | None:
    if not _of(row, "password") or row["form"] == "":
        return None
    return Judged(_form(row) not in READABLE, f"{row['name']} has a password of type {row['form']}")


def ios_password_weak(row, see) -> Judged | None:
    if not _of(row, "password") or row["form"] == "":
        return None
    return Judged(_form(row) not in WEAK, f"{row['name']} has a password of type {row['form']}")


def ios_server_key(row, see) -> Judged | None:
    if not _of(row, "key"):
        return None
    if row["form"] not in ("0", "6", "7"):
        raise NotProved(f"{row['name']}: a key in a form that is not known")
    return Judged(row["form"] == "6", f"{row['name']} has a key of type {row['form']}")


def _form(row) -> str:
    if row["form"] not in READABLE | WEAK | GOOD:
        raise NotProved(f"{row['name']}: a password in a form that is not known")
    return row["form"]


def ios_snmp_write(row, see) -> Judged | None:
    if not _of(row, "community"):
        return None
    return Judged(not row["write"], f"community {row['number']} may {'change the device' if row['write'] else 'only read'}")


def ios_snmp_open(row, see) -> Judged | None:
    if not _of(row, "community"):
        return None
    if row["factory"]:
        return Judged(False, f"community {row['number']} is the name that everybody tries first")
    return Judged(not row["everybody"], f"community {row['number']}: {_limit(row['list'], row['everybody'])}")


def ios_ssh_weak(row, see) -> Judged | None:
    if not _of(row, "device"):
        return None
    if row["ssh_weak"]:
        return Judged(False, f"SSH offers {some(row['ssh_weak'])}")
    return Judged(not row["ssh1"], ("SSH version 1 is set" if row["ssh_said"] else "nothing sets SSH to version 2, so version 1 may be accepted too") if row["ssh1"] else "SSH version 2 only")


def ios_no_log(row, see) -> Judged | None:
    return Judged(row["logs_to"] > 0, f"{row['logs_to']} log servers") if _of(row, "device") else None


def ios_no_time(row, see) -> Judged | None:
    return Judged(row["time_from"] > 0, f"{row['time_from']} time servers") if _of(row, "device") else None


def ios_smart_install(row, see) -> Judged | None:
    if not _of(row, "device") or not row["is_switch"]:
        return None
    return Judged(not row["smart_install"], "Smart Install is on" if row["smart_install"] else "Smart Install is switched off")


def ios_source_route(row, see) -> Judged | None:
    return Judged(not row["source_route"], "packets may choose their own way" if row["source_route"] else "source routing is off") if _of(row, "device") else None


def _users(row, see, field: str, says: str) -> Judged | None:
    """One finding for all ports of a switch, because one repair changes them all."""
    if not _of(row, "device") or not row["is_switch"]:
        return None
    ports = see.all("config", kind="port")
    if not ports:
        return None
    without = [port["name"] for port in ports if not port[field]]
    return Judged(not without, f"{len(without)} of {len(ports)} ports {says}{': ' if without else ''}{some(without)}")


def ios_port_bpdu(row, see) -> Judged | None:
    return _users(row, see, "guarded", "without BPDU guard")


def ios_port_dhcp(row, see) -> Judged | None:
    return _users(row, see, "snooped", "without DHCP snooping")


def ios_port_arp(row, see) -> Judged | None:
    return _users(row, see, "inspected", "without ARP inspection")


def ios_port_login(row, see) -> Judged | None:
    return _users(row, see, "asks", "let in every computer that is plugged in")
