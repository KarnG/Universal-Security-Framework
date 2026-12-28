"""Judges and facts for the saved configuration of a FortiGate with FortiOS.

The reader makes rows of a few kinds: device, interface, admin, community, policy. None in a field means that the text does not say it.
No row holds a line of the configuration, so no secret can reach a finding."""

from __future__ import annotations

import ipaddress
import re

from usvaf.configs import Mask, prepared
from usvaf.readers import Odd
from usvaf.shared import is_wide, some
from usvaf.truth import Judged, NotProved

LAST = {"router multicast", "router multicast6", "router isis", "router bgp"}
DEEPEST, MOST_WORDS = 40, 6_000_000
WORD = re.compile(r'"(?:[^"\\]|\\.)*"|\n|[^\s"]+|"', re.S)
SIGN_IN = {"https", "http", "ssh", "telnet"}
WRITES = {"admingrp", "sysgrp", "fwgrp", "netgrp", "authgrp", "vpngrp"}
# services of FortiOS that open administration, databases, files or everything, and those that are meant for strangers
DANGEROUS = {"ALL", "ALL_TCP", "SSH", "TELNET", "RDP", "VNC", "SMB", "SAMBA", "WINFRAME", "MS-SQL", "MYSQL", "RSH", "REXEC", "RLOGIN", "NFS", "FTP", "X-WINDOWS", "DCE-RPC"}
HARMLESS = {"HTTP", "HTTPS", "DNS", "SMTP", "SMTPS", "IMAPS", "POP3S", "PING", "ALL_ICMP", "ALL_ICMP6", "IKE", "ESP", "AH", "GRE", "NTP", "TRACEROUTE", "SIP", "Web Access", "Email Access"}
PORTS = (21, 22, 23, 135, 139, 445, 1433, 1521, 2049, 3306, 3389, 5432, 5900, 5985, 5986)


class Block:
    """`config ...` or `edit ...` with what is set in it."""

    def __init__(self) -> None:
        self.sets: dict[str, list[str]] = {}
        self.blocks: dict[str, Block] = {}
        self.edits: dict[str, Block] = {}
        self.vdom = ""

    def one(self, name: str) -> str | None:
        return self.sets[name][0] if self.sets.get(name) else None


def parsed(text: str) -> Block:
    """Words up to the end of a line are one statement; a text in quotation marks may hold ends of lines."""
    root, mask = Block(), Mask()
    stack: list[tuple[str, Block]] = [("", root)]
    words: list[str] = []
    for number, found in enumerate(WORD.finditer(text + "\n")):
        word = found[0]
        if number > MOST_WORDS or word == '"':
            raise Odd("a quotation mark is not closed: the file was cut off" if word == '"' else "too many words")
        if word != "\n":
            words.append(word[1:-1] if word[0] == '"' else word)
            continue
        if words and not words[0].startswith("#"):
            _statement(mask.words(words), stack)
        words = []
    if len(stack) != 1:
        raise Odd("a block is not closed: the file was cut off")
    return root


def _statement(words: list[str], stack: list[tuple[str, Block]]) -> None:
    kind, here = stack[-1]
    if words[0] == "config" and len(words) > 1:
        if len(stack) > DEEPEST:
            raise Odd("blocks nested deeper than any configuration")
        stack.append(("config", here.blocks.setdefault(" ".join(words[1:]), Block())))
    elif words[0] == "edit" and len(words) == 2 and kind == "config":
        stack.append(("edit", here.edits.setdefault(words[1], Block())))
    elif words[0] == "next" and kind == "edit":
        stack.pop()
    elif words[0] == "end" and kind:      # a VDOM may end without its own `next`
        if kind == "edit":
            stack.pop()
        stack.pop()
    elif words[0] in ("set", "append") and kind and len(words) > 1:
        here.sets.setdefault(words[1], []).extend(words[2:]) if words[0] == "append" else here.sets.__setitem__(words[1], words[2:])
    elif words[0] in ("unset", "unselect", "select", "abort") and kind:
        here.sets.pop(words[1] if len(words) > 1 else "", None)
    else:
        raise Odd("a line that is no statement of a configuration")


# ---- the blocks to rows


def read_config(raw: str) -> list[dict]:
    lines = prepared(raw)
    header = next((found for line in lines[:20] if (found := re.match(r"#config-version=([\w-]{1,40}?)-(\d+)\.(\d+)\.(\d+)-", line))), None)
    root = parsed("\n".join(lines))
    scopes = [root, *(root.blocks[name] for name in ("global",) if name in root.blocks), *(root.blocks["vdom"].edits.values() if "vdom" in root.blocks else ())]
    for name, vdom in (root.blocks["vdom"].edits.items() if "vdom" in root.blocks else ()):
        vdom.vdom = f"{name}/"
    seen = [name for scope in scopes for name in scope.blocks]
    # these blocks stand behind everything that is judged, so they show that nothing was cut off
    if not header or not {"system global", "system interface", "system admin", "firewall policy"} <= set(seen) or not LAST & set(seen):
        raise Odd("no `#config-version`, or a part that every FortiGate has is missing: this is not a whole configuration of FortiOS")
    release = tuple(int(part) for part in header.groups()[1:])
    sides = Sides(scopes)
    interfaces = [_interface(name, at, sides) for scope in scopes for name, at in _edits(scope, "system interface")]
    limited = any(at.one("action") == "accept" or at.one("srcaddr") for scope in scopes for _, at in _edits(scope, "firewall local-in-policy"))
    return [_device(scopes, release, interfaces), *interfaces, *_admins(scopes, limited, any(port["signs6"] for port in interfaces)), *_communities(scopes), *_policies(scopes, sides)]


def _edits(scope: Block, name: str) -> list[tuple[str, Block]]:
    return list(scope.blocks[name].edits.items()) if name in scope.blocks else []


def _all(scopes: list[Block], name: str) -> list[Block]:
    return [scope.blocks[name] for scope in scopes if name in scope.blocks]


def _default(at: Block) -> bool:
    """A route to everywhere: the default of `dst` is everything."""
    return at.sets.get("dst", ["0.0.0.0", "0.0.0.0"])[:2] in (["0.0.0.0", "0.0.0.0"], ["0.0.0.0/0"], ["::/0"]) and "dstaddr" not in at.sets and at.one("blackhole") != "enable"


def _inner(scopes: list[Block], block: str, field: str = "member") -> dict[str, list[str]]:
    """Name -> the interfaces that are bound together under it. Two VDOMs may use one name, then it stands for both."""
    out: dict[str, list[str]] = {}
    for name, at in (one for scope in scopes for one in _edits(scope, block)):
        out.setdefault(name, []).extend(at.sets.get(field, []))
    return out


def _is_public(at: Block) -> bool:
    try:
        return ipaddress.ip_address(at.sets.get("ip", ["0.0.0.0"])[0].split("/")[0]).is_global
    except ValueError:
        return False


class Sides:
    """Which interfaces lead to the internet: the owner's word (role wan), the way out (default route), or a member of SD-WAN.
    A policy may name a zone, so every name that holds interfaces is taken for what is in it."""

    def __init__(self, scopes: list[Block]) -> None:
        ports = {name: at for scope in scopes for name, at in _edits(scope, "system interface")}
        tunnels = {name for scope in scopes for name, _ in _edits(scope, "vpn ipsec phase1-interface")} | {name for name, at in ports.items() if at.one("type") == "tunnel"}
        self.holds = {**_inner(scopes, "system switch-interface"), **{name: at.sets["member"] for name, at in ports.items() if at.sets.get("member")}}
        self.holds |= _inner(scopes, "system zone", "interface")
        self.out = {name for name, at in ports.items() if at.one("role") == "wan" or at.one("mode") in ("dhcp", "pppoe") and at.one("defaultgw") != "disable" and at.one("role") in (None, "undefined")}
        self.out |= {device for scope in scopes for block in ("router static", "router static6") for _, at in _edits(scope, block) if _default(at) and (device := at.one("device"))}
        members = []
        for block in (*_all(scopes, "system sdwan"), *_all(scopes, "system virtual-wan-link")):
            self.holds |= {name: [] for name in ("virtual-wan-link", *(block.blocks["zone"].edits if "zone" in block.blocks else ()))}
            members += [(port, at.one("zone") or "virtual-wan-link") for at in (block.blocks["members"].edits.values() if "members" in block.blocks else ()) if (port := at.one("interface"))]
        for port, zone in members:
            self.holds.setdefault(zone, []).append(port)
            self.out |= {port} - tunnels      # a tunnel to another site is a member too, and no way to strangers
        self.known = {*ports, *tunnels, *self.holds}
        # a public address, or another network on the cable of an outer interface: only the owner knows where it leads, unless a role says so
        self.unsure = {name for name, at in ports.items() if name not in self.out | tunnels and at.one("role") in (None, "undefined") and (_is_public(at) or at.one("vlanid") and at.one("interface") in self.out)}

    def outside(self, names, deep: int = 0) -> bool | None:
        """None: one of them is not in the text, or nobody says where it leads."""
        said = [True if name == "any" or name in self.out else None if name in self.unsure or name not in self.known or deep > 5 else self.outside(self.holds[name], deep + 1) if self.holds.get(name) else False for name in names]
        return True if True in said else None if None in said or not self.out else False


def _interface(name: str, at: Block, sides: Sides) -> dict:
    access, access6 = set(at.sets.get("allowaccess", ())), set(at.blocks["ipv6"].sets.get("ip6-allowaccess", ())) if "ipv6" in at.blocks else set()
    ip = at.sets.get("ip", ["0.0.0.0"])[0].split("/")[0]
    return {"kind": "interface", "name": name, "up": at.one("status") != "down", "signs": sorted((access | access6) & SIGN_IN), "signs6": bool(access6 & SIGN_IN), "outside": sides.outside([name]),
            "address": "" if ip == "0.0.0.0" else ip}


def _device(scopes, release: tuple[int, ...], interfaces: list[dict]) -> dict:
    said = {name: value for block in _all(scopes, "system global") for name, value in block.sets.items()}
    vpn = _all(scopes, "vpn ssl settings")
    logs = [block for scope in scopes for name, block in scope.blocks.items() if re.fullmatch(r"log (syslogd\d?|fortianalyzer\d?|fortianalyzer-cloud) setting", name) and block.one("status") == "enable"]
    ntp = next((block.one("ntpsync") for block in _all(scopes, "system ntp")), None)
    name = (said.get("hostname") or [""])[0]
    saml = any(block.one("status") == "enable" for block in _all(scopes, "system saml"))
    return {
        "kind": "device", "names": [name] if name else [], "release": ".".join(str(part) for part in release), "addresses": sorted({port["address"] for port in interfaces if port["address"]}),
        "ssh1": said.get("admin-ssh-v1") == ["enable"], "weak_crypto": said.get("strong-crypto") == ["disable"], "http_stays": said.get("admin-https-redirect") == ["disable"],
        "logs_to": len(logs), "time": None if ntp is None else ntp == "enable", "asks": saml or any(at.one("remote-auth") == "enable" for scope in scopes for _, at in _edits(scope, "system admin")),
        "ssl_vpn": sorted({port for block in vpn if block.one("status") != "disable" for port in block.sets.get("source-interface", ())}),
    }


def _admins(scopes, limited: bool, v6: bool) -> list[dict]:
    profiles = {name: at for scope in scopes for name, at in _edits(scope, "system accprofile")}
    out = []
    for scope in scopes:
        for name, at in _edits(scope, "system admin"):
            hosts = [value for number in range(1, 11) if (value := at.sets.get(f"trusthost{number}"))]
            hosts6 = [value for number in range(1, 11) if (value := at.sets.get(f"ip6-trusthost{number}"))]
            remote, factor = at.one("remote-auth") == "enable", at.one("two-factor")
            out.append({"kind": "admin", "name": name, "remote": remote, "group": at.one("wildcard") == "enable", "hosts": len(hosts), "everybody": not hosts or any(_every(host) for host in hosts), "v6": v6,
                        "everybody6": not hosts6 or any(host[0].endswith("/0") for host in hosts6), "limited_elsewhere": limited, "second_factor": factor not in (None, "disable"), "by_certificate": at.one("peer-auth") == "enable",
                        "password": "password" in at.sets or remote or at.one("peer-auth") == "enable", "leads": _leads(at.one("accprofile"), profiles)})
    return out


def _every(host: list[str]) -> bool:
    """`10.0.0.0 255.0.0.0`: everything that is wider than a /8 is no limit."""
    try:
        return ipaddress.ip_network("/".join(host[:2]), strict=False).prefixlen < 8
    except ValueError:
        return True


def _leads(profile: str | None, profiles: dict[str, Block]) -> bool | None:
    if profile in ("super_admin", "prof_admin"):
        return True
    if profile == "super_admin_readonly":
        return False
    if profile not in profiles:
        return None
    return any(profiles[profile].one(right) in ("read-write", "custom") for right in WRITES)


def _communities(scopes) -> list[dict]:
    """The name of a community stands there in plain text. It stays here, only a number goes on."""
    out = []
    for block in _all(scopes, "system snmp community"):
        for at in block.edits.values():
            hosts = [host.sets.get("ip", ["0.0.0.0", "0.0.0.0"]) for host in (at.blocks["hosts"].edits.values() if "hosts" in at.blocks else ())]
            out.append({"kind": "community", "number": len(out) + 1, "on": at.one("status") != "disable", "factory": (at.one("name") or "").lower() in ("public", "private"),
                        "everybody": None if not hosts else any(_every(host if len(host) > 1 or "/" in host[0] else [*host, "255.255.255.255"]) for host in hosts)})
    return out


def _dangerous(names: list[str], own: dict[str, Block], groups: dict[str, Block], deep: int = 0) -> list[str] | None:
    """Which of these services open administration, files or databases. The ports decide when the text names them. None: a service that nobody describes."""
    out = []
    for name in names:
        ranges = own[name].sets.get("tcp-portrange", []) if name in own else []
        if name in groups and deep < 5:
            inner = _dangerous(groups[name].sets.get("member", []), own, groups, deep + 1)
            if inner is None:
                return None
            out += [name] if inner else []
        elif ranges:
            out += [name] if any(_has_port(part) for part in ranges) else []
        elif name.upper() in DANGEROUS:
            out.append(name)
        elif name not in own and name not in HARMLESS:
            return None
    return sorted(out)


def _has_port(ranges: str) -> bool:
    """`TO` or `FROM-TO`, and behind a colon the port of the sender."""
    found = re.fullmatch(r"(\d+)(?:-(\d+))?", ranges.split(":")[0])
    return not found or any(int(found[1]) <= port <= int(found[2] or found[1]) for port in PORTS)


def _anybody(names: list[str], own: dict[str, Block], groups: dict[str, Block], six: bool, deep: int = 0) -> bool | None:
    """Do these address objects together hold everybody? The name says nothing: an object with no address in the text has the default, and that is 0.0.0.0/0. None: an object that is not in the text."""
    out: bool | None = False
    for name in names:
        if name.lower() == "all":
            held: bool | None = True
        elif name in own:
            held = _wide_object(own[name], six)
        elif name in groups and deep < 5:
            held = _anybody(groups[name].sets.get("member", []), own, groups, six, deep + 1)
        else:
            held = None
        if held:
            return True
        out = None if held is None else out
    return out


def _wide_object(at: Block, six: bool) -> bool:
    kind = at.one("type") or ("ipprefix" if six else "ipmask")
    if kind == "ipmask":
        return _every(at.sets.get("subnet", ["0.0.0.0", "0.0.0.0"]))
    if kind == "wildcard":      # here the bits of the mask need not stand together
        mask = at.sets.get("wildcard", ["0.0.0.0", "0.0.0.0"])[-1]
        return bin(int(ipaddress.IPv4Address(mask))).count("1") < 8
    if kind == "ipprefix":
        return is_wide((at.one("ip6") or "::/0"))
    if kind == "iprange":
        try:
            first, last = (int(ipaddress.ip_address(at.one(f"{end}-ip") or "")) for end in ("start", "end"))
        except ValueError:
            return True
        return last - first >= (1 << 112 if six else 1 << 24)
    return False        # a name, a country, a tag


def _feed() -> Block:
    """A list that the device fetches from elsewhere. It names computers, whichever they are."""
    out = Block()
    out.sets["type"] = ["feed"]
    return out


def _side(at: Block, side: str, objects: dict) -> dict[bool, bool | None]:
    """For IPv4 and for IPv6: does this side of a policy hold everybody? `negate` turns the list round: everybody but a few."""
    out = {}
    for six in (False, True):
        names = at.sets.get(f"{side}addr{'6' if six else ''}", [])
        held = _anybody(names, *objects[six], six) if names else False
        turned = names and at.one(f"{side}addr{'6' if six else ''}-negate") == "enable"
        out[six] = held if not turned or held is None else not held
    return out


def _policies(scopes, sides: Sides) -> list[dict]:
    out = []
    feeds = {name: _feed() for scope in scopes for name, _ in _edits(scope, "system external-resource")}
    objects = {six: ({**feeds, **{name: at for scope in scopes for name, at in _edits(scope, f"firewall address{end}")}}, {name: at for scope in scopes for name, at in _edits(scope, f"firewall addrgrp{end}")}) for six, end in ((False, ""), (True, "6"))}
    own, groups = ({name: at for scope in scopes for name, at in _edits(scope, f"firewall service {what}")} for what in ("custom", "group"))
    for scope in scopes:
        for number, at in _edits(scope, "firewall policy"):
            source, target, services = _side(at, "src", objects), _side(at, "dst", objects), {value.lower() for value in at.sets.get("service", ())}
            from_all = True if True in source.values() else None if None in source.values() else False
            out.append({"kind": "policy", "number": f"{scope.vdom}{number}", "on": at.one("status") != "disable" and at.one("action") == "accept", "any_source": from_all is True, "unread_source": from_all is None, "any_target": any(source[six] is not False and target[six] is True for six in target) and at.one("internet-service") != "enable",
                        "any_service": "all" in services and at.one("internet-service") != "enable", "outside": sides.outside(at.sets.get("srcintf", ())),
                        "dangerous": _dangerous(at.sets.get("service", []), own, groups)})
    return out


# ---- facts


def _me(see) -> str:
    return see.one("target")["name"]


def fact_host(row, see) -> dict | None:
    return {"host": _me(see), "names": row["names"], "addresses": row["addresses"], "serves_files": False, "release": f"FortiOS {row['release']}"} if row["kind"] == "device" else None


def fact_account(row, see) -> dict | None:
    return {"realm": f"host:{_me(see)}", "name": row["name"], "active": True, "shell": False} if row["kind"] == "admin" and not row["remote"] else None


def fact_admin(row, see) -> dict | None:
    if row["kind"] != "admin" or not row["leads"]:
        return None
    if row["group"]:
        return {"system": _me(see), "gap": "a whole group of a directory may administer it, and the file does not say who is in it"}
    how = "signs in through a server of the company" if row["remote"] else "an account of the firewall"
    return {"system": _me(see), "who": row["name"], "kind": "account", "how": how, **({"second_factor": True} if row["second_factor"] else {} if row["remote"] else {"second_factor": False})}


# ---- checks


def fg_login_none(row, see) -> Judged | None:
    return Judged(row["password"], f"administrator {row['name']} {'has a password' if row['password'] else 'has no password'}") if row["kind"] == "admin" else None


def fg_clear_text(row, see) -> Judged | None:
    """HTTP is harmless as long as it only leads to HTTPS, which it does until somebody switches that off."""
    if row["kind"] != "interface" or not row["up"]:
        return None
    clear = [way for way in row["signs"] if way == "telnet" or way == "http" and see.one("config", kind="device")["http_stays"]]
    return Judged(not clear, f"{row['name']} {'accepts ' + some(clear) if clear else 'accepts no sign-in in plain text'}")


def fg_from_outside(row, see) -> Judged | None:
    if row["kind"] != "interface" or not row["up"]:
        return None
    if not row["signs"]:
        return Judged(True, f"{row['name']} accepts no sign-in")
    if not row["outside"]:
        return Judged(True, f"{row['name']} is not an interface towards the internet")
    return Judged(False, f"{row['name']} leads to the internet and accepts {some(row['signs'])}")


def fg_from_everywhere(row, see) -> Judged | None:
    if row["kind"] != "admin":
        return None
    bad = row["everybody"] or row["v6"] and row["everybody6"]
    if bad and row["limited_elsewhere"]:
        raise NotProved(f"administrator {row['name']} has no trusted hosts, and a local-in policy may limit it")
    return Judged(not bad, f"administrator {row['name']} " + ("may come from anywhere" + ("" if row["everybody"] else " over IPv6") if bad else f"may come from {row['hosts']} trusted hosts or networks"))


def fg_second_factor(row, see) -> Judged | None:
    if row["kind"] != "admin" or row["remote"]:
        return None
    good = row["second_factor"] or row["by_certificate"]
    return Judged(good, f"administrator {row['name']} {'needs more than a password' if good else 'needs a password only'}")


def fg_own_accounts(row, see) -> Judged | None:
    return Judged(row["asks"], "administrators sign in through a central server" if row["asks"] else "only the accounts on the firewall are known") if row["kind"] == "device" else None


def fg_ssh_weak(row, see) -> Judged | None:
    if row["kind"] != "device":
        return None
    bad = [text for name, text in (("ssh1", "SSH version 1 is on"), ("weak_crypto", "strong-crypto is off")) if row[name]]
    return Judged(not bad, some(bad) if bad else "SSH version 1 is off, and nobody switched strong-crypto off")


def fg_snmp_open(row, see) -> Judged | None:
    if row["kind"] != "community" or not row["on"]:
        return None
    if row["factory"]:
        return Judged(False, f"community {row['number']} is the name that everybody tries first")
    return Judged(not row["everybody"], f"community {row['number']}: {'any computer may ask' if row['everybody'] else 'the computers are named'}")


def fg_any_any(row, see) -> Judged | None:
    if row["kind"] != "policy" or not row["on"]:
        return None
    if row["unread_source"] and row["any_target"] and row["any_service"]:
        raise NotProved("an address object was not in the text")
    wide = row["any_source"] and row["any_target"] and row["any_service"]
    return Judged(not wide, f"policy {row['number']} lets {'everything through' if wide else 'named things through'}")


def fg_open_inside(row, see) -> Judged | None:
    if row["kind"] != "policy" or not row["on"]:
        return None
    if not row["any_source"] and not row["unread_source"]:
        return Judged(True, f"policy {row['number']} names its sources")
    if not row["dangerous"]:
        return Judged(True, f"policy {row['number']} opens no administration, files or databases")
    if row["unread_source"]:
        raise NotProved("an address object was not in the text")
    if row.maybe("outside") is None:
        raise NotProved(f"policy {row['number']} lets everybody reach {some(row['dangerous'])}, and the file does not say whether its interface leads to the internet. Set the role of the interface, or tell us")
    return Judged(not row["outside"], f"policy {row['number']} lets {'the whole internet' if row['outside'] else 'an inner network'} reach {some(row['dangerous'])}")


def fg_ssl_vpn(row, see) -> Judged | None:
    if row["kind"] != "device":
        return None
    return Judged(not row["ssl_vpn"], f"SSL VPN {'answers on ' + some(row['ssl_vpn']) if row['ssl_vpn'] else 'is off'}, FortiOS {row['release']}")


def fg_no_log(row, see) -> Judged | None:
    return Judged(row["logs_to"] > 0, f"{row['logs_to']} log servers") if row["kind"] == "device" else None


def fg_no_time(row, see) -> Judged | None:
    return Judged(row["time"], "the clock follows a time server" if row["time"] else "the clock follows nobody") if row["kind"] == "device" else None
