"""Judges and facts for the saved configuration of a Juniper device with Junos, in both ways to write it: with curly brackets, and as `set` lines.

Both become the same tree of words. Secrets are hidden while the tree is built. The reader then makes rows of a few kinds: device, service, access,
account, community, policy. None in a field means that the text does not say it. No row holds a line of the configuration."""

from __future__ import annotations

import ipaddress
import re
from fnmatch import fnmatchcase

from usvaf.configs import Mask, prepared
from usvaf.readers import Odd
from usvaf.shared import is_wide, some
from usvaf.truth import Judged, NotProved

DEEPEST, MOST_WORDS = 60, 4_000_000
WORD = re.compile(r'"(?:[^"\\]|\\.)*"|#[^\n]*|/\*.*?\*/|/\*|[{};\[\]]|[^\s{};\[\]"]+|"', re.S)
FIRST_PARTS = {"version", "groups", "apply-groups", "system", "chassis", "security", "interfaces", "snmp", "inactive"}
CLEAR = {"telnet": "Telnet", "ftp": "FTP", "xnm-clear-text": "the XML interface without encryption", "rlogin": "rlogin", "rsh": "rsh", "finger": "finger"}
WEAK, GOOD = {"$1$"}, {"$5$", "$6$", "$sha1$"}
WEAK_SSH = re.compile(r".*-cbc|arcfour.*|hmac-md5.*|hmac-sha1-96.*|(diffie-hellman-)?group1-sha1|dh-group1-sha1|v1")
LEADS, LOOKS = {"super-user", "superuser"}, {"operator", "read-only", "unauthorized"}
Words = dict


# ---- text to a tree


def _tokens(text: str) -> list[str]:
    out = []
    for found in WORD.finditer(text):
        token = found[0]
        if token == '"':
            raise Odd("a quotation mark is not closed: the file was cut off")
        if token == "/*":
            raise Odd("a remark is not closed: the file was cut off")
        if token[0] == "#" or token.startswith("/*"):
            continue
        out.append(token)
        if len(out) > MOST_WORDS:
            raise Odd("too many words")
    return out


def _bare(token: str) -> str:
    return token[1:-1] if len(token) > 1 and token[0] == token[-1] == '"' else token


def _put(tree: Words, path: list[str]) -> Words:
    if len(path) > DEEPEST:
        raise Odd("a statement longer than any in a configuration")
    for word in path:
        tree = tree.setdefault(word, {})
    return tree


def curly(text: str, mask: Mask) -> Words:
    """`system { services { ssh; } }`. What is marked `inactive:` does not count."""
    root: Words = {}
    stack, path, group = [root], [], None
    for token in _tokens(text):
        if token == "[":
            group = []
        elif token == "{":
            if len(stack) > DEEPEST or group is not None:
                raise Odd("brackets nested deeper than any configuration")
            stack.append(_put({} if "inactive:" in path[:2] else stack[-1], mask.words([word for word in path if word != "protect:"])))
            path = []
        elif token == ";":
            if path and "inactive:" not in path[:2]:
                for one in group or [None]:
                    _put(stack[-1], mask.words([word for word in path if word != "protect:"] + ([one] if one else [])))
            path, group = [], None
        elif token == "}":
            if len(stack) < 2 or path:
                raise Odd("a bracket too many")
            stack.pop()
        elif token != "]":
            (path if group is None else group).append(_bare(token))
    if len(stack) != 1 or path:
        raise Odd("a bracket is not closed: the file was cut off")
    return root


def flat(lines: list[str], mask: Mask) -> Words:
    """`set system services ssh`, one statement on each line. `deactivate` takes a part out."""
    root: Words = {}
    off = []
    for line in lines:
        said = _tokens(line)
        start = said.index("[") if "[" in said and said[-1] == "]" else len(said)
        words, group = [_bare(token) for token in said[:start]], [_bare(token) for token in said[start + 1:-1]]
        if not words:
            continue
        if words[0] not in ("set", "deactivate", "activate", "protect", "delete"):
            if re.fullmatch(r"\S*[>#%]", words[0]) or words[0].startswith("{"):      # the prompt of a terminal
                continue
            raise Odd("a line that is no `set` statement")
        if words[0] == "set":
            for one in group or [None]:
                _put(root, mask.words(words[1:] + ([one] if one else [])))
        elif words[0] in ("deactivate", "delete"):
            off.append(mask.words(words[1:]))
    for path in off:
        above = _at(root, *path[:-1])
        if above:
            above.pop(path[-1], None)
    return root


def _at(tree: Words, *path: str) -> Words | None:
    """What stands below this path. None: the path is not there."""
    for word in path:
        if word not in tree:
            return None
        tree = tree[word]
    return tree


def _one(tree: Words, *path: str) -> str | None:
    found = _at(tree, *path)
    return next(iter(found)) if found else None


def _inherit(tree: Words, groups: dict[str, list[Words]], active: tuple[str, ...], deep: int = 0) -> None:
    """Puts in what a part takes over from groups. A name in <angle brackets> stands for every name that is already there."""
    if deep > DEEPEST:
        raise Odd("groups nested deeper than any configuration")
    named = list(tree.get("apply-groups", ()))
    if "${node}" in named:
        named += [name for name in groups if re.fullmatch(r"node\d+", name)]
    active = tuple(dict.fromkeys((*active, *named)))
    active = tuple(name for name in active if name not in tree.get("apply-groups-except", ()))
    if any(name not in groups and name != "${node}" for name in named):
        raise Odd("a group is used that is not in the text")
    for name in active:
        for source in groups.get(name, ()):
            for word in source:
                if not word.startswith("<") and word not in ("apply-groups", "apply-groups-except"):
                    tree.setdefault(word, {})
    for word, inner in list(tree.items()):
        if word in ("groups", "apply-groups", "apply-groups-except"):
            continue
        more = {name: [part for source in groups.get(name, ()) for key, part in source.items() if key == word or key.startswith("<") and fnmatchcase(word, key[1:-1])] for name in groups}
        if active or _uses_groups(inner):
            _inherit(inner, more, active, deep + 1)


def _uses_groups(tree: Words) -> bool:
    todo = [tree]
    while todo:
        now = todo.pop()
        if "apply-groups" in now:
            return True
        todo += now.values()
    return False


# ---- the tree to rows


def read_config(raw: str) -> list[dict]:
    lines, mask = prepared(raw), Mask()
    said = [line.strip() for line in lines if line.strip() and not line.lstrip().startswith("#")]
    tree = flat(lines, mask) if any(line.startswith("set ") for line in said[:3]) else curly("\n".join(lines), mask)
    release = _one(tree, "version")
    # a device writes these parts first, so any later part shows that none of them was cut off
    if not release or not tree.get("system") or not tree.get("interfaces") or next(reversed(tree)) in FIRST_PARTS:
        raise Odd("no version, system or interfaces, or nothing behind them: this is not a whole configuration of Junos")
    if tree.get("groups"):
        _inherit(tree, {name: [part] for name, part in tree["groups"].items()}, ())
    system = tree["system"]
    names = list(system.get("host-name", ()))
    if not names:
        raise Odd("no host name: this is not a whole configuration of Junos")
    return [_device(tree, system, names, release), *_services(system), *_access(tree, system), *_accounts(system), *_communities(tree), *_policies(tree)]


def _device(tree: Words, system: Words, names: list[str], release: str) -> dict:
    domain, order = _one(system, "domain-name"), list(system.get("authentication-order", ()))
    ssh = _at(system, "services", "ssh")
    listed = [word for what in ("ciphers", "macs", "key-exchange", "protocol-version") for word in (_at(system, "services", "ssh", what) or ())]
    return {
        "kind": "device", "name": names[0], "release": release, "names": [*names, *([f"{name}.{domain}" for name in names] if domain else [])], "addresses": _addresses(tree["interfaces"]),
        "asks": bool(set(order) & {"radius", "tacplus", "ldap", "ldaps"}), "logs_to": len(_at(system, "syslog", "host") or ()), "time_from": len(_at(system, "ntp", "server") or ()) + len(_at(system, "ntp", "peer") or ()),
        "ssh": ssh is not None, "root_login": "off" if ssh is None else _one(ssh, "root-login"), "ssh_said": bool(listed), "ssh_weak": sorted({word for word in listed if WEAK_SSH.fullmatch(word)}),
    }


def _addresses(interfaces: Words) -> list[str]:
    out = set()
    for port in interfaces.values():
        for unit in (port.get("unit") or {}).values():
            out |= {address.split("/")[0] for address in _at(unit, "family", "inet", "address") or ()}
    return sorted(address for address in out if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", address))


def _services(system: Words) -> list[dict]:
    services = system.get("services", {})
    return [{"kind": "service", "name": name, "says": says, "on": name in services} for name, says in CLEAR.items()] + [{"kind": "service", "name": "web-management http", "says": "the web interface without encryption", "on": _at(services, "web-management", "http") is not None}]


def _access(tree: Words, system: Words) -> list[dict]:
    """Who may knock at SSH and the web interface: the filter on lo0 stands before both. A firewall also opens them zone by zone."""
    services = system.get("services", {})
    on = {"ssh", "netconf", "telnet", "web-management"} & set(services)
    everybody, name = _filter(tree, "inet")
    v6 = any(_at(unit, "family", "inet6", "address") for port in tree["interfaces"].values() for unit in (port.get("unit") or {}).values())
    if v6 and everybody is False and (over6 := _filter(tree, "inet6"))[0] is not False:       # the filter for IPv4 does not look at IPv6
        everybody, name = over6[0], f"{over6[1]} for IPv6" if over6[1] else ""
    zones = _at(tree, "security", "zones", "security-zone")
    if zones is None:
        return [{"kind": "access", "name": "lo0", "on": bool(on), "filter": name, "everybody": everybody}]
    out = []
    for zone, inside in zones.items():
        parts = [_at(inside, "host-inbound-traffic", "system-services") or {}, *(_at(port, "host-inbound-traffic", "system-services") or {} for port in (inside.get("interfaces") or {}).values())]
        opened = any({"all", "any-service", "ssh", "telnet", "http", "https", "netconf"} & {word for word, more in part.items() if "except" not in more} for part in parts)
        out.append({"kind": "access", "name": f"zone {zone}", "on": bool(on) and opened, "filter": name, "everybody": everybody})
    return out


def _filter(tree: Words, family: str) -> tuple[bool | None, str]:
    """Does the filter on lo0 let everybody in, and its name. Without one everybody comes in."""
    out: tuple[bool | None, str] = (True, "")
    for unit in (_at(tree, "interfaces", "lo0", "unit") or {}).values():
        used = _at(unit, "family", family, "filter", "input") or _at(unit, "family", family, "filter", "input-list")
        if used:
            name = next(iter(used))
            out = _lets_everybody(_at(tree, "firewall", "family", family, "filter", name) or (_at(tree, "firewall", "filter", name) if family == "inet" else None), _at(tree, "policy-options", "prefix-list") or {}), name
    return out


def _listed(names: Words, known: Words) -> bool | None:
    """Do these prefix lists together hold everybody? None: a list that is not in the text, or that the device fills itself (apply-path)."""
    out: bool | None = False
    for name, more in names.items():
        if "except" in more:        # all but these: a wide door, unless the list itself is everybody
            return None
        held = known.get(name)
        if held and any(is_wide(net) for net in held):
            return True
        if held is None or "apply-path" in held:
            out = None
    return out


def _lets_everybody(rules: Words | None, known: Words) -> bool | None:
    """Walks through the terms as the device does, with a new SSH connection from any address. None: a condition that this program does not know."""
    if rules is None or not rules.get("term"):
        return None
    for term in rules["term"].values():
        if "inactive" in term:
            continue
        given = dict(term.get("from") or {})
        sources = {word for what in ("source-address", "address") for word, more in (given.pop(what, None) or {}).items() if "except" not in more}
        lists = {**(given.pop("source-prefix-list", None) or {}), **(given.pop("prefix-list", None) or {})}
        if "tcp-established" in given or "is-fragment" in given or "fragment-offset" in given:
            continue
        protocols = next((given.pop(word) for word in ("protocol", "next-header", "payload-protocol") if word in given), None)
        ports = given.pop("destination-port", None) or given.pop("port", None)
        if protocols and not set(protocols) & {"tcp", "6"} or ports and not any(_has_ssh(port) for port in ports):
            continue
        listed = _listed(lists, known)
        if (sources or lists) and not any(is_wide(source) for source in sources) and listed is False:
            continue
        if given or listed is None and not any(is_wide(source) for source in sources):
            return None
        then = set(term.get("then") or ())
        if "next" in then:
            continue
        return not then & {"discard", "reject"}
    return False


def _has_ssh(port: str) -> bool:
    if found := re.fullmatch(r"(\d+)-(\d+)", port):
        return int(found[1]) <= 22 <= int(found[2])
    return port in ("ssh", "22")


def _accounts(system: Words) -> list[dict]:
    classes = _at(system, "login", "class") or {}
    out = []
    for name, said in [("root", {"authentication": system.get("root-authentication", {}), "class": {"super-user": {}}}), *(_at(system, "login", "user") or {}).items()]:
        kept = _one(said, "authentication", "encrypted-password") or ""
        found = re.fullmatch(r"hidden:\d+(?::(\S+))?", kept)
        role = _one(said, "class")
        own = classes.get(role)
        leads = True if role in LEADS and own is None else False if role in LOOKS and own is None else None if own is None else bool({"all", "admin-control", "maintenance", "shell", "configure"} & set(own.get("permissions") or ()))
        out.append({"kind": "account", "name": name, "leads": leads, "form": "" if not kept else found[1] if found else None})
    return out


def _communities(tree: Words) -> list[dict]:
    snmp = tree.get("snmp") or {}
    return [{"kind": "community", "number": number, "factory": name in ("public", "private"), "write": "read-write" in (said.get("authorization") or ()), "everybody": _clients(said, {**(_at(tree, "policy-options", "prefix-list") or {}), **(snmp.get("client-list") or {})}), "limited": bool(said.get("clients") or said.get("client-list-name"))}
            for number, (name, said) in enumerate((snmp.get("community") or {}).items(), 1)]


def _clients(said: Words, lists: Words) -> bool | None:
    """Without a list everybody may ask. A list closes the door for all others for certain when it says `default restrict`."""
    if not said.get("clients"):
        named = said.get("client-list-name")
        return None if named and not any(is_wide(net) for name in named for net in lists.get(name) or ()) else True
    refused = {client for client, more in said["clients"].items() if "restrict" in more}
    if any(is_wide(client) or client == "default" for client in set(said["clients"]) - refused):
        return True
    return False if any(client == "default" or _whole(client) for client in refused) else None


def _whole(client: str) -> bool:
    try:
        return ipaddress.ip_network(client).prefixlen == 0
    except ValueError:
        return False


def _policies(tree: Words) -> list[dict]:
    found = _at(tree, "security", "policies") or {}
    sets = [(f"{start} to {end}", rules.get("policy") or {}) for start, ends in (found.get("from-zone") or {}).items() for end, rules in (ends.get("to-zone") or {}).items()] + [("global", _at(found, "global", "policy") or {})]
    everything = {"any", "any-ipv4"}
    return [{"kind": "policy", "name": f"{between}/{name}", "allows": "permit" in (rule.get("then") or ()),
             "any_source": bool(everything & set(_at(rule, "match", "source-address") or ())), "any_target": bool(everything & set(_at(rule, "match", "destination-address") or ())), "any_service": "any" in (_at(rule, "match", "application") or ())}
            for between, rules in sets for name, rule in rules.items()]


# ---- facts


def _me(see) -> str:
    return see.one("target")["name"]


def fact_host(row, see) -> dict | None:
    return {"host": _me(see), "names": row["names"], "addresses": row["addresses"], "serves_files": False, "release": f"Juniper Junos {row['release']}"} if row["kind"] == "device" else None


def fact_account(row, see) -> dict | None:
    return {"realm": f"host:{_me(see)}", "name": row["name"], "active": True, "shell": False} if row["kind"] == "account" else None


def fact_admin(row, see) -> dict | None:
    if row["kind"] == "account" and row["leads"]:
        return {"system": _me(see), "who": row["name"], "kind": "account", "how": "an account of the device", "second_factor": False}
    if row["kind"] == "device" and row["asks"]:
        return {"system": _me(see), "gap": "its administrators come from a central server, and the file does not name them"}
    return None


# ---- checks


def jun_clear_text(row, see) -> Judged | None:
    return Judged(not row["on"], f"{row['says']} is {'on' if row['on'] else 'off'}") if row["kind"] == "service" else None


def jun_from_everywhere(row, see) -> Judged | None:
    if row["kind"] != "access":
        return None
    if not row["on"]:
        return Judged(True, f"{row['name']}: no way to sign in")
    return Judged(not row["everybody"], f"{row['name']}: " + (f"the filter {row['filter']} {'lets everybody in' if row['everybody'] else 'names addresses'}" if row["filter"] else "no filter on lo0 for every address family in use"))


def jun_root_login(row, see) -> Judged | None:
    if row["kind"] != "device":
        return None
    return Judged(row["root_login"] != "allow", f"root over SSH: {row['root_login']}")


def jun_ssh_weak(row, see) -> Judged | None:
    if row["kind"] != "device" or not row["ssh"]:
        return None
    if row["ssh_weak"]:
        return Judged(False, f"SSH offers {some(row['ssh_weak'])}")
    if not row["ssh_said"]:
        raise NotProved("the file names no methods for SSH, so the release decides")
    return Judged(True, "SSH offers no broken method")


def jun_own_accounts(row, see) -> Judged | None:
    return Judged(row["asks"], "a central server is asked" if row["asks"] else "only the accounts on the device are known") if row["kind"] == "device" else None


def jun_password_weak(row, see) -> Judged | None:
    if row["kind"] != "account" or row["form"] == "":
        return None
    if row["form"] not in WEAK | GOOD:
        raise NotProved(f"user {row['name']}: a password in a form that is not known")
    return Judged(row["form"] in GOOD, f"user {row['name']} has a password as {'a strong hash' if row['form'] in GOOD else 'MD5'}")


def jun_snmp_write(row, see) -> Judged | None:
    return Judged(not row["write"], f"community {row['number']} may {'change the device' if row['write'] else 'only read'}") if row["kind"] == "community" else None


def jun_snmp_open(row, see) -> Judged | None:
    if row["kind"] != "community":
        return None
    if row["factory"]:
        return Judged(False, f"community {row['number']} is the name that everybody tries first")
    return Judged(not row["everybody"], f"community {row['number']}: {'its clients are not limited' if row['everybody'] else 'its clients are named, all others are refused'}")


def jun_any_any(row, see) -> Judged | None:
    if row["kind"] != "policy" or not row["allows"]:
        return None
    wide = row["any_source"] and row["any_target"] and row["any_service"]
    return Judged(not wide, f"{row['name']} lets {'everything through' if wide else 'named things through'}")


def jun_no_log(row, see) -> Judged | None:
    return Judged(row["logs_to"] > 0, f"{row['logs_to']} log servers") if row["kind"] == "device" else None


def jun_no_time(row, see) -> Judged | None:
    return Judged(row["time_from"] > 0, f"{row['time_from']} time servers") if row["kind"] == "device" else None
