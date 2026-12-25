"""Judges and facts for Apache CloudStack. Whoever may take a copy of a virtual disk reads its files, whatever the rights inside the machine say."""

from __future__ import annotations

import json
import re
from collections import Counter
from functools import lru_cache

from usvaf.readers import Odd
from usvaf.shared import is_wide, some
from usvaf.truth import Judged, NotProved

NORMAL, ADMIN, DOMAIN_ADMIN, RESOURCE_ADMIN, READER, PROJECT = range(6)      # com.cloud.user.Account.Type
ABOVE = {ADMIN, DOMAIN_ADMIN, RESOURCE_ADMIN}

# Commands that together open the files of a machine, and what somebody does with them
WAYS_IN = [
    (("createRolePermission",), "may change what roles may do"),
    (("updateRolePermission",), "may change what roles may do"),
    (("extractVolume",), "may download virtual disks"),
    (("createSnapshot", "extractSnapshot"), "may download snapshots of virtual disks"),
    (("detachVolume", "attachVolume"), "may hang a virtual disk to another machine"),
    (("createSnapshot", "createVolume", "attachVolume"), "may hang a copy of a virtual disk to another machine"),
    (("createTemplate", "extractTemplate"), "may download a copy of a virtual disk"),
    (("createTemplate", "deployVirtualMachine"), "may start a copy of a machine"),
    (("restoreVolumeFromBackupAndAttachToVM",), "may hang a disk from a backup to another machine"),
    (("assignVirtualMachine",), "may give a machine to another account"),
    (("createConsoleEndpoint", "attachIso"), "may start a machine from another disc and use its screen"),
    (("createConsoleEndpoint", "resetPasswordForVirtualMachine"), "may set the password of a machine and use its screen"),
]
# What the program allows by itself when no rule of the role speaks about it
WITHOUT_RULE = {"createConsoleEndpoint": {"Admin", "ResourceAdmin", "DomainAdmin", "User"}, "restoreVolumeFromBackupAndAttachToVM": {"Admin", "ResourceAdmin", "DomainAdmin", "User"},
                "createRolePermission": {"Admin"}, "updateRolePermission": {"Admin"}}

# SSH, Telnet, file services, databases, remote desktops and the management of containers and machines
DELICATE = [(21, 23), (69, 69), (111, 111), (135, 139), (389, 389), (445, 445), (512, 514), (623, 623), (636, 636), (873, 873), (1433, 1433), (1521, 1521), (2049, 2049), (2375, 2380), (3306, 3306), (3389, 3389),
            (5432, 5432), (5900, 5910), (5985, 5986), (6379, 6379), (6443, 6443), (8006, 8006), (8096, 8096), (9200, 9200), (10250, 10250), (11211, 11211), (27017, 27017)]
SETTLED = {(4, 20): (4, 20, 3, 1), (4, 21): (4, 22, 1, 1), (4, 22): (4, 22, 1, 1), (4, 23): (4, 23, 0, 0)}      # the security release of each line that still gets one


def read_whole(raw: str) -> list[dict]:
    """The highest domain. An account that does not see it sees only a part of the cloud, and then an empty list proves nothing."""
    try:
        found = json.loads(raw)["listdomainsresponse"]["domain"]
    except (ValueError, KeyError, TypeError, RecursionError):
        raise Odd("the account does not see the domain ROOT, so it sees only a part of the cloud") from None
    if not isinstance(found, list) or len(found) != 1 or not isinstance(found[0], dict) or found[0].get("level") != 0:
        raise Odd("the domain ROOT is not what was expected")
    return found


def _yes(value) -> bool:
    if isinstance(value, (bool, str)) and str(value).lower() in ("true", "false"):
        return str(value).lower() == "true"
    raise NotProved(f"{str(value)[:20]} is neither true nor false")


def _good(see, seen: str) -> Judged:
    """Good only counts when the account sees the whole cloud."""
    see.one("root")
    return Judged(True, seen)


# ---- who may do what, as DynamicRoleBasedAPIAccessChecker decides it


@lru_cache(maxsize=2)
def _rules(see) -> dict[str, list[tuple[str, bool]]]:
    """role -> its rules in their order. The first one that fits decides."""
    out: dict[str, list] = {}
    for row in see.all("permissions"):
        if row["permission"] not in ("allow", "deny") or not re.fullmatch(r"[A-Za-z0-9*]+", row["rule"]):
            raise NotProved("a rule of a role is not what was expected")
        out.setdefault(row["roleid"], []).append((row["rule"].lower(), row["permission"] == "allow"))
    return out


def _fits(rule: str, command: str) -> bool:
    return bool(re.fullmatch(re.escape(rule).replace(r"\*", r"\w*"), command.lower()))


def _root_role(role) -> bool:
    return role["isdefault"] is True and role["name"] == "Root Admin"


def _may(role, command: str, see) -> bool:
    if _root_role(role):
        return True
    for rule, allow in _rules(see).get(role["id"], ()):
        if _fits(rule, command):
            return allow
    return role["type"] in WITHOUT_RULE.get(command, ())


@lru_cache(maxsize=2)
def _powers(see) -> dict[str, str]:
    """role -> how somebody with this role gets at the files of the machines in their reach. An empty text: not at all."""
    out = {}
    for role in see.all("roles"):
        found = next((words for commands, words in WAYS_IN if all(_may(role, command, see) for command in commands)), "")
        out[role["id"]] = "may do everything" if _root_role(role) else found
    return out


# ---- tables


@lru_cache(maxsize=2)
def _paths(see) -> dict[str, str]:
    return {row["id"]: row["path"].rstrip("/") for row in see.all("domains")}


@lru_cache(maxsize=2)
def _twice(see) -> set[str]:
    """User names that exist in several domains."""
    names = [row["username"] for row in see.all("users")]
    return {name for name in names if names.count(name) > 1}


def _enabled(row) -> bool:
    if row["state"].lower() not in ("enabled", "disabled", "locked"):
        raise NotProved("the state of an account is not known here")
    return row["state"].lower() == "enabled"


def _name(user, see) -> str:
    return f"{user['username']} ({user['domain']})" if user["username"] in _twice(see) else user["username"]


def _owned(machine) -> tuple[str, str]:
    """A machine belongs to an account or to a project."""
    project = machine.maybe("projectid")
    return ("project", project) if project else (machine["domainid"], machine["account"])


def people(user, see) -> dict | None:
    """One row for each user: which machines they get at, and what they need to sign in."""
    kind, role = user["accounttype"], user["roleid"]
    if kind not in range(5):
        raise NotProved("a kind of account that is not known here")
    see.one("root")
    active = _enabled(user) and _enabled(see.one("accounts", id=user["accountid"]))
    powers = _powers(see)
    if role not in powers:
        raise NotProved("the role of a user was not read")
    how = powers[role] if _yes(see.one("version")["dynamicrolesenabled"]) or kind == READER else "roles are not looked at (dynamic.apichecker.enabled is off)"
    machines = [machine for machine in see.all("machines") if machine["state"].lower() not in ("destroyed", "expunging")]
    if kind == ADMIN:
        mine = machines
    elif kind in (DOMAIN_ADMIN, RESOURCE_ADMIN):
        paths, top = _paths(see), _paths(see)[user["domainid"]]
        mine = [machine for machine in machines if f"{paths[machine['domainid']]}/".startswith(top + "/")]
    else:
        owners = {(user["domainid"], user["account"])} | {("project", row["projectid"]) for row in see.all("members") if row["accountid"] == user["accountid"] and row.maybe("userid") in (None, user["id"])}
        mine = [machine for machine in machines if _owned(machine) in owners]
    if kind not in ABOVE and not mine:
        return None
    source = user.maybe("usersource") or "native"
    second = _yes(user["is2faenabled"]) or _yes(user["is2famandated"])
    return {"who": _name(user, see), "above": kind in ABOVE, "active": active, "machines": [machine["id"] for machine in mine] if how else [], "all": bool(how) and (kind == ADMIN or len(mine) == len(machines)),
            "how": f"role {user['rolename']}: {how}" if how else "", "second": True if second else None if source in ("saml2", "oauth2") else False}


# ---- facts


def fact_host(version, see) -> dict:
    return {"host": see.one("target")["name"], "names": [], "addresses": []}


def fact_account(user, see) -> dict | None:
    """Users of a directory are known by the directory."""
    if (user.maybe("usersource") or "native") != "native":
        return None
    return {"realm": f"host:{see.one('target')['name']}", "name": _name(user, see), "active": _enabled(user) and _enabled(see.one("accounts", id=user["accountid"])), "shell": False}


def _part(person, see) -> str:
    """Somebody who gets at some machines only has a system of their own, so that the others stay closed."""
    name = see.one("target")["name"]
    return name if person["all"] else f"{name}, the part of {person['who']}"


def fact_admin(person, see) -> dict | None:
    if not person["active"] or not person["how"]:
        return None
    second = person.maybe("second")
    return {"system": _part(person, see), "who": person["who"], "kind": "account", "how": person["how"], **({"second_factor": second} if second is not None else {})}


@lru_cache(maxsize=2)
def _known(see) -> dict[str, tuple[str, set[str]]]:
    """machine -> its name and its addresses."""
    out = {}
    for machine in see.all("machines"):
        cards = machine.maybe("nic") or ()
        found = {card.maybe(field) for card in cards for field in ("ipaddress", "ip6address", "publicip")} | {extra["ipaddress"] for card in cards for extra in card.maybe("secondaryip") or ()} | {machine.maybe("publicip")}
        out[machine["id"]] = (machine["name"], {address for address in found if address})
    return out


def _holds(system: str, wanted: set[str] | None, see) -> list[dict]:
    """The names and addresses by which others know these machines. Closed networks often use the same addresses, so one that stands at
    several machines says nothing."""
    here, known = {"system": system, "kind": "hypervisor"}, _known(see)
    often = Counter(word for name, addresses in known.values() for word in {name, *addresses})
    mine = [known[one] for one in known if wanted is None or one in wanted]
    silent = [name for name, addresses in mine if not any(often[address] == 1 for address in addresses)]
    out = [{**here, "hosts": sorted({word for name, addresses in mine for word in {name, *addresses} if often[word] == 1})}]
    return out + ([{**here, "gap": f"{len(silent)} machines have no address of their own here, so they are known by name at most: {some(silent)}"}] if silent else [])


def fact_runs(version, see) -> list[dict]:
    see.one("root")
    return _holds(see.one("target")["name"], None, see)


def fact_runs_part(person, see) -> list[dict]:
    return _holds(_part(person, see), set(person["machines"]), see) if person["active"] and person["how"] and not person["all"] else []


# ---- checks: who signs in, and how


def cs_known_holes(version, see) -> Judged:
    said = version["cloudstackversion"]
    if not re.match(r"\d+(\.\d+){2,3}", said):
        raise NotProved("the version is no number")
    number = tuple(int(part) for part in re.match(r"\d+(\.\d+){2,3}", said)[0].split("."))
    if number[:2] < (4, 20):
        return Judged(False, f"version {said}, a line that gets no more repairs")
    if number[:2] not in SETTLED:
        raise NotProved(f"it is not known here which holes version {said} has")
    return Judged((*number, 0)[:4] >= SETTLED[number[:2]], f"version {said}")


def cs_api_no_login(setting, see) -> Judged:
    port = int(setting["value"])
    return Judged(port <= 0, f"port {port} answers without a login" if port > 0 else "closed")


def cs_admin_password(person, see) -> Judged | None:
    if not person["above"]:
        return None
    if not person["active"] or not person["how"]:
        return Judged(True, "switched off, or rules no machine")
    second = person.maybe("second")
    if second is None:
        raise NotProved("the identity provider decides whether it asks for a second factor")
    return Judged(second, "a second factor" if second else f"a password alone ({person['how']}, {len(person['machines'])} machines)")


def cs_role_everything(role, see) -> Judged | None:
    if role["isdefault"]:
        return None
    first = next((allow for rule, allow in _rules(see).get(role["id"], ()) if not rule.strip("*")), False)
    return Judged(not first, "every command, by the rule *" if first else "names what it allows")


def cs_source_any(setting, see) -> Judged:
    if not _yes(see.one("sources_on")["value"]):
        return Judged(False, "the list is not looked at (api.source.cidr.checks.enabled is false)")
    nets = [net.strip() for net in setting["value"].split(",") if net.strip()]
    if not nets:
        raise NotProved("the list is empty, and it is not known here what that means")
    wide = [net for net in nets if is_wide(net)]
    return Judged(not wide, f"{some(wide)} may use the API" if wide else some(nets))


def cs_guessing(setting, see) -> Judged:
    most = int(setting["value"])
    return Judged(0 < most <= 20, f"{most} attempts" if most > 0 else "no limit")


def cs_saml_unsigned(setting, see) -> Judged:
    if _yes(setting["value"]):
        return Judged(True, "signatures are checked")
    if not _yes(see.one("saml")["value"]):
        return Judged(True, "signatures would not be checked, but nobody signs in by SAML")
    return Judged(False, "signatures are not checked")


def cs_console_plain(setting, see) -> Judged:
    locked = _yes(setting["value"])
    return Judged(locked, "TLS" if locked else "no TLS")


def cs_ldap_plain(directory, see) -> Judged:
    if directory.maybe("domainid"):
        raise NotProved("this directory belongs to one domain, and the settings of single domains are not read")
    locked = bool(see.one("truststore").maybe("value"))
    return Judged(locked, "LDAPS" if locked else f"plain LDAP on port {directory['port']}")


# ---- checks: what is open


def _reaches(protocol: str, first, last) -> str:
    """Which of the delicate ports a rule opens."""
    protocol = protocol.lower()
    if protocol in ("all", "-1"):
        return "every port"
    if protocol in ("icmp", "1", "58"):
        return ""
    if protocol not in ("tcp", "udp", "6", "17"):
        raise NotProved(f"the protocol {protocol[:10]} is not judged here")
    if first is None or last is None:
        return "every port"
    first, last = int(first), int(last)
    if first < 0 or (first <= 1 and last >= 65535):
        return "every port"
    hit = next((f"{low}" for low, high in DELICATE if first <= high and last >= low), "")
    return f"port {first}" if hit and first == last else f"ports {first} to {last}, {hit} among them" if hit else ""


def _wide(cidrs: str) -> list[str]:
    nets = [net.strip() for net in cidrs.split(",") if net.strip()]
    if not nets:
        raise NotProved("a rule without a source")
    return [net for net in nets if is_wide(net)]


def cs_port_open(rule, see) -> Judged:
    open_ = _wide(rule["cidrlist"]) and _reaches(rule["protocol"], rule.maybe("startport"), rule.maybe("endport"))
    return Judged(False, f"everybody reaches {open_}") if open_ else _good(see, "nothing delicate is open to all")


def cs_tier_open(rule, see) -> Judged:
    """The rules of a list count by their number. One that denies all before this one closes it."""
    if rule["traffictype"].lower() != "ingress" or rule["action"].lower() != "allow":
        return _good(see, "lets nobody in")
    open_ = _wide(rule["cidrlist"]) and _reaches(rule["protocol"], rule.maybe("startport"), rule.maybe("endport"))
    if not open_:
        return _good(see, "nothing delicate is open to all")
    if not any(network.maybe("aclid") == rule["aclid"] for network in see.all("networks")):
        return _good(see, "no network uses this list")
    before = [other for other in see.some("tier_rules") if other["aclid"] == rule["aclid"] and other["number"] < rule["number"]]
    if any(other["action"].lower() == "deny" and other["traffictype"].lower() == "ingress" and other["protocol"].lower() == "all" and _wide(other["cidrlist"]) for other in before):
        return _good(see, "a rule before it denies all")
    return Judged(False, f"everybody reaches {open_}")


def cs_group_open(group, see) -> Judged:
    if not group["virtualmachinecount"]:
        return _good(see, "no machine uses it")
    found = set()
    for rule in group["ingressrule"]:
        if rule.maybe("cidr") is None and rule["securitygroupname"]:      # lets in the machines of another group
            continue
        if _wide(rule["cidr"]) and (open_ := _reaches(rule["protocol"], rule.maybe("startport"), rule.maybe("endport"))):
            found.add(open_)
    return Judged(False, f"everybody reaches {some(sorted(found))}") if found else _good(see, "nothing delicate is open to all")


def cs_template_public(template, see) -> Judged | None:
    if template["templatetype"] not in ("USER", "VNF"):
        return None
    if not _yes(template["ispublic"]):
        return _good(see, "not public")
    if template.maybe("account") is None:
        return Judged(False, "public, from a project")
    owner = see.one("accounts", name=template["account"], domainid=template["domainid"])
    return _good(see, "public, from an administrator of the cloud") if owner["accounttype"] == ADMIN else Judged(False, f"public, from the account {template['account']}")


def cs_egress_any(network, see) -> Judged | None:
    if network["type"] != "Isolated" or network.maybe("vpcid"):      # the others have no such setting, a VPC has lists of rules
        return None
    free = _yes(network["egressdefaultpolicy"])
    return Judged(False, "everything may go out unless a rule denies it") if free else _good(see, "only what a rule allows")
