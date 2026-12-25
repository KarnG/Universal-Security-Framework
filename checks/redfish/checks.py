"""Judges and facts for the management controllers of servers. Whoever may change a computer from here starts it from a disc of their own and
reads its disks, whatever its system says. Only the fields of the standard are read."""

from __future__ import annotations

import json
import re

from usvaf.readers import Odd
from usvaf.shared import directory, is_everybody, some
from usvaf.truth import Judged, NotProved

FROM_THE_FACTORY = {"root", "admin", "administrator", "userid", "sysadmin", "superuser"}      # Dell and OpenBMC, Supermicro and Cisco, HPE, Lenovo, AMI
STRONG = [("ConfigureUsers", "may change its accounts"), ("ConfigureManager", "may change the controller"), ("ConfigureComponents", "may change and restart the computer")]
DIRECTORIES = {"LDAP": "LDAP", "ActiveDirectory": "Active Directory"}
INSIDE = ("127.", "169.254.", "::1", "fe80", "0.0.0.0")


def read_members(raw: str) -> list[dict]:
    """A collection holds links. The last part of each names the thing. A list that goes on elsewhere is not complete."""
    try:
        found = json.loads(raw)
        links = [one["@odata.id"].rstrip("/") for one in found["Members"]]
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        raise Odd("no list of members") from None
    if found.get("Members@odata.count", len(links)) != len(links) or "Members@odata.nextLink" in found:
        raise Odd("the list goes on elsewhere")
    return [{"id": link.rpartition("/")[2]} for link in links]


def _is(value) -> bool:
    if isinstance(value, bool):
        return value
    raise NotProved("a switch is neither on nor off")


# ---- tables


def doors(protocols, see) -> list[dict]:
    """The services that the controller offers. The standard leaves out what a controller does not have; IPMI alone is asked for anyway."""
    out = []
    for name in ("IPMI", "Telnet", "HTTP", "VirtualMedia"):
        found = protocols[name] if name == "IPMI" else protocols.maybe(name)
        if found is not None:
            out.append({"manager": protocols["asked_for.id"], "name": name, "on": _is(found["ProtocolEnabled"]), "port": found.maybe("Port")})
    return out


def _mapped(name: str, given) -> dict | None:
    if not _is(given["ServiceEnabled"]):
        return None
    return {"name": name, "addresses": [address for address in given["ServiceAddresses"] if address], "ldap": name in DIRECTORIES.values(),
            "base": next(iter(given.maybe("LDAPService.SearchSettings.BaseDistinguishedNames") or ()), "") or "",
            "roles": [{"group": pair.maybe("RemoteGroup") or "", "user": pair.maybe("RemoteUser") or "", "role": pair["LocalRole"]} for pair in given.maybe("RemoteRoleMapping") or () if pair.maybe("RemoteGroup") or pair.maybe("RemoteUser")]}


def directories(service, see) -> list[dict]:
    """Where the controller asks for accounts that it does not have itself."""
    out = [_mapped(title, service[field]) for field, title in DIRECTORIES.items() if service.maybe(field) is not None]
    for provider in see.all("provider"):
        out.append(_mapped(f"{provider['AccountProviderType']} {provider['Id']}", provider))
    return [row for row in out if row]


def _power(role: str, see) -> str:
    """What the strongest right of a role allows. An empty text: it only reads."""
    found = see.one("role", Id=role)
    rights = set(found["AssignedPrivileges"])
    more = [right for right in found.maybe("OemPrivileges") or () if re.search(r"VirtualMedia|VirtualConsole|RemoteConsole", right)]
    return next((words for right, words in STRONG if right in rights), "") or (f"has the maker's right {more[0][:40]}" if more else "")


def _named(name: str) -> str:
    """cn=server-admins,ou=groups,dc=corp -> server-admins"""
    return name.split(",")[0].partition("=")[2] if re.match(r"(?i)(cn|ou|uid)=", name) else name


def rulers(service, see) -> list[dict]:
    """Everybody who may change the computer or its controller: accounts of the controller, and groups and people of a directory."""
    out = []
    for account in see.all("account"):
        if account["UserName"] and _is(account["Enabled"]) and (how := _power(account["RoleId"], see)):
            out.append({"who": account["UserName"], "kind": "account", "local": True, "how": f"role {account['RoleId']}: {how}"})
    for source in see.all("directories"):
        for pair in source["roles"]:
            how = _power(pair["role"], see)
            who, kind = (_named(pair["group"]), "group") if pair["group"] else (_named(pair["user"]), "account")
            if not how:
                continue
            everybody = kind == "group" and ("*" in who or is_everybody(who) or who.lower() == "everybody")
            out.append({"who": who, "kind": "everyone" if everybody else kind, "local": False, "how": f"role {pair['role']} by {source['name']}: {how}"})
    return out


# ---- facts


def fact_host(root, see) -> dict:
    names = {protocols.maybe(field) for protocols in see.some("protocols") for field in ("HostName", "FQDN")}
    sources = see.all("directories")
    asks = {directory(source["base"]) for source in sources if source["base"]}
    return {"host": see.one("target")["name"], "names": sorted(name for name in names if name), "addresses": [], "own_accounts_only": not sources, **({"asks": sorted(asks)} if asks else {})}


def fact_account(account, see) -> dict | None:
    if not account["UserName"]:
        return None      # an empty place in a table of fixed length
    return {"realm": f"host:{see.one('target')['name']}", "name": account["UserName"], "active": _is(account["Enabled"]), "shell": False}


def fact_admin(ruler, see) -> dict:
    return {"system": see.one("target")["name"], "who": ruler["who"], "kind": ruler["kind"], "how": ruler["how"]}


def fact_runs(root, see) -> list[dict]:
    """The computers below. A controller often knows them by serial number only, and that is said."""
    here, out = {"system": see.one("target")["name"], "kind": "management_controller"}, []
    for system in see.all("system"):
        names = {system.maybe("HostName")}
        for card in see.some("card"):
            if card["asked_for.asked_for.id"] == system["Id"]:
                names |= {card.maybe("HostName"), card.maybe("FQDN"), *(one.maybe("Address") for one in [*(card.maybe("IPv4Addresses") or ()), *(card.maybe("IPv6Addresses") or ())])}
        names = sorted(name for name in names if name and not name.lower().startswith(INSIDE))
        if names:
            out.append({**here, "hosts": names})
        else:
            out.append({**here, "gap": f"the controller does not know the name of the computer {system['Id']}. Write the controller next to its computer in targets.yaml"})
    return out


# ---- checks


def rf_default_account(account, see) -> Judged | None:
    if not account["UserName"]:
        return None
    if account["UserName"].lower() not in FROM_THE_FACTORY:
        return Judged(True, "a name of its own")
    return Judged(not _is(account["Enabled"]), "active, with the name from the factory" if account["Enabled"] else "switched off")


def rf_first_password(account, see) -> Judged | None:
    if not account["UserName"]:
        return None
    if not _is(account["Enabled"]):
        return Judged(True, "switched off")
    old = _is(account["PasswordChangeRequired"])
    return Judged(not old, "the password has to be changed" if old else "changed")


def rf_guessing(service, see) -> Judged:
    most = service["AccountLockoutThreshold"]
    if type(most) is not int:
        raise NotProved("the number of attempts is no number")
    return Judged(0 < most <= 20, f"locks after {most} wrong passwords" if most > 0 else "never locks")


def _door(door, name: str) -> Judged | None:
    if door["name"] != name:
        return None
    return Judged(not door["on"], (f"on, port {door.maybe('port')}" if door.maybe("port") else "on") if door["on"] else "off")


def rf_ipmi(door, see) -> Judged | None:
    return _door(door, "IPMI")


def rf_telnet(door, see) -> Judged | None:
    return _door(door, "Telnet")


def rf_http(door, see) -> Judged | None:
    return _door(door, "HTTP")


def rf_remote_disc(door, see) -> Judged | None:
    return _door(door, "VirtualMedia")


def rf_snmp(protocols, see) -> Judged | None:
    snmp = protocols.maybe("SNMP")
    if snmp is None:
        return None      # this controller has none
    if not _is(snmp["ProtocolEnabled"]):
        return Judged(True, "off")
    old = [name for name, field in (("version 1", "EnableSNMPv1"), ("version 2c", "EnableSNMPv2c")) if _is(snmp[field])]
    return Judged(not old, f"{some(old)} on" if old else "version 3 only")


def rf_directory_plain(source, see) -> Judged | None:
    if not source["ldap"]:
        return None
    plain = [address for address in source["addresses"] if address.lower().startswith("ldap://")]
    if plain:
        return Judged(False, f"{some(plain)}")
    if not source["addresses"] or not all(address.lower().startswith("ldaps://") for address in source["addresses"]):
        raise NotProved("the address of the directory does not say whether TLS is used")
    return Judged(True, "LDAPS. Whether its certificate is checked is not told")


def rf_directory_everybody(ruler, see) -> Judged | None:
    if ruler["local"]:
        return None
    return Judged(ruler["kind"] != "everyone", ruler["how"])


def rf_certificate(certificate, see) -> Judged:
    ends = certificate["ValidNotAfter"][:10]
    if not re.fullmatch(r"\d{4}-\d\d-\d\d", ends):
        raise NotProved("the end of the certificate is no date")
    if ends < see.one("target")["today"]:
        return Judged(False, f"ended on {ends}")
    same = {**certificate["Issuer"]} == {**certificate["Subject"]} or certificate["Issuer.CommonName"] == certificate["Subject.CommonName"]
    return Judged(not same, "signed by itself" if same else f"signed by an authority, until {ends}")


def rf_secure_boot(boot, see) -> Judged:
    if not _is(boot["SecureBootEnable"]):
        return Judged(False, "off")
    used = boot["SecureBootCurrentBoot"]
    if used not in ("Enabled", "Disabled"):
        raise NotProved("it is not known whether the last start used it")
    return Judged(used == "Enabled", "on" if used == "Enabled" else "on, but the last start did not use it")


def rf_log_off(log, see) -> Judged:
    return Judged(_is(log["ServiceEnabled"]), "on" if log["ServiceEnabled"] else "off")
