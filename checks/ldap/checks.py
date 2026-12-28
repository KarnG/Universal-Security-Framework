"""Judges and facts for directories. An attribute that was not sent is not the same as an empty one, so each function says which it needs."""

from __future__ import annotations

import fnmatch
import re
from functools import lru_cache

from usvaf import sudo
from usvaf.readers import Odd, ldif
from usvaf.shared import some
from usvaf.truth import Judged, NotProved

OWN = re.compile(r"cn=(changelog|config|monitor|schema|accesslog)\b", re.I)     # what the server keeps about itself
TRIPLE = re.compile(r"\(\s*([^,()]*?)\s*,\s*([^,()]*?)\s*,\s*([^,()]*?)\s*\)")
FIRST_FREE = 1000


def read_bases(raw: str) -> list[dict]:
    """The trees that this server holds, from its own first entry."""
    found = [base for entry in ldif(raw) for base in entry["a"].get("namingcontexts", ()) if base and not OWN.match(base)]
    if not found:
        raise Odd("the directory does not say which trees it holds")
    return [{"base": base} for base in found]


def _number(row, name: str) -> int:
    value = row[f"a.{name}"][0]
    if not value.isascii() or not value.isdigit():
        raise NotProved(f"{name} is no number")
    return int(value)


def _names(row, attribute: str) -> list[str]:
    return row.maybe(f"a.{attribute}") or []


def _dn(text: str) -> str:
    """The same name for the same entry: small letters, no spaces around the signs, without the #uid of some old groups."""
    return ",".join("=".join(part.strip() for part in piece.split("=", 1)) for piece in re.split(r"(?<!\\),", text.partition("#")[0])).lower()


def _realm(row) -> str:
    return "dir:" + _dn(row["asked_for.base"])


# ---- facts


def _off(row) -> bool:
    return any((_names(row, name) or [""])[0].lower() == "true" for name in ("nsaccountlock", "ds-pwp-account-disabled"))


def fact_account(row, see) -> list[dict]:
    shell = _names(row, "loginshell")
    login = not shell or not shell[0].endswith(("/nologin", "/false"))
    uid = _number(row, "uidnumber")
    return [{"realm": _realm(row), "name": name, "uid": uid, "gid": _number(row, "gidnumber"), "person": uid >= FIRST_FREE, "shell": login, "active": False if _off(row) else None} for name in row["a.uid"]]


def _group_number(row) -> int | None:
    """A group with the Unix class has a number. When it is not shown, somebody hides it."""
    unix = "posixgroup" in (name.lower() for name in row["a.objectclass"])
    return _number(row, "gidnumber") if unix or _names(row, "gidnumber") else None


def fact_group(row, see) -> list[dict]:
    return [{"realm": _realm(row), "name": row["a.cn"][0], "gid": _group_number(row)}]


@lru_cache(maxsize=2)
def _people(see) -> dict[str, str]:
    return {_dn(row["dn"]): row["a.uid"][0] for row in see.some("people") if row.maybe("a.uid")}


@lru_cache(maxsize=2)
def _groups(see) -> dict[str, str]:
    return {_dn(row["dn"]): row["a.cn"][0] for row in see.some("groups") if row.maybe("a.cn")}


def _member(dn: str, people: dict[str, str], groups: dict[str, str]) -> tuple[str, str]:
    """Name and kind. An entry that nobody has read keeps the name from its own address."""
    key = _dn(dn)
    if key in groups:
        return groups[key], "group"
    if key in people:
        return people[key], "account"
    kind, _, name = key.partition(",")[0].partition("=")
    return name, "account" if kind in ("uid", "cn") else "unknown"


def fact_member(row, see) -> list[dict]:
    here = {"realm": _realm(row), "group": row["a.cn"][0]}
    if _names(row, "memberurl"):
        return [{**here, "gap": "its members come from a search (memberURL), which was not followed"}]
    people, groups = _people(see), _groups(see)
    found = {(name, "account") for name in _names(row, "memberuid")} | {_member(dn, people, groups) for attribute in ("member", "uniquemember") for dn in _names(row, attribute) if dn.strip()}
    return [{**here, "who": who, "kind": kind} if kind != "unknown" else {**here, "gap": "a member is an entry that is neither a person nor a group"} for who, kind in sorted(found)]


def _triples(row) -> list[tuple[str, str, str]]:
    out = []
    for text in _names(row, "nisnetgrouptriple"):
        found = TRIPLE.fullmatch(text.strip())
        if not found:
            raise NotProved("an entry of a netgroup is not written like (host,user,domain)")
        out.append(found.groups())
    return out


def fact_netgroup(row, see) -> list[dict]:
    here = {"realm": _realm(row), "netgroup": row["a.cn"][0]}
    hosts = {host.lower() or "*" for host, _, _ in _triples(row)} - {"-"}
    return [{**here, "host": host} for host in sorted(hosts)] + [{**here, "inner": name} for name in _names(row, "membernisnetgroup")]


# ---- checks


def ldap_uid_zero(row, see) -> Judged:
    number = _number(row, "uidnumber")
    return Judged(number != 0, f"user number {number}")


@lru_cache(maxsize=2)
def _by_number(see) -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    for row in see.some("people"):
        for number in _names(row, "uidnumber")[:1]:
            out.setdefault(number.lstrip("0") or "0", set()).add(_dn(row["dn"]))
    return out


def ldap_uid_shared(row, see) -> Judged:
    number = _number(row, "uidnumber")
    others = sorted(_by_number(see)[str(number)] - {_dn(row["dn"])})
    if not others:
        see.all("people")       # nobody else was seen, which says something only when everybody was read
    return Judged(not others, f"number {number} also belongs to {', '.join(others[:3])}" if others else f"number {number}")


def ldap_uid_low(row, see) -> Judged | None:
    number = _number(row, "uidnumber")
    return Judged(number >= FIRST_FREE, f"user number {number}") if number else None


def ldap_group_low(row, see) -> Judged | None:
    number = _group_number(row)
    if number is None:
        return None
    return Judged(number >= FIRST_FREE or number == 100, f"group number {number}")      # 100 is `users`, which gives nothing on any Linux


def ldap_group_ghost(row, see) -> Judged:
    if not see.all("people"):
        raise NotProved("no accounts were read")
    people = _people(see)
    names = set(people.values()) | {name for one in see.some("people") for name in one["a.uid"]}
    ghosts = [name for name in _names(row, "memberuid") if name not in names]
    ghosts += [dn for attribute in ("member", "uniquemember") for dn in _names(row, attribute) if dn.strip() and _dn(dn).startswith("uid=") and _dn(dn) not in people]
    return Judged(not ghosts, ", ".join(ghosts[:5]) + (f" and {len(ghosts) - 5} more" if len(ghosts) > 5 else "") if ghosts else "every member exists")


def ldap_netgroup_open(row, see) -> Judged:
    open_ = [triple for triple in _triples(row) if not triple[0] and not triple[1]]
    return Judged(not open_, "(,,)" if open_ else "every entry names a computer or a person")


def _defaults(row) -> bool:
    """The entry whose options hold for every rule (sudoers.ldap(5)). It gives nothing itself."""
    return any(name.lower() == "defaults" for name in row["a.cn"])


def _options(row) -> dict[str, str]:
    """`!authenticate` is authenticate: no. What comes later wins."""
    out = {}
    for option in _names(row, "sudooption"):
        name, sign, value = re.fullmatch(r"!?\s*([A-Za-z_]+)\s*(\+=|-=|=)?\s*(.*)", option.strip(), re.S).groups() if re.match(r"!?\s*[A-Za-z_]", option.strip()) else ("", "", "")
        out[name] = "no" if option.strip().startswith("!") else value.strip('"') if sign else "yes"
    return out


def _settings(row, see) -> dict[str, str]:
    """The options of the rule, on top of those for all rules."""
    general = {}
    for one in see.all("sudoers"):
        general |= _options(one) if _defaults(one) else {}
    return general | _options(row)


def _powers(row, settings: dict[str, str]) -> list[tuple[str, sudo.Power]]:
    """What each command is worth. `!` before a command wins over all others in a directory, but only `!ALL` or the same words take something away."""
    commands = [re.sub(r"^(!?)\s*(sha\d+:\S+[\s,]+)*", r"\1", command.strip()) for command in _names(row, "sudocommand")]
    taken = {command[1:].strip() for command in commands if command.startswith("!")}
    if "ALL" in taken:
        return []
    kept = settings.get("env_keep", "").split()
    loads = settings.get("setenv") == "yes" or any(fnmatch.fnmatchcase(name, one) for one in kept for name in ("LD_PRELOAD", "LD_LIBRARY_PATH"))
    names = _names(row, "sudorunasuser") or [settings.get("runas_default") or "root"]
    root = bool({"ALL", "root", "#0"} & set(names)) and "!root" not in names
    return [(command, sudo.power(command, loads=loads, noexec=settings.get("noexec") == "yes", root=root)) for command in commands if not command.startswith("!") and command not in taken]


def _worst(row, settings: dict[str, str], about: str) -> Judged:
    """Bad when one command gives a root shell or every file, an open question when nobody knows a command."""
    found = _powers(row, settings)
    bad = [command for command, power in found if power.grade in (sudo.ROOT, sudo.READS)]
    if bad:
        return Judged(False, f"{about}: {some(bad)}")
    unknown = [power.why for _, power in found if power.grade == sudo.ASK]
    if unknown:
        raise NotProved(f"{about}: {unknown[0]}")
    return Judged(True, f"{about}: {some([command for command, _ in found]) or 'nothing'}")


def ldap_sudo_everybody(row, see) -> Judged | None:
    if _defaults(row):
        return None
    users = row["a.sudouser"]
    return _worst(row, _settings(row, see), "ALL") if "ALL" in users else Judged(True, some(users))


def ldap_sudo_way_out(row, see) -> Judged | None:
    """`ALL` says openly what it is, so it is the matter of the other two."""
    if _defaults(row) or "ALL" in _names(row, "sudocommand"):
        return None
    return _worst(row, _settings(row, see), some(row["a.sudouser"]))


def ldap_sudo_no_password(row, see) -> Judged | None:
    if _defaults(row):
        return None
    settings = _settings(row, see)
    exempt, users = settings.get("exempt_group", ""), row["a.sudouser"]
    if settings.get("authenticate") == "no" or (exempt and {"ALL", f"%{exempt}"} & set(users)):
        return _worst(row, settings, "without a password")
    if exempt and any(power.grade != sudo.HARMLESS for _, power in _powers(row, settings)):
        raise NotProved(f"nobody in the group {exempt} types a password (exempt_group). Is somebody of this rule in it?")
    return Judged(True, "a password is asked")


POLICY_CONTROL = "1.3.6.1.4.1.42.2.27.8.5.1"      # a server that knows password policies announces this. Tried: slapd does so only when ppolicy is loaded


def lockouts(row, see) -> list[dict]:
    """The policies. No policy at all is no reason to be silent: either there is none, or it was not shown to us."""
    if "openldaprootdse" in (name.lower() for name in row["a.objectclass"]) and POLICY_CONTROL not in row["a.supportedcontrol"]:
        return [{"dn": "the whole directory", "none": True}]
    found = [{"dn": one["dn"], "none": False, **{name: one[f"a.{name}"] for name in ("pwdlockout", "pwdmaxfailure") if name in one["a"].keys()}} for one in see.all("policies")]
    if not found:
        raise NotProved("no password policy was shown. Is there none, or may this account not read it?")
    return found


def ldap_lockout(row, see) -> Judged:
    if row["none"]:
        return Judged(False, "the server has no password policies (ppolicy is not loaded)")
    most = row["pwdmaxfailure"][0]
    if not most.isascii() or not most.isdigit():
        raise NotProved("pwdMaxFailure is no number")
    lock = row["pwdlockout"][0].upper() == "TRUE"
    return Judged(lock and 1 <= int(most) <= 20, f"after {most} wrong passwords" if lock and int(most) else "no lock")
