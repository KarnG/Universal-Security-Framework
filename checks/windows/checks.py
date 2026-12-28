"""Judges and facts for Windows, from what scripts/windows-evidence.ps1 collected. Windows compares SIDs, so names are only for people to read."""

from __future__ import annotations

import datetime as dt
import json
import re
from collections.abc import Container
from functools import lru_cache

from usvaf.readers import Odd
from usvaf.shared import directory, is_everybody, some
from usvaf.truth import Judged, NotProved

ADMINS, BACKUP, DESKTOP, REMOTE = "S-1-5-32-544", "S-1-5-32-551", "S-1-5-32-555", "S-1-5-32-580"       # REMOTE: Remote Management Users
SIGNED_IN = {"S-1-5-4", "S-1-5-2", "DU", "DG", "DC"}        # whoever signed in at the screen or over the network, and the domain's own short names
SHORT = {"WD": "S-1-1-0", "AU": "S-1-5-11", "BU": "S-1-5-32-545", "BG": "S-1-5-32-546", "AN": "S-1-5-7", "BA": ADMINS, "SY": "S-1-5-18", "LS": "S-1-5-19", "NS": "S-1-5-20", "IU": "S-1-5-4",
         "NU": "S-1-5-2", "CO": "S-1-3-0", "CG": "S-1-3-1", "BO": BACKUP, "RD": DESKTOP, "PU": "S-1-5-32-547", "SO": "S-1-5-32-549", "AO": "S-1-5-32-548", "PO": "S-1-5-32-550", "SU": "S-1-5-6"}
NAMES = {"S-1-1-0": "Everyone", "S-1-5-11": "Authenticated Users", "S-1-5-32-545": "Users", "S-1-5-32-546": "Guests", "S-1-5-7": "Anonymous Logon", ADMINS: "Administrators", "S-1-5-18": "SYSTEM",
         "S-1-5-4": "Interactive", "S-1-5-2": "Network", "DA": "Domain Admins", "DU": "Domain Users", "DG": "Domain Guests", "DC": "Domain Computers"}
SERVICE = re.compile(r"S-1-5-(6|18|19|20|80|82|83|90|96|99)(-|$)|S-1-3-|S-1-15-")      # Windows itself and its services, never a person
BITS = {"CC": 0x1, "DC": 0x2, "LC": 0x4, "SW": 0x8, "RP": 0x10, "WP": 0x20, "DT": 0x40, "LO": 0x80, "CR": 0x100, "SD": 0x10000, "RC": 0x20000, "WD": 0x40000, "WO": 0x80000,
        "FA": 0x1F01FF, "FR": 0x120089, "FW": 0x120116, "FX": 0x1200A0, "GA": 0x1F01FF, "GR": 0x120089, "GW": 0x120116, "GX": 0x1200A0}
GENERIC = {0x10000000: 0x1F01FF, 0x80000000: 0x120089, 0x40000000: 0x120116, 0x20000000: 0x1200A0}
READ, WRITE, TAKE = 0x1, 0x2 | 0x4, 0x40000 | 0x80000       # read data; write data or append; change the rights or the owner
ENTRY = re.compile(r"\(([AD]);([A-Z]*);([A-Za-z0-9]*);;;([A-Za-z0-9-]+)\)")       # an entry with a condition does not fit, and then nothing is proved


def read_rows(raw: str) -> list[dict]:
    """A list of rows. Windows PowerShell 5.1 sometimes wraps a list as {value: [...], Count: n}."""
    try:
        found = json.loads(raw)
    except (ValueError, RecursionError):
        raise Odd("no JSON") from None
    if isinstance(found, dict) and set(found) == {"value", "Count"}:
        found = found["value"]
    if not isinstance(found, list) or not all(isinstance(one, dict) for one in found):
        raise Odd("no list of rows")
    return found


# ---- what a row says


def _value(settings, name: str) -> object:
    """None: Windows says that this value is not there, so its default counts. A value that could not be read raises."""
    there = settings[f"{name}.present"]
    if there is False:
        return None
    if there is not True:
        raise NotProved(f"{name}: nobody can say whether it is set")
    return settings[f"{name}.value"]


def _number(settings, name: str) -> int | None:
    value = _value(settings, name)
    if value is None:
        return None
    if isinstance(value, bool) or not re.fullmatch(r"\d{1,10}", str(value), re.A):
        raise NotProved(f"{name} is no number")
    return int(value)


def _first(settings, *names: str) -> int | None:
    """The first of these that is set: a policy stands before the local setting."""
    return next((value for name in names if (value := _number(settings, name)) is not None), None)


def _yes(row, name: str) -> bool:
    if not isinstance(row[name], bool):
        raise NotProved(f"{name} is neither true nor false")
    return row[name]


def _system(see):
    system = see.one("system")
    if system["role"] not in ("client", "server", "domain controller"):
        raise NotProved("the file does not say whether this is a server")
    return system


def _is_dc(see) -> bool:
    return _system(see)["role"] == "domain controller"


def _date(text: str) -> dt.date:
    try:
        return dt.date.fromisoformat(text)
    except (ValueError, TypeError):
        raise NotProved("a date that cannot be read") from None


def _everybody(sid: str, name: str = "") -> bool:
    return sid in SIGNED_IN or is_everybody(name, sid)


# ---- NTFS rights


def _bits(text: str) -> int:
    if text.lower().startswith("0x"):
        number = int(text, 16)
        return number | sum(more for bit, more in GENERIC.items() if number & bit)
    pairs = [text[i:i + 2] for i in range(0, len(text), 2)]
    if not set(pairs) <= set(BITS):
        raise NotProved("a list of rights has a word that is not known")
    return _join(BITS[pair] for pair in pairs)


def _join(numbers) -> int:
    out = 0
    for number in numbers:
        out |= number
    return out


def entries(sddl: str) -> list[tuple[bool, str, int, str]]:
    """The list of a file or folder: (allows, flags, rights, SID), in the order in which Windows reads it."""
    _, sign, rest = sddl.partition("D:")
    flags = re.match(r"[A-Z_]*", rest)[0]
    if not sign:
        raise NotProved("a folder without a readable list of rights")
    if "NO_ACCESS_CONTROL" in flags:
        return [(True, "", 0x1F01FF, "S-1-1-0")]        # no list at all lets everybody do everything
    out, at = [], len(flags)
    while at < len(rest) and not rest.startswith("S:", at):
        one = ENTRY.match(rest, at)
        if not one:
            raise NotProved("a list of rights has an entry that was not followed")
        at = one.end()
        out.append((one[1] == "A", one[2], _bits(one[3]), SHORT.get(one[4], one[4])))
    return out


def _wide(sddl: str, wanted: int, inside: bool = False, also: Container[str] = ()) -> list[str]:
    """The groups that hold everybody and get one of these rights. `inside`: also what only counts for the files in the folder."""
    out, denied = [], 0
    for allows, flags, bits, sid in entries(sddl):
        only_inside = "IO" in [flags[i:i + 2] for i in range(0, len(flags), 2)]
        if not (_everybody(sid) or sid in also) or (only_inside and not inside):
            continue
        if not allows:
            denied |= bits if sid == "S-1-1-0" and not only_inside else 0
        elif bits & wanted & ~denied:
            out.append(NAMES.get(sid, sid))
    return list(dict.fromkeys(out))


def _open_to(rights, wanted: int) -> list[str]:
    return _wide(rights["sddl"], wanted)


# ---- names for `reach`


def _host(see) -> str:
    return see.one("target")["name"]


@lru_cache(maxsize=2)
def _own(see) -> dict[str, tuple[str, str]]:
    """SID -> name and kind of everything that this computer keeps itself."""
    out = {row["sid"]: (row["name"], "group") for row in see.some("groups")}
    return out | {row["sid"]: (row["name"], "account") for row in see.some("accounts")}


def _who(name: str, sid: str | None, kind: str, see) -> dict:
    """An account of this computer, or one of its own domain, by its plain name. Where the name could mean somebody else, the SID stands there:
    it fits when the directory was read, and is a question when it was not."""
    if _everybody(sid or "", name):
        return {"who": name, "kind": "everyone"}
    if sid in _own(see):
        found = _own(see)[sid]
        return {"who": found[0], "kind": found[1]}
    domain, _, plain = name.rpartition("\\")
    system = see.one("system")
    foreign = not domain or not system["joined"] or domain.lower() != system["domain"].partition(".")[0].lower()
    if foreign or plain.lower() in {known.lower() for known, _ in _own(see).values()}:
        return {"who": sid or name, "kind": "either"}
    return {"who": plain.lower(), "kind": kind}        # as the directory adapter writes them, because Windows does not care about capitals


def _place(path: str, see) -> str:
    """D:\\Projects\\alpha as /D:/Projects/alpha. Windows does not tell capitals apart, so the owner's own spelling of an important folder wins."""
    plain = "/" + path.replace("\\", "/").strip("/")
    for known in sorted((one["path"] for one in see.some("places")), key=len, reverse=True):
        top = known.rstrip("/")
        if plain.lower() == top.lower() or plain.lower().startswith(top.lower() + "/"):
            return known if len(plain) == len(top) else top + plain[len(top):]
    return plain


def _is_folder(share) -> bool:
    return not _yes(share, "special") and bool(re.match(r"[A-Za-z]:\\", share["path"]))


# ---- facts


def _only_a_file_server(system, see) -> bool:
    """A server with shares on which only administrators may open a desktop or a remote PowerShell. Whoever stands in front of its screen is left out."""
    try:
        found, groups, members = see.all("user_rights", right="SeRemoteInteractiveLogonRight"), {one["sid"] for one in see.all("groups")}, see.all("members")
    except NotProved:
        return False        # a list is missing, but the computer itself is known
    inside = {one["group_sid"] for one in members}
    return (system["role"] != "client" and any(_is_folder(share) for share in see.some("shares")) and len(found) == 1 and set(found[0]["who"]) <= {ADMINS, DESKTOP}
            and ADMINS in inside and DESKTOP in groups and not inside & {DESKTOP, REMOTE})


def fact_host(system, see) -> dict:
    joined = _yes(system, "joined")
    addresses = [one for one in system["addresses"] if not one.lower().startswith(("fe80:", "127.", "::1", "169.254."))]
    names = {system["name"], system["dns_name"], *([f"{system['dns_name']}.{system['domain']}"] if joined else [])}
    return {"host": _host(see), "names": sorted({name.lower() for name in names} - {_host(see).lower()}), "addresses": addresses, "own_accounts_only": not joined, "two_lists": True, **({"asks": [directory(system["domain"])]} if joined else {}),
            **({"serves_files": True} if _only_a_file_server(system, see) else {})}


def fact_account(row, see) -> dict:
    return {"realm": f"host:{_host(see)}", "name": row["name"], "sid": row["sid"], "active": not _yes(row, "disabled")}


def fact_group(row, see) -> dict:
    return {"realm": f"host:{_host(see)}", "name": row["name"], "sid": row["sid"]}


def _member(row, see) -> dict:
    """WinNT://CORP/mara, WinNT://CORP/FS1/admin for an account of this computer, WinNT://S-1-5-21-... for one that nobody knows any more."""
    parts = row["who"].removeprefix("WinNT://").split("/")
    kind = {"user": "account", "group": "group"}.get(row["kind"].lower(), "either")
    if _everybody(row["sid"], parts[-1]):
        return {"who": parts[-1], "kind": "everyone"}
    return _who("\\".join(parts[-2:]), row["sid"], kind, see)


def fact_member(row, see) -> dict | None:
    here = {"realm": f"host:{_host(see)}", "group": row["group"]}
    if row.maybe("failed"):
        return {**here, "gap": f"Windows did not say who is in it: {row['failed']}"}
    if SERVICE.match(row["sid"]):
        return None
    found = _member(row, see)
    if found["kind"] == "everyone":
        return {**here, "gap": f"{found['who']} is in it, so everybody who can sign in"}
    return {**here, **found}


def _leads(found: dict, how: str, see) -> dict:
    return {"system": _host(see), **found, "how": how, "second_factor": False}      # Windows asks nobody for one over SMB


def fact_admin(row, see) -> dict | None:
    if row["group_sid"] != ADMINS:
        return None
    if row.maybe("failed"):
        return {"system": _host(see), "gap": f"Windows did not say who is in the Administrators: {row['failed']}"}
    return None if SERVICE.match(row["sid"]) else _leads(_member(row, see), "in the group Administrators of this computer", see)


POWER = {"SeBackupPrivilege": "read every file", "SeRestorePrivilege": "write every file", "SeTakeOwnershipPrivilege": "take every file over", "SeDebugPrivilege": "enter every program",
         "SeTcbPrivilege": "act as the system", "SeCreateTokenPrivilege": "become anybody", "SeLoadDriverPrivilege": "load a driver"}


def fact_admin_rights(row, see) -> list[dict]:
    """User rights that are as good as being an administrator."""
    if row["right"] not in POWER:
        return []
    out = []
    for one in row["who"]:
        if one != ADMINS and not SERVICE.match(one):
            out.append(_leads(_who(NAMES.get(one, one), one if one.startswith("S-1-") else None, "either", see), f"may {POWER[row['right']]} ({row['right']})", see))
    return out


def fact_runs(system, see) -> dict | None:
    return {"system": _host(see), "kind": "storage", "hosts": [_host(see)]} if any(_is_folder(share) for share in see.some("shares")) else None


def fact_volume(share, see) -> dict | None:
    """A shared folder. Without the service for NFS nobody mounts it that way, and without shadow copies there is no older state of it."""
    if not _is_folder(share):
        return None
    services = see.all("services")
    nfs = not services or any(one["name"].lower() == "nfsservice" for one in services)
    shadows = any(_yes(one, "over_smb") for one in see.all("shadows"))
    return {"place": f"{_host(see)}:{_place(share['path'], see)}", **({} if nfs else {"export": None}), **({} if shadows else {"snapshots_visible": False})}


def fact_share(row, see) -> dict | None:
    share = see.one("shares", name=row["share"])
    if not _is_folder(share) or (row.maybe("sid") and SERVICE.match(row["sid"])):
        return None
    if row["type"] not in ("Allow", "Deny") or row["right"] not in ("Full", "Change", "Read"):
        return {"server": _host(see), "share": row["share"], "gap": "it has an entry of a kind that is not known"}
    return {"server": _host(see), "share": row["share"], "place": f"{_host(see)}:{_place(share['path'], see)}", "allow": row["type"] == "Allow", "may": row["right"], **_who(row["who"], row.maybe("sid"), "either", see)}


def _named(sid: str, see) -> str:
    known = {one["sid"]: one["who"] for table in ("share_rights", "members") for one in see.some(table) if one.maybe("sid")}
    return NAMES.get(sid) or (_own(see)[sid][0] if sid in _own(see) else known.get(sid, sid).removeprefix("WinNT://").replace("/", "\\"))


def _flags(text: str) -> set[str]:
    return {text[i:i + 2] for i in range(0, len(text), 2)}


def fact_access(row, see) -> list[dict]:
    """The list of a folder, entry by entry, as Windows reads it. One that cannot be followed is told in names and stays a question."""
    here = {"place": f"{_host(see)}:{_place(row['path'], see)}"}
    if row.maybe("failed"):
        return [{**here, "gap": f"Windows did not say who may open it: {row['failed']}"}]
    out = []
    try:
        for order, (allows, flags, bits, sid) in enumerate(entries(row["sddl"]), 1):
            marks = _flags(flags)
            out.append({**here, "order": order, "allow": allows, "sid": sid, "read": bool(bits & READ), "write": bool(bits & WRITE), "enter": bool(bits & 0x20), "inherited": "ID" in marks,
                        "here": "IO" not in marks, "files": "OI" in marks, "change": bool(bits & TAKE), **_known(sid, see)})
    except NotProved as error:
        return [{**here, "gap": f"Windows rights decide there and were not followed: {error}"}]
    return out or [{**here, "order": 1, "allow": False, "sid": "S-1-1-0", "read": True, "write": True, "enter": True, "inherited": False}]


def _known(sid: str, see) -> dict:
    """The name behind a SID, when this computer has said it. The two letters for a group of the domain stand for no SID of their own."""
    name = _named(sid, see)
    if name == sid:
        return {}
    if not sid.startswith("S-1-"):
        return {"who": name, "kind": "group"}
    return _who(name, sid, "either", see) if not is_everybody("", sid) and sid not in NAMES else {"who": name, "kind": "group"}


# ---- checks: the system


# Last day of security updates by build, from Microsoft's pages of 2026-12. Windows 11 for a company, then for Pro and Home.
SERVER = {26100: "2034-11-14", 25398: "2026-05-12", 20348: "2031-10-14", 17763: "2029-01-09", 14393: "2027-01-12"}
CLIENT = {26300: ("2029-10-09", "2028-10-10"), 28000: ("2029-03-13", "2028-03-14"), 26200: ("2028-10-10", "2027-10-12"), 26100: ("2027-10-12", "2026-10-13")}


def _last_day(system, client: bool) -> str:
    build, edition = system["build"], system["edition"]
    if not client:
        return SERVER.get(build) or ("2023-10-10" if build < 14393 else "")
    if edition in ("EnterpriseS", "IoTEnterpriseS", "EnterpriseSN"):
        return "2029-10-09" if build == 26100 else ""
    if build in CLIENT:
        return CLIENT[build][not edition.startswith(("Enterprise", "Education", "IoTEnterprise"))]
    return "" if build > 26100 else "2026-11-10" if build >= 22000 else "2025-10-14"


def win_old_system(system, see) -> Judged:
    last = _last_day(system, _system(see)["role"] == "client")
    if not last:
        raise NotProved(f"build {system['build']} is not in the list of this program")
    return Judged(see.one("target")["today"] <= last, f"{system['title']}, build {system['build']}, free updates until {last}")


def win_updates_old(system, see) -> Judged:
    dates = [_date(one["on"]) for one in see.all("updates") if one.maybe("on")]
    if not dates:
        raise NotProved("no update has a date")
    days = (_date(system["on"]) - max(dates)).days
    return Judged(days <= 45, f"the last update came on {max(dates)}, {days} days before the file was made")


# ---- checks: the network


def win_smb1(row, see) -> Judged:
    return Judged(not _yes(row, "smb1"), "SMB version 1 is " + ("on" if row["smb1"] else "off"))


def win_smb_signing(row, see) -> Judged:
    return Judged(_yes(row, "must_sign"), "signing is " + ("required" if row["must_sign"] else "only offered"))


def win_ntlm_old(row, see) -> Judged:
    level, dc = _number(row, "ntlm_level"), _is_dc(see)
    return Judged((3 if level is None else level) >= (5 if dc else 3), "not set, which means 3" if level is None else f"LmCompatibilityLevel {level}")


def win_ldap_signing(row, see) -> Judged | None:
    if not _is_dc(see):
        return None
    newer, older = _number(row, "ldap_signing_2025"), _number(row, "ldap_signing")
    if newer is None and older is None and see.one("system")["build"] >= 26100:
        raise NotProved("Windows Server 2025 requires signing in a new domain only, and nothing is set here")
    return Judged(newer == 1 or older == 2, f"LDAPServerEnforceIntegrity {_said(newer)}, LDAPServerIntegrity {_said(older)}")


def win_ldap_binding(row, see) -> Judged | None:
    if not _is_dc(see):
        return None
    value = _number(row, "ldap_binding")
    return Judged(value in (1, 2), f"LdapEnforceChannelBinding {_said(value)}")


def _said(value: object) -> str:
    return "not set" if value is None else str(value)


def _desktop_on(settings) -> bool:
    off = _first(settings, "desktop_off_policy", "desktop_off")
    return off == 0


def win_rdp_nla(row, see) -> Judged | None:
    if not _desktop_on(row):
        return None
    value = _first(row, "desktop_nla_policy", "desktop_nla")
    if value is None:
        raise NotProved("nothing says whether remote desktop asks for the sign-in first")
    return Judged(value == 1, f"UserAuthentication {value}")


def win_rdp_everybody(row, see) -> Judged | None:
    if row["right"] != "SeRemoteInteractiveLogonRight" or not _desktop_on(see.one("settings")):
        return None
    wide = _wide_holders(row)
    if DESKTOP in row["who"]:
        wide += _wide_members(DESKTOP, see)
    return Judged(not wide, f"{', '.join(wide)} may sign in" if wide else f"{len(row['who'])} groups or accounts may sign in")


def _wide_holders(row) -> list[str]:
    """User rights are written as SIDs, and as names where Windows found no SID."""
    return [NAMES.get(one, f"the domain group {one}") for one in row["who"] if _everybody(one if one.startswith("S-1-") else "", one)]


def _wide_members(group: str, see) -> list[str]:
    """Those in the group that stand for everybody. A group that Windows could not read is no proof."""
    rows = see.all("members", group_sid=group)
    wide = [row["who"].rpartition("/")[2] for row in rows if not row.maybe("failed") and _everybody(row["sid"], row["who"].rpartition("/")[2])]
    if not wide and (bad := [row["failed"] for row in rows if row.maybe("failed")]):
        raise NotProved(f"who is in the group was not read: {bad[0]}")
    if not wide:
        see.one("groups", sid=group)        # it was asked for, so nobody else is in it
    return wide


def win_winrm_plain(row, see) -> Judged | None:
    if not _yes(row, "running"):
        return None
    words = {name: row[name].lower() for name in ("basic", "unencrypted")}
    if not set(words.values()) <= {"true", "false"}:
        raise NotProved("a setting of WinRM is neither true nor false")
    return Judged(words["unencrypted"] == "false", f"AllowUnencrypted {words['unencrypted']}, Basic {words['basic']}")


def win_firewall(row, see) -> Judged:
    if row["on"] not in ("True", "False") or row["inbound"] not in ("Block", "Allow", "NotConfigured"):
        raise NotProved("a state of the firewall that is not known")
    return Judged(row["on"] == "True" and row["inbound"] != "Allow", f"{'on' if row['on'] == 'True' else 'off'}, what no rule names: {row['inbound']}")


OLD_PORTS = {21: "FTP", 23: "Telnet", 512: "rexec", 513: "rlogin", 514: "rsh"}


def win_port_plain(row, see) -> Judged:
    here = row["address"] in ("127.0.0.1", "::1")
    return Judged(row["port"] not in OLD_PORTS or here, f"{OLD_PORTS.get(row['port'], 'port')} {row['port']}, program {row.maybe('program') or 'not named'}")


# ---- checks: secrets of people who sign in


def win_lsa(row, see) -> Judged:
    system, value = _system(see), _number(row, "lsa_protected")
    if value is None and system["role"] == "client" and system["build"] >= 22621:
        raise NotProved("not set, and this Windows may have switched it on by itself")
    return Judged(value == 1 or (value == 2 and system["build"] >= 22621), f"RunAsPPL {_said(value)}")


def win_credential_guard(row, see) -> Judged | None:
    if _is_dc(see):
        return None         # Microsoft does not support it there
    return Judged(1 in row["running"], "Credential Guard " + ("runs" if 1 in row["running"] else "does not run"))


def win_wdigest(row, see) -> Judged:
    value = _number(row, "wdigest")
    if value is None and see.one("system")["build"] < 9600:
        raise NotProved("this old Windows keeps passwords unless it is told not to")
    return Judged(value in (None, 0), f"UseLogonCredential {_said(value)}")


def win_auto_logon(row, see) -> Judged:
    value = _value(row, "auto_logon")
    stored = row["auto_logon_password.present"]
    if value is not None and str(value) not in ("0", "1", ""):
        raise NotProved("AutoAdminLogon has a value that is not known")
    on = str(value) == "1"
    return Judged(not on and stored is False, f"signs in by itself: {'yes' if on else 'no'}, a password is stored in the registry: {'yes' if stored else 'no'}")


def win_cached_logons(row, see) -> Judged | None:
    if _is_dc(see) or not _yes(see.one("system"), "joined"):
        return None
    value = _number(row, "cached_logons")
    return Judged((10 if value is None else value) <= 4, "not set, which means 10" if value is None else f"the last {value} people")


def win_laps(row, see) -> Judged | None:
    """The first place that has a policy counts, in Microsoft's own order."""
    if _is_dc(see) or not _yes(see.one("system"), "joined"):
        return None
    for name, words in (("laps_csp", "by device management"), ("laps_policy", "by group policy"), ("laps_local", "set locally")):
        if (value := _number(row, name)) is not None:
            return Judged(value in (1, 2), f"BackupDirectory {value}, {words}")
    old = _number(row, "laps_old")
    return Judged(old == 1, "the older Microsoft LAPS" if old == 1 else "no policy for it")


# ---- checks: accounts


def win_admins_everybody(row, see) -> Judged | None:
    if row["sid"] != ADMINS:
        return None
    wide = _wide_members(ADMINS, see)
    return Judged(not wide, f"{', '.join(wide)} is in the group" if wide else "nobody who stands for everybody")


def win_guest(row, see) -> Judged | None:
    return Judged(_yes(row, "disabled"), f"{row['name']} is {'off' if row['disabled'] else 'on'}") if row["sid"].endswith("-501") else None


def win_no_password(row, see) -> Judged | None:
    """The guest account never needs one, and has a check of its own."""
    return None if _yes(row, "disabled") or row["sid"].endswith("-501") else Judged(_yes(row, "needs_password"), "may have an empty password" if not row["needs_password"] else "needs a password")


def win_power_everybody(row, see) -> Judged | None:
    if row["right"] not in POWER:
        return None
    wide = _wide_holders(row)
    return Judged(not wide, f"{', '.join(wide)} may {POWER[row['right']]}" if wide else "no group that holds everybody")


# ---- checks: shares and programs


def _share_open(share, see, words: set[str], wanted: int) -> Judged | None:
    """Both lists have to let everybody through: the one of the share and the one of the folder."""
    if not _is_folder(share) or share["name"].lower() in ("sysvol", "netlogon", "print$"):
        return None         # these three are there for everybody to read
    own, unread = _holding_everybody(see)
    everybody, rows = lambda row: _everybody(row.maybe("sid") or "", row["who"]) or row.maybe("sid") in own, see.all("share_rights", share=share["name"])  # noqa: E731
    if any(row["type"] == "Deny" and row["right"] == "Full" and row.maybe("sid") == "S-1-1-0" for row in rows):
        return Judged(True, "the share turns everybody away")
    allowed = [row for row in rows if row["type"] == "Allow" and row["right"] in words]
    let_in = [row["who"] for row in allowed if everybody(row)]
    if not let_in:
        if any(row.maybe("sid") in unread or not (row.maybe("sid") or row["who"].startswith("S-1-")) for row in allowed):
            raise NotProved("the share names a group about which Windows did not say who it is or who is in it")
        return Judged(True, "the list of the share names no group that holds everybody")
    sddl = see.one("folders", path=share["path"])["sddl"]
    inside = _wide(sddl, wanted, True, own)
    if not inside and unread & {sid for allows, _, bits, sid in entries(sddl) if allows and bits & wanted}:
        raise NotProved("the folder names a group of this computer, and Windows did not say who is in it")
    return Judged(not inside, f"the share lets in {some(let_in)}, the folder {some([own.get(sid, sid) for sid in inside]) if inside else 'nobody of them'}")


def _holding_everybody(see) -> tuple[dict[str, str], frozenset]:
    """SID and name of groups of this computer that hold a group which stands for everybody, and those whose members nobody could read."""
    rows = see.all("members")
    unread = frozenset(row["group_sid"] for row in rows if row.maybe("failed"))
    return {row["group_sid"]: row["group"] for row in rows if row["group_sid"] not in unread and _everybody(row["sid"], row["who"].rpartition("/")[2])}, unread


def win_share_write(share, see) -> Judged | None:
    return _share_open(share, see, {"Full", "Change", "Custom"}, WRITE | TAKE)


def win_share_read(share, see) -> Judged | None:
    return _share_open(share, see, {"Full", "Change", "Custom", "Read"}, READ)


def win_program_writable(row, see) -> Judged:
    """Whoever may write the program, or put another file next to it, gives orders to the account that runs it."""
    if row["path"].startswith(("service ", "task ")):
        raise NotProved(f"Which program does the {row['path']} start? Its line does not show where the name of the program ends, so nobody looked at who may change it. Put the name in quotation marks")
    wide = {"the program": _open_to(row["file"], WRITE | TAKE), "its folder": _open_to(row["folder"], 0x2 | TAKE)}
    bad = [f"{some(who)} may change {what}" for what, who in wide.items() if who]
    return Judged(not bad, "; ".join(bad) or "only administrators may change it")


def win_unquoted(row, see) -> Judged:
    quoted = _yes(row, "quoted")
    return Judged(quoted or " " not in row["path"], row["path"] + (" in quotes" if quoted else ""))


OF_WINDOWS = re.compile(r"(?i)(localsystem|system|localservice|networkservice|local service|network service)$|(nt authority|nt-autorit.t|autorite nt|nt service|iis apppool)\\")


def _person(name: str | None) -> bool:
    """An account with a password that somebody typed in. A managed account ends in $ and changes its password itself."""
    return bool(name) and not OF_WINDOWS.match(name) and not name.endswith("$")


def win_service_person(row, see) -> Judged | None:
    if row["start"] == "Disabled":
        return None
    who = row.maybe("runs_as")
    return Judged(not _person(who), f"runs as {who or 'the system'}")


def win_task_person(row, see) -> Judged | None:
    if row["state"] == "Disabled" or row["logon"] not in ("Password", "InteractiveOrPassword"):
        return None         # without a stored password it only runs while that person is signed in, or as Windows itself
    who = row["user"]
    return Judged(not _person(who), f"runs as {who} with a stored password")


def win_bitlocker(row, see) -> Judged | None:
    """For computers that people carry. A server in a locked room is another matter."""
    if _system(see)["role"] != "client" or row["type"] == 2:
        return None
    if row["protection"] not in (0, 1):
        raise NotProved("Windows does not know the state of this drive")
    return Judged(row["protection"] == 1, "encrypted" if row["protection"] else "not encrypted, or the key lies open on it")


def win_defender(row, see) -> Judged | None:
    """In the two other modes another program looks for harmful files, and Windows says nothing about that one."""
    if row["mode"] in ("Passive Mode", "EDR Block Mode", "SxS Passive Mode"):
        raise NotProved("another program than Defender looks for harmful files here, and nothing is known about it")
    days, live = row["days_old"], _yes(row, "live")
    return Judged(row["mode"] == "Normal" and live and days <= 7, f"mode {row['mode'] or 'none'}, live protection {'on' if live else 'off'}, signatures {'never loaded' if days > 60000 else f'{days} days old'}")


def win_script_logging(row, see) -> Judged:
    value = _number(row, "script_logging")
    return Judged(value == 1, f"EnableScriptBlockLogging {_said(value)}")
