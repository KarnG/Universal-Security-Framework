"""Judges and facts for Microsoft Active Directory. Who may do what stands in the security descriptor of each entry, in bytes that
foreign hands wrote. So the reader of them believes no length, and whatever it does not understand is not proved."""

from __future__ import annotations

import base64
import re
import struct
import uuid
from collections import Counter
from functools import lru_cache
from typing import NamedTuple

from usvaf.readers import Odd, ldif
from usvaf.shared import directory, is_everybody, some
from usvaf.truth import Judged, NotProved

DAY = 86400
IS_AD, IS_LDS = "1.2.840.113556.1.4.800", "1.2.840.113556.1.4.1851"
BINARY = re.compile(r"^(objectSid|sIDHistory|securityIdentifier|nTSecurityDescriptor)::", re.I | re.M)
# userAccountControl, as [MS-ADTS] 2.2.16 lists it
OFF, NO_PASSWORD, REVERSIBLE, ENDLESS, ANY_DELEGATION, NO_PREAUTH, A_DC, A_READ_ONLY_DC = 0x2, 0x20, 0x80, 0x10000, 0x80000, 0x400000, 0x2000, 0x4000000
PERSON = "805306368"      # sAMAccountType of a person. Computers and trusts have the next two numbers


# ---- answers to rows


def entries(raw: str) -> list[dict]:
    """Like `ldif`, but SIDs and security descriptors stay in base64: they are bytes, and no text."""
    return ldif(BINARY.sub(r"\1:", raw))


read_entries = entries


def read_root(raw: str) -> list[dict]:
    """The domain that this server answers for. Another directory, or the small one without a domain, is not for us."""
    found = entries(raw)
    if len(found) != 1:
        raise Odd("the server does not describe itself")
    a = found[0]["a"]
    if IS_AD not in a.get("supportedcapabilities", ()) or IS_LDS in a.get("supportedcapabilities", ()):
        raise Odd("this is no Active Directory domain controller")
    if not a.get("defaultnamingcontext") or not a.get("configurationnamingcontext"):
        raise Odd("the server does not say which domain it holds")
    return [{"base": a["defaultnamingcontext"][0], "config": a["configurationnamingcontext"][0]}]


# ---- one entry


def _values(row, name: str) -> list[str]:
    return row.maybe(f"a.{name}") or []


def _text(row, name: str) -> str:
    return row[f"a.{name}"][0]


def _whole(text: str, name: str) -> int:
    if not re.fullmatch(r"-?[0-9]{1,20}", text):
        raise NotProved(f"{name} is no number")
    return int(text)


def _number(row, name: str) -> int:
    return _whole(_text(row, name), name)


def _perhaps(row, name: str) -> int | None:
    return _whole(_values(row, name)[0], name) if _values(row, name) else None


def _dn(text: str) -> str:
    return text.lower()


def _above(dn: str) -> list[str]:
    """All entries above this one, the nearest first."""
    out = []
    while found := re.search(r"(?<!\\),", dn):
        dn = dn[found.end():]
        out.append(dn)
    return out


def _name(row) -> str:
    """Small letters, because Windows does not care and Linux computers in a domain show names that way."""
    return _text(row, "samaccountname").lower()


def _realm(row) -> str:
    return directory(row["asked_for.base"])


def _is_person(row) -> bool:
    return _text(row, "samaccounttype") == PERSON


def _is_dc(row) -> bool:
    return bool(_number(row, "useraccountcontrol") & (A_DC | A_READ_ONLY_DC))


def _seconds(ticks: int) -> int:
    """Windows counts 100 nanoseconds since 1601."""
    return ticks // 10_000_000 - 11_644_473_600


def _now(see) -> int:
    return see.one("target")["now"]


def _active(row, see) -> bool:
    ends = _number(row, "accountexpires")
    return not _number(row, "useraccountcontrol") & OFF and (ends in (0, 2**63 - 1) or _seconds(ends) > _now(see))


# ---- SIDs and security descriptors, [MS-DTYP] 2.4


def _bytes(text: str) -> bytes:
    try:
        return base64.b64decode(text, validate=True)
    except ValueError:
        raise NotProved("a security descriptor or a SID is not written in base64") from None


def _sid_at(data: bytes, at: int) -> tuple[str, int]:
    """The SID at this place, and where it ends."""
    if at + 8 > len(data) or data[at] != 1 or data[at + 1] > 15 or at + 8 + 4 * data[at + 1] > len(data):
        raise NotProved("a SID is cut off or has an unknown form")
    end = at + 8 + 4 * data[at + 1]
    parts = struct.unpack(f"<{data[at + 1]}I", data[at + 8:end])
    return "-".join(["S-1", str(int.from_bytes(data[at + 2:at + 8], "big")), *map(str, parts)]), end


@lru_cache(maxsize=200_000)
def sid_of(text: str) -> str:
    data = _bytes(text)
    sid, end = _sid_at(data, 0)
    if end != len(data):
        raise NotProved("a SID has more bytes than it says")
    return sid


class Ace(NamedTuple):
    allow: bool
    flags: int
    mask: int
    what: str          # the attribute, set of attributes or extended right that it is limited to
    child: str         # the class of entries that it is limited to
    sid: str


class Rights(NamedTuple):
    owner: str
    aces: tuple[Ace, ...]
    everybody: bool    # there is no list at all, which lets everybody do everything
    closed: bool       # takes nothing from the entries above it


ALLOW, DENY = {0, 5, 9, 11}, {1, 6, 10, 12}      # the last two of each have a condition; whoever fulfils it has the right
WITH_GUIDS = {5, 6, 11, 12}
INHERIT_ONLY, INHERITED = 0x08, 0x10


def _ace(data: bytes, at: int, end: int) -> tuple[Ace, int]:
    if at + 8 > end:
        raise NotProved("a list of rights is cut off")
    kind, flags, size, mask = struct.unpack_from("<BBHI", data, at)
    stop, here = at + size, at + 8
    if kind not in ALLOW | DENY or size < 16 or stop > end:
        raise NotProved("a list of rights has an entry of an unknown form")
    guids = ["", ""]
    if kind in WITH_GUIDS:
        present, here = struct.unpack_from("<I", data, here)[0], here + 4
        for number in (0, 1):
            if present >> number & 1:
                if here + 16 > stop:
                    raise NotProved("an entry of a list of rights is cut off")
                guids[number], here = str(uuid.UUID(bytes_le=data[here:here + 16])), here + 16
    sid, _ = _sid_at(data[:stop], here)
    return Ace(kind in ALLOW, flags, mask, guids[0], guids[1], sid), stop


@lru_cache(maxsize=200_000)
def rights_of(text: str) -> Rights:
    data = _bytes(text)
    if len(data) < 20:
        raise NotProved("a security descriptor is cut off")
    form, _, control, owner, _, _, acl = struct.unpack_from("<BBHIIII", data)
    if form != 1 or not control & 0x8000 or not control & 0x4:
        raise NotProved("a security descriptor came without its list of rights")
    if not owner:
        raise NotProved("a security descriptor came without its owner")
    who, closed = _sid_at(data, owner)[0], bool(control & 0x1000)
    if not acl:
        return Rights(who, (), True, closed)
    if acl + 8 > len(data):
        raise NotProved("a list of rights is cut off")
    form, _, size, count, _ = struct.unpack_from("<BBHHH", data, acl)
    end, at, aces = acl + size, acl + 8, []
    if form not in (2, 4) or size < 8 or end > len(data):
        raise NotProved("a list of rights has an unknown form")
    for _ in range(count):
        ace, at = _ace(data, at, end)
        aces.append(ace)
    return Rights(who, tuple(aces), False, closed)


# ---- what a right is good for

FULL, WRITE_RIGHTS, WRITE_OWNER, WRITE, SELF_WRITE, EXTENDED = 0xF01FF, 0x40000, 0x80000, 0x20, 0x8, 0x100
CLASS = {"user": "bf967aba-0de6-11d0-a285-00aa003049e2", "group": "bf967a9c-0de6-11d0-a285-00aa003049e2", "computer": "bf967a86-0de6-11d0-a285-00aa003049e2",
         "organizationalunit": "bf967aa5-0de6-11d0-a285-00aa003049e2", "domaindns": "19195a5b-6da0-11d0-afd3-00c04fd930c9"}
MEMBER, MEMBERSHIP = "bf9679c0-0de6-11d0-a285-00aa003049e2", "bc0ac240-79a9-11d0-9020-00c04fc2d4cf"
NEW_PASSWORD = "00299570-246d-11d0-a768-00aa006e0529"
COPY, COPY_SECRETS = "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2", "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"
ENROLL, AUTO_ENROLL = "0e10c968-78fb-11d2-90d4-00c04f79dc55", "a05b8cc2-17bc-4802-a710-e7c15ab866a2"
KEYS, OTHER_IDENTITIES, PUBLIC_SET = "5b47d60f-6090-40b2-9f37-2a4de88f3063", "00fbf30c-91fe-11d1-aebc-0000f80367c1", "e48d0154-bcf8-11d1-8702-00c04fb96050"
ACT_FOR_OTHERS, RESTRICTIONS_SET = "3f78c3e5-f79a-46bd-a0b8-9d18116ddc79", "4c164200-20c0-11d0-a768-00aa006e0529"
POLICY_LINK = "f30e3bbe-9ff0-11d1-b603-0000f80367c1"
UID_NUMBER, GID_NUMBER, HOME = "850fcc8f-9c6b-47e1-b671-7c654be4d5b3", "c5b95f0c-ec9e-41c4-849c-b46597ed6696", "bc2dba12-000f-464d-bf1d-0808465d8843"
# Attributes and the sets they belong to ([MS-ADA], attributeSecurityGuid). Whoever writes one of these does not hold the account yet, but gets close to it
SERVICE_NAME, SWITCHES, LOGON_NAME = "f3a64788-5306-11d1-a9c5-0000f80367c1", "bf967a68-0de6-11d0-a285-00aa003049e2", "3e0abfd0-126a-11d0-a060-00aa006c33ed"
OTHER_NAME, TERMINAL = "28630ebb-41d5-11d1-a9c1-0000f80367c1", "bf967a6d-0de6-11d0-a285-00aa003049e2"
LOGON_SCRIPT, PROFILE, WINDOWS_HOME = "bf9679a8-0de6-11d0-a285-00aa003049e2", "bf967a05-0de6-11d0-a285-00aa003049e2", "bf967985-0de6-11d0-a285-00aa003049e2"
FIRST_PROGRAM, FAR_PROFILE = "9201ac6f-1d69-4dfb-802e-d95510109599", "e65c30db-316c-4060-a3a0-387b083f09cd"
LOGON_SET, GENERAL_SET, PASSWORD_READERS = "5f202010-79a5-11d0-9020-00c04fc2d4cf", "59ba2f42-79a2-11d0-9020-00c04fc2d3cf", "888eedd6-ce04-df40-b462-b8a50e41ba38"
NEAR = "near"
# class of the entry -> attribute that may be written -> what that is good for, and its name
WRITES = {
    "user": {KEYS: ("password", "adds a sign-in key"), OTHER_IDENTITIES: ("password", "adds a certificate"), PUBLIC_SET: ("password", "adds a certificate"),
             UID_NUMBER: ("number", "uidNumber"), GID_NUMBER: ("number", "gidNumber"), HOME: ("home", "unixHomeDirectory"),
             SERVICE_NAME: (NEAR, "adds a service name, then tries passwords against its ticket"), SWITCHES: (NEAR, "switches pre-authentication off, then tries passwords"),
             RESTRICTIONS_SET: (NEAR, "switches pre-authentication off, then tries passwords"), LOGON_SCRIPT: (NEAR, "sets the logon script"), PROFILE: (NEAR, "sets the profile folder"),
             WINDOWS_HOME: (NEAR, "sets the home folder"), LOGON_SET: (NEAR, "sets the logon script"), TERMINAL: (NEAR, "sets the first program of a remote desktop"),
             FIRST_PROGRAM: (NEAR, "sets the first program of a remote desktop"), FAR_PROFILE: (NEAR, "sets the profile folder"),
             LOGON_NAME: (NEAR, "renames the account"), GENERAL_SET: (NEAR, "renames the account"), OTHER_NAME: (NEAR, "renames the account")},
    "group": {MEMBER: ("group", "WriteMember"), MEMBERSHIP: ("group", "WriteMember"), LOGON_NAME: (NEAR, "renames the group"), GENERAL_SET: (NEAR, "renames the group")},
    "organizationalunit": {POLICY_LINK: ("write", "links a policy")},
    "domaindns": {POLICY_LINK: ("write", "links a policy")},
    "computer": {KEYS: ("computer", "adds a sign-in key"), ACT_FOR_OTHERS: ("computer", "resource based delegation"), RESTRICTIONS_SET: ("computer", "resource based delegation"),
                 PASSWORD_READERS: ("computer", "says who may read the password of the service account")},
}      # a validated write of service names counts for computers only ([MS-ADTS] 3.1.1.5.3.1.1.4), so it is nothing on a person
ALL_OF = {"user": ("password", "number", "home"), "group": ("group",), "computer": ("computer",)}


def kind_of(row) -> str:
    """What the entry is for us. A computer is also of the class user."""
    names = {name.lower() for name in row["a.objectclass"]}
    return next((kind for kind in ("computer", "group", "user", "organizationalunit", "domaindns", "pkicertificatetemplate", "grouppolicycontainer") if kind in names), "container")


def _one_right(ace: Ace, mask: int, kind: str) -> list[tuple[str, str]]:
    """What one entry of the list lets somebody do. `all` stands for: gives oneself every right on the entry."""
    if mask & 0x10000000:
        mask |= FULL
    if mask & 0x40000000:
        mask |= WRITE | SELF_WRITE
    if not ace.what or ace.what == CLASS.get(kind):
        if mask & FULL == FULL:
            return [("all", "GenericAll")]
        out = [("all", name) for bit, name in ((WRITE_RIGHTS, "WriteDACL"), (WRITE_OWNER, "WriteOwner")) if mask & bit]
        if mask & WRITE:
            out += [(good, "GenericWrite") for good in ALL_OF.get(kind, ("write",))]
        if mask & SELF_WRITE and kind == "group":
            out.append(("group", "AddSelf"))
        if mask & EXTENDED:
            out += [(ALL_OF[kind][0], "AllExtendedRights")] if kind in ("user", "computer") else [(ENROLL, "AllExtendedRights"), (COPY, "AllExtendedRights"), (COPY_SECRETS, "AllExtendedRights")]
        return out
    out = []
    if mask & WRITE and ace.what in WRITES.get(kind, {}):
        out.append(WRITES[kind][ace.what])
    if mask & SELF_WRITE and kind == "group" and ace.what == MEMBER:
        out.append(("group", "AddSelf"))
    if mask & EXTENDED:
        out += [(ALL_OF[kind][0], "ForceChangePassword")] if kind in ("user", "computer") and ace.what == NEW_PASSWORD else [(ace.what, "extended right")]
    return out


@lru_cache(maxsize=200_000)
def powers(text: str, kind: str) -> tuple[tuple[str, str, str], ...]:
    """(SID, good for, name of the right) for everybody who may change this entry. A refusal counts when it stands before the
    permission and names the same SID or everybody. One for another group is not subtracted, so the answer is rather too long."""
    rights = rights_of(text)
    if rights.everybody:
        return (("S-1-1-0", "all", "there is no list of rights"),)
    aces = [ace for ace in rights.aces if not ace.flags & INHERIT_ONLY and not (ace.flags & INHERITED and ace.child and ace.child != CLASS.get(kind) and not (kind == "computer" and ace.child == CLASS["user"]))]
    found, refused = {}, []
    if not any(ace.sid == "S-1-3-4" for ace in aces):      # an entry for "owner rights" takes from the owner what owners have by nature
        found[rights.owner, "all", "Owner"] = None
    for ace in aces:
        if not ace.allow:
            refused.append(ace)
            continue
        mask = ace.mask
        for no in refused:
            if (no.sid == ace.sid or no.sid in ("S-1-1-0", "S-1-5-11")) and no.what in ("", ace.what):
                mask &= ~no.mask
        found.update(dict.fromkeys((rights.owner if ace.sid == "S-1-3-4" else ace.sid, *one) for one in _one_right(ace, mask, kind)))
    return tuple(found)


# ---- who somebody is

WELL_KNOWN = {"S-1-1-0": "Everyone", "S-1-5-7": "Anonymous", "S-1-5-11": "Authenticated Users", "S-1-5-32-545": "Users", "S-1-5-18": "SYSTEM", "S-1-5-9": "Enterprise Domain Controllers"}
NOBODY = {"S-1-5-18", "S-1-5-9", "S-1-3-0", "S-1-3-1", "S-1-5-10", "S-1-5-17", "S-1-5-19", "S-1-5-20"}      # the system, domain controllers, the creator, the entry itself, services
BY_NAME = {"everyone": "S-1-1-0", "anonymous logon": "S-1-5-7", "authenticated users": "S-1-5-11", "interactive": "S-1-5-4", "network": "S-1-5-2", "enterprise domain controllers": "S-1-5-9", "iusr": "S-1-5-17"}
ADMINS = ("-512", "-519", "-518")                    # Domain Admins, Enterprise Admins, Schema Admins
MACHINES = ("-516", "-521", "-498")                  # domain controllers
HELPERS = {"548": "Account Operators", "549": "Server Operators", "550": "Print Operators", "551": "Backup Operators"}
KEY_ADMINS = ("-526", "-527")


class People(NamedTuple):
    by_sid: dict[str, tuple[str, str]]       # SID -> name, kind
    by_dn: dict[str, str]                    # DN -> SID
    inside: dict[str, set[str]]              # SID of a group -> SIDs that are directly in it
    odd: dict[str, int]                      # SID of a group -> members that nobody can name
    hidden: list[str]                        # why not everybody is in here


def _in_domain(sid: str, ends: tuple[str, ...]) -> bool:
    return sid.startswith("S-1-5-21-") and sid.endswith(ends)


def _foreign(dn: str) -> str:
    """The SID of a member that has no entry of its own in this domain. The few that every Windows knows may stand there by name."""
    found = re.match(r"cn=(s-1-[0-9-]+),cn=foreignsecurityprincipals,", dn)
    known = re.match(r"cn=([a-z ]+),cn=wellknown security principals,cn=configuration,", dn)
    return found[1].upper() if found else BY_NAME.get(known[1], "") if known else ""


@lru_cache(maxsize=2)
def people(see) -> People:
    """Everybody whom the directory shows, complete or not."""
    out = People({}, {}, {}, Counter(), [])
    rows = []
    for table, kind in (("groups", "group"), ("accounts", "account")):
        for row in see.some(table):
            try:
                sid, first = sid_of(_text(row, "objectsid")), _text(row, "primarygroupid") if kind == "account" else ""
                out.by_sid[sid], out.by_dn[_dn(row["dn"])] = (_name(row), kind), sid
            except NotProved as why:
                out.hidden.append(str(why))
                continue
            rows.append((row, sid, kind))
            out.inside.setdefault(sid if kind == "group" else f"{sid.rpartition('-')[0]}-{first}", set()).update([sid] if first else [])
    for row, sid, kind in rows:
        for dn in _values(row, "member") if kind == "group" else ():
            if member := out.by_dn.get(_dn(dn)) or _foreign(_dn(dn)):
                out.inside[sid].add(member)
            else:
                out.odd[sid] += 1
        for dn in _values(row, "memberof"):      # the other side of the same thing, for a group whose list is not shown
            if group := out.by_dn.get(_dn(dn)):
                out.inside[group].add(sid)
        for text in _values(row, "sidhistory"):      # an old SID counts at every sign-in as if the account still had it
            if (old := sid_of(text)) in out.inside:
                out.inside[old].add(sid)
    return out


def within(see, tops: tuple[str, ...]) -> set[str]:
    """These groups and everything inside them, also when they form a circle."""
    inside, seen, todo = people(see).inside, set(), list(tops)
    while todo:
        if (sid := todo.pop()) not in seen:
            seen.add(sid)
            todo += inside.get(sid, ())
    return seen


@lru_cache(maxsize=2)
def _tops(see) -> tuple[str, ...]:
    return ("S-1-5-32-544", *(sid for sid in people(see).by_sid if _in_domain(sid, ADMINS)))


@lru_cache(maxsize=2)
def rulers(see) -> set[str]:
    """SIDs of all who administer the domain, groups and accounts."""
    found = within(see, _tops(see))
    if not any(people(see).by_sid.get(sid, ("", ""))[1] == "account" for sid in found):
        raise NotProved("nobody was seen in the groups of administrators, so their members are hidden from this account")
    return found


@lru_cache(maxsize=2)
def everyone_read(see) -> None:
    """Raises when a list is not complete: who is no administrator can only be said when all of them were seen."""
    if not see.all("groups") or not see.all("accounts"):
        raise NotProved("no accounts or no groups were read")
    if people(see).hidden:
        raise NotProved(f"not every account and group shows who it is: {people(see).hidden[0]}")


def label(see, sid: str) -> str:
    return people(see).by_sid.get(sid, (WELL_KNOWN.get(sid, sid),))[0]


def _insider(see, sid: str) -> bool:
    return sid in NOBODY or sid in rulers(see) or _in_domain(sid, (*ADMINS, *MACHINES))


def _by_default(sid: str) -> bool:
    """Groups that have this right from the first day on. They are judged by who sits in them, see AD-OPERATORS."""
    return sid.removeprefix("S-1-5-32-") in HELPERS or _in_domain(sid, KEY_ADMINS)


def outsiders(row, see, kind: str, of: tuple[str, ...] = ()) -> list[str]:
    """Who may change this entry without being an administrator of the domain."""
    found: dict[str, str] = {}
    for sid, good, how in powers(_text(row, "ntsecuritydescriptor"), kind):
        if (not of or good in of) and not _insider(see, sid) and not _by_default(sid) and not _is_left_over(see, sid):
            found.setdefault(sid, how)
    return [f"{label(see, sid)} ({how})" for sid, how in found.items()]


# ---- facts: accounts and groups


def fact_account(row, see) -> dict:
    person, shell = _is_person(row), _values(row, "loginshell")
    login = not shell or not shell[0].endswith(("/nologin", "/false"))
    return {"realm": _realm(row), "name": _name(row), "sid": sid_of(_text(row, "objectsid")), "uid": _perhaps(row, "uidnumber"), "gid": _perhaps(row, "gidnumber"),
            "active": _active(row, see), "person": person, "shell": login if person else False}


def fact_group(row, see) -> dict:
    return {"realm": _realm(row), "name": _name(row), "sid": sid_of(_text(row, "objectsid")), "gid": _perhaps(row, "gidnumber")}


EVERY_ACCOUNT = "authenticated users"      # no entry of the directory, but it sits in groups like one


def fact_group_everybody(row, see) -> dict:
    return {"realm": directory(row["base"]), "name": EVERY_ACCOUNT, "sid": "S-1-5-11"}


def fact_member_everybody(row, see) -> dict | None:
    return {"realm": _realm(row), "group": EVERY_ACCOUNT, "who": _name(row), "kind": "account"} if _active(row, see) else None


def fact_member(row, see) -> list[dict]:
    known, sid = people(see), sid_of(_text(row, "objectsid"))
    here = {"realm": _realm(row), "group": _name(row)}
    out = []
    for member in sorted(known.inside.get(sid, ())):
        if member in ("S-1-1-0", "S-1-5-11", "S-1-5-7", "S-1-5-4", "S-1-5-2"):      # the last two: whoever signs in
            out.append({**here, "who": EVERY_ACCOUNT, "kind": "group"})
        elif member not in NOBODY:
            name, kind = known.by_sid.get(member, (member, "either"))
            out.append({**here, "who": name, "kind": kind})
    if known.odd[sid]:
        out.append({**here, "gap": f"{known.odd[sid]} members are entries that were not read, such as those of another domain"})
    return out


# ---- facts: who may change whom


def _who(see, sid: str) -> tuple[str, str]:
    if is_everybody(sid) and not _in_domain(sid, ("-513", "-514", "-515")):
        return "everyone", "everyone"
    return people(see).by_sid.get(sid, (sid, "either"))


def _is_left_over(see, sid: str) -> bool:
    """A SID of this domain without an entry: its account was deleted, and no other one ever gets it. Old lists are full of them."""
    known, home = people(see).by_sid, sid.rpartition("-")[0]
    return sid not in known and (home == "S-1-5-32" or f"{home}-502" in known) and not is_everybody(sid)      # 502 is krbtgt, which every domain has


def _nobody(see, sid: str) -> bool:
    return sid in NOBODY or _in_domain(sid, MACHINES) or _is_left_over(see, sid)


@lru_cache(maxsize=2)
def _false_names(see) -> tuple[dict[str, list[str]], int]:
    """Template -> the SIDs that get a certificate in any name with it. And how many templates could not be read."""
    out, odd = {}, 0
    for row in see.some("templates"):
        try:
            if _is_offered(row, see) and _signs_in(row) and _names_others(row) and not _is_checked(row):
                out[row["a.cn"][0]] = [sid for sid, good, _ in powers(_text(row, "ntsecuritydescriptor"), "pkicertificatetemplate") if good in ("all", ENROLL, AUTO_ENROLL)]
        except NotProved:
            odd += 1
    return out, odd


class Entry(NamedTuple):
    dn: str
    kind: str
    name: str                                   # of an account or a group
    closed: bool
    powers: tuple[tuple[str, str, str], ...]


@lru_cache(maxsize=2)
def _entries(see) -> tuple[list[Entry], int]:
    """All entries with their rights, computers left out, and how many could not be read. One odd entry does not hide the others."""
    out, odd = [], 0
    for row in see.some("rights"):
        try:
            if (kind := kind_of(row)) != "computer":
                text = _text(row, "ntsecuritydescriptor")
                out.append(Entry(_dn(row["dn"]), kind, _name(row) if kind in ("user", "group") else "", rights_of(text).closed, powers(text, kind)))
        except NotProved:
            odd += 1
    return out, odd


@lru_cache(maxsize=2)
def masters(see) -> dict[str, str]:
    """SIDs that can make themselves administrators of the whole domain, and how."""
    out: dict[str, str] = {}
    for row in see.some("domain"):
        copies: dict[str, set[str]] = {}
        for sid, good, how in powers(_text(row, "ntsecuritydescriptor"), "domaindns"):
            copies.setdefault(sid, set()).add(good)
            if good == "all":
                out.setdefault(sid, f"{how} on the domain")
        out |= {sid: "copies all password hashes" for sid, good in copies.items() if {COPY, COPY_SECRETS} <= good and sid not in out}
    for entry in _entries(see)[0]:
        if entry.dn.startswith("cn=adminsdholder,cn=system,"):
            for sid, good, how in entry.powers:
                if good == "all":
                    out.setdefault(sid, f"{how} on AdminSDHolder, which hands its rights to all administrators")
    out |= {sid: "administrators of the domain" for sid in _tops(see) if sid not in out}
    for name, sids in _false_names(see)[0].items():
        for sid in sids:
            out.setdefault(sid, f"asks for a certificate in the name of anybody with the template {name}")
    return {sid: how for sid, how in out.items() if not _nobody(see, sid)}


MOST_NAMES = 100      # for one group and one kind of change; the rest is one row that says how many more


def _below(see) -> dict[str, list[tuple[str, str]]]:
    """Entry -> the people and groups below it that take over its rights: (kind, name)."""
    entries_ = _entries(see)[0]
    closed = {entry.dn for entry in entries_ if entry.closed}
    out: dict[str, list[tuple[str, str]]] = {}
    for entry in entries_:
        if entry.name and not entry.closed:
            for above in _above(entry.dn):
                out.setdefault(above, []).append((entry.kind, entry.name))
                if above in closed:
                    break
    return out


def _is_off(row, see) -> bool:
    try:
        return not _active(row, see)
    except NotProved:
        return False


def _changes(see) -> dict[tuple[str, str], dict[tuple[str, str], str]]:
    """(who, kind) -> (what, name) -> how, for all who do not rule the domain anyway. `near` is no change of the account, but a way that may lead to it."""
    top, below = masters(see), _below(see)
    asleep = {_name(row) for row in see.some("accounts") if row.maybe("a.samaccountname") and _is_off(row, see)}
    out: dict[tuple[str, str], dict[tuple[str, str], str]] = {}
    for entry in _entries(see)[0]:
        for sid, good, how in entry.powers:
            if sid in top or sid != "S-1-5-10" and _nobody(see, sid):
                continue
            targets = [(entry.kind, entry.name)] if entry.name else below.get(entry.dn, []) if good == "all" else []
            for what, name in targets:
                if name in asleep:
                    continue
                who = (name, "account") if sid == "S-1-5-10" else _who(see, sid)
                for change in ALL_OF[what] if good == "all" else (good,):
                    if (change in ALL_OF[what] or change == NEAR and sid != "S-1-5-10") and (who[0] != name or change != "password"):
                        out.setdefault(who, {}).setdefault((change, name), how if entry.name else f"{how} on {entry.dn[:60]}")
    return out


def fact_may_change(row, see) -> list[dict]:
    """Rows for all who may change an account or a group. Whoever rules the domain gets one row for each kind of change."""
    realm, out = _realm(row), []
    for sid, how in masters(see).items():
        who, kind = _who(see, sid)
        out += [{"realm": realm, "who": who, "kind": kind, "what": what, "name": "*", "how": how} for what in ("password", "group", "number")]
    for (who, kind), found in _changes(see).items():
        near = {name: how for (what, name), how in found.items() if what == NEAR and ("password", name) not in found and ("group", name) not in found}
        found = {one: how for one, how in found.items() if one[0] != NEAR}
        if near:      # a weak password, or the next sign-in of that person, decides whether it works. So it is a question, and no way that is sure
            out.append({"realm": realm, "who": who, "kind": kind, "gap": f"{who} {next(iter(near.values()))}: {some(sorted(near))}. That may lead to the account"})
        count: Counter = Counter()
        for (what, name), how in found.items():
            count[what] += 1
            if count[what] <= MOST_NAMES:
                out.append({"realm": realm, "who": who, "kind": kind, "what": what, "name": name, "how": how})
        out += [{"realm": realm, "who": who, "kind": kind, "what": what, "gap": f"{who} may change {what} of {number - MOST_NAMES} more, which are not listed one by one"} for what, number in count.items() if number > MOST_NAMES]
    for number, what in ((_entries(see)[1], "entries"), (_false_names(see)[1], "certificate templates")):
        out += [{"realm": realm, "gap": f"the rights on {number} {what} are hidden from this account, or have an unknown form"}] if number else []
    try:
        for name in ("rights", "accounts", "groups", "templates", "authorities"):
            see.all(name)
    except NotProved as why:
        out.append({"realm": realm, "gap": str(why)})
    return out


# ---- facts: who rules the computers


def _windows(row) -> bool:
    return any("windows" in system.lower() for system in _values(row, "operatingsystem"))


def _host(row) -> str:
    return (_values(row, "dnshostname") or [_name(row).rstrip("$")])[0].lower()


@lru_cache(maxsize=2)
def _windows_computers(see) -> dict[str, str]:
    """DN and name of all that are in use. An entry that hides one of these is left out here, `runs` says so."""
    out = {}
    for row in see.some("accounts"):
        try:
            if not _is_person(row) and _windows(row) and _active(row, see):
                out[_dn(row["dn"])] = _host(row)
        except NotProved:
            continue
    return out


def fact_admin(row, see) -> list[dict]:
    """Of the domain itself. The operators may sign in on a domain controller and get at its disk."""
    known, name = people(see), see.one("target")["name"]
    out = [{"system": name, "who": known.by_sid[sid][0], "kind": "group", "how": "administrators of the domain"} for sid in _tops(see) if sid in known.by_sid]
    for rid, what in HELPERS.items():
        if rid != "548" and (sid := f"S-1-5-32-{rid}") in known.by_sid and known.inside[sid]:
            out.append({"system": name, "who": known.by_sid[sid][0], "kind": "group", "how": f"{what} get at the disk of a domain controller"})
    return out


def fact_runs(row, see) -> dict:
    """Domain administrators are administrators of every Windows computer that is in the domain, and set its policies."""
    hosts = sorted({_host(one) for one in see.all("accounts") if not _is_person(one) and _windows(one) and _active(one, see)})
    return {"system": see.one("target")["name"], "kind": "configuration", "hosts": hosts}


def fact_admin_computer(row, see) -> list[dict]:
    """Whoever may write the entry of a Windows computer lets an account of their own act there for an administrator."""
    if kind_of(row) != "computer" or not (host := _windows_computers(see).get(_dn(row["dn"]))):
        return []
    out = {}
    for sid, good, how in powers(_text(row, "ntsecuritydescriptor"), "computer"):
        if good in ("all", "computer") and sid not in masters(see) and not _nobody(see, sid):
            out.setdefault(_who(see, sid), how)
    return [{"system": host, "who": who, "kind": kind, "how": f"{how} on its entry in the directory"} for (who, kind), how in out.items()]


def _linked(row, see) -> list[str]:
    """The Windows computers that follow this policy, through a link that is switched on. Links at sites are not read."""
    mark = re.compile(r"\[ldap://" + re.escape(_dn(row["dn"])) + r";[02]\]")
    places = {_dn(one["dn"]) for name in ("domain", "rights") for one in see.some(name) if any(mark.search(link.lower()) for link in _values(one, "gplink"))}
    return sorted({host for dn, host in _windows_computers(see).items() if places & set(_above(dn))}) if places else []


def _policy(row, see) -> tuple[str, list[str]] | None:
    if kind_of(row) != "grouppolicycontainer" or not (hosts := _linked(row, see)):
        return None
    return f"policy {(_values(row, 'displayname') or [row['dn']])[0]}", hosts


def fact_runs_policy(row, see) -> dict | None:
    """A group policy starts programs as the system on every computer that follows it."""
    found = _policy(row, see)
    return {"system": found[0], "kind": "configuration", "hosts": found[1]} if found else None


def fact_admin_policy(row, see) -> list[dict]:
    if not (found := _policy(row, see)):
        return []
    out = {}
    for sid, good, how in powers(_text(row, "ntsecuritydescriptor"), "grouppolicycontainer"):
        if good in ("all", "write") and not _nobody(see, sid):
            out.setdefault(_who(see, sid), how)
    return [{"system": found[0], "who": who, "kind": kind, "how": f"{how} on the policy"} for (who, kind), how in out.items()]


# ---- checks: accounts


def _account(row, see) -> int | None:
    """The switches of an account that is in use, for people and services."""
    return _number(row, "useraccountcontrol") if _active(row, see) else None


def _age(row, see, name: str = "pwdlastset") -> int:
    ticks = _number(row, name)
    if ticks <= 0:
        raise NotProved(f"{name} says never")
    days = (_now(see) - _seconds(ticks)) // DAY
    if days < -1:
        raise NotProved(f"{name} lies in the future, so a clock is wrong")
    return max(days, 0)


def ad_roast(row, see) -> Judged | None:
    if not _is_person(row) or _account(row, see) is None or not row.maybe("a.serviceprincipalname"):
        return None
    types, age = _perhaps(row, "msds-supportedencryptiontypes") or 0, _age(row, see)
    weak, named = types & 0x7, types & 0x18      # the other bits say nothing about tickets. 0x20 is AES for session keys only (KB5021131)
    seen = "allows DES or RC4" if weak else "only AES" if named else "takes whatever the domain controller has as its default, which was RC4 before April 2026"
    return Judged(not weak and bool(named) and age <= 365, f"{seen}, password {age} days old")


def ad_no_preauth(row, see) -> Judged | None:
    flags = _account(row, see)
    return None if flags is None else Judged(not flags & NO_PREAUTH, "gives a crackable answer to anybody who asks" if flags & NO_PREAUTH else "asks first")


def ad_delegate_any(row, see) -> Judged | None:
    flags = _account(row, see)
    if flags is None or flags & (A_DC | A_READ_ONLY_DC):
        return None
    return Judged(not flags & ANY_DELEGATION, "keeps the tickets of everybody who connects" if flags & ANY_DELEGATION else "keeps no tickets")


def ad_reversible(row, see) -> Judged | None:
    flags = _account(row, see)
    return None if flags is None else Judged(not flags & REVERSIBLE, "stored so that it can be read back" if flags & REVERSIBLE else "stored as a hash")


def ad_no_password(row, see) -> Judged | None:
    flags = _account(row, see)
    return None if flags is None or not _is_person(row) else Judged(not flags & NO_PASSWORD, "may have an empty password" if flags & NO_PASSWORD else "needs a password")


def ad_krbtgt_old(row, see) -> Judged | None:
    if _name(row) != "krbtgt":
        return None
    age = _age(row, see)
    return Judged(age <= 180, f"last changed {age} days ago")


def ad_uid_zero(row, see) -> Judged | None:
    number = _perhaps(row, "uidnumber")
    return None if number is None else Judged(number != 0, f"user number {number}")


def ad_sid_history(row, see) -> Judged:
    own = sid_of(_text(row, "objectsid")).rpartition("-")[0]
    old = [sid_of(text) for text in _values(row, "sidhistory")]
    bad = [sid for sid in old if sid.startswith(own + "-") or sid.startswith("S-1-5-32-") or _in_domain(sid, ("-500", "-502", *ADMINS, *MACHINES))]
    return Judged(not bad, f"also carries {some([label(see, sid) for sid in bad])}" if bad else f"{len(old)} old SIDs")


# ---- checks: administrators


def admins(row, see) -> dict | None:
    """Accounts in use that administer the domain, also through groups in groups."""
    everyone_read(see)
    sid = sid_of(_text(row, "objectsid"))
    if sid not in rulers(see) or not _is_person(row) or not _active(row, see):
        return None
    own = sid.rpartition("-")[0]
    return {"dn": row["dn"], "flags": _number(row, "useraccountcontrol"), "last": _perhaps(row, "lastlogontimestamp") or 0, "made": _text(row, "whencreated"),
            "first": sid.endswith("-500"), "protected": sid in within(see, (f"{own}-525",))}


def ad_admin_endless(row, see) -> Judged:
    return Judged(not row["flags"] & ENDLESS, "the password never ends" if row["flags"] & ENDLESS else "the password ends")


def ad_admin_protected(row, see) -> Judged | None:
    if row["first"]:
        return None      # the first administrator is kept aside for the day when nothing else works
    return Judged(row["protected"], "in Protected Users" if row["protected"] else "not in Protected Users")


def ad_admin_idle(row, see) -> Judged | None:
    if row["first"]:
        return None
    if not row["last"]:
        return Judged(False, f"never signed in, made on {row['made'][:8]}")
    days = (_now(see) - _seconds(row["last"])) // DAY
    return Judged(days <= 90, f"last signed in about {days} days ago")


def ad_operators(row, see) -> Judged | None:
    sid = sid_of(_text(row, "objectsid"))
    if not _by_default(sid):
        return None
    everyone_read(see)
    inside = people(see).inside.get(sid, set())
    return Judged(not inside, f"has {some(sorted(label(see, one) for one in inside))}" if inside else "nobody is in it")


# ---- checks: rules of the domain


def ad_password_short(row, see) -> Judged:
    length = _number(row, "minpwdlength")
    return Judged(length >= 12, f"{length} characters are enough")


def ad_lockout(row, see) -> Judged:
    most = _number(row, "lockoutthreshold")
    return Judged(1 <= most <= 20, f"locks after {most} wrong passwords" if most else "never locks an account")


def ad_machine_quota(row, see) -> Judged:
    most = _number(row, "ms-ds-machineaccountquota")
    return Judged(most == 0, f"every account may add {most} computers" if most else "only administrators add computers")


def ad_open_read(row, see) -> Judged | None:
    if sid_of(_text(row, "objectsid")) != "S-1-5-32-554":
        return None
    bad = sorted({_foreign(_dn(dn)) for dn in _values(row, "member")} & {"S-1-1-0", "S-1-5-7"})
    return Judged(not bad, f"{' and '.join(WELL_KNOWN[sid] for sid in bad)} in Pre-Windows 2000 Compatible Access" if bad else "neither Everyone nor Anonymous is in it")


def ad_laps(row, see) -> Judged | None:
    here = {_dn(one["dn"]): one for one in see.all("accounts") if not _is_person(one) and _active(one, see) and _windows(one) and not _is_dc(one)}
    if not here:
        return None
    without = sorted(set(here) - {_dn(one["dn"]) for one in see.all("laps")})
    return Judged(not without, f"{len(without)} of {len(here)} Windows computers show no date of a changed password: {some([_host(here[dn]) for dn in without])}" if without else f"all {len(here)} Windows computers")


def ad_trust_sid(row, see) -> Judged | None:
    """Whoever is trusted from outside the forest must not bring SIDs of this domain along."""
    way, flags = _number(row, "trustdirection"), _number(row, "trustattributes")
    if not way & 2 or flags & 0x20 or _number(row, "trusttype") not in (1, 2):
        return None      # nobody comes in, or it is a domain of the same forest, where there is no such wall
    open_ = flags & 0x40 if flags & 0x8 else not flags & 0x4
    bad = [text for hit, text in ((open_, "SIDs are not filtered"), (flags & 0x800, "tickets may be passed on")) if hit]
    return Judged(not bad, " and ".join(bad) or "SIDs are filtered")


# ---- checks: rights


@lru_cache(maxsize=2)
def _servers(see) -> set[str]:
    """SIDs of the domain controllers and their groups."""
    return within(see, tuple(sid for sid in people(see).by_sid if _in_domain(sid, MACHINES)))


def _controlled(row, see) -> tuple[str, bool]:
    """The kind of an entry, and whether the whole domain depends on it."""
    kind, dn = kind_of(row), _dn(row["dn"])
    if kind in ("user", "group", "computer"):
        sid = sid_of(_text(row, "objectsid"))
        return kind, sid in rulers(see) or sid in _servers(see)
    return kind, dn.startswith(("cn=adminsdholder,cn=system,", "ou=domain controllers,"))


def ad_copy_hashes(row, see) -> Judged:
    everyone_read(see)
    rights: dict[str, set[str]] = {}
    for sid, good, _ in powers(_text(row, "ntsecuritydescriptor"), "domaindns"):
        rights.setdefault(sid, set()).add(good)
    bad = [label(see, sid) for sid, good in rights.items() if {COPY, COPY_SECRETS} <= good and not _insider(see, sid)]
    return Judged(not bad, f"{some(bad)} may copy all of them" if bad else "only administrators and domain controllers")


def ad_domain_change(row, see) -> Judged:
    everyone_read(see)
    bad = outsiders(row, see, "domaindns", ("all", "write"))
    return Judged(not bad, some(bad) or "only administrators")


def ad_admin_change(row, see) -> Judged | None:
    everyone_read(see)
    kind, top = _controlled(row, see)
    if not top:
        return None
    bad = outsiders(row, see, kind, ("all", "write", "password", "group", "computer", NEAR))
    return Judged(not bad, some(bad) or "only administrators")


def ad_everybody_change(row, see) -> Judged | None:
    kind = kind_of(row)
    bad = sorted({f"{label(see, sid)} ({how})" for sid, good, how in powers(_text(row, "ntsecuritydescriptor"), kind) if is_everybody(sid) and good in ("all", "write", "password", "group", "computer", "number", "home", NEAR)})
    return Judged(not bad, some(bad) or "not everybody")


def ad_computer_take(row, see) -> Judged | None:
    if kind_of(row) != "computer":
        return None
    everyone_read(see)
    known = people(see).by_sid
    bad = [f"{label(see, sid)} ({how})" for sid, good, how in powers(_text(row, "ntsecuritydescriptor"), "computer")
           if good in ("all", "computer") and not _insider(see, sid) and known.get(sid, ("", ""))[1] == "account"]
    return Judged(not bad, some(sorted(set(bad))) or "no single account")


def ad_policy_change(row, see) -> Judged | None:
    if kind_of(row) != "grouppolicycontainer":
        return None
    everyone_read(see)
    bad = outsiders(row, see, "grouppolicycontainer", ("all", "write"))
    return Judged(not bad, some(bad) or "only administrators")


# ---- checks: certificates. Numbers from [MS-CRTD] 2.26 to 2.28

SIGN_IN = {"1.3.6.1.5.5.7.3.2", "1.3.6.1.5.2.3.4", "1.3.6.1.4.1.311.20.2.2"}      # client, Kerberos client, smart card
ANY_USE, AGENT = "2.5.29.37.0", "1.3.6.1.4.1.311.20.2.1"


def _uses(row) -> set[str]:
    return {*_values(row, "pkiextendedkeyusage"), *_values(row, "mspki-certificate-application-policy")}


def _signs_in(row) -> bool:
    return not _uses(row) or bool(_uses(row) & {*SIGN_IN, ANY_USE})


def _names_others(row) -> bool:
    """The person who asks writes the name (bit 0) or the other names (bit 16) into the certificate."""
    return bool(_number(row, "mspki-certificate-name-flag") & 0x10001)


def _is_checked(row) -> bool:
    """An administrator has to agree, or somebody has to sign the request."""
    return bool(_number(row, "mspki-enrollment-flag") & 0x2) or _number(row, "mspki-ra-signature") > 0


def _is_offered(row, see) -> bool:
    return any(row["a.cn"][0] in _values(one, "certificatetemplates") for one in see.some("authorities"))


def _enrollers(row, see) -> list[str]:
    everyone_read(see)
    return sorted({label(see, sid) for sid, good, _ in powers(_text(row, "ntsecuritydescriptor"), "pkicertificatetemplate") if good in ("all", ENROLL, AUTO_ENROLL) and not _insider(see, sid) and not _is_left_over(see, sid)})


def _certificate(row, see, risk: bool, what: str) -> Judged | None:
    if not _is_offered(row, see):
        see.all("authorities")
        return None
    everyone_read(see)
    who = _enrollers(row, see) if risk and not _is_checked(row) else []
    return Judged(not who, f"{what}, and {some(who)} may ask" if who else "not for ordinary accounts, or somebody has to agree")


def ad_cert_name(row, see) -> Judged | None:
    return _certificate(row, see, _names_others(row) and _signs_in(row), "whoever asks writes the name into the certificate")


def ad_cert_any(row, see) -> Judged | None:
    return _certificate(row, see, not _uses(row) or ANY_USE in _uses(row), "good for every purpose")


def ad_cert_agent(row, see) -> Judged | None:
    return _certificate(row, see, AGENT in _uses(row), "lets its holder ask in the name of others")


def ad_cert_change(row, see) -> Judged:
    everyone_read(see)
    bad = outsiders(row, see, "pkicertificatetemplate", ("all", "write"))
    return Judged(not bad, some(bad) or "only administrators")
