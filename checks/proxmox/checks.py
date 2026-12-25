"""Judges and facts for Proxmox VE. Whoever rules a guest from here reads its disks, whatever the rights inside the guest say."""

from __future__ import annotations

import json
import re
from functools import lru_cache

from usvaf.readers import Odd
from usvaf.shared import directory, some
from usvaf.truth import Judged, NotProved

MAC = re.compile(r"(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}")
CARD, FIXED = re.compile(r"net\d+"), re.compile(r"(?:^|,)ip6?=([0-9a-fA-F.:]+)/\d+")
OWN_REALMS = {"pam", "pve"}                 # accounts that this system knows by itself. All others come from a directory
BY_HAND = {"vncproxy", "vncshell", "spiceproxy", "spiceshell"}      # a person looks at a screen
ENDED = {8: "2026-08", 7: "2024-07", 6: "2022-09", 5: "2020-07", 4: "2018-06"}
ALIVE = {9}


def read_guests(raw: str) -> list[dict]:
    """Virtual machines and containers. Three more fields say which of the next questions fit."""
    try:
        found = json.loads(raw)["data"]
    except (ValueError, KeyError, TypeError, RecursionError):
        raise Odd("no list of guests") from None
    if not isinstance(found, list) or not all(isinstance(one, dict) and one.get("type") in ("qemu", "lxc") for one in found):
        raise Odd("no list of guests")
    return [{**one, "is_machine": one["type"] == "qemu", "is_container": one["type"] == "lxc", "machine_runs": one["type"] == "qemu" and one.get("status") == "running",
             "container_runs": one["type"] == "lxc" and one.get("status") == "running"} for one in found]


def _yes(value) -> bool:
    """Proxmox VE writes yes as 1, "1" or true."""
    if isinstance(value, (bool, int, str)) and str(value).lower() in ("0", "1", "true", "false"):
        return str(value).lower() in ("1", "true")
    raise NotProved(f"{str(value)[:20]} is neither yes nor no")


def _on(value) -> bool:
    """A second factor counts as switched on when the answer does not say anything about it."""
    return value is None or _yes(value)


# ---- who may do what, as PVE::AccessControl::roles decides it


@lru_cache(maxsize=2)
def _rules(see) -> dict[str, list]:
    """path -> its entries."""
    out: dict[str, list] = {}
    for row in see.all("acl"):
        out.setdefault(row["path"], []).append((row["type"], row["ugid"], row["roleid"], _yes(row["propagate"])))
    return out


@lru_cache(maxsize=2)
def _rights(see) -> dict[str, frozenset]:
    return {row["roleid"]: frozenset(row["privs"].split(",")) for row in see.all("roles")}


def _roles(who: str, groups: set[str], path: str, see) -> set[str]:
    """The nearest folder with an entry decides, and there an entry for the person counts before those of the groups."""
    rules, roles = _rules(see), set()
    parts = [part for part in path.split("/") if part]
    for depth in range(len(parts) + 1):
        here = "/" + "/".join(parts[:depth])
        entries = [(kind, name, role) for kind, name, role, down in rules.get(here, ()) if down or depth == len(parts)]
        found = {role for kind, name, role in entries if kind == "user" and name == who} or {role for kind, name, role in entries if kind == "group" and name in groups}
        roles = found or roles
    return set() if "NoAccess" in roles else roles


def _may(who: str, groups: set[str], path: str, see) -> dict[str, frozenset]:
    known, out = _rights(see), {}
    for role in _roles(who, groups, path, see):
        if role not in known:
            raise NotProved(f"the role {role} was not read")
        out[role] = known[role]
    return out


ALONE = {"Permissions.Modify": "may give any right", "VM.GuestAgent.Unrestricted": "runs commands inside", "VM.Monitor": "runs commands inside", "VM.GuestAgent.FileWrite": "writes files inside",
         "VM.GuestAgent.FileRead": "reads files inside", "VM.Config.Disk": "may move the disks to another machine"}
BY_DISC = {"VM.Config.CDROM", "VM.Console", "VM.PowerMgmt"}       # starts the machine from another system


def _holds(roles: dict[str, frozenset]) -> str:
    """Which of these rights are enough to read what is inside. An empty text: none."""
    for right, words in ALONE.items():
        for role, rights in sorted(roles.items()):
            if right in rights:
                return f"role {role}: {words}"
    both = frozenset().union(*roles.values()) if roles else frozenset()
    return f"role {', '.join(sorted(roles))}: may start it from another disk" if BY_DISC <= both else ""


def _why_of(who: str, groups: set[str], guest, see) -> str:
    pool = guest.maybe("pool")
    paths = [f"/vms/{guest['vmid']}"] + ([f"/pool/{pool}"] if pool else [])
    if any("NoAccess" in _named(who, groups, path, see) for path in paths[:1]):
        return ""
    rights: dict[str, frozenset] = {}
    for path in paths:
        rights |= _may(who, groups, path, see)
    return _holds(rights)


def _named(who: str, groups: set[str], path: str, see) -> set[str]:
    """Roles of an entry for this very path."""
    return {role for kind, name, role, _ in _rules(see).get(path, ()) if kind == "user" and name == who or kind == "group" and name in groups}


# ---- tables


def _realm(userid: str) -> str:
    return userid.rpartition("@")[2]


def _in_use(user, see) -> bool:
    expires = user.maybe("expire") or 0
    if not isinstance(expires, (int, str)) or not str(expires).isdigit():
        raise NotProved("the end of an account is no number")
    return _yes(user["enable"]) and not 0 < int(expires) < see.one("target")["now"]


def _second(who: str, see) -> bool | None:
    """None: somebody else decides, the identity provider of an OpenID realm."""
    realm = see.one("domains", realm=_realm(who))
    if realm.maybe("tfa"):
        return True
    if realm["type"] == "openid":
        return None
    return any(entry["type"] != "recovery" and _on(entry.maybe("enable")) for one in see.all("factors") if one["userid"] == who for entry in one["entries"])


def people(user, see) -> dict:
    """One row for each account: which guests it rules, by which role, and what it needs to sign in."""
    who, groups = user["userid"], {name for name in (user.maybe("groups") or "").split(",") if name}
    active, guests = _in_use(user, see), [guest for guest in see.all("guests") if not _yes(guest.maybe("template") or 0)]
    if who == "root@pam":
        everything, held = "root@pam may do everything", [guest["vmid"] for guest in guests]
    else:
        everything = _holds(_may(who, groups, "/", see)) if any(down for _, _, _, down in _rules(see).get("/", ())) else ""
        if not everything and any("User.Modify" in rights for rights in _may(who, groups, "/access/groups", see).values()):
            everything = "may put accounts into every group (User.Modify)"
        why = {guest["vmid"]: _why_of(who, groups, guest, see) for guest in guests}
        held = [vmid for vmid, text in why.items() if text]
        if everything.startswith("may put"):
            held = list(why)
        everything = everything if len(held) == len(guests) else ""
        everything = everything or (next(iter(why.values())) if guests and len(held) == len(guests) else "")
    how = everything or next((why[vmid] for vmid in held), "")
    return {"who": who, "active": active, "guests": held, "all": bool(everything), "how": how, "second": _second(who, see) if held or everything else None, "asked": bool(held or everything)}


def tokens(user, see) -> list[dict]:
    if not _in_use(user, see):
        return []
    return [{"who": user["userid"], "token": token["tokenid"], "own_rights": _yes(token["privsep"])} for token in user.maybe("tokens") or ()]


def cards(guest, see) -> dict | None:
    """The network cards of a guest, as its configuration writes them."""
    if _yes(guest.maybe("template") or 0):
        return None
    config = _config(guest, see)
    found = {name: str(config.maybe(name)).split(",") for name in config if CARD.fullmatch(name)}
    return {"vmid": guest["vmid"], "machine": guest["is_machine"], "count": len(found), "without": sorted(name for name, parts in found.items() if "firewall=1" not in parts)}


def _config(guest, see):
    return see.one("machines" if guest["is_machine"] else "containers", **{"asked_for.vmid": guest["vmid"]})


# ---- facts


def fact_host(version, see) -> dict:
    here = [row for row in see.some("cluster", type="node") if _yes(row["local"])]
    realms = see.all("domains")
    asks = {directory(row.maybe("base_dn") or row.maybe("domain")) for row in see.some("realms") if row["type"] in ("ldap", "ad") and (row.maybe("base_dn") or row.maybe("domain"))}
    return {"host": see.one("target")["name"], "names": [row["name"] for row in here], "addresses": [row["ip"] for row in here if row.maybe("ip")],
            "own_accounts_only": all(row["type"] in OWN_REALMS for row in realms), **({"asks": sorted(asks)} if asks else {})}


def fact_asked(row, see) -> dict | None:
    """The other nodes: this list of administrators is theirs too."""
    return {"way": "hypervisor", "about": row["name"], "state": "asked"} if row["type"] == "node" and not _yes(row["local"]) else None


def fact_account(user, see) -> dict | None:
    if see.one("domains", realm=_realm(user["userid"]))["type"] not in OWN_REALMS:
        return None
    return {"realm": f"host:{see.one('target')['name']}", "name": user["userid"], "active": _in_use(user, see), "shell": False}


def _part(person, see) -> str:
    """Somebody who rules only some guests gets a system of its own, so that the others stay closed."""
    name = see.one("target")["name"]
    return name if person["all"] else f"{name}, the part of {person['who']}"


def fact_admin(person, see) -> dict | None:
    if not person["active"] or not person["asked"]:
        return None
    second = person.maybe("second")
    return {"system": _part(person, see), "who": person["who"], "kind": "account", "how": person["how"], **({"second_factor": second} if second is not None else {})}


@lru_cache(maxsize=2)
def _known(see) -> dict[int, tuple[list[str], str]]:
    """vmid -> every name and address by which others know this guest, and what is missing."""
    out = {}
    for guest in see.all("guests"):
        vmid, name = guest["vmid"], guest.maybe("name")
        found = see.some("machines" if guest["is_machine"] else "containers", **{"asked_for.vmid": vmid})
        macs, addresses = set(), []
        for config in found:
            macs |= {mac.lower() for card in config if CARD.fullmatch(card) for mac in MAC.findall(str(config[card]))}
            addresses += [ip for part in config if CARD.fullmatch(part) or part.startswith("ipconfig") for ip in FIXED.findall(str(config[part]))]
        for card in see.some("agents" if guest["is_machine"] else "addresses", **{"asked_for.vmid": vmid}):
            if (card.maybe("hardware-address") or "").lower() in macs:      # not the bridges that a guest makes for itself
                addresses += [one["ip-address"] for one in card.maybe("ip-addresses") or () if one.maybe("ip-address")]
        addresses = sorted({ip.partition("%")[0] for ip in addresses if not ip.lower().startswith(("127.", "::1", "fe80", "169.254."))})
        out[vmid] = ([*([name] if name else []), *addresses], "" if addresses else str(name or vmid))
    return out


def _holds_rows(system: str, vmids: list[int], see) -> list[dict]:
    known = _known(see)
    here, silent = {"system": system, "kind": "hypervisor"}, [known[vmid][1] for vmid in vmids if known[vmid][1]]
    out = [{**here, "hosts": sorted({name for vmid in vmids for name in known[vmid][0]})}]
    return out + ([{**here, "gap": f"{len(silent)} guests do not say their address, so they are known by name only: {some(silent)}"}] if silent else [])


def _all(see) -> list[int]:
    return [guest["vmid"] for guest in see.all("guests") if not _yes(guest.maybe("template") or 0)]


def fact_runs(version, see) -> list[dict]:
    return _holds_rows(see.one("target")["name"], _all(see), see)


def fact_runs_node(row, see) -> list[dict]:
    """Root on any node of a cluster rules all of it, because the nodes share one configuration."""
    return _holds_rows(row["name"], _all(see), see) if row["type"] == "node" and not _yes(row["local"]) else []


def fact_runs_part(person, see) -> list[dict]:
    return _holds_rows(_part(person, see), person["guests"], see) if person["active"] and person["asked"] and not person["all"] else []


# ---- checks


def pve_admin_password(person, see) -> Judged | None:
    if not person["active"] or not person["asked"]:
        return Judged(True, "rules no guest, or is switched off")
    second = person.maybe("second")
    if second is None:
        raise NotProved("the identity provider decides whether it asks for a second factor")
    return Judged(second, "a second factor" if second else f"a password alone ({person['how']}, {len(person['guests'])} guests)")


def pve_token_full(token, see) -> Judged:
    return Judged(token["own_rights"], "rights of its own" if token["own_rights"] else f"all rights of {token['who']}")


def pve_root_daily(task, see) -> Judged:
    bad = task["user"] == "root@pam" and task["type"] in BY_HAND
    return Judged(not bad, f"{task['type']} by root@pam" if bad else "no work by hand as root@pam")


def pve_firewall_off(row, see) -> Judged:
    on = _yes(row.maybe("enable") or 0)
    return Judged(on, "on" if on else "off for the whole cluster")


def pve_guest_open(guest, see) -> Judged | None:
    if not _yes(see.one("firewall").maybe("enable") or 0) or not guest["count"]:
        return None
    options = see.one("machine_fw" if guest["machine"] else "container_fw", **{"asked_for.vmid": guest["vmid"]})
    if not _yes(options.maybe("enable") or 0):
        return Judged(False, "the firewall of this guest is off")
    return Judged(not guest["without"], f"no firewall on {some(guest['without'])}" if guest["without"] else "on for every card")


def pve_backup_plain(storage, see) -> Judged:
    kinds = storage["content"].split(",")
    if "backup" not in kinds or _yes(storage.maybe("disable") or 0):
        return Judged(True, "holds no backups")
    if storage["type"] != "pbs":
        return Judged(False, f"backups on {storage['type']}, which are never encrypted")
    locked = bool(storage.maybe("encryption-key"))
    return Judged(locked, "encrypted before they leave" if locked else "the backup server can read them")


def pve_not_backed_up(guest, see) -> Judged | None:
    known = see.one("guests", vmid=guest["vmid"])
    return None if _yes(known.maybe("template") or 0) else Judged(False, f"{guest.maybe('name') or guest['vmid']} is in no backup job")


def pve_container_root(config, see) -> Judged:
    own = _yes(config.maybe("unprivileged") or 0)
    return Judged(own, "unprivileged" if own else "privileged")


def pve_out_of_support(version, see) -> Judged:
    release = version["release"]
    major = int(release.partition(".")[0])
    if major in ENDED and see.one("target")["today"][:7] > ENDED[major]:
        return Judged(False, f"version {release}, no repairs since {ENDED[major]}")
    if major not in ALIVE and major not in ENDED:
        raise NotProved(f"it is not known here until when version {major} is looked after")
    return Judged(True, f"version {release}")
