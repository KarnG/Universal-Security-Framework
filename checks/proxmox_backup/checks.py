"""Judges and facts for Proxmox Backup Server. Whoever may read all backups needs no right on any folder, and whoever may delete them decides what is left after an attack."""

from __future__ import annotations

import json
import re
from functools import lru_cache

from usvaf.readers import Odd
from usvaf.shared import some
from usvaf.truth import Judged, NotProved

DAY = 86_400
OWN_REALMS = {"pam", "pbs"}                 # accounts that this server knows by itself. All others come from a directory
HOST = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?")
ENDED = {3: "2026-08", 2: "2024-07", 1: "2022-07"}
ALIVE = {4}
LAST_HOLE = 16                              # 4.2.16-3 repaired the newest one. The API does not tell the number behind the dash
HOLES = {8: "a user of one datastore reads others through a sync job (PSA-2026-00057)", 9: "a client may drive out good backups with false ones (PSA-2026-00086)",
         12: "somebody with few rights may take over an API token with many (PSA-2026-00116)", 15: "the second factor of root@pam can be taken off (PSA-2026-00126)", 16: "a PAM account without a password lets anybody in (PSA-2026-00140)"}


def _data(raw: str, kind: type):
    try:
        found = json.loads(raw)["data"]
    except (ValueError, KeyError, TypeError, RecursionError):
        raise Odd("no `data` in the answer") from None
    if not isinstance(found, kind):
        raise Odd("`data` has another form")
    return found


def read_mine(raw: str) -> list[dict]:
    """The rights of the account that asks: one row for each path. `down` are those that also hold below."""
    found = _data(raw, dict)
    if not all(isinstance(rights, dict) for rights in found.values()):
        raise Odd("a path without its rights")
    return [{"path": path, "rights": sorted(rights), "down": sorted(name for name, down in rights.items() if down in (True, 1))} for path, rights in found.items()]


def read_spaces(raw: str) -> list[dict]:
    """The namespaces of a datastore. The top one has no name and is asked by another question."""
    found = _data(raw, list)
    if not all(isinstance(one, dict) and isinstance(one.get("ns"), str) for one in found):
        raise Odd("a namespace without its name")
    return [{**one, "deeper": one["ns"] != ""} for one in found]


def _yes(value) -> bool:
    if value in (True, False, 0, 1):
        return bool(value)
    raise NotProved(f"{str(value)[:20]} is neither yes nor no")


# ---- a list leaves out, without a word, what the asking account may not see. So its own rights are looked up first


def _inherits(see, path: str, right: str) -> bool:
    known = {row["path"]: row for row in see.all("mine")}
    if path in known:
        return right in known[path]["rights"]
    parts = path.strip("/").split("/")
    for depth in range(len(parts) - 1, -1, -1):
        above = "/" + "/".join(parts[:depth])
        if above in known:
            return right in known[above]["down"]
    return False


@lru_cache(maxsize=32)
def _whole(see, path: str, right: str) -> None:
    """Raises when the account of this check has not the right to see everything below a path."""
    below = {row["path"] for row in see.all("acl") if row["path"].startswith(path + "/")} if path != "/access/acl" and path != "/access/users" else set()
    for one in {path, *below}:
        if not _inherits(see, one, right):
            raise NotProved(f"the account of this check has no {right} on {one}, so the list may lack something")


# ---- who may do what, as AclTreeNode::roles and CachedUserInfo decide it


@lru_cache(maxsize=2)
def _rules(see) -> dict[tuple[str, str], list]:
    """(path, account or token) -> its roles. Entries for groups are kept by the product and never count."""
    _whole(see, "/access/acl", "Sys.Audit")
    out: dict[tuple[str, str], list] = {}
    for row in see.all("acl"):
        if row["ugid_type"] == "user":
            out.setdefault((row["path"], row["ugid"]), []).append((row["roleid"], _yes(row["propagate"])))
    return out


@lru_cache(maxsize=2)
def _known_roles(see) -> dict[str, frozenset]:
    return {row["roleid"]: frozenset(row["privs"]) for row in see.all("roles")}


def _rights(who: str, path: str, see) -> frozenset:
    """The nearest path with an entry decides. NoAccess there counts more than all others there. A token never has more than its person."""
    known = _known_roles(see)
    if who == "root@pam":
        return frozenset().union(*known.values())
    rules, roles = _rules(see), set()
    parts = [part for part in path.split("/") if part]
    for depth in range(len(parts) + 1):
        here = {role for role, down in rules.get(("/" + "/".join(parts[:depth]), who), ()) if down or depth == len(parts)}
        roles = here or roles
    if missing := roles - set(known):
        raise NotProved(f"the role {sorted(missing)[0]} was not read")
    rights = frozenset() if "NoAccess" in roles else frozenset().union(*(known[role] for role in roles))
    return rights & _rights(who.partition("!")[0], path, see) if "!" in who else rights


def _makes_himself_more(who: str, see) -> str:
    """Rights with which somebody gets all others."""
    if who == "root@pam":
        return "root@pam may do everything"
    if "Permissions.Modify" in _rights(who, "/access/acl", see):
        return "may give any right (Permissions.Modify)"
    return "may set the passwords of others (Permissions.Modify)" if "Permissions.Modify" in _rights(who, "/access/users", see) else ""


def _owns(who: str, owner: str) -> bool:
    return owner == who or "!" in owner and owner.partition("!")[0] == who


def _path(store: str, space: str) -> str:
    return f"/datastore/{store}" + (f"/{space}" if space else "")


# ---- tables


def _in_use(user, see) -> bool:
    enabled, expires = user.maybe("enable"), user.maybe("expire") or 0
    if type(expires) is not int:
        raise NotProved("the end of an account is no number")
    return (enabled is None or _yes(enabled)) and not 0 < expires <= see.one("target")["now"]


def _snapshots(store: str, see) -> list[tuple[str, object]]:
    """Every backup of a datastore with its namespace."""
    return [("", row) for row in see.part("snapshots", store, **{"asked_for.name": store})] + [(row["asked_for.ns"], row) for row in see.all("deeper", **{"asked_for.asked_for.name": store})]


def _plain(snapshot) -> bool:
    """Whether the server can read it. The list of files itself is never encrypted, and neither is the client's log."""
    kinds = [one["crypt-mode"] for one in snapshot["files"] if one["filename"] not in ("index.json.blob", "client.log.blob")]
    if not kinds or set(kinds) - {"none", "encrypt", "sign-only"}:
        raise NotProved("a backup does not say whether it is encrypted")
    return set(kinds) != {"encrypt"}


def machines(store, see) -> list[dict]:
    """One row for each computer or guest with backups: the newest one, and what is known about it."""
    name, groups = store["name"], {}
    _whole(see, "/datastore", "Datastore.Audit")
    for space, row in _snapshots(name, see):
        groups.setdefault((space, row["backup-type"], row["backup-id"], row["owner"]), []).append(row)
    out = []
    for (space, kind, number, owner), rows in groups.items():
        rows.sort(key=lambda row: row["backup-time"])
        states = [state["state"] if (state := row.maybe("verification")) else "none" for row in rows]
        if set(states) - {"ok", "failed", "none"}:
            raise NotProved("a state of a verification that is not known here")
        note = str(rows[-1].maybe("comment") or "").strip()
        out.append({"store": name, "space": space, "id": f"{kind}/{number}", "called": number if kind == "host" else note if HOST.fullmatch(note) else "", "owner": owner, "newest": rows[-1]["backup-time"],
                    "oldest": rows[0]["backup-time"], "state": states[-1], "checked": "ok" in states, "plain": any(_plain(row) for row in rows), "plain_now": _plain(rows[-1])})
    return out


def _title(machine) -> str:
    return machine["called"] or machine["id"]


def spaces(store, see) -> list[dict]:
    """One row for each part of a datastore that holds backups."""
    found = see.all("machines", store=store["name"])
    out = []
    for space in sorted({one["space"] for one in found}):
        here = [one for one in found if one["space"] == space]
        out.append({"store": store["name"], "space": space, "called": f"{store['name']}/{space}".rstrip("/"), "count": len(here), "newest": max(one["newest"] for one in here), "oldest": min(one["oldest"] for one in here),
                    "unchecked": [_title(one) for one in here if not one["checked"]]})
    return out


def feeders(store, see) -> list[dict]:
    """One row for each account that writes backups into a part of a datastore, and what else it may do there."""
    found, out = see.all("machines", store=store["name"]), []
    for space, owner in sorted({(one["space"], one["owner"]) for one in found}):
        here, rights = [one for one in found if (one["space"], one["owner"]) == (space, owner)], _rights(owner, _path(store["name"], space), see)
        out.append({"who": owner, "store": store["name"], "at": f"{store['name']}/{space}".rstrip("/"), "count": len(here), "plain": [_title(one) for one in here if one["plain_now"]],
                    "deletes": sorted(rights & {"Datastore.Prune", "Datastore.Modify"})})
    return out


def _second(who: str, see) -> bool | None:
    """None: somebody else decides, the identity provider of an OpenID realm. Recovery codes alone are no second factor."""
    if see.one("domains", realm=who.rpartition("@")[2])["type"] == "openid":
        return None
    _whole(see, "/access/users", "Sys.Audit")
    return any(entry["type"] != "recovery" and _yes(on if (on := entry.maybe("enable")) is not None else True) for one in see.all("factors") if one["userid"] == who for entry in one["entries"])


def people(user, see) -> dict:
    """One row for each account: which backups it reads, which it may delete, and what it needs to sign in."""
    who = user["userid"]
    _whole(see, "/access/users", "Sys.Audit")
    everything, found = _makes_himself_more(who, see), see.all("machines")
    reads, deletes, how = [], [], everything
    for one in found:
        rights = _rights(who, _path(one["store"], one["space"]), see)
        own = _owns(who, one["owner"])
        key = f"{one['store']}|{one['space']}|{one['id']}"
        if everything or "Datastore.Read" in rights or own and "Datastore.Backup" in rights:
            reads.append(key)
            how = how or ("may read every backup (Datastore.Read)" if "Datastore.Read" in rights else "may restore the backups of its own (Datastore.Backup)")
        if everything or "Datastore.Modify" in rights or own and "Datastore.Prune" in rights:
            deletes.append(key)
    stores = [row["name"] for row in see.all("stores")]
    rules = everything or next((f"may delete the whole datastore {name} (Datastore.Allocate)" for name in stores if "Datastore.Allocate" in _rights(who, f"/datastore/{name}", see)), "")
    asked = bool(rules or reads or deletes)
    return {"who": who, "active": _in_use(user, see), "reads": reads, "deletes": deletes, "all": bool(everything) or bool(found) and len(reads) == len(found), "how": how or rules or "may delete backups of its own",
            "asked": asked, "strong": bool(rules or deletes), "carries": bool(user.maybe("tokens")) and not everything and how.startswith("may restore the backups of its own")}


def tokens(user, see) -> list[dict]:
    """The API tokens of an account. A token that is found in a script needs no second factor."""
    _whole(see, "/access/users", "Sys.Audit")
    out = []
    for token in user.maybe("tokens") or ():
        who, stores = token["tokenid"], [row["name"] for row in see.all("stores")]
        rules = _makes_himself_more(who, see) or next((f"may delete every backup in {name}" for name in stores if _rights(who, f"/datastore/{name}", see) & {"Datastore.Modify", "Datastore.Allocate"}), "")
        out.append({"who": who, "active": _in_use(user, see) and _in_use(token, see), "rules": rules, "reads": [name for name in stores if "Datastore.Read" in _rights(who, f"/datastore/{name}", see)]})
    return out


# ---- facts


def fact_host(version, see) -> dict:
    return {"host": see.one("target")["name"], "names": [], "addresses": [], "own_accounts_only": all(row["type"] in OWN_REALMS for row in see.all("domains")), "release": f"Proxmox Backup Server {version['version']}.{version['release']}"}


def fact_account(user, see) -> dict | None:
    if see.one("domains", realm=user["userid"].rpartition("@")[2])["type"] not in OWN_REALMS:
        return None
    return {"realm": f"host:{see.one('target')['name']}", "name": user["userid"], "active": _in_use(user, see), "shell": False}


def _part(person, see) -> str:
    """Somebody who reads only some backups gets a system of its own, so that the others stay closed."""
    name = see.one("target")["name"]
    return name if person["all"] else f"{name}, the part of {person['who']}"


def fact_admin(person, see) -> dict | None:
    if not person["active"] or not (person["all"] or person["reads"]):
        return None
    second = _second(person["who"], see)
    return {"system": _part(person, see), "who": person["who"], "kind": "account", "how": person["how"], **({"second_factor": second} if second is not None else {})}


def _holds(system: str, found: list) -> list[dict]:
    """The computers whose files can be read from here. An encrypted backup opens for nobody without the key, which is not on this server."""
    here, found = {"system": system, "kind": "backup"}, [one for one in found if one["plain"]]
    hosts, silent = sorted({one["called"] for one in found if one["called"]}), [f"{one['store']} {one['id']}" for one in found if not one["called"]]
    return ([{**here, "hosts": hosts}] if hosts else []) + ([{**here, "gap": f"{len(silent)} guests are known by a number only, because their backups have no note with the name: {some(silent)}"}] if silent else [])


def fact_runs(version, see) -> list[dict]:
    return _holds(see.one("target")["name"], see.all("machines"))


def fact_runs_part(person, see) -> list[dict]:
    if not person["active"] or person["all"] or not person["reads"]:
        return []
    return _holds(_part(person, see), [one for one in see.all("machines") if f"{one['store']}|{one['space']}|{one['id']}" in person["reads"]])


# ---- checks


def pbs_admin_password(person, see) -> Judged:
    if not person["active"] or not person["asked"]:
        return Judged(True, "reads and deletes nothing, or is switched off")
    second = _second(person["who"], see)
    if second is None:
        raise NotProved("the identity provider decides whether it asks for a second factor")
    if not second and person["carries"]:
        raise NotProved("this account carries tokens for its own backups, and perhaps it has no password at all. The server does not tell")
    return Judged(second, "a second factor" if second else f"a password alone ({person['how']}; reads {len(person['reads'])} and deletes {len(person['deletes'])} machines)")


def pbs_client_deletes(feeder, see) -> Judged:
    can = feeder["deletes"]
    return Judged(not can, f"{feeder['who']} writes the backups of {feeder['count']} machines and may delete them ({', '.join(can)})" if can else "writes, and may not delete")


def pbs_token_strong(token, see) -> Judged:
    if not token["active"]:
        return Judged(True, "switched off")
    return Judged(not token["rules"], token["rules"] or "small rights")


def pbs_not_encrypted(feeder, see) -> Judged:
    plain = feeder["plain"]
    return Judged(not plain, f"{len(plain)} of {feeder['count']} machines from {feeder['who']} are readable on the server: {some(plain)}" if plain else "encrypted before they arrive")


def pbs_not_verified(space, see) -> Judged:
    never = space["unchecked"]
    return Judged(not never, f"{len(never)} of {space['count']} machines have no backup that was ever verified: {some(never)}" if never else "every machine has a verified backup")


def pbs_broken(machine, see) -> Judged:
    return Judged(machine["state"] != "failed", "the newest backup is damaged" if machine["state"] == "failed" else "not known as damaged")


def _days(then: int, see) -> int:
    days = (see.one("target")["now"] - then) // DAY
    if days < -1:
        raise NotProved("a backup from the future: one of the two clocks is wrong")
    return max(days, 0)


def pbs_stands_still(space, see) -> Judged:
    days = _days(space["newest"], see)
    return Judged(days <= 8, f"the newest of all backups is {days} days old")


def pbs_machine_stopped(machine, see) -> Judged | None:
    space = see.one("spaces", store=machine["store"], space=machine["space"])
    if _days(space["newest"], see) > 8:
        return None
    days = _days(machine["newest"], see)
    return Judged(days <= 8, f"the newest backup of {_title(machine)} is {days} days old")


def pbs_short_history(space, see) -> Judged:
    days = _days(space["oldest"], see)
    return Judged(days >= 14, f"the oldest backup is {days} days old")


def _pushes(job) -> bool:
    way = job.maybe("sync-direction") or "pull"
    if way not in ("push", "pull"):
        raise NotProved("a direction of a sync job that is not known here")
    return way == "push"


def _names(see) -> list[str]:
    """Every account and token that works."""
    _whole(see, "/access/users", "Sys.Audit")
    return [one for user in see.all("users") if _in_use(user, see) for one in (user["userid"], *(token["tokenid"] for token in user.maybe("tokens") or () if _in_use(token, see)))]


def _reads_only(who: str, store: str, see) -> bool:
    rights = _rights(who, f"/datastore/{store}", see)
    return "Datastore.Read" in rights and not rights & {"Datastore.Modify", "Datastore.Allocate"} and not _makes_himself_more(who, see)


def pbs_one_place(store, see) -> Judged:
    name = store["name"]
    for right, path in (("Remote.Audit", "/remote"), ("Tape.Audit", "/tape")):
        _whole(see, path, right)
    _whole(see, "/datastore", "Datastore.Audit")
    away = [job for job in see.all("syncs", store=name) if job.maybe("remote")]
    if any(job.maybe("schedule") for job in away):
        return Judged(True, "copied to or from another server")
    if any(job.maybe("schedule") for job in see.all("tapes", store=name)):
        return Judged(True, "copied to tape")
    if not _snapshots(name, see):
        return Judged(True, "empty")
    readers = [who for who in _names(see) if _reads_only(who, name, see)]
    if readers:
        raise NotProved(f"no job here copies it, but {some(readers)} may read it, so another server perhaps fetches it")
    return Judged(False, "no scheduled copy to another server or to tape, and no account with which another server could fetch one")


def pbs_copy_follows(job, see) -> Judged:
    _whole(see, "/remote", "Remote.Audit")
    follows = job.maybe("remove-vanished")
    bad = follows is not None and _yes(follows)
    return Judged(not bad, f"{'pushes to' if _pushes(job) else 'pulls from'} {job.maybe('remote') or 'another datastore here'} and deletes what vanished" if bad else "keeps what vanished on the other side")


def pbs_same_directory(person, see) -> Judged:
    kind = see.one("domains", realm=person["who"].rpartition("@")[2])["type"]
    if kind not in OWN_REALMS | {"ldap", "ad", "openid"}:
        raise NotProved("a kind of realm that is not known here")
    bad = person["active"] and person["strong"] and kind not in OWN_REALMS
    return Judged(not bad, f"may delete backups and signs in through {kind}" if bad else "an account of this server, or without the right to delete")


def _version(version) -> tuple[int, int, int]:
    try:
        major, minor = version["version"].split(".")
        return int(major), int(minor), int(str(version["release"]).partition("-")[0])
    except ValueError:
        raise NotProved("the version is written in another way than expected") from None


def pbs_known_holes(version, see) -> Judged | None:
    major, minor, patch = _version(version)
    if major < 4:
        return None
    if (major, minor) < (4, 2) or (major, minor) == (4, 2) and patch < LAST_HOLE:
        old = 0 if (major, minor) < (4, 2) else patch
        open_ones = [words for fixed, words in HOLES.items() if old < fixed]
        return Judged(False, f"version {major}.{minor}.{patch}: {open_ones[0]}" + (f", and {len(open_ones) - 1} more" if len(open_ones) > 1 else ""))
    if (major, minor, patch) == (4, 2, LAST_HOLE):
        raise NotProved("4.2.16-3 is needed, and the server does not tell the number behind the dash")
    return Judged(True, f"version {major}.{minor}.{patch}")


def pbs_out_of_support(version, see) -> Judged:
    major, minor, patch = _version(version)
    if major in ENDED and see.one("target")["today"][:7] > ENDED[major]:
        return Judged(False, f"version {major}.{minor}.{patch}, no repairs since {ENDED[major]}")
    if major not in ALIVE and major not in ENDED:
        raise NotProved(f"it is not known here until when version {major} is looked after")
    return Judged(True, f"version {major}.{minor}.{patch}")
