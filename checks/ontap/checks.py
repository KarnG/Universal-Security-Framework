"""Judges and facts for ONTAP. A storage VM (SVM) is a file server of its own, with its own names, lists of clients and shares."""

from __future__ import annotations

import json
from functools import lru_cache

from usvaf.readers import Odd
from usvaf.shared import directory, is_everybody, is_wide, some
from usvaf.truth import Judged, NotProved

MOST_RULES = 500        # the list of all policies shows this many rules of each and leaves the rest out
KERBEROS = {"krb5", "krb5i", "krb5p"}
BY_WORD = {"any", "sys", "none"}         # the computer says who the user is, or everybody is let in as the anonymous one
CLOSED = {"no_access"}


def _records(raw: str) -> list[dict]:
    try:
        found = json.loads(raw)["records"]
    except (ValueError, KeyError, TypeError, RecursionError):
        raise Odd("no list of records") from None
    if not isinstance(found, list) or not all(isinstance(one, dict) for one in found):
        raise Odd("no list of records")
    return found


def read_svms(raw: str) -> list[dict]:
    """Each one with every name and address that it answers to."""
    out = []
    for svm in _records(raw):
        addresses = [((lif or {}).get("ip") or {}).get("address") for lif in svm.get("ip_interfaces") or ()]
        out.append({**svm, "addresses": [a for a in addresses if a], "answers_to": [n for n in (svm.get("name"), (svm.get("cifs") or {}).get("name"), *addresses) if n]})
    return out


def read_policies(raw: str) -> list[dict]:
    return [{**policy, "long": len(policy.get("rules") or ()) >= MOST_RULES or policy.get("are_rules_truncated") is True} for policy in _records(raw)]


def read_rights(raw: str) -> list[dict]:
    try:
        found = json.loads(raw)
    except (ValueError, RecursionError):
        raise Odd("no JSON") from None
    if not isinstance(found, dict) or not {"effective_style", "security_style", "mode_bits", "acls"} & set(found):
        raise Odd("nothing about rights")
    return [found]


# ---- tables


def rules(policy, see) -> list[dict]:
    """One row for each rule. The rules of a long list were asked for again, one list at a time."""
    if policy["long"]:
        found = see.all("long", **{"asked_for.id": policy["id"]})
        if not found:
            raise NotProved("a list with more than 500 rules was not read to its end")
    else:
        found = policy.maybe("rules") or []        # a policy without rules lets nobody in
    return [{"svm": policy["svm.name"], "policy": policy["name"], "index": rule["index"], "clients": [client["match"] for client in rule["clients"]], "protocols": rule["protocols"],
             "read": rule["ro_rule"], "write": rule["rw_rule"], "root": rule["superuser"], "anonymous": rule["anonymous_user"]} for rule in found]


# ---- facts


def fact_host(svm, see) -> dict:
    zones = {lif["dns_zone"] for lif in see.some("lifs") if lif.maybe("svm.name") == svm["name"] and lif.maybe("dns_zone") not in (None, "none")}
    known = set(svm["addresses"])
    windows, sources = svm.maybe("cifs.enabled") is True, set(svm.maybe("nsswitch.passwd") or ())
    asks = {directory(one["base_dn"]) for one in see.some("directories") if one["svm.name"] == svm["name"] and one.maybe("base_dn")} if "ldap" in sources else set()
    if windows and svm.maybe("cifs.ad_domain.fqdn"):
        asks.add(directory(svm["cifs.ad_domain.fqdn"]))
    return {"host": svm["name"], "names": [name for name in svm["answers_to"] if name not in known] + sorted(zones), "addresses": svm["addresses"], "serves_files": True,
            "own_accounts_only": bool(sources) and not windows and sources == {"files"}, **({"asks": sorted(asks)} if asks else {})}


def _plain(name: str) -> str:
    return name.rpartition("\\")[2]


def fact_account_unix(row, see) -> dict:
    return {"realm": f"host:{row['svm.name']}", "name": row["name"], "uid": row["id"], "gid": row["primary_gid"], "person": 1000 <= row["id"] < 65534, "shell": False}


def fact_account_smb(row, see) -> dict:
    return {"realm": f"host:{row['svm.name']}", "name": _plain(row["name"]), "sid": row["sid"], "active": not row["account_disabled"], "shell": False}


def fact_group_unix(row, see) -> dict:
    return {"realm": f"host:{row['svm.name']}", "name": row["name"], "gid": row["id"]}


def fact_group_smb(row, see) -> dict:
    return {"realm": f"host:{row['svm.name']}", "name": _plain(row["name"]), "sid": row["sid"]}


def fact_member_unix(row, see) -> list[dict]:
    return [{"realm": f"host:{row['svm.name']}", "group": row["name"], "who": user["name"], "kind": "account"} for user in row.maybe("users") or ()]


def fact_member_smb(row, see) -> list[dict]:
    return [{"realm": f"host:{row['svm.name']}", "group": _plain(row["name"]), "who": member["name"], "kind": "either"} for member in row.maybe("members") or ()]


def fact_host_cluster(row, see) -> dict:
    return {"host": see.one("target")["name"], "names": [row["name"]], "addresses": [lif["ip.address"] for lif in see.some("lifs", scope="cluster") if lif.maybe("ip.address")], "serves_files": True}


@lru_cache(maxsize=2)
def _paths(see) -> dict[str, str]:
    """svm:volume -> where it is mounted. An empty text: nowhere."""
    return {f"{v['svm.name']}:{v['name']}": v.maybe("nas.path") or "" for v in see.some("volumes")}


@lru_cache(maxsize=2)
def _snapshots(see) -> dict[str, bool]:
    return {f"{v['svm.name']}:{v['name']}": v["snapshot_directory_access_enabled"] for v in see.some("snapshots") if v.maybe("snapshot_directory_access_enabled") is not None}


def _exported(svm: str, policy, see):
    """None: this storage VM does not speak NFS, so its lists of clients open nothing."""
    speaks = [one["nfs.enabled"] for one in see.some("svms", name=svm) if one.maybe("nfs.enabled") is not None]
    return None if speaks == [False] else policy


def fact_volume(row, see) -> dict | None:
    path, name = row.maybe("nas.path"), f"{row['svm.name']}:{row['name']}"
    if not path:
        return None
    seen = _snapshots(see).get(name)
    return {"place": f"{row['svm.name']}:{path}", "export": _exported(row["svm.name"], row["nas.export_policy.name"], see), "encrypted": row["encryption.enabled"], "known_as": name, **({"snapshots_visible": seen} if seen is not None else {})}


def fact_volume_tree(row, see) -> dict | None:
    """A qtree is a folder that may have a list of clients of its own."""
    path, policy = row.maybe("path"), row.maybe("export_policy.name")
    if not row.maybe("name") or not path or not policy:
        return None
    seen = _snapshots(see).get(f"{row['svm.name']}:{row['volume.name']}")
    return {"place": f"{row['svm.name']}:{path}", "export": _exported(row["svm.name"], policy, see), **({"snapshots_visible": seen} if seen is not None else {})}


def _over_nfs(rule) -> bool:
    return any(p == "any" or p.startswith("nfs") for p in rule["protocols"])


def _root(rule) -> bool:
    return any(kind != "none" for kind in rule["root"])


def fact_export(rule, see) -> dict:
    here = {"server": rule["svm"], "export": rule["policy"], "order": rule["index"]}
    if "none" in rule["read"]:
        return {**here, "gap": "a rule lets everybody in as the anonymous user, and what this user may read was not followed"}
    number = rule["anonymous"]
    kinds = rule["read"] if _over_nfs(rule) else ["never"]
    return {**here, "clients": [_everyone(client) for client in rule["clients"]], "read": kinds, "write": rule["write"] if _over_nfs(rule) else ["never"], "root": _root(rule) or number in ("0", "root"),
            **({"anonymous_uid": int(number)} if number.isascii() and number.isdigit() else {})}


def _everyone(client: str) -> str:
    return "0.0.0.0/0" if client in ("0.0.0.0/0.0.0.0", "0.0.0.0/0", "0/0") else client


def _is_everybody(entry) -> bool:
    return entry["type"] == "windows" and is_everybody(entry["user_or_group"], entry.maybe("win_sid_unix_id") or "")


def fact_share(row, see) -> list[dict]:
    here = {"server": row["svm.name"], "share": row["name"]}
    if "%" in row["path"] or row.maybe("home_directory"):
        return []       # everybody gets only the own home here
    if not row["path"].startswith("/") or row["name"].lower() == "ipc$":
        return []       # the system's own channel, no folder
    out = []
    for entry in row["acls"]:
        kind = "everyone" if _is_everybody(entry) else {"unix_user": "account", "unix_group": "group"}.get(entry["type"], "either")
        out.append({**here, "place": f"{row['svm.name']}:{row['path']}", "who": entry["user_or_group"], "kind": kind, "allow": entry["permission"] not in CLOSED, "may": entry["permission"]})
    return out


def fact_volume_bucket(row, see) -> dict:
    return {"place": f"{row['svm.name']}:/s3/{row['name']}", "export": None, "snapshots_visible": False, "list_decides": True}


def _s3_who(name: str) -> tuple[str, str]:
    """Users of S3 exist beside those of NFS and SMB, so they get a name of their own. `nasgroup/` is a group that the file services know."""
    kind, slash, rest = name.partition("/")
    return ("*", "everyone") if name == "*" else (rest, "group") if slash and kind == "nasgroup" else (f"S3 group {rest}", "group") if slash and kind == "group" else (f"S3 user {name}", "account")


def _s3_rules(row) -> list[dict]:
    """The rules of a bucket about reading files: what they name, whom, and why one of them cannot be followed."""
    out = []
    for rule in row.maybe("policy.statements") or ():
        if not {"*", "getobject", "getobject*", "get*"} & {action.lower().removeprefix("s3:") for action in rule["actions"]}:
            continue
        starts = {"" if thing in ("*", row["name"] + "/*") else thing.removeprefix(row["name"] + "/").removesuffix("*") for thing in rule["resources"] if thing != row["name"]}
        why = "it names single files or patterns" if any("*" in start or start and not start.endswith("/") for start in starts) else "it has conditions" if rule.maybe("conditions") else ""
        out.append({"allow": rule["effect"] == "allow", "starts": starts, "who": list(rule.maybe("principals") or ()), "why": why})
    return out


def fact_account_s3(row, see) -> list[dict]:
    names = {who for rule in _s3_rules(row) for name in rule["who"] for who, kind in (_s3_who(name),) if kind == "account"}
    return [{"realm": f"host:{row['svm.name']}", "name": name, "shell": False} for name in sorted(names)]


def fact_share_bucket(row, see) -> list[dict]:
    """The rules of the bucket. S3 users may also have rights through their groups, and those were not asked."""
    here = {"server": row["svm.name"], "share": row["name"], "over": "S3", "may": "read"}
    top = f"{row['svm.name']}:/s3/{row['name']}/"
    out = [{**here, "place": top, "gap": f"The groups of S3 users of {row['svm.name']} may give a right to it. See: vserver object-store-server group show, and policy show"}]
    for rule in _s3_rules(row):
        for start in sorted(rule["starts"]):
            for name in rule["who"] or [""]:
                who, kind = _s3_who(name) if name else ("", "")
                if rule["allow"] and (rule["why"] or not name):
                    out.append({**here, "place": top, "gap": f"a rule of the bucket lets {name or 'all S3 users'} read, and {rule['why'] or 'the list of S3 users was not read'}"})
                elif not rule["why"] and name:
                    out.append({**here, "place": top + start, "who": who, "kind": kind, "allow": rule["allow"]})
    return out


def _copy(source: str, copy: str, kind: str, see) -> dict | None:
    """Both ends by their names. What is mounted here gets its folder; the other system may know the rest."""
    paths = _paths(see)
    row = {"of": source, "to": copy, "kind": kind, **({"place": f"{source.partition(':')[0]}:{paths[source]}"} if paths.get(source) else {})}
    if paths.get(copy) == "":
        return {**row, "mounted": False, "gap": "it is mounted nowhere"}
    if paths.get(copy):
        row["copy"] = f"{copy.partition(':')[0]}:{paths[copy]}"
    return row if {"place", "copy"} <= set(row) else {**row, "gap": "its other end is in a storage system that was not read"}


def fact_copy(row, see) -> dict | None:
    if row.maybe("clone.is_flexclone") is not True:
        return None
    parent = row.maybe("clone.parent_volume.name")
    if not parent:
        return {"gap": "a clone does not say of what"}
    return _copy(f"{row.maybe('clone.parent_svm.name') or row['svm.name']}:{parent}", f"{row['svm.name']}:{row['name']}", "clone", see)


def _mirror(row, see) -> list[dict]:
    source, copy = row["source.path"], row["destination.path"]
    if ":/" in copy or ":/" in source:
        return []       # a mirror into an object store, or a group whose volumes have rows of their own
    if not copy.endswith(":"):
        return [_copy(source, copy, "mirror", see)]
    # a whole storage VM: its volumes keep their names on the other side
    here = {name.partition(":")[2] for name in _paths(see) if name.startswith((source, copy))}
    return [_copy(source + name, copy + name, "mirror", see) for name in sorted(here)]


def fact_copy_in(row, see) -> list[dict]:
    return _mirror(row, see)


def fact_copy_out(row, see) -> list[dict]:
    return _mirror(row, see)


KNOWN_RIGHTS = {"no_access": 0, "full_control": 15, "modify": 7, "read_and_execute": 5, "read": 1, "write": 2}         # read 1, write 2, pass 4, change the list 8
ADVANCED = {"read_data": 1, "write_data": 2, "append_data": 2, "execute_file": 4, "write_perm": 8, "write_owner": 8, "full_control": 15}


def fact_access(row, see) -> list[dict]:
    """The Windows list of a folder. ONTAP shows a SID, or a name when it could look one up."""
    if row["effective_style"] != "ntfs":
        return []
    here, out = {"place": f"{row['asked_for.name']}:{row['asked_for.place']}"}, []
    for order, entry in enumerate(row.maybe("acls") or (), 1):
        kind = entry["access"]
        if kind.startswith(("audit_", "system_")):
            continue
        rights, special = entry.maybe("rights"), entry.maybe("advanced_rights")
        if kind not in ("access_allow", "access_deny") or (entry.maybe("access_control") or "file_directory").replace("-", "_") != "file_directory" or (rights not in KNOWN_RIGHTS and special is None):
            return [{**here, "gap": "Windows rights decide there, and one entry of the list is of a kind that was not followed"}]
        bits = KNOWN_RIGHTS[rights] if rights in KNOWN_RIGHTS else 0
        for name in special or ():
            bits |= ADVANCED.get(name, 0) if special[name] in (True, 1) else 0
        who, where = entry["user"], entry.maybe("apply_to")
        reaches = lambda name: where is None or where.maybe(name) in (True, 1)  # noqa: E731
        plain = {} if who.startswith("S-1-") else {"who": who, "kind": "either"}
        sid = "S-1-1-0" if who.lower() == "everyone" else "S-1-5-11" if who.lower().endswith("\\authenticated users") else who
        out.append({**here, "order": order, "allow": kind == "access_allow" and rights != "no_access", "sid": sid, "read": bool(bits & 1) or rights == "no_access", "write": bool(bits & 2) or rights == "no_access",
                    "enter": bool(bits & 4) or rights == "no_access", "inherited": entry.maybe("inherited") in (True, 1), "here": reaches("this_folder"), "files": reaches("files"), "change": bool(bits & 8), **plain})
    return out or [{**here, "order": 1, "allow": False, "sid": "S-1-1-0", "read": True, "write": True, "enter": True, "inherited": False}]


def fact_rights(row, see) -> dict:
    here = {"place": f"{row['asked_for.name']}:{row['asked_for.place']}"}
    if row["effective_style"] != "unix":
        return {**here, "gap": "Windows rights decide there" + (", and they were not followed" if row["effective_style"] != "ntfs" else ". Which Windows account does the server take for whom over NFS?")}
    for entry in row.maybe("acls") or ():
        if entry.maybe("access_control") != "slag" and entry["access"].startswith("access"):
            return {**here, "gap": "a list with more names (an NFSv4 ACL) decides there, and it was not followed"}
    bits = str(row["mode_bits"])
    if not bits.isdigit() or set(bits) & {"8", "9"}:
        raise NotProved("the mode is not written as an octal number")
    return {**here, "uid": int(row["user_id"]), "gid": int(row["group_id"]), "mode": int(bits, 8)}


READS_ONLY = {"none", "readonly", "read_create"}
WIDE = ("/api", "/api/storage", "/api/storage/volumes", "/api/protocols", "/api/protocols/nfs", "/api/protocols/nfs/export-policies", "/api/svm", "/api/security", "/api/security/accounts", "DEFAULT", "volume", "vserver", "vserver export-policy", "security", "security login")


def _leads(account, see) -> str:
    """What this account may do to the files: `all`, `part`, or nothing."""
    role = account["role.name"]
    if role in ("admin", "vsadmin", "fsxadmin"):
        return "all"
    if role in ("readonly", "none", "autosupport", "vsadmin-readonly", "fsxadmin-readonly", "snaplock"):
        return ""
    found = [one for one in see.some("roles") if one["name"] == role and one.maybe("owner.name") in (None, account["owner.name"])]
    if not found:
        see.all("roles")
        raise NotProved(f"the role {role} was not read")
    rights = [right for one in found for right in one["privileges"]]
    return "all" if any(right["path"].rstrip("/") in WIDE and right["access"] not in READS_ONLY for right in rights) else ""


NETWORK = {"ssh", "http", "ontapi", "service_processor"}
STRONG = {"certificate", "publickey"}


def _password_alone(account) -> list[str]:
    """The ways in where a password is all that somebody needs."""
    return sorted({app["application"] for app in account["applications"]
                   if app["application"] in NETWORK - {"service_processor"} and set(app["authentication_methods"]) - STRONG - {"saml", "none"} and (app.maybe("second_authentication_method") or "none") == "none"})


def fact_account(row, see) -> dict | None:
    """Accounts that this storage system keeps itself. Others come from a directory."""
    if any(set(app["authentication_methods"]) & {"domain", "nsswitch"} for app in row["applications"]):
        return None
    system = see.one("target")["name"] if row["scope"] == "cluster" else row["owner.name"]
    return {"realm": f"host:{system}", "name": row["name"], "active": not row.maybe("locked"), "shell": False}


def fact_admin(row, see) -> dict | None:
    if row.maybe("locked") or not {app["application"] for app in row["applications"]} & NETWORK or not _leads(row, see):
        return None
    system = see.one("target")["name"] if row["scope"] == "cluster" else row["owner.name"]
    unix_group = any(app.maybe("is_ns_switch_group") for app in row["applications"])
    outside = any(set(app["authentication_methods"]) & {"domain", "nsswitch"} for app in row["applications"])
    return {"system": system, "who": row["name"], "kind": "group" if unix_group else "either" if outside and "\\" in row["name"] else "account", "how": f"role {row['role.name']}", "second_factor": not _password_alone(row)}


def fact_runs(row, see) -> dict:
    return {"system": see.one("target")["name"], "kind": "storage", "hosts": [svm["name"] for svm in see.all("svms")]}


def fact_runs_svm(svm, see) -> dict:
    return {"system": svm["name"], "kind": "storage", "hosts": [svm["name"]]}


# ---- checks


def _concerns(rule) -> bool:
    return _over_nfs(rule) and bool(set(rule["read"]) & (BY_WORD | KERBEROS))


@lru_cache(maxsize=2)
def _used(see) -> dict[tuple[str, str], set[str]]:
    """Which mounted volumes and folders use a list of clients."""
    out: dict[tuple[str, str], set[str]] = {}
    for name, policy, path in (("volumes", "nas.export_policy.name", "nas.path"), ("qtrees", "export_policy.name", "path")):
        for row in see.some(name):
            if row.maybe(path) and row.maybe(policy):
                out.setdefault((row["svm.name"], row[policy]), set()).add(row[path])
    return out


def _opens(rule, see) -> tuple[list[str], str]:
    """The folders behind a bad rule, or why it does no harm. Only what was read completely is an excuse."""
    if [svm.maybe("nfs.enabled") for svm in see.some("svms", name=rule["svm"])] == [False]:
        return [], "NFS is off in this storage VM"
    if found := _used(see).get((rule["svm"], rule["policy"])):
        return sorted(found), ""
    for name, policy, path in (("volumes", "nas.export_policy.name", "nas.path"), ("qtrees", "export_policy.name", "path")):
        if not see.all(name) and name == "volumes" or any(row.maybe(path) and not row.maybe(policy) for row in see.all(name)):
            raise NotProved("it is not known which volumes use this list")
    return [], "no mounted volume uses this list"


def ontap_export_everybody(rule, see) -> Judged | None:
    if not _concerns(rule):
        return None
    wide = [client for client in rule["clients"] if is_wide(client)]
    if not wide:
        return Judged(True, "every client is named")
    if not set(rule["read"]) & BY_WORD:
        return Judged(True, "everybody, but only with a Kerberos ticket")
    places, excuse = _opens(rule, see)
    if excuse:
        return Judged(True, excuse)
    if places == ["/"] and not set(rule["write"]) & BY_WORD:
        return Judged(True, "only the top folder, read only, which clients need to get to the volumes")
    return Judged(False, f"{', '.join(wide)} may mount {some(places)}")


def ontap_export_root(rule, see) -> Judged | None:
    if not _concerns(rule):
        return None
    how = f"superuser {', '.join(rule['root'])}" if _root(rule) else f"strangers become user {rule['anonymous']}" if rule["anonymous"] in ("0", "root") else ""
    if not how:
        return Judged(True, "root becomes an ordinary user")
    places, excuse = _opens(rule, see)
    return Judged(bool(excuse), excuse or f"{', '.join(rule['clients'][:5])} on {some(places)}: {how}")


def ontap_share_everybody(row, see) -> Judged | None:
    if not row["path"].startswith("/") or "%" in row["path"] or row.maybe("home_directory") or row["name"].lower() in ("ipc$", "admin$"):
        return None
    open_ = [entry["user_or_group"] for entry in row["acls"] if _is_everybody(entry) and entry["permission"] not in CLOSED]
    return Judged(not open_, f"{', '.join(open_)} on {row['path']}" if open_ else "named groups")


def ontap_smb_signing(row, see) -> Judged | None:
    if not row["enabled"]:
        return None
    good = row["security.smb_signing"] or row["security.smb_encryption"]
    return Judged(good, "required" if good else f"not required on {row['svm.name']}")


def ontap_admin_password(row, see) -> Judged | None:
    if row.maybe("locked") or not _leads(row, see):
        return None
    ways = _password_alone(row)
    return Judged(not ways, f"{', '.join(ways)} with a password alone, role {row['role.name']}" if ways else "a password alone is not enough")


def ontap_one_person_deletes(row, see) -> Judged:
    return Judged(row["enabled"], "a second person has to agree" if row["enabled"] else "multi-admin verification is off")


def ontap_log_stays(row, see) -> Judged:
    found = see.all("log_goes_to")
    plain = [one["address"] for one in found if one["protocol"] != "tcp_encrypted"]
    if not found:
        return Judged(False, "no log server")
    return Judged(len(plain) < len(found), f"readable on the way to {', '.join(plain)}" if plain else "over TLS")


def ontap_volume_plain(row, see) -> Judged:
    return Judged(row["encryption.enabled"], "encrypted" if row["encryption.enabled"] else "not encrypted by ONTAP")


def ontap_bucket_everybody(row, see) -> Judged:
    open_ = [rule for rule in row.maybe("policy.statements") or () if rule["effect"] == "allow" and "*" in (rule.maybe("principals") or ())]
    limited = [one for rule in open_ for one in rule.maybe("conditions") or ()]
    return Judged(not open_, ("everybody" + (", under conditions" if limited else "") + f" may {', '.join(open_[0]['actions'][:4])}") if open_ else "named users only")
