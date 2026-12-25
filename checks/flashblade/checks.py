"""Judges and facts for FlashBlade. Since API 2.16 a file system is exported by one or more servers; before, by the system itself."""

from __future__ import annotations

import ipaddress
import json
import re
from functools import lru_cache

from usvaf.readers import Odd
from usvaf.truth import Judged, NotProved

NEWEST = 31             # the newest API 2.x whose description this program was written from
SINCE = {"has_nfs_lists": 3, "has_locking": 3, "has_smb_lists": 10, "has_public_buckets": 12, "has_servers": 16, "has_access_rules": 19, "has_own_users": 24}
KERBEROS = {"krb5", "krb5i", "krb5p"}
EVERYBODY_NAMES = {"everyone", "authenticated users", "users", "domain users", "guests", "domain guests", "anonymous logon", "jeder", "tout le monde", "todos", "tutti", "s-1-1-0", "s-1-5-11"}
LEADS = {"array_admin", "storage_admin", "admin", "storage"}
LOOKS = {"readonly", "viewer", "support", "ops_admin", "audit"}
BUILT_IN = "pureuser"


def read_versions(raw: str) -> list[dict]:
    """One row: the newest version that both sides know, and what it can be asked."""
    try:
        named = json.loads(raw)["versions"]
        minors = [int(found[1]) for one in named if (found := re.fullmatch(r"2\.(\d{1,3})", one))]
    except (ValueError, KeyError, TypeError, RecursionError):
        raise Odd("no list of versions") from None
    if not minors:
        raise Odd("no version 2 of the API")
    best = max((n for n in minors if n <= NEWEST), default=0)
    return [{"version": f"2.{best}", **{name: best >= first for name, first in SINCE.items()}}]


# ---- tables


def _each(rows, make):
    """An odd row must not hide the others. The first trouble is told at the end."""
    trouble = None
    for row in rows:
        try:
            yield from make(row)
        except NotProved as error:
            trouble = trouble or error
    if trouble:
        raise trouble


def rules(version, see):
    """One row for each rule: from the lists, and from the text that a file system may carry instead."""
    yield from _each(see.some("nfs_lists"), _listed)
    yield from _each(see.some("file_systems"), _written)
    see.all("nfs_lists"), see.all("file_systems")


def _listed(policy) -> list[dict]:
    return [{"list": policy["name"], "system": "", "enabled": policy["enabled"], "index": rule["index"], "client": rule["client"], "root": rule["access"] == "no-squash", "squash": rule["access"], "write": rule["permission"] == "rw",
             "security": rule["security"], "by_certificate": rule.maybe("required_transport_security") == "mutual-tls", "anonymous": str(rule.maybe("anonuid") or "65534")} for rule in policy["rules"]]


def _written(system) -> list[dict]:
    """`client(option,option) client(option)`, the way of older releases."""
    text = "" if system["destroyed"] or not _nfs(system) or system.maybe("nfs.export_policy.name") else system.maybe("nfs.rules") or ""
    found, rest = re.findall(r"([^\s(),]+)\(([^()]*)\)", text), re.sub(r"[^\s(),]+\([^()]*\)", "", text).strip(" ,\n\t")
    if rest:
        raise NotProved(f"{system['name']}: a rule that this program cannot read")
    out = []
    for index, (client, options) in enumerate(found, 1):
        words = [word.strip() for word in options.split(",")]
        number = next((word[8:] for word in words if word.startswith("anonuid=")), "65534")
        squash = next((f"{word.removesuffix('_squash')}-squash" for word in words if word in ("root_squash", "all_squash")), "no-squash" if "no_root_squash" in words else "")
        out.append({"list": f"rules of {system['name']}", "system": system["name"], "enabled": True, "index": index, "client": client, "root": squash == "no-squash", "squash": squash, "write": "rw" in words,
                    "security": next((word[4:].split(":") for word in words if word.startswith("sec=")), ["sys"]), "by_certificate": False, "anonymous": number})
    return out


def share_rules(policy, see) -> list[dict]:
    out = []
    for rule in policy["rules"]:
        words = {name: rule.maybe(name) for name in ("full_control", "change", "read")}
        if not any(words.values()):
            raise NotProved("a rule of a share neither lets anybody in nor keeps anybody out")
        out.append({"list": policy["name"], "enabled": policy["enabled"], "who": rule["principal"], "allow": "allow" in words.values(), "may": next((name for name, word in words.items() if word == "allow"), "nothing")})
    return out


# ---- facts


def _me(see) -> str:
    return see.one("target")["name"]


def _nfs(system) -> bool:
    return system["nfs.v3_enabled"] or system["nfs.v4_1_enabled"]


def _server(name: str | None, see) -> str:
    """The server that every system has carries the name of the target."""
    return _me(see) if name is None or name.startswith("_array") else name


def _kind(row) -> str:
    return "nfs" if "nfs" in row["policy_type"].lower() else "smb"


def _place(server: str, name: str) -> str:
    return f"{server}:/{name.strip('/')}"


@lru_cache(maxsize=2)
def _mounted(see) -> dict[str, list[tuple[str, str]]]:
    """File system -> where it can be opened: (server, place). Over NFS and over SMB it is the same folder, so the NFS name wins."""
    out: dict[str, dict[str, tuple[bool, str]]] = {}
    for row in see.some("exports"):
        if row["enabled"]:
            server = _server(row.maybe("server.name"), see)
            out.setdefault(row["member.name"], {})
            mine, now = (_kind(row) == "nfs", _place(server, row["export_name"])), out[row["member.name"]].get(server)
            if now is None or mine[0] and not now[0]:
                out[row["member.name"]][server] = mine
    for system in see.some("file_systems"):
        if not system["destroyed"] and system["name"] not in out and (_nfs(system) or system["smb.enabled"]) and _alone(system, see):
            out[system["name"]] = {_me(see): (True, _place(_me(see), system["name"]))}
    return {name: [(server, place) for server, (_, place) in found.items()] for name, found in out.items()}


def _alone(system, see) -> bool:
    """It is exported without a row of its own: by an older release, or by rules in the old text form."""
    return not see.one("versions")["has_servers"] or bool(system.maybe("nfs.rules")) and not system.maybe("nfs.export_policy.name")


def _asks(rows) -> set[str]:
    return {"dir:" + _dn(row["base_dn"]) for row in rows if row.maybe("enabled") and row.maybe("base_dn")}


def _dn(text: str) -> str:
    return ",".join("=".join(part.strip() for part in piece.split("=", 1)) for piece in text.split(",")).lower()


def fact_host(version, see) -> list[dict]:
    """The system itself, and every further server on it."""
    lifs, joined = see.all("interfaces"), see.some("domains")
    servers = {_server(row["name"], see): row for row in see.some("servers")} or {_me(see): None}
    named = {ref["name"] for name, row in servers.items() if row and name != _me(see) for ref in row.maybe("directory_services") or ()}
    out = []
    for name, server in servers.items():
        main = name == _me(see)
        mine = [lif for lif in lifs if main and server is None or any(_server(ref["name"], see) == name for ref in lif.maybe("attached_servers") or ()) or main and "data" not in lif["services"]]
        in_domain = [row for row in joined if _server(row.maybe("server.name"), see) == name]
        refs = {ref["name"] for ref in (server.maybe("directory_services") if server else None) or ()}
        asked = [row for row in see.some("directories") if (row["name"] in refs if not main else row["name"] not in named and set(row.maybe("services") or ()) & {"nfs", "smb"})]
        names = [see.one("array")["name"]] if main else []
        for row in in_domain:
            computer = row.maybe("computer_name") or row["name"]
            names += [computer, f"{computer}.{row['domain']}".lower()]
        realms = _asks(asked) | {"dir:" + ",".join(f"dc={part}" for part in row["domain"].lower().split(".")) for row in in_domain}
        out.append({"host": name, "names": list(dict.fromkeys(names)), "addresses": sorted({lif["address"] for lif in mine if lif.maybe("address")}), "serves_files": True, **({"asks": sorted(realms)} if realms else {})})
    return out


def _system(name: str, see):
    return see.one("file_systems", name=name)


def _volume(system, place: str, export: str | None, see) -> dict:
    return {"place": place, "export": export, "encrypted": True, "snapshots_visible": system["snapshot_directory_enabled"], "known_as": f"{see.one('array')['name']}:{system['name']}"}


def fact_volume(row, see) -> dict | None:
    """Encryption of the disks cannot be switched off in this product."""
    if not row["enabled"]:
        return None
    system, server = _system(row["member.name"], see), _server(row.maybe("server.name"), see)
    if system["destroyed"]:
        return None
    place = _place(server, row["export_name"])
    if _kind(row) == "nfs":
        return _volume(system, place, row["policy.name"], see)
    return None if any(place != own for where, own in _mounted(see)[system["name"]] if where == server) else _volume(system, place, None, see)


def fact_volume_old(system, see) -> dict | None:
    if system["destroyed"] or not (_nfs(system) or system["smb.enabled"]) or not _alone(system, see):
        return None
    return _volume(system, _place(_me(see), system["name"]), (system.maybe("nfs.export_policy.name") or f"rules of {system['name']}") if _nfs(system) else None, see)


def fact_export(rule, see) -> list[dict]:
    """A list holds for every server that uses it."""
    if not rule["enabled"]:
        return []
    out = []
    for server in sorted({server for server, _ in _uses(rule, see)}):
        here = {"server": server, "export": rule["list"], "order": rule["index"]}
        if rule["squash"] == "all-squash":
            out.append({**here, "gap": "a rule makes everybody one account, and what this account may read was not followed"})
        elif rule["squash"] == "" or rule["by_certificate"]:
            out.append({**here, "gap": "a rule does not say what happens to root" if rule["squash"] == "" else "a rule asks for a certificate, and who has one was not followed"})
        else:
            out.append({**here, "clients": [_client(rule["client"])], "read": list(rule["security"]), "write": list(rule["security"]) if rule["write"] else [], "root": rule["root"] or rule["anonymous"] == "0",
                        **({"anonymous_uid": int(rule["anonymous"])} if rule["anonymous"].isascii() and rule["anonymous"].isdigit() else {})})
    return out


def _client(client: str) -> str:
    return "0.0.0.0/0" if client in ("*", "0.0.0.0/0", "::/0") else client


def _uses(rule, see) -> list[tuple[str, str]]:
    """(server, place) of everything that a list of clients opens."""
    if rule["system"]:
        return [(_me(see), _place(_me(see), rule["system"]))]
    out = [(_server(row.maybe("server.name"), see), _place(_server(row.maybe("server.name"), see), row["export_name"])) for row in see.some("exports") if row["enabled"] and _kind(row) == "nfs" and row.maybe("policy.name") == rule["list"]]
    if not see.one("versions")["has_servers"]:
        out = [(_me(see), _place(_me(see), system["name"])) for system in see.some("file_systems") if not system["destroyed"] and _nfs(system) and system.maybe("nfs.export_policy.name") == rule["list"]]
    return out


def _shares(server: str, share: str, place: str, policy: str | None, see) -> list[dict]:
    here = {"server": server, "share": share, "place": place}
    if policy is None:
        return [{**here, "gap": "the storage system did not name the list of the share"}]
    entries = see.one("smb_lists", name=policy)
    if not entries["enabled"]:
        return []
    out = []
    for rule in share_rules(entries, see):
        who = rule["who"]
        out.append({**here, "who": who, "kind": "everyone" if _is_everybody(who) else "either", "allow": rule["allow"], "may": rule["may"]})
    return out


def fact_share(row, see) -> list[dict]:
    if not row["enabled"] or _kind(row) == "nfs":
        return []
    server = _server(row.maybe("server.name"), see)
    place = next(place for where, place in _mounted(see)[row["member.name"]] if where == server)
    return _shares(server, row["export_name"].strip("/"), place, row.maybe("share_policy.name"), see)


def fact_share_old(system, see) -> list[dict]:
    if see.one("versions")["has_servers"] or system["destroyed"] or not system["smb.enabled"]:
        return []
    return _shares(_me(see), system["name"], _place(_me(see), system["name"]), system.maybe("smb.share_policy.name"), see)


def _is_everybody(name: str) -> bool:
    return name.rpartition("\\")[2].partition("@")[0].lower() in EVERYBODY_NAMES


def fact_copy(row, see) -> list[dict]:
    here = f"{see.one('array')['name']}:{row['local_file_system.name']}"
    there = f"{row['remote.name']}:{row['remote_file_system.name']}"
    places = [place for _, place in _mounted(see).get(row["local_file_system.name"], ())]
    gap = {"gap": "its other end is in a storage system that was not read"}
    if row["direction"] == "outbound":
        return [{"of": here, "to": there, "kind": "mirror", "place": place, **gap} for place in places] or [{"of": here, "to": there, "kind": "mirror", **gap}]
    if not places:
        see.all("exports"), see.all("file_systems")
        return [{"of": there, "to": here, "kind": "mirror", "mounted": False, "gap": "it is mounted nowhere"}]
    return [{"of": there, "to": here, "kind": "mirror", "copy": place, **gap} for place in places]


def fact_account(row, see) -> dict:
    return {"realm": f"host:{_server(row.maybe('server.name'), see)}", "name": row["name"], "active": row["enabled"], "shell": False, **({"uid": row["uid"]} if row.maybe("uid") is not None else {}), **({"sid": row["sid"]} if row.maybe("sid") else {})}


def fact_group(row, see) -> dict:
    return {"realm": f"host:{_server(row.maybe('server.name'), see)}", "name": row["name"], **({"gid": row["gid"]} if row.maybe("gid") is not None else {}), **({"sid": row["sid"]} if row.maybe("sid") else {})}


def fact_member(row, see) -> dict:
    return {"realm": f"host:{_server(row.maybe('server.name'), see)}", "group": row["group.name"], "who": row["member.name"], "kind": "either"}


# ---- who administers it


def _leads(row, see) -> bool:
    """May this account or group change who gets to the files? Rights come from a role, or from policies."""
    role, policies = row.maybe("role.name"), [ref["name"] for ref in row.maybe("management_access_policies") or ()]
    if not policies:
        if role is None:
            raise NotProved("the rights of an administrator were not shown")
        return _strong(role)
    return any(_strong(rule["role.name"]) for name in policies for policy in (see.one("access", name=name),) if policy["enabled"] for rule in policy["rules"])


def _strong(role: str) -> bool:
    last = re.split(r"[/:]", role)[-1]
    if last not in LEADS | LOOKS:
        raise NotProved(f"the role {last} is not known")
    return last in LEADS


def _own(admin) -> bool:
    return admin["is_local"] and admin.maybe("admin_type") != "remote-user"


def fact_account_admin(row, see) -> dict | None:
    return {"realm": f"host:{_me(see)}", "name": row["name"], "shell": False} if _own(row) else None


def fact_admin(row, see) -> dict | None:
    return {"system": _me(see), "who": row["name"], "kind": "account", "how": "an account of the storage system" if _own(row) else "signs in through the directory", **({"second_factor": False} if _own(row) else {})} if _leads(row, see) else None


def fact_admin_group(row, see) -> dict | None:
    if not row.maybe("group") or not any(one.maybe("enabled") for one in see.all("directories") if one["name"] == "management" or "management" in (one.maybe("services") or ())):
        return None
    return {"system": _me(see), "who": row["group"], "kind": "group", "how": "a group of the directory"} if _leads(row, see) else None


def fact_admin_nobody(version, see) -> dict | None:
    """Somebody who may only look is perhaps shown nobody but himself."""
    return None if any(_leads(row, see) for row in see.all("admins")) else {"gap": "the storage system named no administrator to this account"}


def fact_runs(version, see) -> list[dict]:
    names = {_me(see)} | {_server(row["name"], see) for row in see.some("servers")}
    return [{"system": _me(see), "kind": "storage", "hosts": sorted(names)}]


# ---- checks


def _wide(client: str) -> bool:
    try:
        net = ipaddress.ip_network(client, strict=False)
    except ValueError:
        return client == "*"
    return net.prefixlen < (8 if net.version == 4 else 16)


def _opens(rule, see) -> list[str]:
    """The folders behind a bad rule. None is an excuse only when everything was read."""
    if found := _uses(rule, see):
        return sorted({place for _, place in found})
    see.all("exports"), see.all("file_systems")
    return []


def _some(places: list[str]) -> str:
    return ", ".join(places[:3]) + (f" and {len(places) - 3} more" if len(places) > 3 else "")


def fb_export_everybody(rule, see) -> Judged:
    if not _wide(rule["client"]):
        return Judged(True, "the clients are named")
    if set(rule["security"]) <= KERBEROS or rule["by_certificate"]:
        return Judged(True, "everybody, but only with a Kerberos ticket or a certificate")
    places = _opens(rule, see) if rule["enabled"] else []
    return Judged(not places, f"{rule['client']} may mount {_some(places)}" if places else "nothing is exported with this list")


def fb_export_root(rule, see) -> Judged:
    if rule["squash"] == "":
        raise NotProved("the rule does not say what happens to root")
    if not rule["root"] and rule["anonymous"] != "0":
        return Judged(True, "root becomes an ordinary user")
    places = _opens(rule, see) if rule["enabled"] else []
    return Judged(not places, f"{rule['client']} on {_some(places)}: {'root stays root' if rule['root'] else 'root becomes user 0'}" if places else "nothing is exported with this list")


def fb_share_everybody(rule, see) -> Judged:
    if not rule["allow"] or not rule["enabled"] or not _is_everybody(rule["who"]):
        return Judged(True, "a named user or group" if rule["allow"] else "it keeps people out")
    used = [row["export_name"] for row in see.some("exports") if row["enabled"] and _kind(row) == "smb" and row.maybe("share_policy.name") == rule["list"]]
    used += [row["name"] for row in see.some("file_systems") if not row["destroyed"] and row["smb.enabled"] and row.maybe("smb.share_policy.name") == rule["list"]]
    if not used:
        see.all("exports"), see.all("file_systems")
    return Judged(not used, f"{rule['who']} on {_some(sorted(set(used)))}" if used else "no share uses this list")


def fb_guest(row, see) -> Judged:
    if row["smb_mode"] != "guest":
        return Judged(True, f"mode {row['smb_mode']}")
    shared = [system["name"] for system in see.all("file_systems") if system["smb.enabled"] and not system["destroyed"]]
    return Judged(not shared, f"guests may open {_some(shared)}" if shared else "no file system is shared over SMB")


def fb_own_admin(row, see) -> Judged:
    if not _own(row) or row["name"] == BUILT_IN:
        return Judged(True, "the built-in account" if row["name"] == BUILT_IN else "signs in through the directory")
    leads = _leads(row, see)
    return Judged(not leads, "an account of its own with the rights of an administrator" if leads else "may only look")


def fb_guessing(row, see) -> Judged:
    tries, length = row.maybe("max_login_attempts") or 0, row.maybe("min_password_length") or 1
    if not 1 <= tries <= 10:
        return Judged(False, f"locked after {tries} wrong tries" if tries else "never locked")
    return Judged(length >= 12, f"locked after {tries} wrong tries, at least {length} characters")


def fb_one_person_deletes(row, see) -> Judged:
    state = row["eradication_config.manual_eradication"]
    return Judged(state == "all-disabled", f"deleting for good: {state}")


def fb_log_stays(row, see) -> Judged:
    found = [one["uri"] for one in see.all("log_goes_to") if "management" in (one.maybe("services") or ["management"])]
    if not found:
        return Judged(False, "no log server for what administrators do")
    safe = any(uri.lower().startswith("tls://") for uri in found)
    return Judged(safe, "over TLS" if safe else "readable on the way")


def fb_directory_plain(row, see) -> Judged:
    if row.maybe("enabled") is False or not row["uris"]:
        return Judged(True, "not used")
    plain = [uri for uri in row["uris"] if not uri.lower().startswith("ldaps://")]
    return Judged(not plain, f"readable on the way to {_some(plain)}" if plain else "over TLS")


def fb_replication_plain(row, see) -> Judged:
    return Judged(row["encrypted"], "encrypted" if row["encrypted"] else "not encrypted")


def fb_support_open(row, see) -> Judged:
    return Judged(not row["remote_assist_active"], "open now" if row["remote_assist_active"] else "closed")


def fb_bucket_everybody(row, see) -> Judged:
    return Judged(row["public_status"] != "public", row["public_status"])
