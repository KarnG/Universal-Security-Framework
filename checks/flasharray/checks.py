"""Judges and facts for FlashArray. It gives disks to computers, and since API 2.3 also files. Since API 2.44 several servers may export them."""

from __future__ import annotations

import json
import re
from functools import lru_cache

from usvaf.readers import Odd
from usvaf.shared import directory, is_wide, some
from usvaf.truth import Judged, NotProved

NEWEST = 60             # the newest API 2.x whose description this program was written from
SINCE = {"has_files": 4, "has_own_users": 21, "has_access_rules": 36, "has_servers": 44}
KERBEROS = {"krb5", "krb5i", "krb5p"}
LEADS = {"array_admin", "storage_admin", "admin", "storage"}
LOOKS = {"readonly", "viewer", "support", "ops_admin", "audit"}
BUILT_IN = "pureuser"


def read_versions(raw: str) -> list[dict]:
    """One row: the newest version that both sides know, and what it can be asked."""
    try:
        named = json.loads(raw)["version"]        # FlashBlade calls the same list "versions"
        minors = [int(found[1]) for one in named if (found := re.fullmatch(r"2\.(\d{1,3})", one))]
    except (ValueError, KeyError, TypeError, RecursionError):
        raise Odd("no list of versions") from None
    if not minors:
        raise Odd("no version 2 of the API")
    best = max((n for n in minors if n <= NEWEST), default=0)
    return [{"version": f"2.{best}", **{name: best >= first for name, first in SINCE.items()}}]


# ---- facts


def _me(see) -> str:
    return see.one("target")["name"]


def _server(name: str | None, see) -> str:
    """The server that every system has carries the name of the target."""
    return _me(see) if name is None or name.startswith("_array") else name


def _kind(row) -> str:
    return "nfs" if row["policy.resource_type"].endswith("nfs") else "smb"


def _live(row) -> bool:
    return row["enabled"] and not row["destroyed"]


def _file_system(folder: str) -> str:
    """`pod::system:folder` is a managed directory. The system may lie in a pod."""
    return folder.rpartition(":")[0]


def _place(row, see) -> str:
    return f"{_server(row.maybe('server.name'), see)}:/{row['export_name'].strip('/')}"


def _asks(rows) -> set[str]:
    return {directory(row["base_dn"]) for row in rows if row.maybe("enabled") and row.maybe("base_dn")}


def fact_host(version, see) -> list[dict]:
    """The system itself, and every further server on it."""
    lifs, joined = see.all("interfaces"), see.some("domains")
    servers = {_server(row["name"], see): row for row in see.some("servers")} or {_me(see): None}
    named = {ref["name"] for name, row in servers.items() if row and name != _me(see) for ref in row.maybe("directory_services") or ()}
    out = []
    for name, server in servers.items():
        main = name == _me(see)
        mine = [lif for lif in lifs if main and not see.one("versions")["has_servers"] or any(_server(ref["name"], see) == name for ref in lif.maybe("attached_servers") or ()) or main and "file" not in lif["services"]]
        in_domain = [row for row in joined if _server(row.maybe("server.name"), see) == name]
        refs = {ref["name"] for ref in (server.maybe("directory_services") if server else None) or ()}
        asked = [row for row in see.some("directories") if (row["name"] in refs if not main else row["name"] not in named and set(row.maybe("services") or ()) & {"nfs", "smb"})]
        names = [see.one("array")["name"]] if main else []
        for row in in_domain:
            computer = row.maybe("computer_name") or row["name"]
            names += [computer, f"{computer}.{row['domain']}".lower()]
        realms = _asks(asked) | {directory(row["domain"]) for row in in_domain}
        out.append({"host": name, "names": list(dict.fromkeys(names)), "addresses": sorted({lif["eth.address"] for lif in mine if lif.maybe("eth.address")}), "serves_files": True, **({"asks": sorted(realms)} if realms else {})})
    return out


@lru_cache(maxsize=2)
def _with_snapshots(see) -> set[str]:
    return {_file_system(row["source.name"]) for row in see.all("snapshots") if not row["destroyed"]}


def fact_volume(row, see) -> dict | None:
    """Encryption of the disks cannot be switched off in this product. An SMB name is a door of its own to the same folder."""
    if not _live(row):
        return None
    system, nfs = _file_system(row["directory.name"]), _kind(row) == "nfs"
    if not nfs and any(_kind(other) == "nfs" and _live(other) and _place(other, see) == _place(row, see) for other in see.some("exports")):
        return None
    return {"place": _place(row, see), "export": row["policy.name"] if nfs else None, "encrypted": True, "snapshots_visible": system in _with_snapshots(see), "known_as": f"{see.one('array')['name']}:{system}{row['path'].rstrip('/')}"}


def fact_export(rule, see) -> list[dict]:
    """A list holds for every server that uses it. The maker does not say in which order rules decide, so the order of the list is taken."""
    out, order = [], [row["name"] for row in see.all("nfs_rules") if row["policy.name"] == rule["policy.name"]].index(rule["name"])
    for server in sorted({place.partition(":")[0] for place in _opens(rule, "nfs", see)}):
        here = {"server": server, "export": rule["policy.name"], "order": order}
        if rule["access"] == "all-squash":
            out.append({**here, "gap": "a rule makes everybody one account, and what this account may read was not followed"})
            continue
        number, kinds = str(rule.maybe("anonuid") or "65534"), ["sys" if kind == "auth_sys" else kind for kind in rule["security"]]
        out.append({**here, "clients": ["0.0.0.0/0" if rule["client"] in ("*", "::/0") else rule["client"]], "read": kinds, "write": kinds if rule["permission"] == "rw" else [], "root": rule["access"] == "no-root-squash" or number == "0",
                    **({"anonymous_uid": int(number)} if number.isascii() and number.isdigit() else {})})
    return out


def _opens(rule, kind: str, see) -> list[str]:
    """The folders that a list of clients opens."""
    return sorted({_place(row, see) for row in see.some("exports") if _live(row) and _kind(row) == kind and row["policy.name"] == rule["policy.name"]})


def fact_share(row, see) -> dict | None:
    """This product has no list of people for a share: everybody who can sign in gets as far as the rights of each folder."""
    if not _live(row) or _kind(row) == "nfs":
        return None
    return {"server": _server(row.maybe("server.name"), see), "share": row["export_name"].strip("/"), "place": _place(row, see), "who": "everybody who can sign in", "kind": "everyone", "allow": True, "may": "change"}


def fact_copy(row, see) -> list[dict]:
    """Pods are mirrored as a whole. Only the file systems in them concern `reach`."""
    out, array, pod = [], see.one("array")["name"], row["local_pod.name"]
    inside = [one for one in see.some("exports") if _live(one) and _file_system(one["directory.name"]).startswith(f"{pod}::")]
    for one in inside:
        system = _file_system(one["directory.name"]).partition("::")[2]
        for remote in row["remotes"]:
            here, there = (f"{name}{one['path'].rstrip('/')}" for name in (f"{array}:{pod}::{system}", f"{remote['name']}:{row['remote_pod.name']}::{system}"))
            gap = {"kind": "mirror", "gap": "its other end is in a storage system that was not read"}
            out.append({"of": here, "to": there, "place": _place(one, see), **gap} if row["direction"] == "outbound" else {"of": there, "to": here, "copy": _place(one, see), **gap})
    return out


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


def _second_factor(see) -> bool:
    """For every account that the array keeps itself: ssh and the web page both ask for more than a password."""
    rule = see.one("locking")
    ssh, web = (set(rule.maybe(f"required_authentication_methods.{way}") or ()) for way in ("ssh", "web_ui"))
    return "key" in ssh and "webauthn" in web


def _own(admin) -> bool:
    return admin["is_local"] and admin.maybe("admin_type") != "remote-user"


def fact_account_admin(row, see) -> dict | None:
    return {"realm": f"host:{_me(see)}", "name": row["name"], "shell": False} if _own(row) else None


def fact_admin(row, see) -> dict | None:
    return {"system": _me(see), "who": row["name"], "kind": "account", "how": "an account of the storage system" if _own(row) else "signs in through the directory", **({"second_factor": _second_factor(see)} if _own(row) else {})} if _leads(row, see) else None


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


def _behind(rule, kind: str, see) -> list[str]:
    """The folders behind a bad rule. None is an excuse only when everything was read."""
    if found := _opens(rule, kind, see):
        return found
    see.all("exports")
    return []


def fa_export_everybody(rule, see) -> Judged:
    if not is_wide(rule["client"]):
        return Judged(True, "the clients are named")
    if set(rule["security"]) <= KERBEROS:
        return Judged(True, "everybody, but only with a Kerberos ticket")
    places = _behind(rule, "nfs", see)
    return Judged(not places, f"{rule['client']} may mount {some(places)}" if places else "nothing is exported with this list")


def fa_export_root(rule, see) -> Judged:
    stays, again = rule["access"] == "no-root-squash", str(rule.maybe("anonuid") or "65534") == "0"
    if not stays and not again:
        return Judged(True, "root becomes an ordinary user")
    places = _behind(rule, "nfs", see)
    return Judged(not places, f"{rule['client']} on {some(places)}: {'root stays root' if stays else 'root becomes user 0'}" if places else "nothing is exported with this list")


def fa_smb_anonymous(rule, see) -> Judged:
    if not rule["anonymous_access_allowed"]:
        return Judged(True, "people have to sign in")
    places = _behind(rule, "smb", see)
    return Judged(not places, f"{rule['client']} on {some(places)}" if places else "no share uses this list")


def fa_own_admin(row, see) -> Judged:
    if not _own(row) or row["name"] == BUILT_IN:
        return Judged(True, "the built-in account" if row["name"] == BUILT_IN else "signs in through the directory")
    leads = _leads(row, see)
    if not leads:
        return Judged(True, "may only look")
    safe = _second_factor(see)
    return Judged(safe, "a second factor is required" if safe else "an account of its own with the rights of an administrator")


def fa_guessing(row, see) -> Judged:
    tries, length = row.maybe("max_login_attempts") or 0, row.maybe("min_password_length") or 1
    if not 1 <= tries <= 10:
        return Judged(False, f"locked after {tries} wrong tries" if tries else "never locked")
    return Judged(length >= 12, f"locked after {tries} wrong tries, at least {length} characters")


def fa_one_person_deletes(row, see) -> Judged:
    state = row["eradication_config.manual_eradication"]
    return Judged(state == "all-disabled", f"deleting for good: {state}")


def fa_log_stays(row, see) -> Judged:
    found = [one["uri"] for one in see.all("log_goes_to") if "management" in (one.maybe("services") or ["management"])]
    if not found:
        return Judged(False, "no log server for what administrators do")
    safe = any(uri.lower().startswith("tls://") for uri in found)
    return Judged(safe, "over TLS" if safe else "readable on the way")


def fa_directory_plain(row, see) -> Judged:
    if row.maybe("enabled") is False or not row["uris"]:
        return Judged(True, "not used")
    plain = [uri for uri in row["uris"] if not uri.lower().startswith("ldaps://")]
    if plain:
        return Judged(False, f"readable on the way to {some(plain)}")
    return Judged(row.maybe("check_peer") is not False, "nobody checks the certificate of the directory" if row.maybe("check_peer") is False else "over TLS")


def fa_replication_plain(row, see) -> Judged:
    return Judged(row["encryption"] == "encrypted", row["encryption"])


def fa_support_open(row, see) -> Judged:
    return Judged(not row["remote_assist_active"], "open now" if row["remote_assist_active"] else "closed")


def fa_disk_by_name(row, see) -> Judged | None:
    """The names of a computer: iqn for iSCSI. Fibre Channel and NVMe have no such password here."""
    if not row.maybe("iqns"):
        return None
    good = bool(row.maybe("chap.host_user"))
    return Judged(good, "with a CHAP password" if good else f"the name {row['iqns'][0]} alone is enough")
