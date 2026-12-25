"""Judges and facts for VMware vCenter. Whoever may copy or start a machine from here reads its disks, whatever the rights inside it say."""

from __future__ import annotations

import re
from functools import lru_cache

from usvaf.shared import directory, is_everybody, some
from usvaf.truth import Judged, NotProved

NO_ACCESS, READS_ONLY = -5, {-2, -3, -4, -5}
OWN = "vsphere.local"         # the directory inside vCenter. Somebody may have given it another name; then its accounts look like those of a directory that was not read
SERVICE = re.compile(r"-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")        # accounts of the parts of vCenter, which sign in with a certificate
ENDS = {"6.5": "2022-10-15", "6.7": "2022-10-15", "7.0": "2025-10-02", "8.0": "2027-10-11", "9.0": "2027-09-17", "9.1": "2028-08-12"}
SHELLS = {"TSM": "ESXi Shell", "TSM-SSH": "SSH"}

# One of these is enough to read what is on the disks, or to give oneself the right to do it.
ALONE = {"Authorization.ModifyPermissions": "may give rights", "Authorization.ModifyRoles": "may change what a role allows", "VirtualMachine.Provisioning.GetVmFiles": "may download the disks",
         "VirtualMachine.Provisioning.DiskRandomRead": "may read the disks", "VirtualMachine.Provisioning.DiskRandomAccess": "may read the disks", "VirtualMachine.Provisioning.Clone": "may copy the machine",
         "VApp.Export": "may export the machine with its disks",
         "VirtualMachine.Config.AddExistingDisk": "may attach disks to another machine"}
ON_STORAGE = "Datastore.FileManagement"      # counts on the datastore, where the disks lie as files, and says nothing on a machine or its folder
TOGETHER = {"VirtualMachine.Interact.ConsoleInteract", "VirtualMachine.Interact.SetCDMedia"}        # with a restart: another system starts and reads the disk
RESTART = {"VirtualMachine.Interact.Reset", "VirtualMachine.Interact.PowerOff", "VirtualMachine.Interact.PowerOn"}
PLACES = (("on_datacenter", "datacenter"), ("on_folder", "folder"), ("on_cluster", "cluster"), ("on_host", "host"), ("on_vm", "vm"), ("on_datastore", "datastore"))


def _holds(role) -> str:
    rights = set(role.maybe("privilege") or ())
    words = next((text for right, text in ALONE.items() if right in rights), "") or ("may start it from another disk" if TOGETHER <= rights and rights & RESTART else "")
    return f"role {role['name']}: {words}" if words else ""


def _holds_storage(role) -> str:
    return f"role {role['name']}: may download files of the storage, and the disks lie there" if ON_STORAGE in (role.maybe("privilege") or ()) else ""


def _name(principal: str) -> tuple[str, bool]:
    """The name for the facts, and whether it lives in vCenter itself. NAME@vsphere.local cannot be mistaken for an account of the company."""
    domain, _, name = principal.rpartition("\\")
    return (f"{name}@{OWN}", True) if domain.lower() == OWN else (principal, False)


# ---- tables


def permissions(content, see) -> list[dict]:
    """All entries of all objects, with the object on which they stand."""
    roles, out = {role["roleId"]: role for role in see.all("roles")}, []
    root = content["rootFolder.value"]
    for table, field in (("on_root", ""), *PLACES):
        for row in see.all(table):
            place = row[f"asked_for.{field}"] if field else root
            if table == "on_folder" and place == root:
                continue        # the list of folders names the top one again
            role = roles.get(row["roleId"])
            if role is None:
                raise NotProved(f"the role with the number {row['roleId']} was not read")
            out.append({"table": table, "place": place, "called": row["asked_for.name"] if field else "the whole vCenter", "principal": row["principal"], "group": row["group"], "role_id": row["roleId"], "role": role["name"],
                        "holds": _holds(role), "holds_storage": _holds_storage(role), "down": row["propagate"]})
    return out


def _tree(see) -> dict[str, list[list[str]]]:
    """vm -> the ways up to the top. Rights come down from the folders and from the hosts, and the nearest entry on a way decides."""
    above = _above(see)
    folder_of = {row["vm"]: row["asked_for.folder"] for row in see.all("in_folder")}
    center_of = {row["vm"]: row["asked_for.datacenter"] for row in see.all("in_datacenter")}
    cluster_of = {row["vm"]: row["asked_for.cluster"] for row in see.all("in_cluster")}
    host_of = {row["vm"]: row["asked_for.host"] for row in see.all("in_host")}
    out = {}
    for row in see.all("vms"):
        vm = row["vm"]
        folders = _upward(folder_of.get(vm), above)
        center = [center_of[vm]] if vm in center_of else []
        out[vm] = [[vm, *folders, *center], [vm, *(place[vm] for place in (host_of, cluster_of) if vm in place), *center]]
    return out


def _above(see) -> dict[str, str]:
    return {row["folder"]: row["asked_for.folder"] for row in see.all("below_folder")}


def _upward(step: str | None, above: dict[str, str]) -> list[str]:
    folders: list[str] = []
    while step and step not in folders:
        folders.append(step)
        step = above.get(step)
    return folders


def _stores(see) -> dict[str, list[list[str]]]:
    """vm -> the ways up from each datastore that holds its disks. A right on the storage reaches the disks without any right on the machine."""
    above = _above(see)
    folder_of = {row["datastore"]: row["asked_for.folder"] for row in see.all("store_in_folder")}
    center_of = {row["datastore"]: row["asked_for.datacenter"] for row in see.all("store_in_datacenter")}
    out: dict[str, list[list[str]]] = {}
    for row in see.all("disks_on"):
        store = row["value"]
        out.setdefault(row["asked_for.vm"], []).append([store, *_upward(folder_of.get(store), above), *([center_of[store]] if store in center_of else [])])
    return out


def _near(own: dict, way: list[str], root: str):
    """The entry that decides on this way: the nearest one. An entry that is not handed down counts only where it stands."""
    return next((own[place] for place in (*way, root) if place in own and (own[place]["down"] or place == way[0])), None)


def leaders(content, see) -> list[dict]:
    """One row for each name that rules machines: which, and by which role."""
    root, entries = content["rootFolder.value"], {}
    for row in see.all("permissions"):
        entries.setdefault((row["principal"], row["group"]), {})[row["place"]] = row
    tree, stores, out = _tree(see), _stores(see), []
    for (principal, group), own in entries.items():
        if SERVICE.search(principal):
            continue
        held = {}
        for vm, ways in tree.items():
            for way in ways:
                near = _near(own, way, root)
                if near is not None and near["holds"]:
                    held.setdefault(vm, near["holds"])
            for way in stores.get(vm, ()):
                near = _near(own, way, root)
                if near is not None and near["holds_storage"]:
                    held.setdefault(vm, near["holds_storage"])
        top = (own[root]["holds"] or own[root]["holds_storage"]) if root in own and own[root]["down"] else ""
        if held or top:
            who, local = _name(principal)
            out.append({"who": who, "principal": principal, "group": group, "local": local, "all": len(held) == len(tree), "vms": sorted(held), "how": next(iter(held.values()), top)})
    return out


def shells(row, see) -> list[dict]:
    """The two services that open a shell, with the name of their host."""
    found = {one["key"]: one for one in row["service"] if one["key"] in SHELLS}
    if set(found) != set(SHELLS):
        raise NotProved("the list of services does not name the shell")
    return [{"host": row["asked_for.asked_for.name"], "key": key, "running": one["running"], "policy": one["policy"]} for key, one in sorted(found.items())]


# ---- facts


def _here(see) -> str:
    return see.one("target")["name"]


def fact_host(content, see) -> dict:
    asks = {directory(domain) for one in see.some("providers") for domain in one.maybe("domain_names") or () if domain.lower() != OWN and "." in domain}
    return {"host": _here(see), "names": [], "addresses": [], "own_accounts_only": False, **({"asks": sorted(asks)} if asks else {})}


def fact_account(leader, see) -> dict | None:
    if not leader["local"] or leader["group"]:
        return None
    return {"realm": f"host:{_here(see)}", "name": leader["who"], "active": True, "shell": False}


def fact_group(leader, see) -> dict | None:
    return {"realm": f"host:{_here(see)}", "name": leader["who"]} if leader["local"] and leader["group"] else None


def fact_member(leader, see) -> dict | None:
    if not leader["local"] or not leader["group"]:
        return None
    return {"realm": f"host:{_here(see)}", "group": leader["who"], "gap": "vCenter does not show through this interface who is in its own groups. Look in Administration, Single Sign On, Users and Groups"}


def _part(leader, see) -> str:
    """Somebody who rules only some machines gets a system of its own, so that the others stay closed."""
    return _here(see) if leader["all"] else f"{_here(see)}, the part of {leader['who']}"


def _second(leader, see) -> bool | None:
    """vCenter itself asks for a password alone. Behind an identity provider nobody can say it from here."""
    if leader["local"]:
        return False
    try:
        kinds = {one["config_tag"] for one in see.all("providers")}
    except NotProved:
        return None
    return None if kinds else False


def fact_admin(leader, see) -> dict:
    second = _second(leader, see)
    return {"system": _part(leader, see), "who": leader["who"], "kind": "group" if leader["group"] else "account", "how": leader["how"], **({"second_factor": second} if second is not None else {})}


def fact_admin_rest(content, see) -> list[dict]:
    known = {row["datastore"] for row in see.all("store_in_folder")}
    lost = [row["name"] for row in see.all("datastores") if row["datastore"] not in known]
    more = [{"system": _here(see), "gap": f"The storage {some(lost)} stands in no folder that was shown, perhaps in a datastore cluster. Look there at the tab Permissions for the right Low level file operations"}] if lost else []
    return [*more, {"system": _here(see), "gap": "Global permissions are not shown through this interface. Look in Administration, Access Control, Global Permissions"}]


@lru_cache(maxsize=2)
def _known(see) -> dict[str, tuple[list[str], str]]:
    """vm -> every name and address by which others know this machine, and what is missing."""
    out = {}
    for row in see.all("vms"):
        vm = row["vm"]
        names, addresses = {row["name"]}, set()
        for guest in see.some("guests", **{"asked_for.vm": vm}):
            names |= {name for name in (guest.maybe("host_name"),) if name}
            addresses |= {guest.maybe("ip_address")}
        for card in see.some("cards", **{"asked_for.vm": vm}):
            if card.maybe("nic"):       # a real card, not a bridge that the machine makes for itself
                addresses |= {one["ip_address"] for one in card.maybe("ip.ip_addresses") or ()}
        addresses = {ip for ip in addresses if ip and not ip.lower().startswith(("127.", "::1", "fe80", "169.254.", "172.17."))}
        names |= {name.partition(".")[0] for name in names if name != row["name"]}
        out[vm] = (sorted(names | addresses), "" if addresses else row["name"])
    return out


def _machines(system: str, vms: list[str], see) -> list[dict]:
    known = _known(see)
    here, silent = {"system": system, "kind": "hypervisor"}, [known[vm][1] for vm in vms if known[vm][1]]
    out = [{**here, "hosts": sorted({name for vm in vms for name in known[vm][0]})}]
    return out + ([{**here, "gap": f"{len(silent)} machines do not say their address, so they are known by name only: {some(silent)}"}] if silent else [])


def fact_runs(content, see) -> list[dict]:
    return _machines(_here(see), [row["vm"] for row in see.all("vms")], see)


def fact_runs_part(leader, see) -> list[dict]:
    return [] if leader["all"] else _machines(_part(leader, see), leader["vms"], see)


# ---- checks


def vc_everybody(row, see) -> Judged:
    everybody = is_everybody(row["principal"]) and row["role_id"] != NO_ACCESS
    return Judged(not everybody, f"{row['principal']} has the role {row['role']} on {row['called']}" if everybody else "named accounts and groups")


def vc_local_admin(leader, see) -> Judged:
    bad = leader["local"] and not leader["group"] and leader["who"].lower() != f"administrator@{OWN}"
    return Judged(not bad, f"{leader['who']} ({leader['how']}, {len(leader['vms'])} machines)" if bad else "a group, an account of the directory, or the one for emergencies")


def vc_shell(row, see) -> Judged:
    if not isinstance(row["value"], bool):
        raise NotProved("neither yes nor no")
    return Judged(not row["value"], "on" if row["value"] else "off")


def vc_log_stays(content, see) -> Judged:
    content["about.version"]
    found = see.all("log_goes_to")
    plain = [row["hostname"] for row in found if row["protocol"] != "TLS"]
    if not found:
        return Judged(False, "no log server")
    return Judged(len(plain) < len(found), f"readable on the way to {some(plain)}" if plain else "over TLS")


def _supported(version: str, see) -> Judged:
    end = ENDS.get(".".join(version.split(".")[:2]))
    if end is None:
        raise NotProved(f"it is not known here until when version {version[:20]} is looked after")
    good = see.one("target")["today"] <= end
    return Judged(good, f"version {version}, general support until {end}")


def vc_out_of_support(content, see) -> Judged:
    return _supported(content["about.version"], see)


def esx_out_of_support(summary, see) -> Judged:
    return _supported(summary["config.product.version"], see)


def esx_lockdown(row, see) -> Judged:
    known = {"lockdownDisabled": False, "lockdownNormal": True, "lockdownStrict": True}
    if row["value"] not in known:
        raise NotProved("an unknown word for the lockdown mode")
    return Judged(known[row["value"]], row["value"])


def esx_shell(row, see) -> Judged:
    if row["policy"] not in ("on", "off", "automatic"):
        raise NotProved("an unknown word for the start of a service")
    bad = row["running"] or row["policy"] != "off"
    return Judged(not bad, f"{SHELLS[row['key']]}: {'running' if row['running'] else 'stopped'}, start {row['policy']}")
