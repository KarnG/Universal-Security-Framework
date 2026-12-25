"""Judges and facts for Veeam Backup & Replication. Its server holds the backups and their keys, so whoever may restore reads every file in them."""

from __future__ import annotations

import datetime as dt
import json
import re
from functools import lru_cache

from usvaf.readers import Odd
from usvaf.shared import some
from usvaf.truth import Judged, NotProved

DAY = 86_400
# Built-in roles, written without "Veeam" and blanks because the spelling differs between the interfaces. What stands under none of them is a question
RESTORES = {"backupadministrator": "may do everything (Backup Administrator)", "restoreoperator": "may restore everything (Restore Operator)"}
LOOKS_ONLY = {"backupviewer", "incidentapioperator"}
OPEN = {"WinLocal", "LinuxLocal", "Smb", "Nfs"}                                 # ordinary folders: an administrator of that computer deletes them
IN_BUCKET = {"AmazonS3", "S3Compatible", "WasabiCloud", "GoogleCloud", "IBMCloud", "ElevenElevenS3", "SmartObjectS3"}
IN_CONTAINER = {"AzureBlob"}
NO_BACKUP_JOB = {"VSphereReplica", "SureBackupContentScan", "VSphereCdpPolicy", "WindowsUniversalCdpPolicy", "LinuxUniversalCdpPolicy"}
OWN_CHECK = {"BackupServerInProductionDomain", "ImmutableOrOfflineMediaPresence", "ContainBackupCopies", "MfaEnabledInBackupConsole", "BackupServerUpToDate", "ConfigurationBackupEnabled", "ConfigurationBackupEncryptionEnabled", "ConfigurationBackupEnabledAndEncrypted"}
REPAIRED = {12: (12, 3, 2, 4934), 13: (13, 1, 2, 57)}                           # veeam.com/kb4948 and kb4934


def read_practices(raw: str) -> list[dict]:
    """The list of the product's own analyzer. Its name in the answer changed between the revisions of the interface."""
    try:
        whole = json.loads(raw)
        rows = whole.get("data") if whole.get("data") is not None else whole["items"]
    except (ValueError, KeyError, AttributeError, RecursionError):
        raise Odd("no list of best practices") from None
    total = (whole.get("pagination") or {}).get("total")
    if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows) or total is not None and total != len(rows):
        raise Odd("not the whole list of best practices")
    return rows


def _yes(value) -> bool:
    if value is True or value is False:
        return value
    raise NotProved(f"{str(value)[:20]} is neither yes nor no")


def _days(when: str, see) -> int:
    """How many days ago. The zone of the time does not matter for this."""
    try:
        then = dt.datetime.strptime(when[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=dt.timezone.utc).timestamp()
    except (ValueError, TypeError):
        raise NotProved("a time that is written in another way") from None
    days = int((see.one("target")["now"] - then) // DAY)
    if days < -1:
        raise NotProved("a time in the future: one of the two clocks is wrong")
    return max(days, 0)


# ---- people


def _role(name: str) -> str:
    return re.sub(r"[^a-z]", "", name.lower()).removeprefix("veeam")


def people(user, see) -> dict:
    """One row for each account or group with a role, what the role gives, and which directory it comes from."""
    roles, name = [_role(role["name"]) for role in user["roles"]], user["name"]
    kind = user["type"]
    if kind not in ("InternalUser", "InternalGroup", "ExternalUser", "ExternalGroup"):
        raise NotProved("a kind of account that is not known here")
    here, sign, _ = name.partition("\\")
    own = see.one("info")
    if kind.startswith("External"):
        place = "provider"
    elif sign:
        place = "here" if here.upper() in (own["name"].partition(".")[0].upper(), "BUILTIN", "NT AUTHORITY") else "directory"
    else:
        place = "directory" if "@" in name else "here" if own["platform"] == "Linux" else "unknown"
    return {"who": name, "group": kind.endswith("Group"), "place": place, "how": next((RESTORES[role] for role in sorted(roles) if role in RESTORES), ""), "rules": "backupadministrator" in roles,
            "unclear": [role["name"] for role in user["roles"] if _role(role["name"]) not in {*RESTORES, *LOOKS_ONLY}], "service": _yes(user["isServiceAccount"]), "second": _yes(user["mfaEnabled"])}


def _second(person, see) -> bool | None:
    """None: the identity provider decides."""
    if person["place"] == "provider":
        return None
    return _yes(see.one("settings")["mfaEnabled"]) and person["second"] and not person["service"] and not person["group"]


def fact_host(info, see) -> dict:
    return {"host": see.one("target")["name"], "names": [info["name"]], "addresses": [], "release": f"Veeam Backup & Replication {info['buildVersion']}"}


def fact_account(person, see) -> dict | None:
    if person["group"] or person["place"] != "here":
        return None
    return {"realm": f"host:{see.one('target')['name']}", "name": person["who"].rpartition("\\")[2], "active": True}


def fact_admin(person, see) -> list[dict]:
    here = {"system": see.one("target")["name"], "who": person["who"], "kind": "group" if person["group"] else "account"}
    if person["how"]:
        second = _second(person, see)
        return [{**here, "how": person["how"], **({"second_factor": second} if second is not None else {})}]
    return [{**here, "gap": f"{person['who']} has the role {some(person['unclear'])}. Nobody told here whether that role may restore or export"}] if person["unclear"] else []


def fact_runs(info, see) -> list[dict]:
    """The computers and folders in the backups. The server knows the passwords of encrypted ones, so they count as well."""
    here, hosts, places, odd = {"system": see.one("target")["name"], "kind": "backup"}, set(), set(), []
    for row in see.all("objects"):
        name = row["name"]
        if row["platformName"] != "UnstructuredData":
            hosts |= {name, name.partition(".")[0]} if re.fullmatch(r"[A-Za-z0-9.-]+", name) and not re.fullmatch(r"[0-9.]+", name) else {name}
        elif re.fullmatch(r"[A-Za-z0-9.-]+:/.*", name):
            places.add(name)
        else:
            odd.append(name)
    return ([{**here, "hosts": sorted(hosts), "places": sorted(places)}] if hosts or places else []) + ([{**here, "gap": f"{len(odd)} shares or buckets, and nobody told here which folder lies behind them: {some(sorted(odd))}"}] if odd else [])


# ---- where backups lie


def _lock(repository) -> tuple[bool, int | None]:
    """Whether new backups cannot be deleted for a while, and for how many days. None: as long as the retention says."""
    kind = repository["type"]
    if kind in OPEN:
        return False, 0
    if kind == "LinuxHardened":
        days, mode = repository["repository.makeRecentBackupsImmutableDays"], repository.maybe("repository.immutabilityMode")
    elif kind in IN_BUCKET | IN_CONTAINER:
        where = "bucket" if kind in IN_BUCKET else "container"
        if not _yes(repository[f"{where}.immutability.isEnabled"]):
            return False, 0
        days, mode = repository[f"{where}.immutability.daysCount"], repository.maybe(f"{where}.immutability.immutabilityMode")
    else:
        raise NotProved(f"it is not known here how a repository of the kind {kind[:40]} says whether backups can be deleted")
    if type(days) is not int:
        raise NotProved("the number of days is no number")
    return days > 0 or mode == "RetentionSettings", None if mode == "RetentionSettings" else days


@lru_cache(maxsize=2)
def _locked(see) -> dict[str, str]:
    """The id of every place whose newest backups nobody can delete, with its name. A pool counts when all its parts are locked, or when it copies at once to one that is."""
    out = {row["id"]: row["name"] for row in see.all("repositories") if _lock(row)[0]}
    for pool in see.all("pools"):
        parts, tier = [one["id"] for one in pool["performanceTier.performanceExtents"]], pool.maybe("capacityTier")
        away = [one["id"] for one in tier["extents"]] if tier is not None and _yes(tier["isEnabled"]) and _yes(tier["copyPolicyEnabled"]) else []
        if parts and set(parts) <= set(out) or away and set(away) <= set(out):
            out[pool["id"]] = pool["name"]
    return out


# ---- checks


def _practice(kind: str, see) -> bool | None:
    """What the product's own analyzer says. None: an administrator told it to be silent about this."""
    state = see.one("practices", type=kind)["status"]
    if state == "Suppressed":
        return None
    if state not in ("OK", "Violation"):
        raise NotProved("the product's own security analyzer has no result for this. Let it run once")
    return state == "OK"


def _said(kind: str, see, good: str, bad: str) -> Judged:
    fine = _practice(kind, see)
    return Judged(bool(fine), good if fine else "an administrator hid this warning of the product" if fine is None else bad)


def vbr_admin_password(person, see) -> Judged:
    if not person["how"] and not person["unclear"]:
        return Judged(True, "may only look")
    second = _second(person, see)
    if second is None:
        raise NotProved("the identity provider decides whether it asks for a second factor")
    what = person["how"] or f"role {some(person['unclear'])}"
    why = "a group, for which the product asks no second factor" if person["group"] else "a service account, which is never asked for one" if person["service"] else "a password alone"
    return Judged(second, "a second factor" if second else f"{why}; {what}")


def vbr_same_directory(person, see) -> Judged:
    if not person["rules"]:
        return Judged(True, "does not administer")
    if person["place"] == "unknown":
        raise NotProved("the name does not say whether it is an account of this server or of the domain")
    return Judged(person["place"] == "here", "an account of this server" if person["place"] == "here" else "administers the backups with an account of the company's directory")


def vbr_same_domain(info, see) -> Judged:
    return _said("BackupServerInProductionDomain", see, "not in the production domain", "the backup server is a member of the production domain")


def vbr_no_locked_copy(info, see) -> Judged:
    used = {row["repositoryId"] for row in see.all("backups")}
    found = sorted(name for number, name in _locked(see).items() if number in used)
    if found:
        return Judged(True, f"backups that nobody can delete lie in {some(found)}")
    fine = _practice("ImmutableOrOfflineMediaPresence", see)
    if fine:
        raise NotProved("the product says that there is a locked or offline copy, and no locked repository with backups was seen")
    return Judged(False, "every backup lies where an administrator can delete it")


def vbr_lock_short(repository, see) -> Judged | None:
    locked, days = _lock(repository)
    if not locked:
        return None
    return Judged(days is None or days >= 14, "as long as the retention says" if days is None else f"locked for {days} days")


def vbr_one_place(info, see) -> Judged:
    return _said("ContainBackupCopies", see, "there are copies of the backups", "the backups exist in one place only")


def _advanced(job):
    """The settings of a job, which lie in another place for a job that copies."""
    found = job.maybe("target.advancedSettings") if job["type"] == "BackupCopy" else job.maybe("storage.advancedSettings")
    if found is None:
        raise NotProved(f"it is not known here where a job of the kind {str(job['type'])[:40]} keeps its settings")
    return found


def vbr_job_plain(job, see) -> Judged | None:
    if job["type"] in NO_BACKUP_JOB or _yes(job["isDisabled"]):
        return None
    locked = _yes(_advanced(job)["storageData.encryption.isEnabled"])
    return Judged(locked, "encrypted" if locked else "the files of the backup can be read without a password")


def vbr_job_not_verified(job, see) -> Judged | None:
    if job["type"] in NO_BACKUP_JOB or _yes(job["isDisabled"]):
        return None
    checked = _yes(_advanced(job)["backupHealth.isEnabled"])
    return Judged(checked, "read again from time to time" if checked else "nothing reads its backups again")


def vbr_job_stopped(state, see) -> Judged | None:
    if state["status"] == "Disabled":
        return None
    last = state.maybe("lastRun")
    if last is None:
        return Judged(False, "has never run")
    days, result = _days(last, see), state["lastResult"]
    if days > 8 or result == "Failed":
        return Judged(False, f"last ran {days} days ago" if days > 8 else "its last run failed")
    if result not in ("Success", "Warning"):
        raise NotProved("its last run has no result yet")
    return Judged(True, "runs")


def vbr_config_backup(config, see) -> Judged:
    if not _yes(config["isEnabled"]):
        return Judged(False, "the settings of the backup server are not backed up")
    if not _yes(config["encryption.isEnabled"]):
        return Judged(False, "not encrypted, so the product leaves out all stored passwords")
    last = config.maybe("lastSuccessfulBackup.lastSuccessfulTime")
    if last is None:
        return Judged(False, "it never succeeded")
    days = _days(last, see)
    return Judged(days <= 8, f"last succeeded {days} days ago")


def vbr_analyzer(practice, see) -> Judged | None:
    kind, state = practice["type"], practice["status"]
    if kind in OWN_CHECK:
        return None
    if state in ("Violation", "Suppressed"):
        return Judged(False, "the product's own analyzer says: not as recommended" if state == "Violation" else "an administrator hid this warning of the product")
    if state != "OK":
        raise NotProved("the product's own analyzer has no result for this")
    return Judged(True, "as recommended")


def vbr_known_holes(info, see) -> Judged:
    try:
        found = tuple(int(part) for part in info["buildVersion"].split("."))
    except ValueError:
        raise NotProved("the version is written in another way than expected") from None
    if len(found) != 4 or found[0] > 13:
        raise NotProved("a version that is not known here")
    need = REPAIRED.get(found[0])
    if need is None or found < need:
        return Judged(False, f"build {info['buildVersion']}: a person with a small role gets the stored passwords and runs programs on the backup server (CVE-2026-93025, CVE-2026-87904)" if found[0] >= 12 else f"build {info['buildVersion']} gets no more repairs")
    return Judged(True, f"build {info['buildVersion']}")
