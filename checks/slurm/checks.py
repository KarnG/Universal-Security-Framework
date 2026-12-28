"""Judges and facts for Slurm. A batch system starts programs as the person who asked, on computers where that person may not sign in."""

from __future__ import annotations

import re

from usvaf.readers import Odd, lines
from usvaf.shared import some
from usvaf.truth import Judged, NotProved

# The announcement of 2 September 2026 (CVE-2026-65107 and seven more) names the first repaired number of each release that is still cared for.
REPAIRED = {(25, 5): 9, (25, 11): 8, (26, 5): 4}
# Settings that name a program, and the account that runs it: slurmd and its helpers are root, slurmctld is SlurmUser, the rest runs inside the job of everybody.
RUN_BY = {"Prolog": "root", "Epilog": "root", "HealthCheckProgram": "root", "RebootProgram": "root", "UnkillableStepProgram": "root",
          "PrologSlurmctld": "SlurmUser", "EpilogSlurmctld": "SlurmUser", "ResumeProgram": "SlurmUser", "SuspendProgram": "SlurmUser", "ResumeFailProgram": "SlurmUser", "ResvProlog": "SlurmUser", "ResvEpilog": "SlurmUser",
          "TaskProlog": "everybody", "TaskEpilog": "everybody", "SrunProlog": "everybody", "SrunEpilog": "everybody"}


# ---- readers


def _settings(raw: str) -> dict:
    """The part before the first empty line of `scontrol show config`. The last line says that the controller answered, so a cut text is odd."""
    rows = raw.replace("\r", "").strip().split("\n")
    if not rows[0].startswith("Configuration data as of") or not re.fullmatch(r"Slurmctld\(\w+\) at \S+ is (UP|DOWN)", rows[-1].strip()):
        raise Odd("no whole configuration of Slurm")
    out: dict = {}
    for line in rows[1:]:
        if not line.strip():
            break
        fits = re.fullmatch(r"([A-Za-z_][A-Za-z0-9_]*(?:\[\d+\])?)\s*=\s?(.*)", line)
        if not fits:
            raise Odd("a line that is no setting")
        value = fits[2].strip()
        out.setdefault(fits[1], "" if value in ("(null)", "N/A") else value)
    return out


def read_settings(raw: str) -> list[dict]:
    return [_settings(raw)]


def read_dbd(raw: str) -> list[dict]:
    """The second half of `sacctmgr show configuration`: what the accounting server says about itself."""
    _, mark, rest = raw.replace("\r", "").partition("\nSlurmDBD configuration:\n")
    if not mark:
        raise Odd("no configuration of slurmdbd")
    out = {}
    for line in filter(str.strip, rest.split("\n")):
        name, sign, value = line.partition("=")
        if not sign:
            raise Odd("a line that is no setting")
        out[name.strip()] = "" if value.strip() == "(null)" else value.strip()
    return [out]


def read_objects(raw: str) -> list[dict]:
    """`Name=value Name=value`. The first of a name counts: a reason that an operator typed stands at the end and may hold anything."""
    out = []
    for row in lines(raw):
        parts = re.split(r"(?:^|\s)([A-Za-z][A-Za-z0-9_:/]{0,60})=", row["line"])
        if len(parts) < 3 or parts[0].strip() or parts[1] not in ("PartitionName", "NodeName"):
            raise Odd("a line that is no partition and no node")
        one: dict = {}
        for name, value in zip(parts[1::2], parts[2::2]):
            one.setdefault(name, value.strip())
        out.append(one)
    return out


def read_allowed_groups(raw: str) -> list[dict]:
    """The same answer as `partitions`, one row for each group that a partition names, because each has to be looked up."""
    names = {name for row in read_objects(raw) for name in _list(row.get("AllowGroups", "")) if name != "ALL"}
    return [{"group": name} for name in sorted(names)]


def read_bars(raw: str) -> list[dict]:
    """`sacctmgr -P`: the first line names the columns, a bar stands between them."""
    rows = [row["line"].split("|") for row in lines(raw)]
    if not rows:
        return []
    if rows[0][0] not in ("User", "Cluster") or any(len(row) != len(rows[0]) for row in rows):
        raise Odd("no table of sacctmgr")
    return [dict(zip(rows[0], row)) for row in rows[1:]]


def read_files(raw: str) -> list[dict]:
    """The files that rule the cluster, out of its configuration, and every folder above them. `needed`: the configuration names it, so it has to be there.
    `names`: programs that root starts and that only the text of this file names. The text is not read."""
    conf, found = _settings(raw), {}

    def add(path: str, use: str, what: str, needed: bool = True, names: str = "") -> None:
        if not path.startswith("/"):
            return
        pattern = "*" in path or "?" in path or "[" in path
        path = path.rsplit("/", 1)[0] if pattern else path.rstrip("/")
        row = found.setdefault(path, {"path": path, "use": use, "what": what, "needed": needed, "pattern": False, "names": ""})
        row["pattern"] |= pattern
        row["names"] = row["names"] or names
        for end in [m.start() for m in re.finditer("/", path)]:
            found.setdefault(path[:end] or "/", {"path": path[:end] or "/", "use": "folder of a key" if use == "key" else "folder", "what": f"folder of {what}", "needed": needed, "pattern": False, "names": ""})

    if not conf.get("SLURM_CONF", "").startswith("/"):
        raise Odd("the configuration does not say where its file is")
    home = conf["SLURM_CONF"].rsplit("/", 1)[0]
    add(conf["SLURM_CONF"], "root", "slurm.conf")
    for name, value in conf.items():
        if (setting := name.partition("[")[0]) in RUN_BY and value:
            add(value.split()[0], RUN_BY[setting], setting)
    add(conf.get("PlugStackConfig") or f"{home}/plugstack.conf", "root", "SPANK plugins", bool(conf.get("PlugStackConfig")))
    for part in conf.get("PluginDir", "").split(":"):
        add(part, "root", "PluginDir")
    for setting, name in (("JobSubmitPlugins", "job_submit.lua"), ("CliFilterPlugins", "cli_filter.lua")):
        if "lua" in _list(conf.get(setting, "").replace("job_submit/", "").replace("cli_filter/", "")):
            add(f"{home}/{name}", "SlurmUser" if setting == "JobSubmitPlugins" else "everybody", setting)
    if "burst_buffer/lua" in conf.get("BurstBufferType", ""):
        add(f"{home}/burst_buffer.lua", "SlurmUser", "BurstBufferType")
    spaces = conf.get("NamespaceType") or conf.get("JobContainerType") or ""      # the first name since 25.11, the second one before
    if spaces.endswith("/tmpfs"):
        add(f"{home}/job_container.conf", "root", "the namespaces of jobs", names="InitScript, CloneNSScript and CloneNSEpilog")
    elif spaces.endswith("/linux"):
        add(f"{home}/namespace.yaml", "root", "the namespaces of jobs", names="init_script, clone_ns_script, clone_ns_epilog and user_ns_script")
    if "helpers" in conf.get("NodeFeaturesPlugins", ""):
        helpers = re.findall(r"(?m)^Feature\s*=\s*\S+ Helper=(/\S+)", raw)      # the controller lists them behind its own settings
        add(f"{home}/helpers.conf", "root", "helpers.conf", names="" if helpers else "Helper")
        for path in helpers:
            add(path, "root", "a helper for features of nodes")
    if "munge" in conf.get("AuthType", "") + conf.get("CredType", ""):
        add("/etc/munge/munge.key", "key", "the key of munge")
    if "auth/slurm" in conf.get("AuthType", "") or "cred/slurm" in conf.get("CredType", ""):
        add(f"{home}/slurm.key", "key", "the key of Slurm")
    if jwt := re.search(r"jwt_key=([^,\s]+)", conf.get("AuthAltParameters", "")):
        add(jwt[1], "key", "the key for tokens")
    add(f"{home}/slurmdbd.conf", "key", "the password of the accounting database", False)
    return list(found.values())


def read_stat(raw: str) -> list[dict]:
    """Rights in the octal form, owner, group, kind and path."""
    out = []
    for row in lines(raw):
        fits = re.fullmatch(r"([0-7]{1,4}) (\d+) (\d+) (\w) (/.*)", row["line"])
        if not fits:
            raise Odd("a line that is no file")
        out.append({"mode": int(fits[1], 8), "uid": int(fits[2]), "gid": int(fits[3]), "kind": fits[4], "path": fits[5]})
    return out


def read_running(raw: str) -> list[dict]:
    """`ps`: the account, then the command with its options."""
    out = []
    for row in lines(raw):
        fits = re.fullmatch(r"(\S+)\s+(\S*slurmrestd(?:\s.*)?)", row["line"].strip())
        if not fits:
            raise Odd("a line that is no program")
        out.append({"user": fits[1], "command": fits[2]})
    return out


def _list(text: str) -> list[str]:
    return [word for word in re.split(r"[,\s]+", text) if word]


# ---- who sees what, and who may start jobs


def _slurm_user(conf) -> tuple[str, int]:
    fits = re.fullmatch(r"(\S+)\((\d+)\)", conf["SlurmUser"])
    if not fits:
        raise NotProved("SlurmUser is written in a way that we do not know")
    return fits[1], int(fits[2])


def _high(see) -> bool:
    """Whether the account that asked sees everything: root, SlurmUser, an Operator or an Administrator."""
    me = see.one("me")["w0"]
    return me in ("root", _slurm_user(see.one("config"))[0]) or any(row["Admin"] in ("Operator", "Administrator") for row in see.some("users", User=me))


def _whole_accounting(see) -> None:
    """slurmdbd leaves out what the asking account may not see, without a word about it."""
    if {"accounts", "users"} & set(_list(see.one("dbd")["PrivateData"])) and not _high(see):
        raise NotProved("slurmdbd hides other people from the account that asked (PrivateData). Make that account an Operator, which can read everything")


def _whole_cluster(see) -> None:
    if {"nodes", "partitions"} & set(_list(see.one("config")["PrivateData"])) and not _high(see):
        raise NotProved("slurmctld hides partitions or nodes from the account that asked (PrivateData). Make that account an Operator, which can read everything")


def _enforced(conf, what: str) -> bool:
    """`limits`, `qos`, `safe` and `wckeys` switch `associations` on as well, and Slurm shows that by itself."""
    words = set(_list(conf["AccountingStorageEnforce"].lower()))
    return "all" in words or what in words or (what == "associations" and bool({"limits", "qos", "safe", "wckeys"} & words))


def _in_use(row) -> bool:
    """A partition that takes jobs and has computers. One that is down starts nothing today."""
    return row["State"] == "UP" and int(row["TotalNodes"]) > 0


def _computers(row, see) -> list[str]:
    """Slurm writes the list of nodes in a short form. Each node names its partitions, so nothing has to be unfolded, and the number proves that none is missing."""
    _whole_cluster(see)
    found = [node["NodeHostName"] for node in see.all("nodes") if row["PartitionName"] in _list(node["Partitions"])]
    if len(found) != int(row["TotalNodes"]):
        raise NotProved(f"the partition {row['PartitionName']} has {row['TotalNodes']} computers, and {len(found)} of them were seen")
    return sorted(set(found))


def _above(account: str, see) -> set[str]:
    """An account and the accounts above it. A list of a partition holds for the accounts below, too."""
    parents, out = {row["Account"]: row["ParentName"] for row in see.all("associations") if not row["User"]}, set()
    while account and account not in out:
        out.add(account)
        if account not in parents:
            raise NotProved("an account without an entry of its own")
        account = parents[account]
    return out


def _fits(row, word: str, names: set[str]) -> bool:
    """AllowX and DenyX: Slurm prints only the one that counts."""
    allow = row.maybe(f"Allow{word}")
    if allow is not None:
        return allow == "ALL" or bool(names & set(_list(allow)))
    return not names & set(_list(row[f"Deny{word}"]))


def _by_account(row, see) -> set[str]:
    """The people whose entry in the accounting lets them into this partition."""
    _whole_accounting(see)
    conf, out = see.one("config"), set()
    for entry in see.all("associations", Cluster=conf["ClusterName"]):
        if not entry["User"] or entry["Partition"] not in ("", row["PartitionName"]) or not _fits(row, "Accounts", _above(entry["Account"], see)):
            continue
        qos = {name.lstrip("+") for name in _list(entry["QOS"]) if not name.startswith("-")}
        if row.maybe("AllowQos") == "ALL" or not _enforced(conf, "qos") or (_fits(row, "Qos", qos) if row.maybe("AllowQos") is not None else qos - set(_list(row["DenyQos"]))):
            out.add(entry["User"])
    return out - {"root"}


def _by_group(groups: list[str], see) -> set[str]:
    """As slurmctld does it: the members of the group, and everybody whose first group it is."""
    out: set[str] = set()
    for name in groups:
        for group in see.all("members", **{"asked_for.group": name}):
            out |= set(group["members"]) | {account["name"] for account in see.all("accounts", gid=group["gid"])}
    return out - {"root"}


# ---- facts


def _scheduler(see) -> str:
    return f"Slurm {see.one('config')['ClusterName']}"


def fact_job(row, see) -> dict | None:
    """Who may start programs on which computers. From where a job may be sent (AllocNodes) is no limit here: whoever may send one finds such a computer."""
    if not _in_use(row) or row["RootOnly"] == "YES":
        return None
    out: dict = {"scheduler": _scheduler(see), "queue": row["PartitionName"], "hosts": _computers(row, see), "everyone": False}
    groups = _list(row["AllowGroups"])
    every_group = "ALL" in groups
    try:
        if not _enforced(see.one("config"), "associations"):
            return {**out, "everyone": True} if every_group else {**out, "groups": groups}
        people = _by_account(row, see)
        return {**out, "who": sorted(people if every_group else people & _by_group(groups, see))}
    except NotProved as error:
        return {**out, "gap": str(error)}


def fact_job_administrators(row, see) -> dict | None:
    """An Administrator can change who may use a partition, so every partition is open to them. An Operator cannot."""
    if not see.some("users"):
        return None
    people = [user["User"] for user in see.some("users", Admin="Administrator") if user["User"] != "root"]
    hosts = sorted({node["NodeHostName"] for node in see.all("nodes")})
    return {"scheduler": _scheduler(see), "queue": "every partition, because an Administrator can open them", "hosts": hosts, "everyone": False, "who": sorted(people)} if people and hosts else None


def _controllers(row) -> list[str]:
    names = [re.sub(r"\(.*\)$", "", row[name]) for name in row if re.fullmatch(r"SlurmctldHost(\[\d+\])?", name)]
    if not names or not all(names):
        raise NotProved("the configuration names no controller")
    return names


def fact_runs(row, see) -> list[dict]:
    """The controller starts what it wants on every node, as whom it wants. So does root on this computer, because the nodes trust its key."""
    _whole_cluster(see)
    hosts = sorted({node["NodeHostName"] for node in see.all("nodes")})
    return [{"system": system, "kind": "scheduler", "hosts": hosts} for system in dict.fromkeys([*_controllers(row), see.one("target")["name"]])]


def fact_admin(row, see) -> list[dict]:
    """SlurmUser sends jobs as anybody, root included."""
    return [{"system": system, "who": _slurm_user(row)[0], "kind": "account", "how": "SlurmUser, who starts jobs as anybody"} for system in dict.fromkeys([*_controllers(row), see.one("target")["name"]])]


def fact_admin_accounting(row, see) -> list[dict]:
    """People with a higher level. They act on the jobs of others, but no job of theirs runs as somebody else, so they do not stand under the controller."""
    if row["AccountingStorageType"] != "accounting_storage/slurmdbd":
        return []        # without the accounting nobody has a higher level
    system = f"accounting of {_scheduler(see)}"
    try:
        _whole_accounting(see)
        people = see.all("users")
    except NotProved as error:
        return [{"system": system, "gap": str(error)}]
    out = [{"system": system, "who": user["User"], "kind": "account", "how": user["Admin"]} for user in people if user["Admin"] in ("Operator", "Administrator")]
    return out + [{"system": system, "who": user["User"], "kind": "account", "how": f"coordinator of {some(_list(user['Coord Accounts']))}"} for user in people if user["Coord Accounts"]]


# ---- checks


def slurm_auth(row, see) -> Judged:
    kinds = {row["AuthType"], row["CredType"], *_list(row["AuthAltTypes"])} - {""}
    if unknown := kinds - {"auth/munge", "auth/slurm", "auth/jwt", "auth/none", "cred/munge", "cred/slurm", "cred/none"}:
        raise NotProved(f"{sorted(unknown)[0][:30]} is a kind that we do not know")
    if not row["AuthType"] or not row["CredType"]:
        raise NotProved("the configuration does not say how the parts of Slurm know each other")
    return Judged(not {"auth/none", "cred/none"} & kinds, ", ".join(sorted(kinds)))


def slurm_user_root(row, see) -> Judged:
    name, uid = _slurm_user(row)
    return Judged(uid != 0, f"SlurmUser {name}")


def slurm_version(row, see) -> Judged:
    fits = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)[-.~\w]*", row["SLURM_VERSION"])
    if not fits:
        raise NotProved("a release number that we do not know")
    release, number = (int(fits[1]), int(fits[2])), int(fits[3])
    return Judged(release > max(REPAIRED) or number >= REPAIRED.get(release, 1000), f"Slurm {row['SLURM_VERSION']}")


def _known(row, see):
    """The rights of one file. A file that the configuration names has to be there."""
    found = see.all("stats", **{"asked_for.path": row["path"]})
    if not found and row["needed"]:
        raise NotProved(f"{row['path']} is not on this computer. Look at it where it lies: {row['what']}")
    return found


def _keepers(see) -> set[int]:
    """Who may own a key: root, SlurmUser and the account of munge. An owner reads his file whatever its rights say, and puts another one in its place."""
    return {0, _slurm_user(see.one("config"))[1], *(account["uid"] for account in see.all("accounts") if account["name"] in ("munge", "munged"))}


def _stranger(uid: int, path: str, see) -> str:
    """The name of an owner who has no business there. A daemon may run under another account of the system, and only the owner of the cluster knows that."""
    if uid in _keepers(see):
        return ""
    name = next((account["name"] for account in see.all("accounts") if account["uid"] == uid), f"the number {uid}")
    if uid < 1000:
        raise NotProved(f"{path} belongs to {name}. Is that the account under which munged or slurmdbd runs?")
    return name


def slurm_key(row, see) -> Judged | None:
    if row["use"] != "key" or not (found := _known(row, see)):
        return None
    mode, owner = found[0]["mode"], ""
    if not mode & 0o077:
        owner = _stranger(found[0]["uid"], row["path"], see)
    return Judged(not mode & 0o077 and not owner, f"{row['what']}: rights {mode:o}{', and it belongs to ' + owner if owner else ''}")


def slurm_writable(row, see) -> Judged | None:
    if row["use"] == "key" or not (found := _known(row, see)):
        return None
    trusted, bad = {0, _slurm_user(see.one("config"))[1]}, []
    inside = see.all("inside", **{"asked_for.path": row["path"]}) if row["pattern"] else []
    if row["pattern"] and not inside:
        raise NotProved(f"nobody saw what lies in {row['path']}")
    for file in [*found, *inside]:
        others = file["mode"] & 0o022 and not (file["kind"] == "d" and file["mode"] & 0o1000)
        if others or (_stranger(file["uid"], file["path"], see) if row["use"] == "folder of a key" else file["uid"] not in trusted):      # munge has an account of its own
            bad.append(f"{file['path']}: rights {file['mode']:o}, owner {file['uid']}")
    if row["names"] and not bad:
        raise NotProved(f"{row['path']} may name programs that root starts on every node ({row['names']}), and its text was not read. Who may change these programs, and the folders above them?")
    return Judged(not bad, some(bad) or f"{row['what']}: only root or SlurmUser may change it")


def slurm_rest_root(row, see) -> Judged:
    return Judged(row["user"] not in ("root", _slurm_user(see.one("config"))[0]), f"slurmrestd runs as {row['user']}")


def slurm_accounts_ignored(row, see) -> Judged | None:
    limits = []
    for word in ("Accounts", "Qos"):
        shown = {f"{name}{word}": value for name in ("Allow", "Deny") if (value := row.maybe(f"{name}{word}")) is not None}
        if not shown:
            raise NotProved(f"the partition does not say which {word} it takes")
        limits += [f"{name}={value}" for name, value in shown.items() if value not in ("", "ALL")]
    if not limits or not _in_use(row):
        return None
    return Judged(_enforced(see.one("config"), "associations"), ", ".join(limits))


def slurm_everybody(row, see) -> Judged | None:
    if not _in_use(row) or row["RootOnly"] == "YES":
        return None
    limited = _enforced(see.one("config"), "associations") or "ALL" not in _list(row["AllowGroups"])
    return Judged(limited, "only people of some groups or accounts" if limited else f"no limit on {row['TotalNodes']} computers")


def slurm_private_jobs(row, see) -> Judged:
    return Judged("jobs" in _list(row["PrivateData"]), f"PrivateData {row['PrivateData'] or 'is empty'}")


slurm_private_history = slurm_private_jobs


def slurm_adopt(row, see) -> Judged:
    flags, track = row["PrologFlags"], row["ProctrackType"]
    return Judged("contain" in _list(flags.lower()) and track == "proctrack/cgroup", f"PrologFlags {flags or 'is empty'}, {track}")


def slurm_stored_secrets(row, see) -> Judged:
    kept = {"job_env", "job_script"} & set(_list(row["AccountingStoreFlags"]))
    return Judged(not kept, f"AccountingStoreFlags {', '.join(sorted(kept)) or 'without them'}")
