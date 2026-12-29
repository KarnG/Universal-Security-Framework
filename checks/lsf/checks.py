"""Judges and facts for IBM Spectrum LSF. The forms of the answers come from IBM's documents, so every reader refuses what it does not know."""

from __future__ import annotations

import re
from pathlib import PurePosixPath

from usvaf.readers import Odd, lines
from usvaf.shared import some
from usvaf.truth import Judged, NotProved

REPAIRED = 10        # the fix pack of 10.1 with the new eauth inside, and without jobs of root


# ---- readers


def read_identity(raw: str) -> list[dict]:
    """`lsid`: release, name of the cluster, name of the computer that leads it."""
    release = re.search(r"^(?:IBM )?(?:Spectrum |Platform )?LSF\b.*?\b(\d+)\.(\d+)(?:\.(\d+))?(?:\.(\d+))?,", raw, re.M)
    cluster, leader = re.search(r"^My cluster name is (\S+)\s*$", raw, re.M), re.search(r"^My (?:master|management host) name is (\S+)\s*$", raw, re.M)
    if not (release and cluster and leader):
        raise Odd("no answer of lsid")
    return [{"release": [int(release[1]), int(release[2])], "pack": int(release[4] or 0), "text": release[0].rstrip(","), "cluster": cluster[1], "leader": leader[1]}]


def read_configuration(raw: str) -> list[dict]:
    """`badmin showconf mbd`: one `NAME=value` on each line. What nobody set is not there."""
    return [_configuration(raw)]


def _configuration(raw: str) -> dict:
    first, *rest = raw.replace("\r", "").strip().split("\n")
    if not first.startswith("MBD configuration at"):
        raise Odd("no configuration of mbatchd")
    out: dict = {}
    for line in filter(str.strip, rest):
        fits = re.fullmatch(r"\s*([A-Z][A-Z0-9_]*)\s*=\s*(.*)", line.rstrip())
        if not fits:
            raise Odd("a line that is no setting")
        out[fits[1]] = fits[2].strip("\"'")
    if not out.get("LSF_CONFDIR", "").startswith("/"):
        raise Odd("the configuration does not say where its files are")
    return out


def read_files(raw: str) -> list[dict]:
    """The folders and files that rule the cluster, and every folder above them."""
    conf, found = _configuration(raw), {}
    for name in ("LSF_CONFDIR", "LSB_CONFDIR", "LSF_SERVERDIR", "LSF_BINDIR", "LSF_LIBDIR", "LSB_SHAREDIR"):
        if path := conf.get(name, "").rstrip("/"):
            found[path] = name
    found[conf["LSF_CONFDIR"].rstrip("/") + "/lsf.conf"] = "lsf.conf"
    for path, name in list(found.items()):
        for end in [m.start() for m in re.finditer("/", path)]:
            found.setdefault(path[:end] or "/", f"folder of {name}")
    return [{"path": path, "what": what} for path, what in found.items()]


FIELD = re.compile(r"(USERS|HOSTS|ADMINISTRATORS|PRE_EXEC|POST_EXEC|HOST_PRE_EXEC|HOST_POST_EXEC|JOB_STARTER):\s*(.*)")


def read_queues(raw: str) -> list[dict]:
    """`bqueues -l`: a block for each queue. Its state stands under the word STATUS, the rest behind names in capitals."""
    parts = re.split(r"^QUEUE:\s*(\S+)[ \t]*$", raw.replace("\r", ""), flags=re.M)
    if len(parts) < 3 or parts[0].strip(" \n-"):
        raise Odd("no list of queues")
    out = []
    for name, text in zip(parts[1::2], parts[2::2]):
        one, last, rows = {"queue": name}, "", text.split("\n")
        for number, line in enumerate(rows):
            if re.match(r"\s*PRIO\s+NICE\s+STATUS\s", line) and number + 1 < len(rows):
                state = re.search(r"\b(Open|Closed):(\w+)", rows[number + 1])
                one["state"] = state[0] if state else None
            if fits := FIELD.match(line):
                last = fits[1]
                one[last] = fits[2].strip()
            elif last and line.startswith((" ", "\t")) and line.strip():
                one[last] += " " + line.strip()
            else:
                last = ""
        out.append(one)
    return out


def read_scripts(raw: str) -> list[dict]:
    """The same answer, one row for each program that a queue starts before, after or around the jobs of everybody, for each further file that its
    line names, and for the folders above: whoever may write there puts another file in its place. A file that only takes the output is left out."""
    found: dict[str, str] = {}
    for row in read_queues(raw):
        for name in ("PRE_EXEC", "POST_EXEC", "HOST_PRE_EXEC", "HOST_POST_EXEC", "JOB_STARTER"):
            if row.get(name):
                line = re.sub(r"(?:\d|&)?>{1,2}\s*\S+", " ", row[name])
                named = [part.rstrip("/") for part in re.findall(r"(?<![\w./$}*-])/[^\s\"';|&<>(),:=]+", line) if not part.startswith("/dev/")]
                for path in dict.fromkeys([line.split()[0].strip("\"'"), *named]) if line.split() else ():
                    found.setdefault(path, f"{name} of {row['queue']}")
                    for above in list(PurePosixPath(path).parents)[:-1] if path.startswith("/") else ():
                        found.setdefault(str(above), f"a folder above {path}, {name} of {row['queue']}")
    return [{"path": path, "what": what} for path, what in found.items()]


def read_members(raw: str) -> list[dict]:
    """`bugroup -r -w` and `bmgroup -r -w`: a group and its members, with all inner groups unfolded. With a third column the end of the list is not clear."""
    rows = [row["line"].split() for row in lines(raw)]
    if not rows or rows[0] not in (["GROUP_NAME", "USERS"], ["GROUP_NAME", "HOSTS"]):
        raise Odd("no list of groups in the form that we know")
    return [{"group": name.rstrip("/"), "members": members} for name, *members in rows[1:]]


def read_names(raw: str) -> list[dict]:
    rows = [row["line"].split() for row in lines(raw)]
    if any(len(row) != 1 or not re.fullmatch(r"[A-Za-z0-9_.-]+", row[0]) for row in rows):
        raise Odd("a line that is no name")
    return [{"name": row[0]} for row in rows]


def read_marks(raw: str) -> list[dict]:
    """Lines `NAME = value` that grep found."""
    out = []
    for row in lines(raw):
        fits = re.fullmatch(r"\s*([A-Za-z_]+)\s*=\s*(.*)", row["line"].split("#")[0].rstrip())
        if not fits:
            raise Odd("a line that is no setting")
        out.append({"name": fits[1].upper(), "value": fits[2].strip("\"'()")})
    if not out:
        raise Odd("grep ended well and showed nothing")
    return out


def read_stat(raw: str) -> list[dict]:
    """Rights in the octal form, the name of the owner, group, kind and path."""
    out = []
    for row in lines(raw):
        fits = re.fullmatch(r"([0-7]{1,4}) (\S+) (\d+) (\w) (/.*)", row["line"])
        if not fits:
            raise Odd("a line that is no file")
        out.append({"mode": int(fits[1], 8), "owner": fits[2], "gid": int(fits[3]), "kind": fits[4], "path": fits[5]})
    return out


# ---- who may start jobs where


def _yes(value: str | None) -> bool:
    return (value or "").strip().lower() in ("y", "yes")


def _administrators(see) -> list[str]:
    """The first one owns the configuration. A group in this list was not followed."""
    rows = see.all("cluster_file", name="ADMINISTRATORS")
    if len(rows) != 1 or not rows[0]["value"].split():
        raise NotProved("lsf.cluster does not name its administrators once")
    return rows[0]["value"].split()


def _kind(name: str, see) -> str:
    """The list does not say whether a name is a group. An account that this computer knows is one."""
    return "account" if see.some("accounts", name=name) else "either"


def _hosts(row, see) -> list[str]:
    """What HOSTS means. A preference (+2) and the mark of a first host (!) are no limits."""
    known = {host["name"] for host in see.all("hosts")}
    text, out, without = row["HOSTS"], set(), set()
    if text == "all hosts used by the LSF Batch system":
        text = "all"
    words = [re.sub(r"(\+\d*|!)$", "", word) for word in text.split()]
    for word in words:
        name = word.lstrip("~")
        if name == "all":
            some_hosts = known
        elif name == "none":
            some_hosts = set()
        elif name.endswith("/"):
            some_hosts = set(see.one("host_groups", group=name.rstrip("/"))["members"])
        elif name in known:
            some_hosts = {name}
        else:
            raise NotProved(f"HOSTS of the queue {row['queue']} names {name[:60]}, which was not followed")
        (without if word.startswith("~") else out).update(some_hosts)
    if not words:
        raise NotProved(f"the queue {row['queue']} shows no hosts")
    return sorted(out - without)


def _open(row) -> bool:
    """A queue that is closed takes no job, and one that is inactive starts none."""
    return row["state"].split(":")[0] == "Open" and row["state"].split(":")[1].startswith("Active")


def _users(row, see) -> tuple[bool, set[str], set[str], set[str]]:
    """Everybody, accounts, groups that LSF does not unfold because the operating system knows them, and the accounts that are left out."""
    everybody, who, groups, without = False, set(), set(), set()
    text = "all" if row["USERS"] == "all users" else row["USERS"]
    if not text:
        raise NotProved(f"the queue {row['queue']} shows no users")
    for word in text.split():
        name = word.lstrip("~")
        inside = {name}
        if name.endswith("/"):
            found = see.all("user_groups", group=name.rstrip("/"))
            if not found:
                if word.startswith("~"):
                    raise NotProved(f"the queue {row['queue']} leaves out the group {name[:60]}, which was not followed")
                groups.add(name.rstrip("/"))
                continue
            inside = set(found[0]["members"])
        if word.startswith("~"):
            without |= inside
        elif "all" in inside:
            everybody = True
        else:
            who |= inside
    return everybody, who - without, groups, without


# ---- facts


def _scheduler(see) -> str:
    return f"LSF {see.one('identity')['cluster']}"


def fact_job(row, see) -> list[dict] | dict | None:
    """Who may start programs on which computers through a queue."""
    if not _open(row):
        return None
    out: dict = {"scheduler": _scheduler(see), "queue": row["queue"], "hosts": _hosts(row, see), "everyone": False}
    try:
        everybody, who, groups, without = _users(row, see)
    except NotProved as error:
        return {**out, "gap": str(error)}
    if everybody and without:
        known = {account["name"] for account in see.some("accounts") if account["login"]} - without - {"root"}
        return [{**out, "who": sorted(known)}, {**out, "gap": f"the queue is open to all but {some(sorted(without))}, and the list of all accounts may be longer than this computer shows"}]
    if groups and without:
        return {**out, "gap": f"the queue takes the group {some(sorted(groups))} without {some(sorted(without))}, which was not followed"}
    return {**out, "everyone": everybody, "who": sorted(who), "groups": sorted(groups)}


def fact_job_lsrun(row, see) -> dict | None:
    """`lsrun` starts a program on any computer of the cluster and asks no queue. It is off only when LSF_DISABLE_LSRUN says so."""
    if _yes(row.maybe("LSF_DISABLE_LSRUN")):
        return None
    return {"scheduler": _scheduler(see), "queue": "lsrun, beside all queues", "hosts": sorted(host["name"] for host in see.all("hosts")), "everyone": True}


def fact_job_administrators(row, see) -> dict:
    """LSF takes jobs of its administrators in every queue, also when they are not in USERS."""
    return {"scheduler": _scheduler(see), "queue": "every queue, because administrators may use them all", "hosts": sorted(host["name"] for host in see.all("hosts")), "everyone": False, "who": _administrators(see)}


def fact_runs(row, see) -> list[dict]:
    """The leading computer, and this one: whoever is root here can be the administrator of LSF."""
    hosts = sorted(host["name"] for host in see.all("hosts"))
    return [{"system": system, "kind": "scheduler", "hosts": hosts} for system in dict.fromkeys([row["leader"], see.one("target")["name"]])]


def fact_admin(row, see) -> list[dict]:
    """The first administrator owns the configuration, which daemons with the rights of root read, and the programs that every job passes."""
    out = []
    for system in dict.fromkeys([row["leader"], see.one("target")["name"]]):
        try:
            out.append({"system": system, "who": (first := _administrators(see)[0]), "kind": _kind(first, see), "how": "first administrator of LSF, who owns its configuration"})
        except NotProved as error:
            out.append({"system": system, "gap": str(error)})
    return out


def fact_admin_others(row, see) -> list[dict]:
    """Further administrators act on all jobs and queues, but may not change the configuration."""
    return [{"system": f"jobs of {_scheduler(see)}", "who": name, "kind": _kind(name, see), "how": "administrator of LSF"} for name in _administrators(see)[1:]]


# ---- checks


def lsf_auth(row, see) -> Judged:
    kind = row["LSF_AUTH"].lower()
    if kind not in ("eauth", "ident", "none"):
        raise NotProved("a kind of authentication that we do not know")
    return Judged(kind == "eauth", f"LSF_AUTH={kind}")


def lsf_eauth_key(row, see) -> Judged:
    return Judged(bool(see.all("sudoers", name="LSF_EAUTH_KEY")), "a key of its own" if see.all("sudoers", name="LSF_EAUTH_KEY") else "no LSF_EAUTH_KEY in /etc/lsf.sudoers")


def lsf_version(row, see) -> Judged:
    if row["release"] > [10, 1]:
        raise NotProved("a release that is newer than this program")
    return Judged(row["release"] == [10, 1] and row["pack"] >= REPAIRED, row["text"])


def lsf_root(row, see) -> Judged:
    remote = row.maybe("LSF_ROOT_REX")
    old = see.one("identity")["pack"] < REPAIRED
    bad = [f"{name}={value}" for name, value, counts in (("LSF_ROOT_USER", row.maybe("LSF_ROOT_USER"), True), ("LSF_ROOT_REX", remote, old)) if value and counts and (name == "LSF_ROOT_REX" or _yes(value))]
    return Judged(not bad, ", ".join(bad) or "root is nobody special")


def lsf_strict(row, see) -> Judged:
    value = row["LSF_STRICT_CHECKING"].upper()
    if value not in ("Y", "N", "ENHANCED"):
        raise NotProved("a value of LSF_STRICT_CHECKING that we do not know")
    return Judged(value != "N", f"LSF_STRICT_CHECKING={value}")


def lsf_lsrun(row, see) -> Judged:
    value = row.maybe("LSF_DISABLE_LSRUN")
    return Judged(_yes(value), f"LSF_DISABLE_LSRUN={value or 'is not set'}")


def lsf_rsh(row, see) -> Judged:
    command = row.maybe("LSF_RSH") or "rsh"
    return Judged(command.split()[0].rsplit("/", 1)[-1] == "ssh", f"remote commands go through {command.split()[0]}")


def lsf_join(row, see) -> Judged | None:
    if row["name"] != "LSF_HOST_ADDR_RANGE":
        return None
    wide = [part for part in row["value"].split() if re.match(r"(\*|\d+-\d+|\d+-\*|\*-\d+)(\.|$)|\*:|::", part)]
    return Judged(not wide, f"LSF_HOST_ADDR_RANGE {row['value']}")


def lsf_jobs_visible(row, see) -> Judged:
    found = see.all("params", name="SECURE_JOB_INFO_LEVEL")
    levels = [int(one["value"]) for one in found if re.fullmatch(r"[0-5]", one["value"])]
    if len(levels) != len(found):
        raise NotProved("a level that we do not know")
    return Judged(bool(levels) and min(levels) > 0, f"SECURE_JOB_INFO_LEVEL {min(levels) if levels else 'is not set'}")


def _only_ours(row, see, table: str) -> Judged:
    found = see.one(table, **{"asked_for.path": row["path"]})
    others = found["mode"] & 0o022 and not (found["kind"] == "d" and found["mode"] & 0o1000)
    good = not others and found["owner"] in ("root", _administrators(see)[0])
    return Judged(good, f"{row['what']}: rights {found['mode']:o}, owner {found['owner']}")


def lsf_writable(row, see) -> Judged:
    return _only_ours(row, see, "stats")


def lsf_scripts(row, see) -> Judged:
    return _only_ours(row, see, "script_stats")


def lsf_sudoers(row, see) -> Judged:
    return Judged(row["owner"] == "root" and not row["mode"] & 0o077, f"rights {row['mode']:o}, owner {row['owner']}")


def lsf_everybody(row, see) -> Judged | None:
    if not _open(row):
        return None
    everybody = _users(row, see)[0]
    return Judged(not everybody, f"USERS {row['USERS']}, HOSTS {row['HOSTS']}")
