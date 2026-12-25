"""Judges and facts for Linux. Everything here gets one row and says what it shows."""

from __future__ import annotations

import base64
import fnmatch
import hashlib
import ipaddress
import re
import struct

from usvaf.readers import Odd, lines
from usvaf.truth import Judged, NotProved

# Programs from which one gets a shell or writes any file: editors, pagers, languages, tools that start other programs.
WAY_OUT = {"sh", "bash", "dash", "zsh", "ksh", "csh", "tcsh", "fish", "su", "sudo", "vi", "vim", "vim.basic", "view", "nano", "emacs", "ed", "less", "more", "most", "man", "find", "awk", "gawk", "mawk",
           "sed", "perl", "ruby", "lua", "php", "node", "tar", "zip", "rsync", "scp", "ssh", "env", "nice", "nohup", "timeout", "xargs", "tee", "cp", "mv", "dd", "install", "chmod", "chown", "docker",
           "podman", "nerdctl", "ctr", "kubectl", "gdb", "strace", "make", "git", "ftp", "mount", "mysql", "psql", "nmap", "tcpdump", "screen", "tmux", "script", "watch", "flock", "ld.so", "busybox", "openssl", "curl", "wget"}


# ---- readers


def read_sudo_rules(raw: str) -> list[dict]:
    """One row for each command of each rule. sudo prints the tags once, and they hold for the commands after them."""
    if re.search(r"^User \S+ is not allowed to run sudo on ", raw, re.M):
        return []
    head, found, body = raw.partition("may run the following commands on ")
    if not found:
        raise Odd("no list of rules")
    free = bool(re.search(r"!authenticate\b", head))
    out = []
    for line in body.split("\n")[1:]:
        if not line.strip():
            continue
        fits = re.fullmatch(r"\s+\(([^)]*)\) (.*)", line)
        if not fits:
            raise Odd("a line that is no rule")
        users, _, _ = fits[1].partition(":")
        password = not free
        for command in _split(fits[2]):
            while tag := re.match(r"([A-Z_]+): ?", command):
                password = {"NOPASSWD": False, "PASSWD": True}.get(tag[1], password)
                command = command[tag.end():]
            if not command:
                raise Odd("a rule without a command")
            out.append({"rule": f"({fits[1]}) {'' if password else 'NOPASSWD: '}{command}", "as": [u.strip() for u in users.split(",")], "password": password, "command": command})
    if not out:
        raise Odd("a list without rules")
    return out


def _split(text: str) -> list[str]:
    """Commands are parted by a comma and a blank. A comma inside a command is written with a backslash."""
    return [part.replace("\\,", ",").strip() for part in re.split(r"(?<!\\), ", text)]


def read_match_lines(raw: str) -> list[dict]:
    """grep ends with 1 when there is none, so an empty answer is odd."""
    rows = lines(raw)
    if not rows or not all(re.match(r"\s*match\s", row["line"], re.I) for row in rows):
        raise Odd("no Match lines")
    return rows


def read_files(raw: str) -> list[dict]:
    """Rights in the octal form, a blank, the path."""
    out = []
    for row in lines(raw):
        fits = re.fullmatch(r"([0-7]{3,4}) (/.*)", row["line"])
        if not fits:
            raise Odd("a line that is no file")
        out.append({"mode": int(fits[1], 8), "path": fits[2]})
    return out


def read_public_keys(raw: str) -> list[dict]:
    out = []
    for row in lines(raw):
        line = row["line"].strip()
        if line.startswith("#"):
            continue
        fits = re.match(r"(?:(?P<options>.*?)\s+)?(?P<kind>(?:sk-)?(?:ssh|ecdsa)-[a-z0-9@.-]+)\s+(?P<data>[A-Za-z0-9+/]+=*)(?:\s+(?P<comment>.*))?$", line)
        if not fits:
            raise Odd("a line that is no key")
        options, data = fits["options"] or "", fits["data"]
        try:
            blob = base64.b64decode(data + "=" * (-len(data) % 4))
        except ValueError:
            raise Odd("a line that is no key") from None
        out.append({"kind": fits["kind"], "bits": _bits(blob) if fits["kind"] == "ssh-rsa" else 0, "comment": fits["comment"] or "", "options": options,
                    "fingerprint": "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("="),
                    "only_from": _option(options, "from"), "only_command": _option(options, "command")})
    return out


def _option(options: str, name: str) -> str | None:
    fits = re.search(rf'(?:^|,){name}="((?:[^"\\]|\\.)*)"', options, re.I)
    return fits[1] if fits else None


def _bits(blob: bytes) -> int:
    """The length of an RSA number: three fields, each with its size in front."""
    try:
        at = 0
        for _ in range(3):
            size = struct.unpack_from(">I", blob, at)[0]
            field, at = blob[at + 4:at + 4 + size], at + 4 + size
        return int.from_bytes(field, "big").bit_length()
    except struct.error:
        raise Odd("a key that is not whole") from None


def read_exports(raw: str) -> list[dict]:
    out = []
    for row in lines(raw):
        fits = re.fullmatch(r"(/\S*)\s+(\S+?)\(([^()]*)\)", row["line"].strip())
        if not fits:
            raise Odd("a line that is no export")
        words = fits[3].split(",")
        path = re.sub(r"\\(\d{3})", lambda m: chr(int(m[1], 8)), fits[1])
        out.append({"path": path, "client": fits[2], "options": words, "sec": next((w[4:] for w in words if w.startswith("sec=")), "sys").split(":")})
    return out


def read_folder(raw: str) -> list[dict]:
    """`ls -ln`: rights, links, owner, group, size, date, name."""
    out = []
    for row in lines(raw):
        fits = re.fullmatch(r"([-dlbcps])([-rwxsStT]{9})([+.@]?)\s+\d+\s+(\d+)\s+(\d+)\s+(?:\d+|\d+,\s*\d+)\s+(\S+\s+\S+\s+\S+)\s(.*)", row["line"])
        if not fits:
            raise Odd("a line that is no folder")
        out.append({"kind": fits[1], "mode": _mode(fits[2]), "list": fits[3] == "+", "uid": int(fits[4]), "gid": int(fits[5]), "path": fits[7]})
    return out


def _mode(text: str) -> int:
    mode = 0
    for place, sign in enumerate(text):
        if sign not in "-ST":
            mode |= 0o400 >> place
        if place % 3 == 2 and sign in "sStT":
            mode |= 0o4000 >> place // 3
    return mode


def read_access_list(raw: str) -> list[dict]:
    """The numbers of a POSIX access list, one row for the folder. `default:` lines are for new files only."""
    out: dict = {"users": [], "groups": [], "group_obj": None, "mask": 7}
    for row in lines(raw):
        line = row["line"].split("#")[0].strip()
        if not line or line.startswith("default:"):
            continue
        fits = re.fullmatch(r"(user|group|mask|other):(\d*):([r-])([w-])([x-])", line)
        if not fits:
            raise Odd("a line that is no entry of an access list")
        bits = sum(value for sign, value in zip(fits.groups()[2:], (4, 2, 1)) if sign != "-")
        if fits[2]:
            out["users" if fits[1] == "user" else "groups"].append([int(fits[2]), bits])
        elif fits[1] == "group":
            out["group_obj"] = bits
        elif fits[1] == "mask":
            out["mask"] = bits
    if out["group_obj"] is None:
        raise Odd("an access list without its group")
    return [out]


# ---- facts


def fact_host(row, see) -> dict:
    addresses = [part["local"] for card in see.some("addresses") for part in card["addr_info"] if part["scope"] == "global"]
    name = row["w0"]
    return {"host": see.one("target")["name"], "names": sorted({name, name.split(".")[0]}), "addresses": addresses, "serves_files": bool(see.some("exports"))}


def _here(see) -> str:
    return "host:" + see.one("target")["name"]


def _unused(name: str, see) -> bool:
    """Nobody signs in as this account: its password is locked and it has no key. When that was not read, we do not say so."""
    try:
        locked = any(words["w0"] == name and words["w1"] in ("L", "LK") for words in see.all("passwords"))
        return locked and not any(key["asked_for.name"] == name for table in ("keys", "keys2") for key in see.all(table))
    except NotProved:
        return False


def fact_account(row, see) -> dict:
    person = row["login"] and (1000 <= row["uid"] < 60000 or row["uid"] > 65535)
    return {"realm": _here(see), "name": row["name"], "uid": row["uid"], "gid": row["gid"], "person": person, "shell": row["login"], "active": None if person or not _unused(row["name"], see) else False}


def fact_group(row, see) -> dict:
    return {"realm": _here(see), "name": row["name"], "gid": row["gid"]}


def fact_member(row, see) -> list[dict]:
    return [{"realm": _here(see), "group": row["name"], "who": who, "kind": "account"} for who in row["members"]]


def _lists(row) -> dict:
    out = {}
    for name in ("allowusers", "denyusers", "allowgroups", "denygroups"):
        rows = row.maybe(f"all.{name}")
        out[f"{name[:-6] if name.endswith('groups') else name[:-5]}_{'groups' if name.endswith('groups') else 'users'}"] = [w for line in rows for w in line.split()] if rows else None
    return out


def _passwords(row) -> bool:
    """Whether a password alone opens the door."""
    keyboard = row.maybe("kbdinteractiveauthentication") or row.maybe("challengeresponseauthentication")
    if row["passwordauthentication"] == "no" and (keyboard or "yes") == "no":
        return False
    ways = [way.split(",") for way in (row.maybe("authenticationmethods") or "any").split()]
    return any(way in (["any"], ["password"], ["keyboard-interactive"], ["keyboard-interactive:pam"]) for way in ways)


def _by_user_only(see) -> bool:
    """Whether every Match line looks at the name of the user alone. Whether one fits an address, nobody can say from here."""
    return all(re.fullmatch(r"\s*match\s+(user|group)\s+[^\s]+\s*", row["line"], re.I) for row in see.all("matches"))


def fact_ssh_rule(row, see) -> dict | None:
    """The general rule. With Match lines it does not hold for everybody, so each account is asked for by its name."""
    here = see.one("target")["name"]
    if see.all("matches"):
        if _by_user_only(see) and set(see.one("lookup")["passwd"].split()) <= {"files", "compat", "systemd"}:
            return None
        return {"host": here, "gap": "sshd has rules for some addresses or people (Match), which were not followed to their end"}
    return {"host": here, "password": _passwords(row), "key": row["pubkeyauthentication"] == "yes", "root": row["permitrootlogin"], **_lists(row)}


def fact_ssh_rule_user(row, see) -> dict | None:
    if not see.all("matches") or not _by_user_only(see):
        return None
    name, lists = row["asked_for.name"], _lists(row)
    if lists["allow_users"] is not None and not any(fnmatch.fnmatchcase(name, p) for p in lists["allow_users"]):
        return None
    return {"host": see.one("target")["name"], "password": _passwords(row), "key": row["pubkeyauthentication"] == "yes", "root": row["permitrootlogin"], **lists, "allow_users": [name]}


def fact_key_login(row, see) -> dict:
    sshd = see.one("sshd")
    if set(sshd["authorizedkeysfile"].split()) - {".ssh/authorized_keys", ".ssh/authorized_keys2", "%h/.ssh/authorized_keys", "%h/.ssh/authorized_keys2"}:
        raise NotProved("sshd looks for keys in another place than usual, and that was not read")
    for other in ("authorizedkeyscommand", "trustedusercakeys"):
        if (sshd.maybe(other) or "none") != "none":
            raise NotProved(f"sshd also takes keys from elsewhere ({other}), and that was not read")
    return {"host": see.one("target")["name"], "account": row["asked_for.name"], "fingerprint": row["fingerprint"], "only_from": row["only_from"].split(",") if row.maybe("only_from") else None,
            "only_command": row.maybe("only_command")}


fact_key_login_two = fact_key_login


def fact_becomes(row, see) -> list[dict]:
    command = row["command"]
    full = command == "ALL" or _program(command) in {"sh", "bash", "dash", "zsh", "ksh", "su"}
    return [{"host": see.one("target")["name"], "who": row["asked_for.name"], "kind": "account", "as": "root" if user in ("ALL", "root", "#0") else user, "password": row["password"], "full": full,
             "rule": f"{row['asked_for.name']}: {row['rule']}"[:300]} for user in row["as"]]


def _place(see, path: str) -> str:
    return f"{see.one('target')['name']}:{path}"


def fact_volume(row, see) -> dict:
    return {"place": _place(see, row["path"]), "export": row["path"]}


def fact_export(row, see) -> dict:
    words, client = row["options"], row["client"]
    if "all_squash" in words:
        raise NotProved(f"{row['path']}: all_squash makes everybody one account, and this was not followed")
    kinds = [s if s in ("sys", "krb5", "krb5i", "krb5p") else "sys" for s in row["sec"]]
    number = next((int(w[8:]) for w in words if re.fullmatch(r"anonuid=\d+", w)), None)
    name = "@" + client[1:] if client.startswith("@") else "0.0.0.0/0" if client in ("*", "<world>") else client
    return {"server": see.one("target")["name"], "export": row["path"], "order": _order(client), "clients": [name], "read": kinds, "write": kinds if "rw" in words else [], "root": "no_root_squash" in words,
            **({"anonymous_uid": number} if number is not None else {})}


def _order(client: str) -> int:
    """The kernel looks for a name first, then for a network, a pattern, a netgroup, and for everybody last."""
    if client in ("*", "<world>"):
        return 5
    if client.startswith("@"):
        return 4
    if "/" in client:
        return 2
    return 3 if "*" in client or "?" in client else 1


def fact_mount(row, see) -> dict | None:
    source = row["source"]
    if ":/" not in source:
        return None
    return {"host": see.one("target")["name"], "at": row["target"], "place": source, "how": "always"}


def fact_rights(row, see) -> dict:
    out = {"place": _place(see, row["asked_for.path"]), "uid": row["uid"], "gid": row["gid"], "mode": row["mode"]}
    if row["list"]:
        found = see.one("lists", **{"asked_for.path": row["asked_for.path"]})
        out |= {"users": found["users"], "groups": found["groups"], "group_obj": found["group_obj"], "mask": found["mask"]}
    return out


# ---- checks


def lnx_uid0(row, see) -> Judged:
    return Judged(row["uid"] != 0 or row["name"] == "root", f"{row['name']} has user number {row['uid']}")


def lnx_no_password(row, see) -> Judged:
    word = row["w1"]
    if word not in ("P", "PS", "L", "LK", "NP"):
        raise NotProved(f"passwd says {word[:10]}, which we do not know")
    return Judged(word != "NP", {"NP": "no password", "P": "a password", "PS": "a password"}.get(word, "locked"))


def lnx_ssh_root_password(row, see) -> Judged:
    root = row["permitrootlogin"]
    if root not in ("yes", "no", "without-password", "prohibit-password", "forced-commands-only"):
        raise NotProved("a setting that we do not know")
    good = root != "yes" or not _passwords(row)
    if good and see.all("matches"):
        raise NotProved("the general rule is good, but there are rules for some people or addresses (Match)")
    return Judged(good, f"PermitRootLogin {root}")


def lnx_ssh_match(row, see) -> Judged:
    see.one("sshd")
    return Judged(bool(re.fullmatch(r"\s*match\s+(user|group)\s+\S+\s*", row["line"], re.I)), row["line"].strip())


def lnx_ssh_empty_password(row, see) -> Judged:
    return Judged(row["permitemptypasswords"] == "no", f"PermitEmptyPasswords {row['permitemptypasswords']}")


def lnx_ssh_password(row, see) -> Judged:
    good = not _passwords(row)
    return Judged(good, "a key or a second factor is needed" if good else "a password is enough")


def _program(command: str) -> str:
    return command.split()[0].rsplit("/", 1)[-1]


def _as_root(row) -> bool:
    return bool({"ALL", "root", "#0"} & set(row["as"]))


def lnx_sudo_no_password(row, see) -> Judged | None:
    if row["asked_for.name"] == "root":
        return None
    everything = row["command"] == "ALL" or _program(row["command"]) in WAY_OUT
    return Judged(row["password"] or not everything or not _as_root(row), row["rule"])


def lnx_sudo_way_out(row, see) -> Judged | None:
    if row["asked_for.name"] == "root" or row["command"] == "ALL":
        return None
    return Judged(row["command"].startswith("!") or not _as_root(row) or _program(row["command"]) not in WAY_OUT, row["rule"])


def lnx_key_weak(row, see) -> Judged:
    kind = row["kind"]
    if kind == "ssh-rsa":
        return Judged(row["bits"] >= 2048, f"RSA with {row['bits']} bits")
    return Judged(kind != "ssh-dss", kind)


def lnx_export_root(row, see) -> Judged:
    words = row["options"]
    if not {"root_squash", "no_root_squash", "all_squash"} & set(words):
        raise NotProved("the line does not say what happens to root")
    return Judged("no_root_squash" not in words, "no_root_squash" if "no_root_squash" in words else "root_squash")


def lnx_export_everybody(row, see) -> Judged:
    client, strong = row["client"], all(s.startswith("krb5") for s in row["sec"])
    wide = client in ("*", "<world>")
    if "/" in client and not client.startswith("@"):
        try:
            wide = ipaddress.ip_network(client, strict=False).prefixlen == 0
        except ValueError:
            raise NotProved("a network that we cannot read") from None
    return Judged(not wide or strong, f"{client}, sec={':'.join(row['sec'])}")


def lnx_writable(row, see) -> Judged:
    return Judged(not row["mode"] & 0o002, f"rights {row['mode']:o}")


def lnx_shadow(row, see) -> Judged:
    mode = row["mode"]
    return Judged(row["uid"] == 0 and not mode & 0o027, f"rights {mode:04o}, owner {row['uid']}")
