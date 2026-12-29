"""Judges and facts for Linux. Everything here gets one row and says what it shows."""

from __future__ import annotations

import base64
import fnmatch
import hashlib
import ipaddress
import json
import re
import struct

from usvaf import sudo
from usvaf.readers import Odd, lines
from usvaf.shared import is_wide, some
from usvaf.truth import Judged, NotProved

# ---- readers


def read_sudoers(raw: str) -> list[dict]:
    """One row for each person and command of each rule, from `cvtsudoers -f json -e`, where every alias is already filled in."""
    try:
        data = json.loads(raw)
        general, password_lines, load_lines = _defaults(data.get("Defaults", []))
        out = []
        for spec in data["User_Specs"]:
            hosts = [_thing(host) for host in spec["Host_List"]]
            people = [_thing(user) for user in spec["User_List"]]
            commands = [(part, command) for part in spec["Cmnd_Specs"] for command in part["Commands"]]
            for number, (part, command) in enumerate(commands):
                options = {name: value for one in part.get("Options", []) for name, value in one.items()}
                users, option = [_run_as(user) for user in part.get("runasusers", [{"username": general.get("runas_default", "root")}])], options.get("authenticate")
                taken = [later["command"] for _, later in commands[number + 1:] if later.get("negated")]
                text = ("!" if command.get("negated") else "") + command["command"]
                groups = [("!" if no else "") + name for _, name, no in map(_thing, part.get("runasgroups", []))]
                for kind, who, no in people:
                    out.append({"who": who, "kind": kind, "negated": no, "hosts": [list(host) for host in hosts], "as": users, "as_groups": groups, "password": "as Defaults say" if option is None else "asked" if option else "not asked", "password_lines": password_lines,
                                "exempt": general.get("exempt_group") or "", "asks_for": "another" if any(general.get(name) for name in ("targetpw", "rootpw", "runaspw")) else "own", "command": text, "taken": taken,
                                "loads": bool(options.get("setenv", general.get("setenv")) or general["loads"]), "load_lines": [] if options.get("setenv") is False else load_lines, "noexec": bool(options.get("noexec", general.get("noexec"))),
                                "rule": f"({', '.join(users)}{' : ' + ', '.join(groups) if users == [''] else ''}) {'NOPASSWD: ' if option is False else ''}{text}"})
    except (ValueError, KeyError, TypeError, AttributeError):
        raise Odd("rules in a form that we do not know") from None
    if not out:
        raise Odd("a file without rules")
    return out


def _thing(entry: dict) -> tuple[str, str, bool]:
    """Kind, name, and whether it is an exception."""
    kind, name = next((k, v) for k, v in entry.items() if k != "negated")
    return kind, str(name), bool(entry.get("negated"))


SIGN = {"usergroup": "%", "usergid": "%#", "userid": "#", "netgroup": "+", "nonunixgroup": "%:"}


def _run_as(entry: dict) -> str:
    kind, name, no = _thing(entry)
    return ("!" if no else "") + SIGN.get(kind, "") + name


def _defaults(entries: list[dict]) -> tuple[dict, list[dict], list[dict]]:
    """The settings for everybody, and every line about passwords with those for whom it holds, in the order in which sudo reads them (tried
    with 1.9.15): lines for all, computers and people as they stand in the file, then those for the account one becomes, then those for a command.
    Last the lines that let only some people, or only some commands, bring their own libraries."""
    general: dict = {"loads": False}
    lines_: list[tuple[int, dict]] = []
    loads: list[dict] = []
    for entry in entries:
        bound = [_thing(one) for one in entry.get("Binding", [])]
        kind = "all" if not bound else "computer" if bound[0][0] in ("hostname", "networkaddr") else "command" if bound[0][0] == "command" else "people"
        # `Defaults>root` and `Defaults:root` look the same here. sudo never asks root, so a line about root means the account one becomes
        kind = "target" if kind == "people" and {name for _, name, _ in bound} & {"root", "0"} else kind
        for option in entry.get("Options", []):
            if "authenticate" in option:
                lines_.append(({"target": 1, "command": 2}.get(kind, 0), {"for": kind, "bound": [list(one) for one in bound], "asks": bool(option["authenticate"])}))
                continue
            kept = option["env_keep"] if isinstance(option.get("env_keep"), list) and option.get("operation") != "list_remove" else []
            brings = any(fnmatch.fnmatchcase(name, str(one)) for one in kept for name in ("LD_PRELOAD", "LD_LIBRARY_PATH"))
            if bound and (brings or option.get("setenv") is True):
                loads.append({"for": kind, "bound": [list(one) for one in bound]})
            elif not bound:
                general["loads"] |= brings
                general |= {name: value for name, value in option.items() if name not in ("operation", "env_keep")}
    return general, [line for _, line in sorted(lines_, key=lambda one: one[0])], loads


SSHD, POLICY = "/etc/ssh/sshd_config", "/etc/crypto-policies/back-ends/opensshserver.config"     # Red Hat includes the second one, which holds ciphers only


def read_match_blocks(raw: str) -> list[dict]:
    """The Match blocks of sshd_config and of the files that it includes, each with its settings. The lines are `FILE:LINE`, without comments."""
    files: dict[str, list[tuple[str, str]]] = {}
    for row in lines(raw):
        fits = re.fullmatch(r'(/etc/ssh/[^:]+):\s*"?([A-Za-z0-9]+)"?(?:\s*=\s*|\s+)(\S.*)', row["line"].rstrip())       # sshd takes `Match=User x` and "Match" too (tried)
        if not fits:
            raise Odd("a line that is no setting of sshd")
        files.setdefault(fits[1], []).append((fits[2].lower(), " ".join(fits[3].replace('"', "").split())))
    if SSHD not in files:
        raise Odd("the settings of sshd are not where they usually are")
    blocks: list[dict] = []
    _walk(SSHD, files, None, blocks, 0)
    return blocks


def _walk(name: str, files: dict, block: dict | None, blocks: list[dict], depth: int) -> None:
    """A block ends with the next Match or with its file. An included file inside a block counts only for that block."""
    if depth > 16:
        raise Odd("files that include each other")
    for word, value in files[name]:
        if word == "match":
            words = value.lower().replace("=", " ").split()
            names = [one for one in words if one in ("all", "invalid-user")] if words[0] in ("all", "invalid-user") else words[::2]
            block = {"line": f"Match {value}", "by_name": set(names) <= {"user", "group", "all", "invalid-user"}, "settings": []}
            blocks.append(block)
        elif word == "include":
            for pattern in value.split():
                for inner in _included(pattern, files):
                    _walk(inner, files, block, blocks, depth + 1)
        elif block:
            block["settings"].append([word, value])


def _included(pattern: str, files: dict) -> list[str]:
    path = pattern if pattern.startswith("/") else f"/etc/ssh/{pattern}"
    folder, _, last = path.rpartition("/")
    if path == POLICY:
        return []
    if not (folder + "/").startswith("/etc/ssh/") or "ssh_config.d" in folder.replace("sshd_config.d", "").split("/") or ".." in path or not (last.endswith(".conf") or last == "sshd_config") or last.startswith("ssh_config"):
        raise Odd("sshd also reads files that were not looked at (Include)")
    return sorted(name for name in files if name.count("/") == path.count("/") and fnmatch.fnmatchcase(name, path))


def read_files(raw: str) -> list[dict]:
    """`f` or `d`, the rights in the octal form, the path."""
    out = []
    for row in lines(raw):
        fits = re.fullmatch(r"([fd]) ([0-7]{3,4}) (/.*)", row["line"])
        if not fits:
            raise Odd("a line that is no file")
        out.append({"kind": fits[1], "mode": int(fits[2], 8), "path": fits[3]})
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
        path = re.sub(r"\\(\d{3})", lambda m: chr(int(m[1], 8)), fits[1])
        out.append({"path": path, "client": fits[2], "kinds": _kinds(fits[3].split(","))})
    return out


def _kinds(words: list[str]) -> list[dict]:
    """A line may hold several `sec=`, each with its own rights behind it. What stands before the first one holds for all (tried with exportfs -s)."""
    at = [number for number, word in enumerate(words) if word.startswith("sec=")]
    parts = [(words[start][4:].split(":"), words[:at[0]] + words[start + 1:end]) for start, end in zip(at, [*at[1:], len(words)])] or [(["sys"], words)]
    out = []
    for names, own in parts:
        says = lambda yes, no: next((word == yes for word in reversed(own) if word in (yes, no)), None)  # noqa: B023, E731
        number = {name: next((int(word.partition("=")[2]) for word in reversed(own) if re.fullmatch(rf"{name}=\d+", word)), 65534) for name in ("anonuid", "anongid")}
        out.append({"sec": names, "write": says("rw", "ro") is True, "root_kept": says("no_root_squash", "root_squash"), "all_one": says("all_squash", "no_all_squash") is True, **number})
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


def _own_only(see) -> bool:
    """Whether this computer knows only the names in its own files. `sss` alone does not say that a directory stands behind it."""
    lookup = see.one("lookup")
    return all(set(re.sub(r"\[[^]]*\]", " ", lookup[what]).split()) <= {"files", "compat", "systemd", "db", "altfiles"} for what in ("passwd", "group"))


USUAL_KEYS = {".ssh/authorized_keys", ".ssh/authorized_keys2", "%h/.ssh/authorized_keys", "%h/.ssh/authorized_keys2"}


def fact_host(row, see) -> dict:
    addresses = [part["local"] for card in see.some("addresses") for part in card["addr_info"] if part["scope"] == "global"]
    name = row["w0"]
    return {"host": see.one("target")["name"], "names": sorted({name, name.split(".")[0]}), "addresses": addresses, "serves_files": bool(see.some("exports")), "own_accounts_only": _own_only(see)}


def _here(see) -> str:
    return "host:" + see.one("target")["name"]


def _unused(name: str, see) -> bool:
    """Nobody signs in as this account: its password is locked and it has no key. When that was not read, we do not say so."""
    try:
        locked = any(words["w0"] == name and words["w1"] in ("L", "LK") for words in see.all("passwords"))
        return locked and not any(key["asked_for.name"] == name for table in ("keys", "keys2") for key in see.all(table))
    except NotProved:
        return False


# PAM modules that ask nobody outside this computer
OWN_MODULES = {f"pam_{name}.so" for name in "unix permit deny nologin env rootok faildelay faillock tally tally2 shells listfile group wheel securetty succeed_if usertype localuser cap access time limits "
               "sepermit selinux loginuid lastlog mail motd umask pwquality warn debug issue gnome_keyring kwallet5 ecryptfs".split()}


def _asks_outside(see) -> bool:
    """Whether a sign-in may ask a service of the company, which then knows a password for an account that is locked here."""
    try:
        modules = {word.rsplit("/", 1)[-1] for row in see.all("pam") for word in row["line"].partition("#")[0].split() if word.endswith(".so")}
        if not modules & {"pam_unix.so"}:
            return True
        strange = modules - OWN_MODULES
        return bool(strange - {"pam_sss.so"}) or bool(strange) and any(row["line"].startswith("/etc/sssd/") for row in see.all("company"))      # sssd without a file of settings knows nobody
    except NotProved:
        return True


def _password(name: str, see) -> str:
    """Does a password open this account? Locked here and nobody else to ask: no."""
    try:
        told = [words for words in see.all("passwords") if words["w0"] == name]
    except NotProved:
        try:
            told = see.part("password", name, **{"asked_for.name": name})
        except NotProved:
            return "unknown"
    if len(told) != 1 or told[0]["w1"] not in ("P", "PS", "NP", "L", "LK"):
        return "unknown"
    if told[0].maybe("w2") is None:      # without a date it stands in no list of passwords here. The directory has it, and there people have passwords
        return "unknown" if _own_only(see) else "yes"
    if told[0]["w1"] not in ("L", "LK"):
        return "yes"
    return "unknown" if _asks_outside(see) else "no"


def fact_account(row, see) -> dict:
    person = row["login"] and (1000 <= row["uid"] < 60000 or row["uid"] > 65535)
    return {"realm": _here(see), "name": row["name"], "uid": row["uid"], "gid": row["gid"], "person": person, "shell": row["login"], "active": None if person or not _unused(row["name"], see) else False,
            "password": _password(row["name"], see)}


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


def _methods(text: str) -> bool:
    return any(way in ("any", "password", "keyboard-interactive", "keyboard-interactive:pam") for way in text.split())


LOGIN = {"passwordauthentication", "kbdinteractiveauthentication", "challengeresponseauthentication", "authenticationmethods"}
# What sshd does by itself or what is no matter of access. Everything else in a Match block is about who gets in.
ASIDE = {"maxauthtries", "maxsessions", "banner", "loglevel", "logverbose", "clientaliveinterval", "clientalivecountmax", "ipqos", "rekeylimit", "unusedconnectiontimeout", "channeltimeout",
         "allowtcpforwarding", "x11forwarding", "x11displayoffset", "x11maxdisplays", "x11uselocalhost", "allowagentforwarding", "permittunnel", "gatewayports", "allowstreamlocalforwarding", "disableforwarding", "permitopen", "permitlisten", "acceptenv", "streamlocalbindmask"}
ROOT_MAY = ("no", "forced-commands-only", "prohibit-password", "without-password", "yes")


def _change(word: str, value: str, general) -> str:
    """What one setting of a Match block does to the general rule: `less`, `more`, or `?` when nobody can say from here."""
    value, now = value.lower(), general.maybe(word)
    now = now.lower() if isinstance(now, str) else now
    if value == now or word.startswith("deny") or word in ("refuseconnection", "maxauthtries", "maxsessions", "banner", "loglevel", "logverbose", "clientaliveinterval", "clientalivecountmax", "ipqos", "rekeylimit", "unusedconnectiontimeout", "channeltimeout"):
        return "less"
    if word == "permitrootlogin" and value in ROOT_MAY and now in ROOT_MAY:
        return "more" if ROOT_MAY.index(value) > ROOT_MAY.index(now) else "less"
    if word == "authenticationmethods":
        return "more" if _methods(value) and not _methods(now or "any") else "less" if (now or "any") == "any" else "?"
    if word in ("allowusers", "allowgroups"):       # a list in a block takes the place of the general one (tried)
        return "?" if general.maybe(f"all.{word}") else "less"
    if word in ("forcecommand", "chrootdirectory"):
        return "less" if value != "none" else "?"
    if word == "disableforwarding":
        return "less" if value == "yes" else "?"
    if value == "no" and word not in ("strictmodes", "exposeauthinfo", "usepam"):
        return "less"
    return "more" if value == "yes" and word in LOGIN | {"permitemptypasswords", "hostbasedauthentication"} else "?"


def _looser(blocks, general, words: set[str]) -> list:
    """The blocks that may allow more than the general rule in one of these settings."""
    return [block for block in blocks if any(word in words and _change(word, value, general) != "less" for word, value in block["settings"])]


def _about_people(see) -> list:
    """The blocks that have a say in who signs in."""
    return [block for block in see.all("matches") if any(word not in ASIDE for word, _ in block["settings"])]


def _elsewhere(row, see) -> str | None:
    """Ways to sign in besides a password and the usual list of keys. Who can use them is written down somewhere else."""
    out = [text for name, text in (("trustedusercakeys", "a certificate"), ("authorizedkeyscommand", "a command that hands over keys")) if (row.maybe(name) or "none") != "none"]
    if set((row.maybe("authorizedkeysfile") or "").split()) - {*USUAL_KEYS, "none"}:
        out.append("a list of keys in another place than usual")
    if row.maybe("hostbasedauthentication") == "yes":
        out.append("the word of another computer (HostbasedAuthentication)")
    if row.maybe("gssapiauthentication") == "yes":
        try:
            out += ["a Kerberos ticket"] if any(found["line"] == "/etc/krb5.keytab" for found in see.all("company")) else []
        except NotProved:
            out.append("a Kerberos ticket")
    return " or ".join(out) or None


def fact_ssh_rule(row, see) -> dict | None:
    """The general rule. With a Match block it does not hold for everybody, so each account is asked for by its name."""
    here, blocks = see.one("target")["name"], _about_people(see)
    if blocks:
        if all(block["by_name"] for block in blocks) and _own_only(see):
            return None
        return {"host": here, "gap": "sshd has rules for some addresses or people (Match), which were not followed to their end"}
    return {"host": here, "password": _passwords(row), "key": row["pubkeyauthentication"] == "yes", "root": row["permitrootlogin"], **_lists(row), "elsewhere": _elsewhere(row, see)}


def fact_ssh_rule_user(row, see) -> dict | None:
    blocks = _about_people(see)
    if not blocks or not all(block["by_name"] for block in blocks):
        return None
    name, lists = row["asked_for.name"], _lists(row)
    if lists["allow_users"] is not None and not any(fnmatch.fnmatchcase(name, p) for p in lists["allow_users"]):
        return None
    return {"host": see.one("target")["name"], "password": _passwords(row), "key": row["pubkeyauthentication"] == "yes", "root": row["permitrootlogin"], **lists, "allow_users": [name], "elsewhere": _elsewhere(row, see)}


def fact_key_login(row, see) -> dict:
    sshd = see.one("sshd")
    if set(sshd["authorizedkeysfile"].split()) - USUAL_KEYS:
        raise NotProved("sshd looks for keys in another place than usual, and that was not read")
    for other in ("authorizedkeyscommand", "trustedusercakeys"):
        if (sshd.maybe(other) or "none") != "none":
            raise NotProved(f"sshd also takes keys from elsewhere ({other}), and that was not read")
    if any(word.startswith("authorized") or word == "trustedusercakeys" for block in see.all("matches") for word, _ in block["settings"]):
        raise NotProved("sshd looks for the keys of some people in another place (Match), and that was not read")
    return {"host": see.one("target")["name"], "account": row["asked_for.name"], "fingerprint": row["fingerprint"], "only_from": row["only_from"].split(",") if row.maybe("only_from") else None,
            "only_command": row.maybe("only_command")}


fact_key_login_two = fact_key_login


def _on_this_computer(row, see) -> bool:
    """Whether a sudo rule holds here. The last entry that fits decides, as in sudo itself."""
    return _fits_here(row["hosts"], see)


def _fits_here(hosts, see) -> bool:
    name, holds = see.one("name")["w0"].lower(), False
    if not re.fullmatch(r"[a-z0-9_.-]+", name) or len(list(see.one("name"))) != 1:
        raise NotProved("the computer did not say its name")
    addresses = [ipaddress.ip_address(part["local"]) for card in see.all("addresses") for part in card["addr_info"]]
    for kind, host, negated in hosts:
        if kind == "hostname":
            fits = host == "ALL" or fnmatch.fnmatchcase(name, host.lower()) or fnmatch.fnmatchcase(name.split(".")[0], host.lower()) or host.lower().split(".")[0] == name.split(".")[0]
        elif kind == "networkaddr":
            network = ipaddress.ip_network(host, strict=False)
            fits = any(address in network for address in addresses if address.version == network.version)
        else:
            raise NotProved(f"a sudo rule names computers through a {kind}, which was not followed")
        holds = not negated if fits else holds
    return holds


SUDO_KIND = {"username": "account", "usergroup": "group", "userid": "number", "usergid": "number"}


def _root(row) -> bool:
    """Whether the rule leads to root. The last name that fits decides, as in sudo itself (tried: `(ALL, !root)` does not)."""
    out = False
    for name in row["as"]:
        if name.lstrip("!").startswith(("%", "+")):
            raise NotProved(f"the rule names the accounts one may become through a group ({name[:60]}). Is root in it?")
        if name.lstrip("!") in ("ALL", "root", "#0"):
            out = not name.startswith("!")
    if row["as"] == [""] and set(row["as_groups"]) & {"ALL", "root", "#0", "shadow", "disk", "docker", "lxd", "sudo", "wheel"}:
        raise NotProved(f"the rule gives the group {row['as_groups'][0][:60]}. May that group be used to become root?")
    return out


def _brings_libraries(row, command: str, see) -> bool:
    """Whether the caller of this command may set LD_PRELOAD, through a line for everybody or one that fits these people or this command."""
    if row["loads"]:
        return True
    for line in row["load_lines"]:
        if any(no for _, _, no in line["bound"]):
            raise NotProved("a Defaults line lets everybody but some bring their own libraries, and that was not followed")
        if line["for"] == "command":
            if any(_within(command, one) or _within(one, command) for _, one, _ in line["bound"]):
                return True
        elif _holds_for(line, row, see):
            return True
    return False


def _power(row, see, root: bool = True, command: str = "") -> sudo.Power:
    """What the command is worth. What a later `!` takes away counts only when it takes the whole command."""
    command = command or row["command"]
    if {"ALL", command} & set(row["taken"]):
        return sudo.Power(sudo.HARMLESS, "")
    found = sudo.power(command, loads=_brings_libraries(row, command, see), noexec=row["noexec"], root=root)
    if found.grade == sudo.ROOT and command != "ALL" and sudo.is_password(command) and row["taken"]:
        return sudo.Power(sudo.ASK, "may it set the password of another administrator?")
    return found


def _in_group(name: str, group: str, see) -> bool:
    """Whether an account is in a group, by its first group or by the list of members."""
    rows = [one for one in see.all("groups") if group in (one["name"], f"#{one['gid']}")]
    if any(name in one["members"] or any(who["name"] == name and who["gid"] == one["gid"] for who in see.all("accounts")) for one in rows):
        return True
    if not _own_only(see):
        raise NotProved(f"whether {name[:60]} is in the group {group[:60]} is known to the directory, and that was not asked")
    return False


def _same_people(row, kind: str, name: str, see) -> bool:
    """Whether a line about some people is also about somebody in this rule."""
    who = row["who"]
    if name == "ALL" or who == "ALL" or (kind, name) == (row["kind"], who):
        return True
    if kind == "username" and row["kind"] == "username":
        return False
    if {kind, row["kind"]} <= {"username", "usergroup"}:
        if kind == row["kind"]:         # two groups: does anybody belong to both?
            return any(_in_group(one["name"], name, see) and _in_group(one["name"], who, see) for one in see.all("accounts"))
        return _in_group(name, who, see) if kind == "username" else _in_group(who, name, see)
    raise NotProved("some Defaults lines switch the password off for people named in a way that was not followed")


def _holds_for(line, row, see) -> bool:
    if line["for"] == "computer":
        return _fits_here(line["bound"], see)
    if line["for"] == "target":
        return _root(row)
    return line["for"] == "all" or any([_same_people(row, kind, name, see) for kind, name, no in line["bound"] if not no])


def _within(inner: str, outer: str) -> bool:
    """Whether a command, as a line of Defaults names it, lies within what the rule allows."""
    path, _, args = outer.partition(" ")
    return outer in ("ALL", inner) or (not args and (fnmatch.fnmatchcase(inner.split()[0], path) or inner.split()[0].rpartition("/")[0] + "/" == path))


def _free(row, see) -> list[str]:
    """The commands of this rule that somebody may run without typing a password."""
    if row["exempt"] and _same_people(row, "usergroup", row["exempt"], see):
        return [row["command"]]         # exempt_group beats even PASSWD (tried)
    if row["password"] != "as Defaults say":
        return [] if row["password"] == "asked" else [row["command"]]
    asks, some = True, []
    for line in row["password_lines"]:
        if line["for"] == "command":
            for _, command, _ in line["bound"]:
                if _within(row["command"], command):
                    asks, some = line["asks"], []
                elif _within(command, row["command"]) and not line["asks"]:
                    some.append(command)
        elif _holds_for(line, row, see):
            asks = line["asks"]
    return some if asks else [row["command"]]


def fact_becomes(row, see) -> list[dict] | None:
    if row["who"] == "root" or not _on_this_computer(row, see) or row["command"].startswith("!"):
        return None
    if row["negated"] or row["kind"] not in SUDO_KIND:
        raise NotProved("a sudo rule names people in a way that was not followed (a netgroup, a group from elsewhere, or an exception)")
    who, kind = row["who"], SUDO_KIND[row["kind"]]
    if row["kind"] == "usergid":
        who, kind = next(((group["name"], "group") for group in see.all("groups") if str(group["gid"]) == who), (who, kind))
    if kind == "group" and _own_only(see) and not see.all("groups", name=who):
        return None         # the usual rule for a group that this computer does not have
    free = bool(_free(row, see))
    if row["asks_for"] == "another" and not free:
        return None         # sudo wants the password of root or of the other account here, so the rule gives nothing to those who do not have it
    base = {"host": see.one("target")["name"], "who": "" if who == "ALL" else who, "kind": "everyone" if who == "ALL" else kind, "password": not free, "rule": f"{_who(row)}: {row['rule']}"[:300]}
    try:
        targets = ["root"] if _root(row) else [name for name in row["as"] if name and not name.startswith("!") and name != "ALL"]
        targets += [name for name in row["as"] if targets == ["root"] and name not in ("ALL", "root", "#0", "") and not name.startswith("!")]
    except NotProved as why:
        return [{**base, "as": "root", "full": False, "perhaps": str(why)}]
    out = []
    for name in targets:
        found = _power(row, see, name == "root")
        if found.grade != sudo.HARMLESS:
            out.append({**base, "as": name, "full": found.grade == sudo.ROOT, **({} if found.grade == sudo.ROOT else {"perhaps": f"The rule {base['rule'][:120]}: {found.why}"})})
    return out


def fact_becomes_elsewhere(row, see) -> dict | None:
    """sudo may also take rules from the directory. The file does not show those."""
    if set((row.maybe("sudoers") or "files").split()) <= {"files"}:
        return None
    raise NotProved("sudo also takes rules from the directory here, and those were not joined with this computer")


def _who(row) -> str:
    return SIGN.get(row["kind"], "") + row["who"]


def _place(see, path: str) -> str:
    return f"{see.one('target')['name']}:{path}"


def fact_volume(row, see) -> dict:
    return {"place": _place(see, row["path"]), "export": row["path"]}


def fact_export(row, see) -> list[dict]:
    client, kinds, out = row["client"], [kind for kind in row["kinds"] if not kind["all_one"]], []
    here = {"server": see.one("target")["name"], "export": row["path"]}
    names = {"read": [_security(one) for kind in kinds for one in kind["sec"]], "write": [_security(one) for kind in kinds if kind["write"] for one in kind["sec"]]}
    name = "@" + client[1:] if client.startswith("@") else "0.0.0.0/0" if client in ("*", "<world>") else client
    if kinds:
        number = next((kind["anonuid"] for kind in kinds if kind["anonuid"] != 65534), None)
        out.append({**here, "order": _order(client), "clients": [name], **names, "root": any(_root_there(kind) for kind in kinds), **({"anonymous_uid": number} if number is not None else {})})
    if len(kinds) < len(row["kinds"]):
        what = "root (anonuid=0)" if any(kind["all_one"] and kind["anonuid"] == 0 for kind in row["kinds"]) else "one account"
        out.append({**here, "gap": f"{row['path']}: all_squash makes everybody on {name} {what}, and this was not followed"})
    return out


def _security(name: str) -> str:
    return name if name in ("sys", "krb5", "krb5i", "krb5p") else "sys"


def _root_there(kind) -> bool:
    """Whether somebody on the client acts as root on the files: root is let through, or those who are not get the number 0."""
    return kind["anonuid"] == 0 or (kind["root_kept"] is True and not kind["all_one"])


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
    address = re.search(r"(?:^|,)addr=([0-9A-Fa-f.:]+)", row.maybe("options") or "")
    return {"host": see.one("target")["name"], "at": row["target"], "place": source, "how": "always", **({"address": address[1]} if address else {})}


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


def _for_everybody(row, see, words: set[str], bad, what: str, good: str) -> Judged:
    """The general rule is good. Is it good for each account too? Match blocks can give some of them more."""
    found = [one["asked_for.name"] for one in see.some("sshd_user") if bad(one)]
    if found:
        return Judged(False, f"{what} for {some(found)} (Match)")
    blocks = _looser(see.all("matches"), row, words)
    if any(not block["by_name"] for block in blocks):
        raise NotProved(f"the general rule is good, but \"{blocks[0]['line'][:100]}\" may allow more for some addresses")
    if blocks:
        see.all("sshd_user")
        if not _own_only(see):
            raise NotProved("the general rule is good, but there are rules for some people (Match), and nobody asked about the accounts of the directory")
    return Judged(True, good)


def lnx_ssh_root_password(row, see) -> Judged:
    if row["permitrootlogin"] not in ROOT_MAY:
        raise NotProved("a setting that we do not know")
    bad = lambda one: one["permitrootlogin"] == "yes" and _passwords(one)  # noqa: E731
    if bad(row):
        return Judged(False, "PermitRootLogin yes")
    return _for_everybody(row, see, LOGIN | {"permitrootlogin"}, lambda one: one["asked_for.name"] == "root" and bad(one), "a password is enough", f"PermitRootLogin {row['permitrootlogin']}")


def lnx_ssh_match(row, see) -> Judged:
    """Blocks for people are followed: every account was asked for by its name, and the other checks judge the answers."""
    general = see.one("sshd")
    if row["by_name"]:
        return Judged(True, row["line"])
    changes = {(word, value): _change(word, value, general) for word, value in row["settings"]}
    more = [f"{word} {value}" for (word, value), change in changes.items() if change == "more"]
    if more:
        return Judged(False, f"{row['line']}: {', '.join(more)}")
    if "?" in changes.values():
        raise NotProved(f"does {', '.join(word for (word, _), change in changes.items() if change == '?')} in this block allow more than the general rule?")
    return Judged(True, f"{row['line']}: it only takes away")


def lnx_ssh_empty_password(row, see) -> Judged:
    text = f"PermitEmptyPasswords {row['permitemptypasswords']}"
    if row["permitemptypasswords"] != "no":
        return Judged(False, text)
    return _for_everybody(row, see, {"permitemptypasswords"}, lambda one: one["permitemptypasswords"] != "no", "PermitEmptyPasswords yes", text)


def lnx_ssh_password(row, see) -> Judged:
    if _passwords(row):
        return Judged(False, "a password is enough")
    return _for_everybody(row, see, LOGIN, _passwords, "a password is enough", "a key or a second factor is needed")


def _concerns(row, see) -> bool:
    return row["who"] != "root" and not row["negated"] and not row["command"].startswith("!") and _on_this_computer(row, see)


def _judged(row, found: sudo.Power, bad: tuple[str, ...]) -> Judged:
    if found.grade in (sudo.HARMLESS, *bad):
        return Judged(found.grade == sudo.HARMLESS, row["rule"] + (f": {found.why}" if found.why and row["command"] != "ALL" else ""))
    raise NotProved(found.why)


def lnx_sudo_no_password(row, see) -> Judged | None:
    if not _concerns(row, see):
        return None
    if _power(row, see).grade == sudo.HARMLESS:
        return Judged(True, row["rule"])
    free = _free(row, see)
    if not free or not _root(row):
        return Judged(True, row["rule"])
    found = [_power(row, see, command=command) for command in free]
    worst = min(found, key=lambda one: (sudo.ROOT, sudo.READS, sudo.ASK, sudo.HARMLESS).index(one.grade))
    return _judged(row, worst, (sudo.ROOT, sudo.READS))


def lnx_sudo_way_out(row, see) -> Judged | None:
    if row["command"] == "ALL" or not _concerns(row, see):
        return None
    found = _power(row, see)
    return Judged(True, row["rule"]) if found.grade == sudo.HARMLESS or not _root(row) else _judged(row, found, (sudo.ROOT, sudo.READS))


def lnx_sudo_everybody(row, see) -> Judged | None:
    if not _concerns(row, see):
        return None
    good = row["who"] != "ALL" or _power(row, see).grade != sudo.ROOT or not _root(row) or (row["asks_for"] == "another" and not _free(row, see))
    return Judged(good, f"{_who(row)}: {row['rule']}")


def lnx_key_weak(row, see) -> Judged:
    kind = row["kind"]
    if kind == "ssh-rsa":
        return Judged(row["bits"] >= 2048, f"RSA with {row['bits']} bits")
    return Judged(kind != "ssh-dss", kind)


def lnx_export_root(row, see) -> Judged:
    kinds = row["kinds"]
    if any(kind.maybe("root_kept") is None and not kind["all_one"] for kind in kinds):
        raise NotProved("the line does not say what happens to root")
    if any(_root_there(kind) for kind in kinds):
        return Judged(False, "anonuid=0" if any(kind["anonuid"] == 0 for kind in kinds) else "no_root_squash")
    if any(kind["anongid"] == 0 for kind in kinds):
        raise NotProved("anongid=0: which of these files may the group root read?")
    return Judged(True, "root_squash")


def lnx_export_everybody(row, see) -> Judged:
    client, ways = row["client"], [name for kind in row["kinds"] for name in kind["sec"]]
    if "/" in client and not client.startswith("@"):
        try:
            ipaddress.ip_network(client, strict=False)
        except ValueError:
            raise NotProved("a network that we cannot read") from None
    wide = client == "<world>" or not client.strip("*?.") or is_wide(client)
    return Judged(not wide or all(name.startswith("krb5") for name in ways), f"{client}, sec={':'.join(ways)}")


def lnx_writable(row, see) -> Judged:
    """In a folder for everybody anybody adds a file or puts another one in its place. The sticky bit stops only the second, so it helps a
    folder for temporary files of a program, and nothing under /etc or in the search path."""
    mode, folder = row["mode"], row["kind"] == "d"
    shared = folder and bool(mode & 0o1000) and row["path"].startswith("/opt/")
    return Judged(not mode & 0o002 or shared, f"{'folder, ' if folder else ''}rights {mode:o}")


def lnx_shadow(row, see) -> Judged:
    """The group may read when it is root, or `shadow` without members."""
    mode, gid = row["mode"], row["gid"]
    text = f"rights {mode:04o}, owner {row['uid']}, group {gid}"
    if row["uid"] != 0 or mode & 0o027:
        return Judged(False, text)
    if mode & 0o040 and gid != 0:
        names = [group for group in see.all("groups") if group["gid"] == gid]
        if not names or not see.all("accounts"):
            raise NotProved(f"who is in the group {gid}? It has no name here, or the accounts were not read")
        inside = [name for group in names for name in group["members"] if name != "root"] + [one["name"] for one in see.all("accounts") if one["gid"] == gid and one["uid"] != 0]
        if [group["name"] for group in names] != ["shadow"] or inside:
            return Judged(False, f"{text} ({some(inside or [group['name'] for group in names])})")
    if row["list"]:
        raise NotProved("it has an access list besides the usual rights. Who is on it? (getfacl)")
    return Judged(True, text)
