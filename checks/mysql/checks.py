"""Judges and facts for MySQL and MariaDB. Everything here gets one row and says what it shows."""

from __future__ import annotations

import datetime as dt
import json
import re

from usvaf.readers import Odd, lines
from usvaf.shared import some
from usvaf.truth import Judged, NotProved

# The day of the last repair, from https://endoflife.date/mysql and https://endoflife.date/mariadb as they stood on LISTED (for MySQL the end of
# extended support, for MariaDB the end for the community version). After a year this list no longer says "fine".
LISTED = "2026-12-24"
MYSQL = {"5.7": "2023-10-31", "8.0": "2026-04-30", "8.1": "2023-10-25", "8.2": "2024-01-16", "8.3": "2024-04-30", "8.4": "2032-04-30", "9.0": "2024-10-15", "9.1": "2025-01-21", "9.2": "2025-04-15",
         "9.3": "2025-07-22", "9.4": "2025-10-21", "9.5": "2026-01-20", "9.6": "2026-04-21", "9.7": "2034-04-30", "26.7": "2026-10-20"}
MARIADB = {"10.4": "2024-06-18", "10.5": "2025-06-24", "10.6": "2026-07-06", "10.7": "2023-02-09", "10.8": "2023-05-20", "10.9": "2023-08-22", "10.10": "2023-11-17", "10.11": "2028-02-16", "11.0": "2024-06-06",
           "11.1": "2024-08-21", "11.2": "2024-11-21", "11.3": "2024-05-29", "11.4": "2029-05-29", "11.5": "2024-11-21", "11.6": "2025-02-13", "11.7": "2025-05-12", "11.8": "2028-06-04", "12.0": "2025-11-18",
           "12.1": "2026-02-13", "12.2": "2026-05-28", "12.3": "2029-06-12", "13.0": "2026-12-31", "13.1": "2027-03-31"}
REPAIRED_BY_OTHERS = re.compile(r"ubuntu|debian|\+deb|red hat|\.el\d|suse|enterprise", re.I)
# Rights of the new kind in MySQL with which an account makes itself administrator, or takes all data at once
STRONG = {"SYSTEM_VARIABLES_ADMIN", "PERSIST_RO_VARIABLES_ADMIN", "SET_USER_ID", "SET_ANY_DEFINER", "ROLE_ADMIN", "SYSTEM_USER", "CLONE_ADMIN"}
NO_LIST = {"@", "skip-grants user@skip-grants host"}      # what CURRENT_USER() is after skip-grant-tables: MariaDB, MySQL
ROLE = re.compile(r"[`'\"]?(?P<name>[^`'\"@,]+)[`'\"]?(?:@[`'\"]?(?P<host>[^`'\"@,]*)[`'\"]?)?")
HERE = {"localhost", "127.0.0.1", "::1"}


# ---- readers


def read_rows(raw: str) -> list[dict]:
    """One JSON object on each line, and {"end": 1} as proof that the list was printed to its end."""
    out = [json.loads(row["line"]) for row in lines(raw)]
    if not all(isinstance(row, dict) for row in out) or sum("end" in row for row in out) != 1:
        raise Odd("a list without its end")
    return [row for row in out if "end" not in row]


# ---- what a row means


def _on_the_network(server) -> bool:
    return any(name.strip() not in ("", "none", *HERE) and not name.strip().startswith("127.") for name in server["bind"].split(","))


def _from_network(row, see) -> bool:
    return row["host"].lower() not in {*HERE, see.one("server")["name"].lower()}


def _who(row) -> str:
    return f"{row['user']}@{row['host']}"


def _own_rights(row, see) -> set[str]:
    """The rights with which an account rules the whole server, by their names in GRANT."""
    out = {name for name, field in (("SUPER", "super"), ("FILE", "files"), ("CREATE USER", "makes_accounts"), ("INSERT or UPDATE on everything", "changes_all")) if _yes(row[field])}
    out |= STRONG & set(row["more"])
    if any(right["holds_accounts"] and right["changes"] for right in see.all("databases") if (right["user"], right["host"]) == (row["user"], row["host"])):
        out.add("changes the list of accounts")
    return out


def _yes(value: str) -> bool:
    if value not in ("Y", "N"):
        raise NotProved("a right that is neither yes nor no")
    return value == "Y"


def _for_everybody(see) -> list[tuple[str, str]]:
    """MariaDB gives every account the rights of PUBLIC, MySQL the roles in mandatory_roles."""
    public = [(one["user"], one["host"]) for one in see.all("accounts") if one["user"].upper() == "PUBLIC" and one["host"] == "" and _yes(one["role"])]
    named = see.one("server")["for_everybody"].strip()
    roles = [ROLE.fullmatch(name.strip()) for name in named.split(",")] if named else []
    if not all(roles):
        raise NotProved(f"nobody can read which roles everybody has: {named[:80]}")
    return public + [(one["name"], one["host"] or "%") for one in roles]


def _rights(row, see) -> set[str]:
    """Its own rights and those of the roles that it may take, of the roles inside these, and of what everybody has."""
    everybody = {(one["user"], one["host"]): one for one in see.all("accounts")}
    taken = [(one["user"], one["host"], one["role"], one["role_host"]) for one in see.all("roles")]
    out, todo, seen = set(), [(row["user"], row["host"]), *_for_everybody(see)], set()
    while todo:
        name = todo.pop()
        if name in seen:
            continue
        seen.add(name)
        if name not in everybody:
            raise NotProved(f"the role {name[0]} is not in the list of accounts")
        out |= _own_rights(everybody[name], see)
        todo += [(role, host) for user, at, role, host in taken if (user, at) == name]
    return out


def _locked(row, see) -> bool:
    return see.one("passwords", user=row["user"], host=row["host"])["locked"] == "Y"


# ---- facts


def fact_open(row, see) -> dict | None:
    """An account without a password that other computers may use. With SELECT on everything it reads the whole data folder."""
    server = see.one("server")
    if row["kind"] != "none" or row["locked"] != "N" or not _from_network(row, see) or not _on_the_network(server):
        return None
    way = {"host": see.one("target")["name"], "port": server["port"], "service": "MySQL", "gives": "data", "seen": f"the account {_who(row)} has no password"}
    account = see.one("accounts", user=row["user"], host=row["host"])
    return {**way, "places": [server["data"].rstrip("/")]} if _yes(account["all_tables"]) else way


def fact_open_no_list(row, see) -> dict | None:
    """Without its list of accounts the server takes everybody for its administrator. MySQL then closes the network by itself, MariaDB does not."""
    if row["me"] not in NO_LIST or not _on_the_network(row):
        return None
    return {"host": see.one("target")["name"], "port": row["port"], "service": "MySQL", "gives": "data", "seen": "started with skip-grant-tables", "places": [row["data"].rstrip("/")]}


# ---- checks


def my_no_list(row, see):
    return Judged(row["me"] not in NO_LIST, f"the server takes us for {row['me']}")


def my_no_password(row, see):
    if row["kind"] == "role" or row["user"] == "":
        return None
    if row["kind"] not in ("none", "set", "socket", "elsewhere"):
        raise NotProved(f"nobody knows how the password of {_who(row)} is stored")
    return Judged(row["kind"] != "none" or row["locked"] == "Y", f"{_who(row)}: {row['kind']}{', locked' if row['locked'] == 'Y' else ''}")


def my_anonymous(row, see):
    return None if row["kind"] == "role" else Judged(row["user"] != "" or row["locked"] == "Y", _who(row))


def my_admin_from_network(row, see):
    if _yes(row["role"]):
        return None
    rights = _rights(row, see) if _from_network(row, see) else set()
    return Judged(not rights or _locked(row, see), f"{_who(row)}: {some(sorted(rights)) or 'no right over the server, or only from here'}")


def my_admin(row, see):
    if _yes(row["role"]) or row["user"] in ("root", "mysql"):      # MariaDB makes both, the second for the system account
        return None
    rights = _rights(row, see)
    return Judged(not rights or _locked(row, see), f"{_who(row)}: {some(sorted(rights)) or 'no right over the server'}")


def my_any_host(row, see):
    if row["kind"] == "role":
        return None
    return Judged(row["locked"] == "Y" or row["host"].strip("%._:") != "", _who(row))


def my_old_plugin(row, see):
    if _yes(row["role"]):
        return None
    old = row["plugin"] == "mysql_old_password" or row["plugin"] == "mysql_native_password" and "mariadb" not in see.one("server")["version"].lower()
    return Judged(not old, f"{_who(row)}: {row['plugin'] or 'the usual one'}")


def my_tls(row, see):
    fine = row["tls"] == "YES" and row["require_tls"] == "ON"
    return Judged(fine or not _on_the_network(row), f"require_secure_transport = {row['require_tls']}, certificate: {row['tls']}, bind_address = {row['bind']}")


def my_files(row, see):
    return Judged(row["files"] != "", f"secure_file_priv = {row['files'] or 'empty, so everywhere'}")


def my_local_files(row, see):
    return Judged(row["local_infile"] == "OFF", f"local_infile = {row['local_infile']}")


def my_everybody(row, see):
    return Judged(row["user"] not in ("", "PUBLIC"), f"{row['database']} for {_who(row) if row['user'] not in ('', 'PUBLIC') else 'everybody'}")


def password_rules(row, see):
    """One row about the whole server, because an empty list is the fault here."""
    see.all("rules")
    return {"names": [one["name"] for one in see.all("rules")]}


def my_password_rules(row, see):
    return Judged(bool(row["names"]), some(row["names"]) or "nothing looks at new passwords")


def my_old(row, see):
    said, today = row["version"], see.one("target")["today"]
    fits = re.match(r"(\d+\.\d+)\.\d+", said)
    if not fits:
        raise NotProved(f"{said} is no version that we can read")
    last = (MARIADB if "mariadb" in said.lower() else MYSQL).get(fits[1])
    if not last:
        raise NotProved(f"version {said} is not in our list of {LISTED}")
    if last < today:
        if REPAIRED_BY_OTHERS.search(said + " " + row["comment"]):
            raise NotProved(f"{said}: the makers ended repairs on {last}. Ask your distribution, or the seller, whether it still brings them")
        return Judged(False, f"{said}: the last repair was on {last}")
    if today > (dt.date.fromisoformat(LISTED) + dt.timedelta(days=365)).isoformat():
        raise NotProved(f"our list of versions is of {LISTED}, too old to say that {said} is fine")
    return Judged(True, f"{said}: repairs until {last}")
