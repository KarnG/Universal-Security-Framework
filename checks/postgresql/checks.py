"""Judges and facts for PostgreSQL. Everything here gets one row and says what it shows."""

from __future__ import annotations

import datetime as dt
import ipaddress
import re

from usvaf.readers import Odd, lines
from usvaf.shared import is_wide, some
from usvaf.truth import Judged, NotProved

# The day of the last repair, from https://www.postgresql.org/support/versioning/ as it stood on LISTED. After a year this list no longer says "fine".
LAST_REPAIR = {10: "2022-11-10", 11: "2023-11-09", 12: "2024-11-21", 13: "2025-11-13", 14: "2026-11-12", 15: "2027-11-11", 16: "2028-11-09", 17: "2029-11-08", 18: "2030-11-14", 19: "2031-11-19"}
LISTED = "2026-12-24"
CLEAR = {"password", "ldap", "pam", "radius", "bsd"}      # with these the client sends the password itself
REPAIRED_BY_OTHERS = re.compile(r"ubuntu|debian|red hat|\.el\d|suse", re.I)


# ---- readers


def read_sockets(raw: str) -> list[dict]:
    """One row for each server that listens on a socket: its port, and the account that it runs as."""
    out = []
    for row in lines(raw):
        fits = re.fullmatch(r"s[-rwxsStT]{6}([-r])([-w])[-xtT][+.@]?\s+\d+\s+(\S+)\s+(\S+)\s+\d+\s+\S+\s+\S+\s+\S+\s+\.s\.PGSQL\.(\d+)", row["line"])
        if fits:
            out.append({"port": fits[5], "owner": fits[3], "group": fits[4], "everybody": fits[2] == "w"})
        elif not re.match(r"total \d+$|[-dlps][-rwxsStT]{9}[+.@]?\s", row["line"]):
            raise Odd("a line that is no file")
    if not out:
        raise Odd("no socket of a PostgreSQL server")
    return out


# ---- what a rule means


def _client(rule) -> str:
    """The other side of a rule: `socket`, a network as text, a name, or one of all, samehost, samenet."""
    if rule["broken"]:
        raise NotProved(f"line {rule['line']} of pg_hba.conf has a mistake, so the server ignores the file or this line")
    if rule["type"] == "local":
        return "socket"
    address, mask = rule["address"], rule["netmask"]
    if mask == "none":
        return address
    try:
        bits = bin(int(ipaddress.ip_address(mask))).count("1")
    except ValueError:
        raise NotProved(f"line {rule['line']} of pg_hba.conf has an odd network") from None
    return f"{address}/{bits}"


def _here(client: str) -> bool:
    """Only programs on this server."""
    try:
        return ipaddress.ip_network(client, strict=False).is_loopback
    except ValueError:
        return client in ("socket", "samehost", "localhost")


def _says(rule) -> str:
    return f"{rule['type']} {','.join(rule['database'])} {','.join(rule['user'])} {'' if rule['type'] == 'local' else _client(rule) + ' '}{rule['method']}"


def _on_the_network(server) -> bool:
    return any(name.strip() not in ("", "localhost", "::1") and not name.strip().startswith("127.") for name in server["listen"].split(","))


def _server(row, see):
    return see.one("server", **{"asked_for.port": row["asked_for.port"]})


# ---- facts


def _strong(row, see) -> list[str]:
    """Roles that may sign in and run programs on the server, or write its files, which comes to the same."""
    return [role["name"] for role in see.all("roles") if role["asked_for.port"] == row["asked_for.port"] and role["login"] and (role["superuser"] or role["runs"] or role["writes"])]


def _means(rule, role: str) -> bool:
    """Whether the rule is about this role. Groups and patterns are not followed, and then we say so."""
    names = rule["user"]
    if "all" in names or role in names:
        return True
    if any(name.startswith(("+", "/")) for name in names):
        raise NotProved(f"line {rule['line']} of pg_hba.conf names a group or a pattern, and nobody followed it")
    return False


def fact_becomes(row, see) -> list[dict]:
    """A role that runs programs on the server does so as the user of the database. Who signs in as it from here, without a password?"""
    socket = see.one("sockets", port=row["asked_for.port"])
    rules = [rule for rule in see.all("rules") if rule["asked_for.port"] == row["asked_for.port"]]
    host, out = see.one("target")["name"], []
    for role in _strong(row, see):
        for rule in rules:
            if not _here(_client(rule)) or not _means(rule, role):
                continue
            method, line = rule["method"], f"line {rule['line']} of pg_hba.conf"
            way = {"host": host, "as": socket["owner"], "password": False, "full": True, "rule": f"{line} lets in the PostgreSQL role {role}, which runs programs"}
            if method == "trust":
                anybody = socket["everybody"] or rule["type"] != "local"
                out.append({**way, "who": "everyone" if anybody else socket["group"], "kind": "everyone" if anybody else "group"})
            elif method == "peer" and rule["map"]:
                out.append({"host": host, "gap": f"the map {rule['map']} in pg_ident.conf says who may be the PostgreSQL role {role}. It was not read"})
            elif method == "peer" and role != socket["owner"]:
                out.append({**way, "who": role, "kind": "account"})
            if "all" in rule["database"]:
                break       # the first rule that fits decides, and this one fits always
    return out


def fact_open(row, see) -> dict | None:
    """A rule that lets other computers in as a strong role without a password: that role reads the whole data folder."""
    client, server = _client(row), _server(row, see)
    if _here(client) or row["method"] not in ("trust", "ident") or not _on_the_network(server):
        return None
    strong = [role for role in _strong(row, see) if _means(row, role)]
    way = {"host": see.one("target")["name"], "port": int(row["asked_for.port"]), "service": "PostgreSQL", "gives": "data", "seen": f"{_says(row)} (line {row['line']} of pg_hba.conf)"}
    return {**way, "places": [server["data"]]} if strong else way


# ---- checks


def pg_trust(row, see):
    client = _client(row)
    if _here(client):
        return None
    if row["method"] not in ("trust", "ident"):
        return Judged(True, _says(row))
    return Judged(not _on_the_network(_server(row, see)), _says(row))


def pg_trust_here(row, see):
    return Judged(row["method"] != "trust", _says(row)) if _here(_client(row)) else None


def pg_clear_password(row, see):
    client = _client(row)
    return None if _here(client) else Judged(row["type"] in ("hostssl", "hostgssenc") or row["method"] not in CLEAR, _says(row))


def pg_anywhere(row, see):
    client = _client(row)
    return None if _here(client) else Judged(row["method"] == "reject" or not (client == "all" or is_wide(client)), _says(row))


def pg_tls(row, see):
    return Judged(row["ssl"] == "on" or not _on_the_network(row), f"ssl = {row['ssl']}, listen_addresses = {row['listen']}")


def pg_md5(row, see):
    if row["kind"] == "other":
        raise NotProved(f"nobody knows how the password of {row['name']} is stored")
    return Judged(row["kind"] != "md5", f"{row['name']}: {row['kind']}")


def pg_superuser(row, see):
    return Judged(row["first"] or not row["superuser"], f"{row['name']} is superuser" if row["superuser"] else row["name"])


def pg_server_files(row, see):
    if row["superuser"] or not row["login"]:
        return None
    may = [text for text, yes in (("reads files", row["reads"]), ("writes files", row["writes"]), ("runs programs", row["runs"])) if yes]
    return Judged(not may, f"{row['name']}: {some(may)}" if may else row["name"])


def pg_create_role(row, see):
    if row["superuser"]:
        return None
    return Judged(not row["create_role"] or _server(row, see)["number"] >= 160000, f"{row['name']} {'may' if row['create_role'] else 'may not'} create roles")


def pg_public_schema(row, see):
    return Judged(not row["everybody_creates"], f"{row['name']}: {'everybody creates' if row['everybody_creates'] else 'only who was allowed creates'}")


def pg_function(row, see):
    led = row["as_owner"] and not row["path"]
    return Judged(row["trusted"] and not led, f"{row['name']} of {row['owner']} in {row['language']}{', works as its owner without a fixed search_path' if led else ''}")


def pg_slot(row, see):
    return Judged(row["active"], f"{row['name']}: {'in use' if row['active'] else 'nobody reads it'}")


def pg_old(row, see):
    major, today = row["number"] // 10000, see.one("target")["today"]
    last = LAST_REPAIR.get(major, "2021-11-11" if major < 10 else "")
    if not last:
        raise NotProved(f"version {row['version']} is newer than our list of {LISTED}")
    if last < today:
        if REPAIRED_BY_OTHERS.search(row["version"]) and "pgdg" not in row["version"]:
            raise NotProved(f"{row['version']}: the makers ended repairs on {last}. Ask your distribution whether it still brings them")
        return Judged(False, f"{row['version']}: the last repair was on {last}")
    if today > (dt.date.fromisoformat(LISTED) + dt.timedelta(days=365)).isoformat():
        raise NotProved(f"our list of versions is of {LISTED}, too old to say that {row['version']} is fine")
    return Judged(True, f"{row['version']}: repairs until {last}")


def pg_log(row, see):
    return Judged(row["log_connections"] not in ("off", ""), f"log_connections = {row['log_connections'] or 'empty'}")
