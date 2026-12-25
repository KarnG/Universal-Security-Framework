"""Looks into places that let everybody in, when the owner has approved it: which kind of data lies there, and where.

What has to be repaired by an administrator (passwords, keys) goes into the ordinary report. Pay, appraisals and numbers of people do not:
there the report gives a count, and the places are closed for the owner like the result for home directories.
"""

from __future__ import annotations

import json
import tempfile
from collections import Counter
from collections.abc import Callable
from pathlib import Path

from .. import cage, outside
from ..asking.ports import CALM
from ..config import Approval, Target
from ..util import UsvafError, iso, plain
from .homes import KINDS
from .places.walk import SECRET

PER_SECOND, SECONDS, DOOR = 5, 3600, 1  # the door is the port in the cage where FTP says which port it wants next
MOST_BYTES = 1_000_000_000


def spots(seen: dict) -> list[dict]:
    """Where the look from outside got something without a password. Only there somebody goes in."""
    out, mounts = [], {}
    for row in seen["answers"]:
        fields, port = row.get("fields") or {}, row["port"]
        if row["state"] != "answered":
            continue
        spot = {"service": row["service"], "port": port, "tls": bool(fields.get("tls")) and row["service"] == "web", "names": []}
        open_ = bool(fields.get("answers_without_login"))
        if row["service"] in ("rpcbind", "mountd"):
            mounts.setdefault(fields.get("mountd_port", port if row["service"] == "mountd" else 0), [e["path"] for e in fields.get("exports", ())])
        elif row["service"] == "web" and "client_certificate" not in fields:
            out.append(spot)
        elif row["service"] == "rsync" and fields.get("modules"):
            out.append({**spot, "names": [name for name in fields["modules"] if name.isprintable() and "/" not in name]})
        elif row["service"] == "smb" and open_:
            out.append({**spot, "names": fields.get("shares", [])})
        elif row["service"] in ("ftp", "elasticsearch", "registry", "etcd", "redis", "mongodb") and open_:
            out.append({**spot, "tls": _tls(seen, port)})
    others = {row["port"] for row in out if row["service"] != "web"}
    out = [row for row in out if row["service"] != "web" or row["port"] not in others]
    for port, paths in mounts.items():
        if port and paths:
            out.append({"service": "nfs", "port": 2049, "tls": False, "names": paths, "mount_port": port})
    return out


def _tls(seen: dict, port: int) -> bool:
    return any(row["port"] == port and row["service"] in ("tls", "web") and row["state"] == "answered" and (row["service"] == "tls" or (row.get("fields") or {}).get("tls")) for row in seen["answers"])


def look(target: Target, address: str, seen: dict, stop: Callable[[], bool] = lambda: False) -> list[dict]:
    """One row for each place. Runs in the cage, or not at all: what lies in an open place was written by strangers."""
    found = spots(seen)
    if not found:
        return []
    if not (lock := cage.probe()).ok:
        raise UsvafError("no_lock", f"nobody looked into the open places, because the lock does not work here: {lock.why}")
    ports = sorted({row["port"] for row in found} | {row["mount_port"] for row in found if "mount_port" in row})
    door = DOOR if any(row["service"] == "ftp" for row in found) else 0
    buckets = [name for name in target.options.get("buckets", []) if isinstance(name, str)] if isinstance(target.options.get("buckets"), list) else []
    order = {"address": address, "name": target.at if target.at != address else "", "spots": found, "door": door, "buckets": buckets, "per_second": PER_SECOND, "seconds": SECONDS}
    argv, read = outside.program("usvaf.leaks.places")
    relay = cage.Relay(address, ports, per_second=PER_SECOND * 2, max_bytes=MOST_BYTES, door=door, never=CALM)
    with tempfile.TemporaryDirectory(prefix="usvaf-") as folder:
        done = cage.run(argv, folder=Path(folder), read=read, relay=relay, timeout=SECONDS + 120, stdin=json.dumps(order).encode(), max_output=50_000_000, memory=1_500_000_000, stop=stop)
    rows, finished = [], set()
    for line in done.out.decode("utf-8", "replace").split("\n"):
        try:
            row = json.loads(line)
            if row.get("done"):
                finished.add((row["port"], row["service"]))
            else:
                rows.append(_row(row))
        except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
            continue
    why = {"time": "the time was up", "stopped": "it was stopped", "memory": "it needed too much memory", "size": "it was sent too much"}.get(done.stopped, done.stopped) or ("" if done.code == 0 else "the program in the lock ended early")
    if not rows and why:
        raise UsvafError("places_failed", f"the look into the open places came to no end ({plain(why)})")
    for spot in found:
        if (spot["port"], spot["service"]) not in finished:
            rows.append(_row({"port": spot["port"], "service": spot["service"], "kind": spot["service"], "label": f"the rest of {spot['service']} at port {spot['port']}", "state": "not looked",
                              "note": plain(why) or "it did not come to its turn", "names": 0, "opened": 0, "rows": []}))
    return rows


def _row(row: dict) -> dict:
    """What the program in the cage says is data as well: only known fields and kinds pass."""
    out = {key: row[key] for key in ("port", "service", "kind", "label", "state", "note", "names", "opened") if isinstance(row[key], (str, int))}
    out |= {key: int(row.get(key) or 0) for key in ("parts", "by_chance", "bytes", "closed", "more_rows")} | {"more_names": bool(row.get("more_names")), "names_only": bool(row.get("names_only")), "unread": sum(int(n) for n in (row.get("unread") or {}).values())}
    rows = [r for r in row["rows"] if r.get("kind") in KINDS and isinstance(r.get("place"), str) and r.get("sure") in ("certain", "likely", "look")]
    rows = [{key: r[key] for key in ("place", "kind", "how", "sure", "count") if isinstance(r.get(key), (str, int))} for r in rows]
    return {**out, "secrets": [r for r in rows if r["kind"] in SECRET], "private": [r for r in rows if r["kind"] not in SECRET]}


def raw_answers(rows: list[dict]) -> dict:
    """For the judge, and so for the ordinary report: private data of people is counted here, and not placed."""
    told = [{**row, "private": dict(Counter(kind for _, kind in {(r["place"], r["kind"]) for r in row["private"] if r["sure"] != "look"})),
             "private_hints": len({r["place"] for r in row["private"] if r["sure"] == "look"})} for row in rows]
    return {"visited": {"state": "ok", "code": 0, "bodies": [json.dumps(told)], "why": ""}}


def private_result(target: Target, approval: Approval, rows: list[dict]) -> dict | None:
    """What is closed for the owner, in the form that `usvaf homes open` shows."""
    found = [{**one, "owner": row["label"], "readable_by": "everybody"} for row in rows for one in row["private"]]
    if not found:
        return None
    return {"what": "places", "target": target.name, "area": "", "approval": approval.id, "by": approval.by, "reference": approval.reference, "at": iso(), "stopped": "",
            "start": {}, "end": {"homes": sum(row["state"] == "looked" for row in rows), "files_named": sum(row["names"] for row in rows)}, "found": found, "open_homes": []}
