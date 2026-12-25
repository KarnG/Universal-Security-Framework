"""Reads one order as JSON, visits the open places of one address, and writes what kind of data lies there."""

from __future__ import annotations

import json
import os
import sys
import tempfile

from ...asking.line import Pace, Trouble
from ...asking.web import get
from . import files, stores, web
from .walk import ODD, PLACE_SECONDS, SCAN, LongLine, Place, visit

MOST_PLACES = 50        # at one port


def places_of(order: dict, spot: dict, line: LongLine) -> list[Place]:
    """All places behind one port that a stranger could use."""
    at = f"{order['name'] or order['address']}:{spot['port']}"
    service, scheme = spot["service"], "https" if spot["tls"] else "http"
    if service == "web":
        page = get(line, "/")
        if web.is_buckets(page):
            return [_with(web.Bucket("bucket", f"{scheme}://{at}/{name}", line), bucket=name) for name in dict.fromkeys([*order["buckets"], *web.buckets(line)])]
        return [web.Folder("web folder", f"{scheme}://{at}", line)] if web.lists_files(page) else []
    if service == "ftp":
        ftp = files.Ftp("FTP", f"ftp://{at}", line)
        ftp.door = order["door"]
        return [ftp]
    if service == "nfs":
        return [_with(files.Nfs("NFS export", f"nfs://{at}{path}", line), export=path, mount_port=spot["mount_port"]) for path in spot["names"]]
    if service == "smb":
        return [_with(files.Smb("Windows share", f"smb://{at}/{name}", line), share=name) for name in spot["names"] if name.upper() != "IPC$"]  # that one holds no files
    if service == "rsync":
        return [_with(files.Rsync("rsync module", f"rsync://{at}/{name}", line), module=name) for name in spot["names"]]
    kind = {"elasticsearch": (web.Search, "search index"), "registry": (web.Images, "image registry"), "etcd": (web.Etcd, "etcd"), "redis": (stores.Keys, "Redis"), "mongodb": (stores.Collections, "MongoDB")}[service]
    place = kind[0](kind[1], f"{service}://{at}", line)
    place.names_only = {"etcd": "only the names of keys were read, no value", "redis": "only the names of keys were read: reading a value changes what Redis throws away first"}.get(service, "")
    return [place]


def _with(place: Place, **more) -> Place:
    for name, value in more.items():
        setattr(place, name, value)
    return place


def main() -> int:
    order = json.loads(sys.stdin.read(1_000_000))
    os.chdir(tempfile.gettempdir())
    pace = Pace(order["per_second"], order["seconds"])
    for spot in order["spots"]:
        line = LongLine(order["address"], spot["port"], pace, name=order["name"], tls=spot["tls"])
        try:
            places = places_of(order, spot, line)
        except Exception as error:  # noqa: BLE001 - one odd server must not hide what lies in the others
            _tell(spot, _not_looked(spot["service"], f"{spot['service']} at port {spot['port']}", str(error) if isinstance(error, Trouble) else ODD))
            places = []
        for place in places[:MOST_PLACES]:
            line.begin()
            _tell(spot, visit(place, SCAN, min(PLACE_SECONDS, order["seconds"])))
        if left := places[MOST_PLACES:]:
            _tell(spot, _not_looked(left[0].kind, f"{len(left)} more at port {spot['port']}: {', '.join(place.label.rsplit('/', 1)[-1] for place in left[:20])}", f"only {MOST_PLACES} places are visited at one port"))
        _tell(spot, {"done": True})
    return 0


def _not_looked(kind: str, label: str, note: str) -> dict:
    return {"kind": kind, "label": label, "state": "not looked", "note": note, "names": 0, "opened": 0, "rows": []}


def _tell(spot: dict, row: dict) -> None:
    """Each place at once, so that nothing is lost when a later one brings this program down."""
    print(json.dumps({"port": spot["port"], "service": spot["service"], **row}, ensure_ascii=True), flush=True)


if __name__ == "__main__":
    sys.exit(main())
