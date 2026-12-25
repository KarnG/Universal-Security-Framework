"""Reads one order as JSON, visits the open places of one address, and writes what kind of data lies there."""

from __future__ import annotations

import json
import os
import sys
import tempfile

from ...asking.line import Pace, Trouble
from ...asking.web import get
from . import files, stores, web
from .walk import PLACE_SECONDS, SCAN, LongLine, Place, visit


def places_of(order: dict, spot: dict, line: LongLine) -> list[Place]:
    """All places behind one port that a stranger could use."""
    at = f"{order['name'] or order['address']}:{spot['port']}"
    service, scheme = spot["service"], "https" if spot["tls"] else "http"
    if service == "web":
        page = get(line, "/")
        if web.is_buckets(page):
            named = list(dict.fromkeys([*order["buckets"], *web.buckets(line)]))
            out = []
            for name in named[:50]:
                place = web.Bucket("bucket", f"{scheme}://{at}/{name}", line)
                place.bucket = name
                out.append(place)
            return out
        return [web.Folder("web folder", f"{scheme}://{at}", line)] if web.lists_files(page) else []
    if service == "ftp":
        ftp = files.Ftp("FTP", f"ftp://{at}", line)
        ftp.door = order["door"]
        return [ftp]
    if service == "nfs":
        return [_with(files.Nfs("NFS export", f"nfs://{at}{path}", line), export=path, mount_port=spot["mount_port"]) for path in spot["names"][:50]]
    if service == "smb":
        return [_with(files.Smb("Windows share", f"smb://{at}/{name}", line), share=name) for name in spot["names"][:50] if not name.endswith("$")]
    if service == "rsync":
        return [_with(files.Rsync("rsync module", f"rsync://{at}/{name}", line), module=name) for name in spot["names"][:50]]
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
    pace, out = Pace(order["per_second"], order["seconds"]), []
    for spot in order["spots"]:
        line = LongLine(order["address"], spot["port"], pace, name=order["name"], tls=spot["tls"])
        try:
            places = places_of(order, spot, line)
        except Trouble as trouble:
            out.append({"port": spot["port"], "service": spot["service"], "kind": spot["service"], "label": "", "state": "not looked", "note": str(trouble), "names": 0, "opened": 0, "rows": []})
            continue
        for place in places:
            line.begin()
            out.append({"port": spot["port"], "service": spot["service"], **visit(place, SCAN, min(PLACE_SECONDS, order["seconds"]))})
    json.dump({"places": out}, sys.stdout, ensure_ascii=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
