"""Results of scanners that run somewhere else. They stand in the report under the name of their scanner, always "to confirm".

A file is read by a process in the cage (`formats.py`). What it answers is foreign text too, so it is taken over field by field here.
An import never adds a pass and never takes a finding away. What it found on a computer that we do not know is listed, not dropped.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import ipaddress
import json
import re
import threading
from pathlib import Path
from typing import Any

from .. import policy
from ..config import Config
from ..evidence import OLD, open_file
from ..judging import alone
from ..masking import masked
from ..truth import TO_CONFIRM, finding_key
from ..util import UsvafError, iso, now, parse_time, plain, write_private

FOLDER, BY = "imports", "import"
MOST_FILE, MOST_ANSWER, SECONDS = 100_000_000, 200_000_000, 180
MOST_HOSTS, SHOWN = 20_000, 5
WEIGHTS = ("critical", "high", "medium", "low")
CLASS = re.compile(r"[a-z0-9]+\.[a-z0-9_]+")


# ---- a file comes in


def bring(path: Path, home: Path, settings: Config, target: str = "") -> dict:
    """Reads the file, checks that it can be matched, and keeps what it says. The same scan again replaces its older result."""
    data, written = _content(path)
    row = _checked(_read(data), path, min(written, now()), target)
    if target and target not in settings.targets:
        raise UsvafError("unknown_target", f"{target} is not in targets.yaml. There is: {', '.join(settings.targets) or 'nothing yet'}")
    if target and len(row["hosts"]) > 1:
        raise UsvafError("many_hosts", f"this file is about {len(row['hosts'])} computers, so --for does not fit. Without it, each is matched by its address and name")
    if not target and not any(host["names"] or host["addresses"] for host in row["hosts"]):
        raise UsvafError("no_host", f"a file of {row['tool']} does not say which computer it is about. Say it: usvaf import FILE --for NAME")
    old = {one["name"]: one for one in stored(home)}.get(row["name"])
    if old and old["made"] > row["made"]:
        raise UsvafError("older", f"a newer result of the same scan is already here, made on {old['made'][:10]}. To take the older one, first: usvaf import --forget {row['name']}")
    row["replaced"] = old["made"] if old else ""
    write_private(home / FOLDER / f"{row['name']}.json", json.dumps({**row, "digest": hashlib.sha256(data).hexdigest()}, indent=1))
    return row


def _content(path: Path) -> tuple[bytes, dt.datetime]:
    data, written = open_file(path, MOST_FILE)
    if not data.strip():
        raise UsvafError("odd_file", f"{path} is empty")
    return data, written


def _read(data: bytes) -> dict:
    process, _ = alone("usvaf.imports.formats")
    watch = threading.Timer(SECONDS, process.kill)
    watch.start()
    try:
        try:
            process.stdin.write(data)
            process.stdin.close()
        except OSError:
            pass
        answer = process.stdout.read(MOST_ANSWER + 1)
    finally:
        watch.cancel()
        process.kill()
        process.wait()
        process.stdout.close()
    try:
        said = json.loads(answer)
        if why := said.get("why"):
            raise UsvafError("odd_file", f"nothing was taken over: {plain(why, 500)}")
        return said["report"]
    except (ValueError, RecursionError, KeyError, TypeError, AttributeError):
        raise UsvafError("odd_file", "nothing was taken over: the process that reads the file ended early. The file may be too large or damaged") from None


def _checked(report: dict, path: Path, written: dt.datetime, target: str) -> dict:
    """Only the fields that we know, each short and plain, whatever the process in the cage said."""
    try:
        hosts = [_host(host) for host in report["hosts"][:MOST_HOSTS]]
        tool, scope = plain(report["tool"], 60) or "unknown", plain(report["scope"], 200)
        made = str(report["made"])
        if made and parse_time(made) > now() + dt.timedelta(days=1):
            raise UsvafError("odd_file", "the file says that it was made in the future, so its age is unknown")
        unread = [plain(why, 200) for why in report["unread"][:20]]
        if len(report["hosts"]) > MOST_HOSTS:
            unread.append(f"only the first {MOST_HOSTS} computers were taken over")
        same_scan = hashlib.sha256(json.dumps([tool, scope or path.name, target]).encode()).hexdigest()[:8]
        return {"name": f"{re.sub(r'[^a-z0-9]+', '-', tool.lower()).strip('-') or 'tool'}-{same_scan}", "tool": tool, "version": plain(report["version"], 40), "made": iso(parse_time(made)) if made else iso(written),
                "dated": bool(made), "came": iso(), "file": plain(path.name, 100), "scope": scope, "for": target, "unread": unread, "hosts": hosts}
    except (KeyError, TypeError, ValueError, AttributeError):
        raise UsvafError("odd_file", "nothing was taken over: the file gave an odd answer") from None


def _host(host: dict) -> dict:
    findings: dict[tuple[str, str], dict] = {}
    for one in host["findings"]:
        row = _finding(one)
        old = findings.setdefault((row["id"], row["object"]), row)
        if old is not row:
            old["weight"] = min(old["weight"], row["weight"], key=WEIGHTS.index)
            old["seen"] = old["seen"] if row["seen"] in old["seen"] else plain(f"{old['seen']}; {row['seen']}", 400)
    return {"names": [plain(name, 253) for name in host["names"][:200]], "addresses": [a for a in map(_address, host["addresses"][:500]) if a], "ports": [plain(port, 12) for port in host["ports"][:2000]],
            "findings": list(findings.values()), "fine": _count(host["fine"]), "open": _count(host["open"])}


def _count(given: Any) -> int:
    return max(0, min(int(given), 10 ** 9))


def _finding(one: dict) -> dict:
    if one["weight"] not in WEIGHTS:
        raise ValueError
    same = [[cls, plain(thing, 300)] for cls, thing in one["same"][:5] if CLASS.fullmatch(cls)]
    return {**{key: plain(masked(str(one[key])), most) for key, most in (("id", 200), ("title", 300), ("object", 300), ("seen", 400), ("fix", 600), ("look", 300))}, "weight": one["weight"], "same": same}


def _address(text: Any) -> str:
    """'' for an address that every computer has."""
    try:
        found = ipaddress.ip_address(str(text).partition("%")[0])
    except ValueError:
        return ""
    return "" if found.is_loopback or found.is_link_local or found.is_unspecified or found.is_multicast else str(found)


# ---- what is kept


def stored(home: Path) -> list[dict]:
    out = []
    for path in sorted((home / FOLDER).glob("*.json")):
        try:
            one = json.loads(path.read_text(encoding="utf-8"))
            parse_time(one["made"])
            out.append(one if one["name"] == path.stem and one["hosts"] is not None else one["damaged"])
        except (OSError, ValueError, KeyError, TypeError):
            raise UsvafError("import", f"{path} is damaged. Delete it, then import the file again") from None
    return out


def forget(home: Path, name: str) -> None:
    if name not in {one["name"] for one in stored(home)}:
        raise UsvafError("unknown_import", f"there is no import {name}. See: usvaf import --list")
    (home / FOLDER / f"{name}.json").unlink()


# ---- into the report


class Matcher:
    """Which of our systems a foreign host is: by its address, or by its whole name. A short name alone is no proof, two answers are none."""

    def __init__(self, settings: Config):
        self.settings, self._looked_up = settings, None

    def __call__(self, host: dict, given: str) -> tuple[str, str]:
        """The name of the target, or '' and why there is none."""
        if given:
            return (given, "") if given in self.settings.targets else ("", f"{given} is not on our list any more")
        targets, theirs = self.settings.targets.values(), set(host["addresses"])
        found = {t.name for t in targets if {t.name.lower(), t.at.lower()} & {*host["names"], *theirs} - {""}}
        if theirs:
            ours = self._addresses()
            found |= {name for name, addresses in ours.items() if addresses & theirs}
            if len(found) == 1 and (known := ours.get(name := next(iter(found)))) and not known & theirs:
                return "", f"it is called like {name}, but has another address. If it is the same, say it: usvaf import FILE --for {name}"
        if len(found) == 1:
            return found.pop(), ""
        if not host["names"] and not host["addresses"]:
            return "", "the file gives it no name, and no address that is its own"
        return "", f"it fits {', '.join(sorted(found)[:4])}" if found else "it is not on our list"

    def _addresses(self) -> dict[str, set[str]]:
        """Where each target is. Two targets may share one address, so this cannot be turned around."""
        if self._looked_up is None:
            self._looked_up = {target.name: {ip} if (ip := _address(target.at)) else {_address(a) for a in policy.look_up(target.at)} - {""} for target in self.settings.targets.values() if target.at}
        return self._looked_up


def mark(one: dict) -> str:
    """The words that stand at every finding that came this way."""
    return f"{one['tool']} {one['version']}".strip() + (f", made on {one['made'][:10]}" if one["dated"] else f", file of {one['made'][:10]}")


def join(result: dict, home: Path, settings: Config, moment: dt.datetime | None = None) -> dict:
    """Puts the findings of all imports into a result. Done twice, it gives the same. The counts of our own checks stay as they are."""
    moment, fits = moment or now(), Matcher(settings)
    result["findings"] = [f for f in result["findings"] if f["adapter"] != BY]
    for row in result["findings"]:
        row["imported"] = []
    known = {row["key"]: row for row in result["findings"]}
    in_run = {target["name"] for target in result["targets"]}
    result["imports"] = []
    for one in stored(home):
        about = {**{key: one[key] for key in ("name", "tool", "version", "made", "dated", "file", "scope", "unread")}, "says": mark(one), "days": (moment - parse_time(one["made"])).days, "hosts": []}
        about["old"] = about["days"] > OLD
        for host in one["hosts"]:
            target, why = fits(host, one["for"])
            if target and target not in in_run:
                why = "it was not part of this run"
            worst = sorted(host["findings"], key=lambda f: WEIGHTS.index(f["weight"]))
            about["hosts"].append({"called": ", ".join((host["names"][:2] + host["addresses"][:2])) or target, "target": target, "why": why, "findings": len(worst), "fine": host["fine"], "open": host["open"], "ports": len(host["ports"]),
                                   "worst": [] if target and not why else [{key: f[key] for key in ("weight", "title", "object")} for f in worst[:SHOWN]]})
            if target and not why:
                for row in host["findings"]:
                    _add(known, target, row, one, about["old"], settings, moment)
        result["imports"].append(about)
    order = {weight: number for number, weight in enumerate(WEIGHTS)}
    result["findings"] = sorted(known.values(), key=lambda f: (order[f["weight"]], f["sure"] != "proven", f["target"], f["check"], f["object"]))
    return result


def _add(known: dict[str, dict], target: str, row: dict, one: dict, old: bool, settings: Config, moment: dt.datetime) -> None:
    """The same fault, seen by us or by another scanner, is one finding with several names under it."""
    keys = [finding_key(target, cls, thing) for cls, thing in row["same"]]
    says = mark(one) + (", old" if old else "")
    for key in keys:
        if key in known:
            _agree(known[key], row, says)
            return
    slug = re.sub(r"[^a-z0-9]+", "-", one["tool"].lower()).strip("-")
    cls, thing = _best(row) if row["same"] else (f"{BY}.{slug}.{row['id']}", row["object"])
    key = finding_key(target, cls, thing)
    if key in known:
        _agree(known[key], row, says)
        return
    known[key] = {"key": key, "target": target, "check": f"{one['tool']}: {row['id']}", "adapter": BY, "class": cls, "object": thing, "weight": row["weight"], "sure": TO_CONFIRM, "says": row["title"], "seen": row["seen"],
                  "want": f"{one['tool']} reports nothing here", "fix": row["fix"] or f"{one['tool']} says nothing about it", "breaks": "Nobody of us has looked at that. Try it on one system first.", "confirm": row["look"] or f"run {one['tool']} again",
                  "tried": {"on": "nothing of ours: this is the opinion of another scanner", "grade": "imported", "date": one["made"][:10]}, "also": [], "asked": [], "imported": [says], "accepted": _accepted(key, settings, moment)}


def _agree(finding: dict, row: dict, says: str) -> None:
    """Of two foreign opinions the worse one counts, so that a mild one does not hide a serious one. What we saw ourselves stays."""
    finding["imported"] = list(dict.fromkeys([*finding["imported"], says]))
    if finding["adapter"] == BY and WEIGHTS.index(row["weight"]) < WEIGHTS.index(finding["weight"]):
        finding.update(weight=row["weight"], says=row["title"], seen=row["seen"])


def _best(row: dict) -> tuple[str, str]:
    """Of the classes that would fit, the one for this weight. An update is known to be used by attackers only when we looked ourselves."""
    fits = {cls: (cls, thing) for cls, thing in row["same"]}
    if "package.serious" in fits:
        return fits["package.serious" if row["weight"] in ("critical", "high") else "package.update"]
    return next(iter(fits.values()))


def _accepted(key: str, settings: Config, moment: dt.datetime) -> dict | None:
    for risk in settings.accepted:
        if risk["key"] == key:
            return {"by": risk["by"], "reason": risk["reason"], "until": iso(risk["until"]), "over": risk["until"] <= moment}
    return None
