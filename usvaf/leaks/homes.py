"""Home directories: is anybody keeping passwords, keys or pay data where every colleague can read them?

Four things keep this in the hands of one person. The approval is signed with a key that only the owner's passphrase opens. The
place and the person who gave it stand in it. The server itself holds the list of areas that may be looked at, and writes each
start into its own log. The result is closed for the owner: on this computer it lies encrypted, and the ordinary report only
says how many there are.
"""

from __future__ import annotations

import collections
import datetime as dt
import hashlib
import json
import re
import threading
import time
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from typing import Any

from .. import policy, setup
from ..audit import AuditLog
from ..config import Approval, Config, Target
from ..gateway import Gateway
from ..manifest import Adapter, build
from ..util import Denied, UsvafError, iso, now, parse_time, plain, write_private
from ..vault import Vault, seal

LOOK = Path(__file__).with_name("look.py")
THERE = "/usr/local/sbin/usvaf-look"
AREA = re.compile(r"(/[A-Za-z0-9_][A-Za-z0-9_.-]{0,60}){1,6}")
KEEP = 90  # days: afterwards a result is deleted, because a list of open passwords is itself something to steal
PURPOSE, RESULT = "homes approval", "homes result"
MANIFEST: dict[str, Any] = {
    "adapter": "homes", "title": "Home directories", "for": ["linux"], "over": "ssh", "sign_in": ["key"], "pages": "none", "calm": {"per_second": 5, "seconds": 90_000},
    "values": {"area": {"of": "path", "first": "/", "chars": "A-Za-z0-9_./-", "most": 400}},
}
KINDS = {  # what it is called when there are several, and what to do about it
    "password": ("passwords", "Change the password, then keep it in a password safe or a secret manager."),
    "password list": ("lists of passwords", "Move the list into a password safe and change every password in it."),
    "token": ("tokens and keys of services", "Revoke the token where it was made, and make a new one with fewer rights and an end."),
    "private key": ("private keys", "Replace the key pair, take the old public key away from the servers, protect the new one with a passphrase."),
    "private key with passphrase": ("private keys with a passphrase", "Close the file for others. The passphrase is only as good as its length."),
    "password hash": ("password hashes", "Treat the passwords behind them as known: change them, and delete the copy."),
    "key container": ("key containers", "Close the file for others."),
    "password database": ("password databases", "Close the file for others."),
    "Kerberos key file": ("Kerberos keys and logins", "Close the file for others, and renew the key of that account."),
    "pay list": ("lists with people's pay", "Move it to the place that was made for such data, and delete this copy."),
    "pay data of one person": ("letters and slips about pay", "Tell the owner of the file, and close it for others."),
    "appraisal list": ("lists with judgements on people", "Move it to the place that was made for such data, and delete this copy."),
    "appraisal of one person": ("appraisals", "Tell the owner of the file, and close it for others."),
    "private data of people": ("private data of people", "Tell the owner of the file, and close it for others."),
    "bank or identity numbers": ("files with bank or identity numbers", "Move it to the place that was made for such data, and delete this copy."),
}


def adapter() -> Adapter:
    """Three questions, and no other: which program is there, can it run, and look."""
    return build({**MANIFEST, "ask": {"program": f"sha256sum {THERE}", "ready": {"ask": f"{THERE} <area> --check", "each": "places"}, "look": {"ask": f"{THERE} <area>", "each": "places"}}}, "", {})


def fingerprint() -> str:
    return hashlib.sha256(LOOK.read_bytes()).hexdigest()


# ---- the approval ----


def _signed_part(approval: Approval) -> dict:
    """What the signature covers: all of it, and nothing that a program could change on the way."""
    return {"id": approval.id, "by": approval.by, "from": iso(approval.starts), "until": iso(approval.ends), "targets": list(approval.targets), "areas": list(approval.areas),
            "networks": [str(n) for n in approval.networks], "reference": approval.reference, "may": sorted(approval.may)}


def approve(home: Path, vault: Vault, log: AuditLog, target: str, area: str, by: str, reference: str, days: int, networks: list[str]) -> dict:
    if not AREA.fullmatch(area) or ".." in area:
        raise UsvafError("area", "name one folder that holds the homes of many people, for example /home")
    if not reference.strip():
        raise UsvafError("reference", "say what allows this, for example the rule that people agreed to or the agreement with the works council: --reference")
    with setup.changing(home):
        row = setup.approve(home, [target], ["homes"], days, "standard", reference, networks, by, {"areas": [area]})
        try:
            from .. import config

            approval = next(a for a in config.load(home).approvals if a.id == row["id"])
            many = setup.rows(home, "approvals", "approvals")
            for old in many:
                if old["id"] == row["id"]:
                    old["signature"] = vault.owner().sign(PURPOSE, _signed_part(approval))
            setup.store(home, "approvals", "approvals", many)
        except BaseException:
            setup.drop(home, "approvals", "approvals", "id", row["id"])
            raise
    log.write("approved", by=by, approval=row["id"], detail=row)
    return row


def permit(settings: Config, vault: Vault, target: Target) -> Approval:
    approval = policy.permit(settings, target, "homes", "fast")
    if not vault.owner().verifier().ok(PURPOSE, _signed_part(approval), approval.signature):
        raise Denied("not_signed", f"the approval {approval.id} was not signed by the owner, or somebody changed it. Make a new one: usvaf homes approve")
    return approval


def login_of(target: Target, credential: str) -> Target:
    """The account for homes is another one than that of the scan: it has fewer rights."""
    return replace(target, login=credential or f"{target.name}-homes", root=False)


# ---- the run ----


class _Watch(threading.Thread):
    """Ends the connection when somebody stops everything or the approval is over. The reader on the server ends a few seconds later."""

    def __init__(self, settings: Config, approval: Approval, end: Callable[[], None]):
        super().__init__(daemon=True)
        self.settings, self.approval, self.end, self.why, self._done = settings, approval, end, "", threading.Event()

    def run(self) -> None:
        while not self._done.wait(1):
            if policy.stopped(self.settings):
                self.why = "it was stopped"
            elif not policy.holds(self.settings, self.approval):
                self.why = "the approval ended"
            if self.why:
                self.end()
                return

    def done(self) -> None:
        self._done.set()


def check(gateway: Gateway, target: Target, area: str) -> dict:
    """Is the reader on the server word for word ours, and can it run? Looks at no home."""
    with gateway.session(target, adapter()) as session:
        return _check(session, area)


def _check(session: Any, area: str) -> dict:
    line = f"sha256sum {THERE}"
    reply = session.ask("program", [line])[line]
    if reply["state"] != "ok":
        raise UsvafError("no_reader", f"the reader is not on {session.target.name}, or the account may not ask for it ({plain(reply['why'], 200)}). Its administrator makes both with the script of: usvaf homes script")
    if reply["bodies"][0].split()[:1] != [fingerprint()]:
        raise UsvafError("other_reader", f"the reader on {session.target.name} is not the one that belongs to this version. Write the script again and give it to the administrator: usvaf homes script")
    line = f"{THERE} {area} --check"
    reply = session.ask("ready", [line])[line]
    if reply["state"] != "ok":
        raise UsvafError("not_ready", f"the reader on {session.target.name} does not start: {plain(reply['why'], 300)}")
    return json.loads(reply["bodies"][0])


def look(gateway: Gateway, target: Target, approval: Approval, say: Callable[[str], None]) -> dict:
    """One area on one server. What comes back was written by strangers: names of files. It is read as data only."""
    area, began = approval.areas[0], time.monotonic()
    with gateway.session(target, adapter()) as session:
        ready = _check(session, area)
        if not ready.get("pdf"):
            say("There is no pdftotext on that server, so PDF files stay unread. The administrator can add it (package poppler-utils).")
        say(f"Looking through {area} on {target.name}. This can take hours, because it is gentle to the server. Stop it with Ctrl-C, or from anywhere: usvaf admin stop")
        watch, line = _Watch(gateway.config, approval, session.close), f"{THERE} {area}"
        watch.start()
        try:
            reply = session.ask("look", [line])[line]
        finally:
            watch.done()
    result = read(reply["bodies"][0] if reply["bodies"] else "")
    why = watch.why or ("" if reply["state"] == "ok" else reply["why"]) or ("the result was too long" if reply["cut"] else "") or ("" if result["end"] else "it ended too early")
    if why and not result["found"]:
        raise UsvafError("not_finished", f"the look through {area} on {target.name} did not finish: {plain(why, 300)}. Nothing was stored")
    return {"target": target.name, "area": area, "approval": approval.id, "by": approval.by, "reference": approval.reference, "at": iso(), "minutes": round((time.monotonic() - began) / 60), "stopped": why, **result}


def read(text: str) -> dict:
    out: dict[str, Any] = {"start": {}, "end": {}, "found": [], "open_homes": [], "gaps": []}
    for line in text.split("\n"):
        try:
            row = json.loads(line) if line.strip() else {}
        except ValueError:
            continue
        kind = row.pop("type", "") if isinstance(row, dict) else ""
        if kind in ("start", "end"):
            out[kind] = row
        elif kind == "found" and isinstance(row.get("place"), str) and row.get("kind") in KINDS and row.get("sure") in ("certain", "likely", "look"):
            out["found"].append({key: row[key] for key in ("place", "kind", "how", "sure", "owner", "readable_by", "changed", "count", "same_secret_in") if isinstance(row.get(key), (str, int))})
        elif kind == "home" and isinstance(row.get("place"), str) and row.get("others_can") in ("list", "change"):
            out["open_homes"].append({key: row[key] for key in ("place", "others_can")})
        elif kind == "home" and isinstance(row.get("place"), str) and isinstance(row.get("not_read"), str):
            out["gaps"].append({key: row[key] for key in ("place", "not_read")})
    return out


# ---- the result: closed for the owner, counts for everybody else ----


def counts(result: dict) -> dict:
    """What the ordinary report may say. No name of a person, no name of a file."""
    sure = [row for row in result["found"] if row["sure"] != "look"]
    end = result["end"]
    return {"what": result.get("what", "homes"), "target": result["target"], "area": result["area"], "at": result["at"], "approval": result["approval"], "stopped": result["stopped"],
            "kinds": dict(collections.Counter(kind for _, kind in {(row["place"], row["kind"]) for row in sure}).most_common()), "files": len({row["place"] for row in sure}), "homes_with": len({row["place"].split("/")[0] if result["area"] else row["owner"] for row in sure}),
            "to_look_at": len({row["place"] for row in result["found"]} - {row["place"] for row in sure}), "homes": end.get("homes", result["start"].get("homes", 0)),
            "open_homes": len(result["open_homes"]), "files_named": end.get("files_named", 0), "files_not_readable": end.get("files_not_readable", 0), "files_waiting": end.get("files_waiting", 0),
            "homes_not_read": max(end.get("homes_not_read", 0), 0), "homes_in_part": len({row["place"] for row in result.get("gaps", ())})}


def _proof(name: str, box: bytes, told: dict) -> dict:
    return {"name": name, "sealed": hashlib.sha256(box).hexdigest(), "counts": told}


def store(home: Path, result: dict, vault: Vault | None = None) -> str:
    """With the vault open, the result is closed with the key in it, and signed. A look from outside runs without the passphrase:
    it has to trust the key that lies beside the vault, and its result says that nobody signed it."""
    name = f"{now():%Y%m%d-%H%M%S}-{result['target']}" + ("" if result["area"] else "-open-places")
    box, told = seal(json.dumps(result, ensure_ascii=False).encode(), vault.seal_key() if vault else home / "keys" / "seal.pub"), counts(result)
    write_private(home / "homes" / f"{name}.sealed", box)
    write_private(home / "homes" / f"{name}.json", json.dumps({**told, **({"signature": vault.owner().sign(RESULT, _proof(name, box, told))} if vault else {})}, indent=1))
    return name


def results(home: Path) -> list[tuple[str, dict]]:
    """All stored results, newest last, with their counts."""
    out = []
    for path in sorted((home / "homes").glob("*.json")):
        try:
            out.append((path.stem, {"what": "homes", **json.loads(path.read_text(encoding="utf-8"))}))
        except (OSError, ValueError):
            continue
    return out


def newest(home: Path) -> list[dict]:
    """For the ordinary report: the last counts for each area."""
    return list({(row["target"], row["area"]): row for _, row in results(home) if row["what"] == "homes"}.values())


def open_result(home: Path, vault: Vault, name: str) -> dict:
    known = dict(results(home))
    names = list(known)
    chosen = name or (names[-1] if names else "")
    if chosen not in names:
        raise UsvafError("no_result", f"there is no result {name}. There is: {', '.join(names)}" if names else "there is no result yet. Start with: usvaf homes run")
    try:
        box = (home / "homes" / f"{chosen}.sealed").read_bytes()
    except OSError:
        raise UsvafError("no_result", f"the sealed part of {chosen} is gone") from None
    told = dict(known[chosen])
    signature = str(told.pop("signature", ""))
    if signature and not vault.owner().verifier().ok(RESULT, _proof(chosen, box, told), signature):
        raise UsvafError("not_signed", f"somebody changed the result {chosen} after it was stored. Do not trust it, and look again")
    return {**json.loads(vault.unseal(box)), "name": chosen, "signed": bool(signature)}


def forget(home: Path, log: AuditLog, name: str = "") -> list[str]:
    """One result, or all that are older than KEEP days."""
    gone = []
    for stem, row in results(home):
        if stem == name or not name and parse_time(row["at"]) < now() - dt.timedelta(days=KEEP):
            for ending in (".sealed", ".json"):
                (home / "homes" / f"{stem}{ending}").unlink(missing_ok=True)
            log.write("homes result deleted", detail={"result": stem, "why": "asked for" if name else f"older than {KEEP} days"})
            gone.append(stem)
    if name and not gone:
        raise UsvafError("no_result", f"there is no result {name}")
    return gone


# ---- words ----


def summary(row: dict) -> list[str]:
    """For the screen and the ordinary report."""
    if row["what"] == "places":
        return [f"Open places on {row['target']}, {row['at'][:10]}: {_files(row['files'])} with private data of people, in {row['homes_with']} of {row['homes']} places.", *(f"  {KINDS[kind][0]}: {_files(number)}" for kind, number in row["kinds"].items() if kind in KINDS)]
    out = [f"{row['area']} on {row['target']}, {row['at'][:10]}: {_files(row['files'])} with something that colleagues should not be able to read, in {row['homes_with']} of {row['homes']} homes."]
    out += [f"  {KINDS[kind][0]}: {_files(number)}" for kind, number in row["kinds"].items() if kind in KINDS]
    if row["to_look_at"]:
        out.append(f"  Please look yourself at {_files(row['to_look_at'])} more.")
    if row["open_homes"]:
        out.append(f"  Homes that let everybody list what is in them: {row['open_homes']}.")
    gaps = [text for text in (f"{row.get('homes_not_read')} homes, because their names could not be listed in time" if row.get("homes_not_read") else "",
                              f"a part of {row.get('homes_in_part')} homes that have too many files or findings" if row.get("homes_in_part") else "", f"{row['files_not_readable']} files were not read (closed, damaged, encrypted, too large, or too many)" if row["files_not_readable"] else "",
                              f"{row['files_waiting']} files were not reached in time" if row["files_waiting"] else "", f"it did not finish: {row['stopped']}" if row["stopped"] else "") if text]
    out.append(("  Not looked at: " + "; ".join(gaps) + ". " if gaps else "  ") + "A file that is not listed is not proven clean.")
    return out


def _files(number: int) -> str:
    return f"{number} file" + ("" if number == 1 else "s")


def by_owner(result: dict) -> list[tuple[str, list[dict]]]:
    """Grouped by the person who can repair it, the worst first, one row for each kind in each file."""
    order = {"certain": 0, "likely": 1, "look": 2}
    people: dict[str, list[dict]] = collections.defaultdict(list)
    first: dict[tuple, dict] = {}
    for row in sorted(result["found"], key=lambda r: (order[r["sure"]], r["place"])):
        first.setdefault((row["place"], row["kind"]), row)
    for row in first.values():
        people[str(row.get("owner", "?"))].append(row)
    return sorted(people.items(), key=lambda pair: (-sum(r["sure"] != "look" for r in pair[1]), pair[0]))
