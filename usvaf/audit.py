"""What was asked, by whom and on whose word: a log in which every line is signed and holds the digest of the line before.

It is tamper-evident, not tamper-proof: whoever holds the signing key can write a new valid log. A log that was cut off at
its end looks whole, so every report carries the head of the log. Reports kept elsewhere show whether something is missing.
"""

from __future__ import annotations

import datetime as dt
import json
import os
import threading
from pathlib import Path
from typing import Any, Iterator

from .locks import file_lock
from .signing import Signer, Verifier
from .util import UsvafError, canonical, digest, iso, parse_time

GENESIS = "0" * 64
MAX_LINE = 256 * 1024
FIELDS = ("event", "run", "by", "target", "address", "adapter", "question", "lines", "approval", "outcome", "detail")


class AuditLog:
    def __init__(self, path: Path | str, signer: Signer):
        self.path = Path(path)
        self._signer = signer
        self._lock = threading.Lock()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock_path = self.path.with_suffix(".lock")
        with file_lock(self._lock_path):
            cut = _cut_fragment(self.path)
            report = verify(self.path, signer.verifier())
            self._size = os.path.getsize(self.path) if self.path.exists() else 0
        if not report["ok"]:
            raise UsvafError("audit_integrity", f"the log in {self.path} was changed or damaged: {'; '.join(report['errors'][:3])}. Keep it for whoever looks into it, move it away, and start again")
        self._seq = report["entries"]
        self._head = report["head"]
        self._last = report["last_ts"]
        self._open()
        if cut:
            self.write("log.repaired", outcome="the last line was incomplete and was cut off", detail=cut)

    def _open(self) -> None:
        self._fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_BINARY", 0), 0o600)

    def _refresh(self) -> None:
        """Another command may have written since. Continue from
        its last entry, after checking that entry."""
        here = os.stat(self.path)
        size = here.st_size
        if here.st_ino != os.fstat(self._fd).st_ino:
            raise OSError("the file was replaced")
        if size == self._size:
            return
        with open(self.path, "rb") as handle:
            handle.seek(max(0, size - MAX_LINE))
            last = handle.read().splitlines()[-1]
        entry = json.loads(last)
        entry_hash, signature = entry.pop("hash"), entry.pop("signature")
        if size < self._size or entry["seq"] <= self._seq or digest(entry) != entry_hash or not self._signer.verifier().ok("audit", entry_hash, signature):
            raise OSError("the last entry is not valid")
        self._seq, self._head, self._last, self._size = entry["seq"], entry_hash, entry["ts"], size

    def write(self, event: str, **fields: Any) -> dict:
        """Write one signed entry and flush it to disk. Any failure stops the caller."""
        unknown = set(fields) - set(FIELDS)
        if unknown:
            raise ValueError(f"unknown audit fields: {sorted(unknown)}")
        with self._lock, file_lock(self._lock_path):
            if self._fd < 0:
                raise UsvafError("audit_unavailable", "the log is closed")
            try:
                self._refresh()
            except (OSError, ValueError, KeyError, IndexError, TypeError) as err:
                raise UsvafError("audit_integrity", f"the log was changed from outside: {err}") from None
            body = {name: None for name in FIELDS}
            body.update(fields)
            # Laptop clocks can step back after sleep, so time never goes backwards in the log.
            stamp = iso()
            if stamp < self._last:
                body["detail"] = {**(body["detail"] or {}), "clock_back_from": self._last}
            body.update(event=event, seq=self._seq + 1, ts=stamp, prev_hash=self._head)
            entry_hash = digest(body)
            line = canonical({**body, "hash": entry_hash, "signature": self._signer.sign("audit", entry_hash)}) + b"\n"
            if len(line) > MAX_LINE:
                raise UsvafError("audit_entry_too_large", "this is too long to be recorded, so it is not done")
            try:
                done = os.write(self._fd, line)
                if done != len(line):
                    raise OSError("short write")
                os.fsync(self._fd)
            except OSError as err:
                os.truncate(self.path, self._size)  # no half line stays behind
                os.close(self._fd)
                self._fd = -1
                raise UsvafError("audit_unavailable", f"the log cannot be written: {err}") from None
            self._seq += 1
            self._head, self._last, self._size = entry_hash, stamp, self._size + len(line)
            return {"seq": self._seq, "hash": entry_hash}

    def head(self) -> dict:
        with self._lock:
            if self._fd < 0:
                raise UsvafError("audit_unavailable", "the log is closed")
            with file_lock(self._lock_path):
                self._refresh()
            return {"seq": self._seq, "hash": self._head, "ts": iso()}

    def since(self, moment: dt.datetime) -> list[dict]:
        """The entries from this moment on, for whoever has to count. The whole chain has to lead to the head that we know,
        so a line that was taken out or changed since the start is an error and not a smaller number."""
        with self._lock, file_lock(self._lock_path):
            if self._fd < 0:
                raise UsvafError("audit_unavailable", "the log is closed")
            out, head, number = [], GENESIS, 0
            try:
                self._refresh()
                for number, raw in enumerate(_lines(self.path), start=1):
                    entry = json.loads(raw)
                    entry_hash, _ = entry.pop("hash"), entry.pop("signature")
                    if entry["prev_hash"] != head or entry["seq"] != number or digest(entry) != entry_hash:
                        raise ValueError(f"line {number} does not fit")
                    head = entry_hash
                    if parse_time(entry["ts"]) >= moment:
                        out.append(entry)
                if head != self._head:
                    raise ValueError("its end is missing")
            except (OSError, ValueError, KeyError, IndexError, TypeError, AttributeError) as err:
                raise UsvafError("audit_integrity", f"the log cannot be read as a whole: {err}") from None
            return out

    def close(self) -> None:
        with self._lock:
            if self._fd >= 0:
                os.close(self._fd)
                self._fd = -1

    def tail(self, limit: int = 200) -> list[dict]:
        rows = []
        for raw in _lines(self.path):
            rows.append(raw)
            if len(rows) > limit:
                rows.pop(0)
        return [json.loads(row) for row in rows]


def _lines(path: Path) -> Iterator[bytes]:
    if not path.exists():
        return
    with open(path, "rb") as handle:
        yield from handle


def verify(path: Path | str, verifier: Verifier, anchors: list[dict] | None = None) -> dict:
    """Check the order, the chain, the signatures, the times, and the heads that older reports carry."""
    errors: list[str] = []
    head, count, last_time = GENESIS, 0, None
    known: set[tuple] = set()
    for number, raw in enumerate(_lines(Path(path)), start=1):
        try:
            entry = json.loads(raw)
            entry_hash, signature = entry.pop("hash"), entry.pop("signature")
            if not raw.endswith(b"\n"):
                errors.append(f"line {number}: incomplete last line")
            if entry["seq"] != number:
                errors.append(f"line {number}: sequence is {entry['seq']}")
            if entry["prev_hash"] != head:
                errors.append(f"line {number}: broken hash chain")
            if digest(entry) != entry_hash:
                errors.append(f"line {number}: content does not match its hash")
            if not verifier.ok("audit", entry_hash, signature):
                errors.append(f"line {number}: invalid signature")
            moment = parse_time(entry["ts"])
            if last_time and moment < last_time and (entry.get("detail") or {}).get("clock_back_from") != iso(last_time):
                errors.append(f"line {number}: time goes backwards")
            last_time = moment
        except (ValueError, KeyError, TypeError, AttributeError) as err:
            errors.append(f"line {number}: unreadable entry ({type(err).__name__})")
            count = number
            continue
        head, count = entry_hash, number
        known.add((number, entry_hash))
    for anchor in anchors or []:
        if anchor["seq"] and (anchor["seq"], anchor["hash"]) not in known:
            errors.append(f"anchor at entry {anchor['seq']}: the log was truncated or replaced")
            break
    return {
        "last_ts": iso(last_time) if last_time else "", "ok": not errors, "entries": count, "head": head, "errors": errors,
        "anchors_checked": len(anchors or []), "known": known,
    }


def _cut_fragment(path: Path) -> dict | None:
    """A power cut or a full disk can leave half a line at the end. It is kept beside the log and recorded."""
    if not path.exists() or not (raw := path.read_bytes()) or raw.endswith(b"\n"):
        return None
    whole = raw.rfind(b"\n") + 1
    path.with_name(f"{path.stem}-fragment-{iso().replace(':', '').replace('.', '')}").write_bytes(raw[whole:])
    os.truncate(path, whole)
    return {"bytes": len(raw) - whole, "sha256": digest(raw[whole:])}


