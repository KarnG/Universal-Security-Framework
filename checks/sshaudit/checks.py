"""What ssh-audit writes. It calls curves a failure because of who proposed them; that is an opinion and not judged here."""

from __future__ import annotations

from usvaf.readers import Odd, from_json
from usvaf.truth import Judged

OPINION = "elliptic curves that are suspected"


def read_audit(raw: str) -> list[dict]:
    found = from_json(raw)
    if len(found) != 1 or not all(isinstance(found[0].get(part), list) for part in ("kex", "key", "enc")) or not found[0]["kex"]:
        raise Odd("no report of ssh-audit")
    return [{"part": part, "algorithm": row["algorithm"], "bits": row.get("keysize") or 0, "fail": [text for text in row["notes"].get("fail", []) if OPINION not in text]} for part in ("kex", "key", "enc") for row in found[0][part]]


def ssa_short(row, see) -> Judged:
    size = f" ({row['bits']} bits)" if row["bits"] else ""
    return Judged(not row["fail"], f"{row['algorithm']}{size}: {'; '.join(row['fail']) or 'fine'}")
