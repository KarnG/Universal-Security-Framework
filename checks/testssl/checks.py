"""What testssl.sh writes. Only holes that somebody can use are judged; its opinions about old habits are left to our own questions."""

from __future__ import annotations

from usvaf.readers import Odd, from_json
from usvaf.truth import Judged

HOLES = {"heartbleed", "CCS", "ticketbleed", "ROBOT", "secure_renego", "DROWN", "winshock", "starttls_injection"}
WEAK = {"POODLE_SSL", "FREAK", "LOGJAM", "LOGJAM-common_primes"}
FINE, BAD = {"OK", "INFO", "LOW"}, {"MEDIUM", "HIGH", "CRITICAL"}


def read_testssl(raw: str) -> list[dict]:
    rows = [{key: str(value) for key, value in row.items()} for row in from_json(raw)]
    if not any(row.get("id") == "scanTime" for row in rows):
        raise Odd("testssl.sh did not come to its end")
    return rows


def _pick(row, names) -> dict | None:
    return {"port": row["port"], "id": row["id"], "severity": row["severity"], "finding": row["finding"]} if row["id"] in names else None


def _holes(row, see) -> dict | None:
    return _pick(row, HOLES)


def weak_plain(row, see) -> dict | None:
    return _pick(row, WEAK)


holes_plain = holes_smtp = holes_ldap = holes_postgres = _holes


def tsl_hole(row, see) -> Judged:
    if row["severity"] not in FINE | BAD:
        raise ValueError(row["severity"])       # WARN: the test itself did not work
    return Judged(row["severity"] in FINE, f"{row['id']}: {row['finding']}")


tsl_hole_smtp = tsl_hole_ldap = tsl_hole_postgres = tsl_weak = tsl_hole
