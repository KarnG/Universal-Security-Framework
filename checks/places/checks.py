"""Judges for what lay in an open place. One row is one place."""

from __future__ import annotations

from usvaf.truth import Judged, NotProved


def _all_of_it(row) -> str:
    """Says how much was opened when that was everything. Otherwise nothing is proved by finding nothing."""
    if row["names_only"]:
        raise NotProved(row["note"])
    if row["state"] == "not looked":
        raise NotProved(f"nobody could look inside: {row['note']}")
    if not row["names"]:
        raise NotProved("no file was listed there, which can also mean that its list was not understood")
    if row["more_names"] or row["opened"] < row["names"] or row["unread"] or row["closed"] or row["parts"]:
        raise NotProved(f"{row['opened']} of {'more than ' if row['more_names'] else ''}{row['names']} files were opened, some of them in part, and nothing was recognised in them")
    return f"all {row['names']} files were opened"


def plc_secret(row, see) -> Judged | None:
    if row["state"] == "closed":
        return None
    found = [f"{one['place'].removeprefix(row['label']).lstrip('/')} ({one['kind']})" for one in row["secrets"] if one["sure"] != "look"]
    if found:
        return Judged(False, ", ".join(found[:12]) + (f" and {len(found) - 12} more" if len(found) > 12 else "") + (". Only the names say so, no value was read" if row["names_only"] else ""))
    if row["secrets"]:
        raise NotProved(f"a person should look at {row['secrets'][0]['place']}" + (f" and {len(row['secrets']) - 1} more" if row["secrets"][1:] else ""))
    return Judged(True, _all_of_it(row))


def plc_private(row, see) -> Judged | None:
    if row["state"] == "closed":
        return None
    kinds = row["private"]
    if kinds.keys():
        return Judged(False, ", ".join(f"{kind} in {kinds[kind]} file{'' if kinds[kind] == 1 else 's'}" for kind in kinds.keys()) + ". Where they lie is closed for the owner")
    if row["private_hints"]:
        raise NotProved(f"a person should look at {row['private_hints']} file{'' if row['private_hints'] == 1 else 's'}. Where they lie is closed for the owner")
    return Judged(True, _all_of_it(row))
