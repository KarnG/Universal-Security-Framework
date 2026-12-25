"""Judge for the tries with the makers' first passwords. One row is one account of one product."""

from __future__ import annotations

from usvaf.truth import Judged, NotProved


def pwd_first(row, see) -> Judged:
    state = row["state"]
    if state == "accepted":
        return Judged(False, f"over {row['over']}, " + ("it takes the maker's first password" if row["tried"] else "it takes the account without any password") + (f"; {row['note']}" if row["note"] else ""))
    if state != "refused":
        raise NotProved(row["note"] or "it was not tried")
    if row["tried"] < row["of"]:
        raise NotProved(f"{row['tried']} of {row['of']} published passwords were tried and refused, the others were not tried: {row['note']}")
    if not row["real"]:
        raise NotProved(f"refused, but the sign-in over {row['over']} was only tried against a stand-in so far, not on the real product")
    return Judged(True, f"refused over {row['over']}: {row['tried']} published")
