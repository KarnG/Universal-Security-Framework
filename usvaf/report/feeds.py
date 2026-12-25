"""Two forms for machines that watch: events for a SIEM, one JSON object per line, and numbers for Prometheus.

Nothing is sent. Both print, and another program carries it on. What a system answered (`seen`) and what was asked are left out,
because an answer can hold more than its reader should know. Names of systems, accounts and folders are in here.
"""

from __future__ import annotations

import datetime as dt
import json

from ..util import digest, parse_time, plain
from .change import OPEN, REPAIRED, Looked, before_it
from .standards import references
from .words import WEIGHTS, not_assessed

SCHEMA = "usvaf.event/1"
EVENTS = ("finding_opened", "finding_open", "finding_repaired", "finding_unknown", "system_not_assessed", "run_ended")
FIELDS = ("schema", "id", "time", "event", "run", "depth", "target", "address", "key", "class", "check", "product", "object", "weight", "sure", "says", "fix", "accepted_until", "first_seen", "belongs_to", "why", "counts")


def events(results: list[dict]) -> list[str]:
    """The last run of the list as lines. The older ones say what was open before, so they come first and in their order."""
    result, before = results[-1], before_it(results)
    now, out = Looked(result), []
    address = {target["name"]: target["at"] for target in result["targets"]}

    def add(event: str, about: str = "", **more) -> None:
        row = dict.fromkeys(FIELDS) | {"schema": SCHEMA, "id": digest([SCHEMA, result["run"], event, about])[:32], "time": result["ended"], "event": event, "run": result["run"], "depth": result["depth"]} | more
        if row["target"]:
            row["address"] = address.get(row["target"])
        out.append(json.dumps({key: plain(value, 600) if isinstance(value, str) else value for key, value in row.items()}))      # ASCII only, so no strange sign can break a line

    def finding(event: str, one: dict, why: str = "") -> None:
        accepted = one["accepted"]
        add(event, one["key"], **{key: one[key] for key in ("target", "key", "class", "check", "object", "weight", "sure", "says", "fix")}, product=one["adapter"], belongs_to=references(one["class"]) or None,
            accepted_until=accepted["until"] if accepted and not accepted["over"] else None, first_seen=before.get(one["key"], {}).get("first", result["ended"]), why=why or None)

    for one in result["findings"]:
        finding("finding_open" if one["key"] in before else "finding_opened", one)
    for key, one in before.items():
        if one["target"] in address:         # about the other systems this run says nothing
            state, why = now.says(one, one["seen_by"])
            if state != OPEN:
                finding("finding_repaired" if state == REPAIRED else "finding_unknown", one, why)
    for name, why in not_assessed(result):
        add("system_not_assessed", name, target=name, why=why)
    add("run_ended", counts={"checks": result["counts"], "findings": _weights(result), "systems": len(result["targets"]), "not_assessed": len(not_assessed(result))})
    return out


def _weights(result: dict) -> dict[str, int]:
    return {weight: sum(one["weight"] == weight and not _accepted(one) for one in result["findings"]) for weight in WEIGHTS}


def _accepted(finding: dict) -> bool:
    return bool(finding["accepted"]) and not finding["accepted"]["over"]


# ---- numbers ----

def metrics(result: dict) -> str:
    """The text format of Prometheus, for the textfile collector of its node_exporter. All are gauges: they tell the state after the last run."""
    out: list[str] = []

    def gauge(name: str, says: str, rows: list[tuple[dict, float]]) -> None:
        out.extend([f"# HELP usvaf_{name} {says}", f"# TYPE usvaf_{name} gauge"])
        lines = {f"usvaf_{name}{_labels(labels)}": value for labels, value in reversed(rows)}       # Prometheus refuses a whole file for one row that stands there twice
        out.extend(f"{line} {value}" for line, value in reversed(lines.items()))

    gauge("last_run_timestamp_seconds", "When the last run ended. Its age is time() minus this.", [({}, _seconds(result["ended"]))])
    gauge("last_run_info", "Which run the numbers are from.", [({"run": result["run"], "depth": result["depth"], "version": result["usvaf"]}, 1)])
    gauge("checks", "Checks of the last run by verdict.", [({"verdict": verdict}, number) for verdict, number in result["counts"].items()])
    gauge("findings", "Open findings of the last run that nobody accepted, by weight and by how sure they are.",
          [({"weight": weight, "sure": sure}, sum(one["weight"] == weight and one["sure"] == sure and not _accepted(one) for one in result["findings"])) for weight in WEIGHTS for sure in ("proven", "to confirm")])
    gauge("findings_accepted", "Findings of the last run that the owner accepted.", [({}, sum(map(_accepted, result["findings"])))])
    gauge("systems", "Systems in the last run.", [({}, len(result["targets"]))])
    gauge("systems_not_assessed", "Systems about which the last run knows nothing or not all. Then the other numbers are too low.", [({}, len(not_assessed(result)))])
    gauge("system_assessed", "1 when the system was assessed, 0 when not.", [({"target": target["name"]}, int(target["assessed"])) for target in result["targets"]])
    data = (result["reach"] or {}).get("data", ())
    known = [one for one in data if _known(one)]
    gauge("data_known", "0 when nobody knows who can reach the data. Then usvaf_data_people has no row for it.", [({"data": one["id"]}, int(_known(one))) for one in data])
    gauge("data_people", "People who should not reach the data: proven, or possible because an answer is missing.",
          [({"data": one["id"], "state": state}, len(one[name])) for one in known for state, name in (("proven", "people"), ("possible", "possible"))])
    gauge("data_ways_asked", "How many of the kinds of ways to the data were asked.", [({"data": one["id"]}, one["asked"]) for one in data])
    return "\n".join(out) + "\n"


def _known(data: dict) -> bool:
    """Zero people is only worth a number when somebody looked."""
    return bool(data["people"] or data["possible"] or (data["asked"] and not data.get("unread")))


def _seconds(text: str) -> int:
    return int((parse_time(text) - dt.datetime(1970, 1, 1, tzinfo=dt.timezone.utc)).total_seconds())


def _labels(labels: dict) -> str:
    """Names come from outside. In a label only the backslash, the quote and the end of a line mean something, and `plain` took the last one out."""
    return "{" + ",".join(f'{key}="{_quoted(value)}"' for key, value in labels.items()) + "}" if labels else ""


def _quoted(value: str) -> str:
    return plain(value, 200).replace("\\", "\\\\").replace('"', '\\"')
