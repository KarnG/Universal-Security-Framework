"""What a fault has to do with PCI DSS, NIST, ISO 27001, CIS and OWASP. Technical evidence, never a certificate.

The two files beside this one hold the readings (standards.yaml) and every number that exists (numbers.yaml). The second one also makes
the most important list: which requirements this program cannot see at all.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Mapping
from functools import cache
from pathlib import Path

from ..util import UsvafError, load_yaml, plain
from .words import counted

HERE = Path(__file__).parent
NAMES = ("pci", "nist", "iso", "cis", "owasp")
NOTICE = ("This is technical evidence and no certification. A good check shows one setting of one system at one moment, never that a requirement is met. "
          "Which number belongs to which check is the reading of this program. A qualified assessor has to decide.")


@cache
def _files() -> tuple[dict, dict]:
    return load_yaml(HERE / "standards.yaml"), load_yaml(HERE / "numbers.yaml")


def references(cls: str) -> dict[str, list[str]]:
    """Standard to numbers for one class of a check. A class that nobody mapped, such as that of an imported finding, has none."""
    mapping, _ = _files()
    out: dict[str, list[str]] = {}
    for topic in mapping["classes"].get(cls, ()):
        for name in NAMES:
            out.setdefault(name, []).extend(number for number in mapping["topics"][topic].get(name, ()) if number not in out.get(name, ()))
    return {name: numbers for name, numbers in out.items() if numbers}


def belongs(cls: str) -> str:
    """One line for a finding, or nothing."""
    _, known = _files()
    return "; ".join(f"{known[name]['title']} {known[name]['edition']}: {', '.join(numbers)}" for name, numbers in references(cls).items())


def about(name: str, number: str) -> str:
    """A few words of our own about a requirement."""
    one = _files()[1][name]
    return one.get("names", {}).get(number) or next(group["says"] for group in one["groups"].values() if number in group["numbers"])


def evidence(result: dict, name: str, classes: Mapping[tuple[str, str], str]) -> dict:
    """One row for each requirement that some check of this program has to do with. `classes` is (product, check) to class."""
    one = _files()[1][name]
    rows: dict[str, dict[str, list]] = {number: {"fault": [], "good": [], "not_proved": []} for cls in sorted(set(classes.values())) for number in references(cls).get(name, ())}
    unmapped = 0

    def put(kind: str, cls: str | None, row: dict) -> None:
        nonlocal unmapped
        numbers = references(cls or "").get(name, ())
        unmapped += kind == "fault" and not numbers
        for number in numbers:
            if number in rows:
                rows[number][kind].append(row)

    for finding in result["findings"]:
        put("fault", finding["class"], {key: finding[key] for key in ("target", "check", "says", "object", "key", "weight", "sure")} | {"accepted": bool(finding["accepted"]) and not finding["accepted"]["over"]})
    for target in result["targets"]:
        for part in target["parts"]:
            for kind, checks in (("good", part["passed"]), ("not_proved", part["not_proved"])):
                for check in checks:
                    put(kind, classes.get((part["adapter"], check["check"])), {"target": target["name"], "check": check["check"], "want": check["want"]})
    order = {number: at for at, number in enumerate(number for group in one["groups"].values() for number in group["numbers"])}
    unseen: dict[str, list[str]] = defaultdict(list)
    for group in one["groups"]:
        unseen[group] = [number for number in one["groups"][group]["numbers"] if number not in rows]
    return {"standard": name, "title": f"{one['title']} {one['edition']}", "about": one["about"], "notice": NOTICE, "run": result["run"], "ended": result["ended"],
            "not_assessed": [target["name"] for target in result["targets"] if not target["assessed"]],
            "requirements": [{"number": number, "says": about(name, number), **rows[number]} for number in sorted(rows, key=order.__getitem__)],
            "cannot_see": [{"group": group, "says": one["groups"][group]["says"], "numbers": numbers} for group, numbers in unseen.items() if numbers],
            "findings_without_number": unmapped, "all": len(order)}


def standard(text: str) -> str:
    if text not in NAMES:
        raise UsvafError("standard", f"{text} is no standard here. There is: {', '.join(NAMES)}")
    return text


def words(found: dict, most: int = 3) -> list[str]:
    """The table for a screen. The page and --json have every row."""
    rows = found["requirements"]
    fault, silent = [row for row in rows if row["fault"]], [row for row in rows if not (row["fault"] or row["good"] or row["not_proved"])]
    out = [f"{found['title']}, run {found['run']}", found["notice"], found["about"]]
    if found["not_assessed"]:
        out.append(f"NOT ASSESSED: {', '.join(found['not_assessed'][:20])}. Their part is missing in this table.")
    out.append(f"{len(rows)} of {found['all']} requirements have to do with a check of this program. {len(fault)} of them have evidence for a fault, {len(silent)} no evidence at all in this run.")
    out.append(f"{'Requirement':12} {'fault':>6} {'looks good':>11} {'not proved':>11}  what it is about")
    for row in rows:
        out.append(f"{row['number']:12} {len(row['fault']):6} {len(row['good']):11} {len(row['not_proved']):11}  {row['says']}" + ("" if row not in silent else " (nothing was asked or it does not apply)"))
        out += [f"{'':14}{one['target']}: {plain(one['says'], 110)}" + (" (accepted by the owner)" if one["accepted"] else "") for one in row["fault"][:most]]
        out += [f"{'':14}and {len(row['fault']) - most} more"] if len(row["fault"]) > most else []
    if found["findings_without_number"]:
        out.append(f"{counted(found['findings_without_number'], 'finding')} of this run fit no requirement of this standard, or came from another scanner.")
    out.append("This program cannot see these requirements at all. Somebody has to look at them in another way:")
    out += [f"  {group['group']:5} {group['says']}: {', '.join(group['numbers'])}" for group in found["cannot_see"]]
    return out
