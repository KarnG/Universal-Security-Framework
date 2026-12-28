"""The sentences that the page and the screen share, and how findings are put together."""

from __future__ import annotations

from collections import defaultdict

WEIGHTS = ("critical", "high", "medium", "low")
WAYS = 14


def groups(result: dict) -> list[dict]:
    """One entry for each repair on each target: the same fault in twenty places is one thing to do."""
    many: dict[tuple, list[dict]] = defaultdict(list)
    for finding in result["findings"]:
        if not finding["accepted"] or finding["accepted"]["over"]:
            many[finding["target"], finding["class"], finding["sure"], finding["adapter"] == "import"].append(finding)
    out = [{**found[0], "places": [{"object": f["object"], "seen": f["seen"], "key": f["key"]} for f in found], "over": any(f["accepted"] for f in found),
            "imported": sorted({mark for f in found for mark in f.get("imported", ())}), "ours": found[0]["adapter"] != "import"} for found in many.values()]
    return sorted(out, key=lambda g: (WEIGHTS.index(g["weight"]), g["sure"] != "proven", -len(g["places"]), g["target"]))


def counted(number: int, one: str, many: str = "") -> str:
    return f"{number} {one if number == 1 else many or one + 's'}"


def data_line(data: dict) -> str:
    """The headline for one data set. It never says that the data is safe."""
    asked = data["asked"]
    unasked = [way for way, state in data["kinds"].items() if state == "not asked"]
    left = f" Not asked: {', '.join(way.replace('_', ' ') for way in unasked)}." if unasked else ""
    given, many = data.get("if_given") or (), len(data["possible"])
    locked = f" Not counted: {counted(len(given), 'locked account')} that could too, if somebody gives {'it' if len(given) == 1 else 'them'} a password or key." if given else ""
    ways = f"{locked} {asked} of {WAYS} kinds of ways were asked.{left}"
    if data["verdict"] == "open":
        return f"{counted(len(data['people']), 'person', 'people')} who should not can reach {data['title']}" + (f", and {many} more perhaps: {missing_answer(data)}" if many else ".") + ways
    if data["verdict"] == "possible":
        return f"Nobody is proven to reach {data['title']} without being on its list, but {counted(many, 'person', 'people')} perhaps: {missing_answer(data)}{ways}"
    if unread := data.get("unread"):
        return f"Nobody knows yet who can reach {data['title']}: nobody read {', '.join(unread[:3])}{' and more' if len(unread) > 3 else ''} in this run. Scan the system that holds it, with a login."
    if not asked:
        return f"Nobody knows yet who can reach {data['title']}: none of the {WAYS} kinds of ways was asked."
    return f"No way found to {data['title']} for anybody who is not on its list, in {asked} of {WAYS} kinds of ways.{locked}{left}"


def missing_answer(data: dict) -> str:
    """The open question that settles most, and what to do about it."""
    asked = data["questions"]
    if not asked:
        return "an answer is missing."
    first, more = asked[0], len(asked) - 1
    return first["question"] + how_to_answer(first) + (f" ({counted(more, 'more question')} in the report.)" if more else "")


def how_to_answer(question: dict) -> str:
    return f" Answer it with: usvaf data answer {question['key']} yes (or no) --by \"YOUR NAME\"." if question.get("plain") else ""


def not_assessed(result: dict) -> list[tuple[str, str]]:
    return [(target["name"], "; ".join(dict.fromkeys(part["why"] for part in target["parts"] if part["state"] == "not assessed"))) for target in result["targets"] if not target["assessed"]]


def imported(result: dict) -> list[str]:
    """One line about the results of other scanners. Files that found nothing are named too, and that they prove nothing."""
    many = result.get("imports") or []
    if not many:
        return []
    hosts = [host for one in many for host in one["hosts"]]
    empty = sum(not any(host["findings"] for host in one["hosts"]) for one in many)
    left, old = [host for host in hosts if host["worst"] or host["why"]], sum(one["old"] for one in many)
    return [f"{counted(len(many), 'result')} of other scanners imported" + (f", {old} of them older than a month" if old else "") + (f", {empty} of them without any fault, which proves nothing" if empty else "") + (f". {counted(len(left), 'computer')} in them {'is' if len(left) == 1 else 'are'} not part of this run, see the end of the report" if left else "") + "."]


def words(result: dict) -> list[str]:
    """The end of a run on the screen."""
    out = []
    if missing := not_assessed(result):
        out.append(f"NOT ASSESSED: {counted(len(missing), 'system')}. What follows is not the whole truth.")
        out += [f"  {name}: {why}" for name, why in missing]
    if result["reach"]:
        out += [data_line(data) for data in result["reach"]["data"]]
        out += [f"  answered by {row['by']} on {row['on']}: {row['question']} {row['answer'].capitalize()}." for row in result["reach"].get("answered", ()) if row["counts"]]
        out += [f"  the answer of {row['by']} is older than a year and does not count any more: {row['question']}" for row in result["reach"].get("answered", ()) if row["over"]]
    found = groups(result)
    if found:
        out.append(f"{counted(len(found), 'thing')} to repair:")
        out += [f"  {g['weight']:8} {g['target']}: {g['says']}" + (f" ({len(g['places'])} times)" if len(g["places"]) > 1 else "") + ((" [to confirm]" if g["ours"] else f" [{g['imported'][0]}]") if g["sure"] != "proven" else "") for g in found[:12]]
        if len(found) > 12:
            out.append(f"  and {len(found) - 12} more in the report")
    elif sum(result["counts"].values()):
        out.append("Nothing to repair was found in what was asked.")
    else:
        out.append("No check was made.")
    out += imported(result)
    open_ = result["counts"]["not proved"]
    if open_:
        out.append(f"{counted(open_, 'check')} could not be decided. The report says why.")
    if not result["lock"]["ok"]:
        out.append(f"Without the lock: {result['lock']['why']} {result['lock']['advice']}")
    return out
