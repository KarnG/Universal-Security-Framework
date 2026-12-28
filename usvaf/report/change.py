"""What changed between two runs: new, repaired, still there, and what can no longer be said.

"Repaired" needs a proof from the newer run: the same check looked at the whole list again and the fault was not in it.
Silence is no proof. A system that was not assessed, a check that had no answer, a port that said nothing: of all these nobody knows.
"""

from __future__ import annotations

import re

from ..util import UsvafError, plain
from .words import counted

DEPTHS = ("fast", "standard", "deep")
OPEN, REPAIRED, UNKNOWN = "open", "repaired", "unknown"
BRIEF = ("key", "target", "check", "adapter", "class", "object", "weight", "sure", "says", "fix", "accepted")
OUTSIDE = ("service", "places")      # these see only what this computer reaches, so "nothing there" can be a firewall in between
NOT_READ = "accounts of "            # how `reach` names people whose list was not read


class Looked:
    """One result, asked again and again: what does it say about this fault?"""

    def __init__(self, result: dict):
        self.result = result
        self.targets = {target["name"]: target for target in result["targets"]}
        self.keys = {finding["key"] for finding in result["findings"]}
        self.parts = {(target["name"], part["adapter"]): part for target in result["targets"] for part in target["parts"]}
        self.failed = {(finding["target"], *source) for finding in result["findings"] for source in _sources(finding)}

    def says(self, finding: dict, other: Looked) -> tuple[str, str]:
        """(open, repaired or unknown, why). `other` is the run that saw the fault."""
        if finding["key"] in self.keys:
            return OPEN, ""
        if why := self.not_the_same(finding["target"], other):
            return UNKNOWN, why
        said = [self._check(finding, *source) for source in _sources(finding) if self._over(finding["target"], source[0]) != "tool"]
        if finding["adapter"] == "import" or not said:
            return UNKNOWN, "only a program of others saw it, and its silence is no proof"
        return next((one for one in said if one[0] == UNKNOWN), said[0])

    def not_the_same(self, name: str, other: Looked) -> str:
        """Why this run cannot speak about a system of the other one at all, or nothing."""
        here, there = self.targets.get(name), other.targets.get(name)
        if not here:
            return "the system was not part of that run"
        if there and here["at"] != there["at"]:
            return f"the name leads to another address now ({plain(here['at'], 100)}), so it can be another computer"
        mine, theirs = self.depth(name), other.depth(name)
        if DEPTHS.index(mine) < DEPTHS.index(theirs):
            return f"that run looked less deep ({mine} instead of {theirs})"
        return ""

    def depth(self, name: str) -> str:
        return self.targets.get(name, {}).get("depth") or self.result["depth"]

    def _over(self, target: str, adapter: str) -> str:
        return self.parts.get((target, adapter), {}).get("over", "")

    def _check(self, finding: dict, adapter: str, check: str) -> tuple[str, str]:
        verdict, why = self.verdict(finding["target"], adapter, check)
        if verdict == "unknown":
            return UNKNOWN, why
        if verdict != "pass" and finding["sure"] != "proven":
            return UNKNOWN, "it is not in the answer any more, but this check was only tried on a maker's example"
        port = re.search(r"\b(tcp|udp)/(\d+)", finding["object"])
        if self._over(finding["target"], adapter) in OUTSIDE:
            if port and port[1] == "tcp":
                return self._port(finding["target"], int(port[2]))
            if verdict != "pass":
                return UNKNOWN, "there was no answer from outside, and silence is no proof"
        return REPAIRED, {"pass": "the check passes now", "fail": "it is not among the faults of this check any more", "does not apply": "the thing is not there any more"}[verdict]

    def _port(self, name: str, port: int) -> tuple[str, str]:
        target = self.targets[name]
        if port in {row["port"] for row in target["ports"]}:
            return REPAIRED, "the port is open, and the fault is not there any more"
        if any(first <= port <= last for first, last in target.get("closed", ())):
            return REPAIRED, "the port is closed for this computer"
        return UNKNOWN, "the port gave no answer, neither open nor closed. A firewall may stand in between"

    def verdict(self, target: str, adapter: str, check: str) -> tuple[str, str]:
        """What this run says about one check on one system: pass, fail, does not apply, or unknown with the reason."""
        part = self.parts.get((target, adapter))
        if not part:
            return "unknown", f"{adapter} was not asked in that run"
        if part["state"] != "assessed":
            return "unknown", part["why"] or f"{adapter} was not asked in that run"
        if part.get("old"):
            return "unknown", "the file with the answers is too old to show that something is fine"
        if check in {row["check"] for row in part["passed"]}:
            return "pass", ""
        for row in part["not_proved"]:
            if row["check"] == check:
                return "unknown", "not proved: " + "; ".join(row["why"][:2])
        if check in part["incomplete"]:
            return "unknown", "part of the answers was missing"
        if (target, adapter, check) in self.failed:
            return "fail", ""
        if check in part.get("does_not_apply", ()):
            return "does not apply", ""
        return "unknown", "the result does not say what became of this check"


def _sources(finding: dict) -> list[tuple[str, str]]:
    return [(finding["adapter"], finding["check"]), *(tuple(text.split(" ", 1)) for text in finding["also"] if " " in text)]


def last_of_each(older: list[dict], new: dict) -> dict | None:
    """One older result put together: each system of the new run as the last run saw it that asked the same of it. Oldest run first.

    Runs are often about different systems. Compared with the run before alone, everything on the others would look new. None: nothing to compare with."""
    chosen: dict[str, dict] = {}
    for target in new["targets"]:
        runs = [run for run in older if any(t["name"] == target["name"] for t in run["targets"])]
        asked = {part["adapter"] for part in target["parts"] if part["state"] == "assessed"}
        same = [run for run in runs if run["depth"] == new["depth"]]
        whole = [run for run in same if asked <= {part["adapter"] for t in run["targets"] if t["name"] == target["name"] for part in t["parts"] if part["state"] == "assessed"}]
        if found := whole or same or runs:
            chosen[target["name"]] = found[-1]
    if not chosen:
        return None
    names = {target["name"] for target in new["targets"]}
    share = [(len(names & {t["name"] for t in run["targets"]}), run["depth"] == new["depth"], number) for number, run in enumerate(older)]
    newest = max(chosen.values(), key=lambda run: run["began"])
    return {**newest, "depth": new["depth"], "targets": [{**target, "depth": run["depth"], "run": run["run"]} for name, run in chosen.items() for target in run["targets"] if target["name"] == name],
            "findings": [finding for name, run in chosen.items() for finding in run["findings"] if finding["target"] == name], "whole": older[max(share)[2]]}


def compare(old: dict, new: dict) -> dict:
    """The older run first. Everything in here is text and numbers, ready for JSON."""
    if old["run"] == new["run"]:
        raise UsvafError("same_run", f"{old['run']} cannot be compared with itself")
    if old["began"] > new["began"]:
        raise UsvafError("wrong_order", f"{old['run']} is newer than {new['run']}. Name the older one behind --since")
    before, after = Looked(old), Looked(new)
    out: dict = {"old": _run(old), "new": _run(new), "opened": [], "repaired": [], "open": [], "unknown": []}
    for finding in new["findings"]:
        if finding["key"] in before.keys:
            out["open"].append(_brief(finding))
        else:
            state, why = before.says(finding, after)
            out["opened"].append(_brief(finding) | {"why": f"perhaps not new, the older run could not see it: {why}" if state == UNKNOWN else ""})
    for finding in old["findings"]:
        if finding["key"] not in after.keys:
            state, why = after.says(finding, before)
            out[state].append(_brief(finding) | {"why": why})
    out["no_longer_proven"] = _lost(before, after)
    out["not_assessed"] = [name for name, target in after.targets.items() if not target["assessed"]]
    out["left_out"], out["added"] = sorted(set(before.targets) - set(after.targets)), sorted(set(after.targets) - set(before.targets))
    out["since"] = {target["name"]: target["run"] for target in old["targets"] if "run" in target}
    out["reach"] = _reach(Looked(old["whole"]) if "whole" in old else before, after)
    return out


def before_it(results: list[dict]) -> dict[str, dict]:
    """The faults that were open before the last run of the list, oldest run first: key to the finding, with `first`, the run time when it was seen first.

    A fault stays open until a run proves that it is repaired. So a run of one system does not close what is open on another one."""
    known: dict[str, dict] = {}
    seen: dict[str, Looked] = {}
    for result in results[:-1]:
        one = Looked(result)
        for key in [key for key, finding in known.items() if one.says(finding, seen[key])[0] == REPAIRED]:
            del known[key]
        for finding in result["findings"]:
            known[finding["key"]] = {**finding, "first": known.get(finding["key"], {}).get("first", result["ended"])}
            seen[finding["key"]] = one
    return {key: {**finding, "seen_by": seen[key]} for key, finding in known.items()}


def _run(result: dict) -> dict:
    return {key: result[key] for key in ("run", "began", "depth")}


def _brief(finding: dict) -> dict:
    return {key: finding[key] for key in BRIEF}


def _lost(before: Looked, after: Looked) -> list[dict]:
    """What passed before and is not decided now. One row for each reason."""
    rows: dict[tuple, list[str]] = {}
    for (target, adapter), part in before.parts.items():
        for passed in part["passed"]:
            why = "the system was not part of that run" if target not in after.targets else ""
            if not why:
                verdict, why = after.verdict(target, adapter, passed["check"])
                if verdict != "unknown":
                    continue
            rows.setdefault((target, adapter, why), []).append(passed["check"])
    return [{"target": target, "adapter": adapter, "why": why, "checks": checks} for (target, adapter, why), checks in rows.items()]


# ---- who can reach the data ----

def _reach(before: Looked, after: Looked) -> list[dict]:
    old = {data["id"]: data for data in (before.result["reach"] or {}).get("data", ())}
    new = {data["id"]: data for data in (after.result["reach"] or {}).get("data", ())}
    return [_data(old.get(name), new.get(name), before, after) for name in dict.fromkeys([*new, *old])]


def _data(old: dict | None, new: dict | None, before: Looked, after: Looked) -> dict:
    out: dict = {"id": (new or old)["id"], "title": (new or old)["title"], "came": [], "left": [], "changed": [], "unknown": [], "why": ""}
    if not old or not new:
        out["why"] = "this data was not on your list in the older run" if new else "this data is not on your list any more"
        return out
    was, is_, blind_then, blind_now = _standing(old), _standing(new), _blind(before, old, after, new), _blind(after, new, before, old)
    if "allowed" not in old or "allowed" not in new:       # an older release did not write down who may
        was, is_ = ({who: how for who, how in people.items() if how != "allowed"} for people in (was, is_))
    out["why"] = blind_now
    for who in sorted(set(was) | set(is_)):
        if who in was and who in is_:
            if was[who] != is_[who]:
                out["changed"].append({"who": who, "before": was[who], "now": is_[who]})
        elif who in is_:
            out["came"].append({"who": who, "now": is_[who], "why": "perhaps before too: an answer was missing" if who in old["possible"] else f"perhaps before too: {blind_then}" if blind_then else ""})
        elif who in new["possible"] or blind_now:
            out["unknown"].append({"who": who, "before": was[who], "why": blind_now or "an answer is missing, so perhaps still"})
        else:
            out["left"].append({"who": who, "before": was[who]})
    return out


def _standing(data: dict) -> dict[str, str]:
    """Everybody who is proven to reach it, and as what."""
    return {who: how for how, names in (("allowed", data.get("allowed", ())), ("administrator", data["administrators"]), ("should not", data["people"])) for who in names}


def _blind(here: Looked, data: dict, there: Looked, other: dict) -> str:
    """Why this run may have overlooked somebody whom the other one saw, or nothing."""
    if data.get("unread"):
        return f"nobody read {plain(', '.join(data['unread'][:3]), 200)} in that run"
    if DEPTHS.index(here.result["depth"]) < DEPTHS.index(there.result["depth"]):
        return "that run looked less deep"
    for (target, adapter), part in there.parts.items():
        now = here.parts.get((target, adapter), {})
        if part["state"] == "assessed" and part.get("over", now.get("over")) != "tool" and now.get("state") != "assessed":
            return f"{target} was not asked by {adapter} in that run"
    silent = [way.replace("_", " ") for way, state in other["kinds"].items() if state != "not asked" and data["kinds"].get(way, "not asked") == "not asked"]
    if silent:
        return f"these kinds of ways were not asked in that run: {', '.join(silent)}"
    if any(name.startswith(NOT_READ) for name in data["possible"]):
        return "the accounts of a computer were not read in that run"
    return ""


# ---- in words ----

HOW = {"should not": "should not", "administrator": "as an administrator", "allowed": "on your list"}


def headline(changed: dict) -> str:
    runs = sorted(set(changed.get("since", {}).values()))
    with_ = f"the last run of each system ({len(runs)} runs, the newest is {runs[-1]})" if len(runs) > 1 else f"the run {changed['old']['run']}"
    return (f"Compared with {with_}: {len(changed['opened'])} new, {len(changed['repaired'])} repaired, {len(changed['open'])} still there, "
            f"{len(changed['unknown'])} unclear.")


def people_lines(data: dict) -> list[str]:
    """What happened to the people of one data set, one line each."""
    out = [f"came: {row['who']} ({HOW[row['now']]})" + (f", {row['why']}" if row["why"] else "") for row in data["came"]]
    out += [f"left: {row['who']}" for row in data["left"]]
    out += [f"changed: {row['who']}, before {HOW[row['before']]}, now {HOW[row['now']]}" for row in data["changed"]]
    out += [f"nobody can say it any more: {row['who']}, {row['why']}" for row in data["unknown"]]
    return out or [data["why"] and f"nobody can say whether something changed: {data['why']}" or "nobody came and nobody left, as far as was asked"]


def words(changed: dict, most: int = 20) -> list[str]:
    out = [headline(changed)]
    if changed["not_assessed"]:
        out.append(f"NOT ASSESSED now: {', '.join(changed['not_assessed'][:most])}. Nothing about them counts as repaired.")
    if changed["added"]:
        out.append(f"No older run to compare with: {', '.join(changed['added'][:most])}.")
    if changed["left_out"]:
        out.append(f"Not part of the newer run: {', '.join(changed['left_out'][:most])}. Nothing about them counts as repaired.")
    for data in changed["reach"]:
        lines = people_lines(data)
        out += [f"{data['title']}:", *(f"  {line}" for line in lines[:most]), *([f"  and {len(lines) - most} more, see the page"] if len(lines) > most else [])]
    for title, name in (("New", "opened"), ("Repaired", "repaired"), ("Unclear, nobody can say it any more", "unknown")):
        if rows := changed[name]:
            out.append(f"{title} ({len(rows)}):")
            out += [f"  {row['weight']:8} {row['target']}: {row['says']}, {row['object']}" + (f" [{row['why']}]" if row["why"] else "") for row in rows[:most]]
            out += [f"  and {len(rows) - most} more, see the page"] if len(rows) > most else []
    if changed["no_longer_proven"]:
        out.append(f"Passed before and not decided now: {counted(sum(len(row['checks']) for row in changed['no_longer_proven']), 'check')}")
        out += [f"  {row['target']}, {row['adapter']}: {counted(len(row['checks']), 'check')}, {row['why']}" for row in changed["no_longer_proven"][:most]]
    return out
