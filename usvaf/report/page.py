"""One HTML page without scripts and without anything from another place. Every text from a target goes through `t`."""

from __future__ import annotations

from html import escape
from typing import Any

from ..leaks import homes
from ..util import plain
from .change import headline, people_lines
from .standards import belongs
from .words import counted, data_line, groups, how_to_answer, not_assessed

MOST_BOXES = 1000        # imports can bring tens of thousands, and no browser shows that many. The worst come first
MOST_ROWS = 200
STYLE = """
:root { --ink:#1b2430; --soft:#586375; --line:#d9dee6; --paper:#fff; --back:#f4f6f9; --critical:#a4123f; --high:#b4460f; --medium:#8a6100; --low:#4d5b70; --good:#1c6b45; --mark:#eef2f8 }
@media (prefers-color-scheme: dark) { :root { --ink:#e6eaf1; --soft:#a3aec0; --line:#333d4d; --paper:#1a212c; --back:#12171f; --critical:#ff7fa0; --high:#ffa06b; --medium:#e9c46a; --low:#a3b1c6; --good:#75d1a3; --mark:#232c3a } }
* { box-sizing:border-box } body { margin:0; background:var(--back); color:var(--ink); font:16px/1.55 system-ui, sans-serif }
main { max-width:60rem; margin:0 auto; padding:2rem 1rem 4rem } h1 { font-size:1.7rem; margin:0 0 .2rem } h2 { font-size:1.25rem; margin:2.4rem 0 .7rem } h3 { font-size:1rem; margin:0 }
p { margin:.4rem 0 } .soft { color:var(--soft) } .box { background:var(--paper); border:1px solid var(--line); border-radius:8px; padding:1rem 1.1rem; margin:.7rem 0 }
.alarm { border-left:5px solid var(--critical) } .calm { border-left:5px solid var(--good) } .maybe { border-left:5px solid var(--medium) }
.tag { font-weight:650; font-size:.85rem; margin-right:.5rem } .critical { color:var(--critical) } .high { color:var(--high) } .medium { color:var(--medium) } .low { color:var(--low) } .good { color:var(--good) }
dl { display:grid; grid-template-columns:9.5rem 1fr; gap:.25rem .9rem; margin:.7rem 0 0 } dt { color:var(--soft) } dd { margin:0; overflow-wrap:anywhere }
code { font:.88em/1.5 ui-monospace, Menlo, Consolas, monospace; background:var(--mark); padding:.08em .35em; border-radius:4px; overflow-wrap:anywhere }
summary { cursor:pointer } details > summary { padding:.2rem 0 } ol, ul { margin:.4rem 0; padding-left:1.3rem } table { border-collapse:collapse; width:100% } th, td { text-align:left; padding:.3rem .6rem .3rem 0; border-bottom:1px solid var(--line); vertical-align:top }
.wide { overflow-x:auto } @media (max-width:36rem) { dl { grid-template-columns:1fr } dt { margin-top:.4rem } } @media print { body { background:#fff } .box { break-inside:avoid } }
"""


def t(text: Any, most: int = 600) -> str:
    return escape(plain(text, most))


def page(result: dict, changed: dict | None = None) -> str:
    """The page about one run. With `changed` it also says what is different from an older one."""
    parts = [_top(result), _missing(result), _changed(changed) if changed else "", _reach(result), _repairs(result), _homes(result), _imports(result), _targets(result), _limits(result)]
    return _whole(f"Security check of {t(result['began'][:10])}", parts)


def _whole(title: str, parts: list[str]) -> str:
    return ("<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
            "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\"><meta name=\"referrer\" content=\"no-referrer\">"
            f"<title>{title}</title><style>{STYLE}</style></head><body><main>{''.join(parts)}</main></body></html>\n")


def standard_page(found: dict) -> str:
    """The table for one standard: what speaks for a fault, what looks good, what is not proved, and what this program cannot see at all."""
    rows = found["requirements"]
    out = [f"<h1>{t(found['title'])}</h1><p class=soft>Evidence from the run {t(found['run'])}, {t(found['ended'][:16].replace('T', ' '))} UTC</p><div class='box maybe'><p><b>{t(found['notice'])}</b></p><p>{t(found['about'])}</p></div>"]
    if found["not_assessed"]:
        out.append(f"<div class='box alarm'><h3>Not assessed</h3><p>{_some(found['not_assessed'])}. What belongs to them is missing in this table.</p></div>")
    out.append(f"<h2>What this program has evidence about ({len(rows)} of {t(found['all'])})</h2><div class='box wide'><table><tr><th>Requirement</th><th>Evidence for a fault</th><th>Evidence that looks good</th><th>Not proved</th></tr>")
    for row in rows:
        cells = "".join(f"<td>{_evidence(row[kind], word) or '<span class=soft>none</span>'}</td>" for kind, word in (("fault", "says"), ("good", "want"), ("not_proved", "want")))
        silent = "" if row["fault"] or row["good"] or row["not_proved"] else "<br><span class=soft>Nothing was asked in this run, or it does not apply.</span>"
        out.append(f"<tr><td><b>{t(row['number'])}</b><br><span class=soft>{t(row['says'])}</span>{silent}</td>{cells}</tr>")
    out.append("</table></div>")
    if found["findings_without_number"]:
        out.append(f"<p>{counted(found['findings_without_number'], 'finding')} of this run fit no requirement of this standard, or came from another scanner.</p>")
    out.append("<h2>What this program cannot see at all</h2><div class=box><p>Somebody has to look at these in another way. That they are not in the table above says nothing about them.</p><ul>"
               + "".join(f"<li><b>{t(group['group'])}</b> {t(group['says'])}: {t(', '.join(group['numbers']), 3000)}</li>" for group in found["cannot_see"]) + "</ul></div>")
    return _whole(f"{t(found['title'])}, technical evidence", out)


def _evidence(rows: list[dict], word: str, most: int = 25) -> str:
    if not rows:
        return ""
    lines = "".join(f"<li>{t(row['target'])}: {t(row[word])}" + (f" <code>{t(row['object'])}</code>" if "object" in row else "") + _by_owner(row) + "</li>" for row in rows[:most])
    return f"<details><summary>{len(rows)}</summary><ul>{lines}</ul>{f'<p>and {len(rows) - most} more</p>' if len(rows) > most else ''}</details>"


def _by_owner(row: dict) -> str:
    return " <span class=soft>accepted by the owner</span>" if row.get("accepted") is True else ""


def _top(result: dict) -> str:
    counts = result["counts"]
    return (f"<h1>Security check</h1><p class=soft>{t(result['began'][:16].replace('T', ' '))} UTC, depth {t(result['depth'])}, {counted(len(result['targets']), 'system')}. "
            f"{counted(sum(counts.values()), 'check')}: {counts['fail']} failed, {counts['pass']} passed, {counts['not proved']} not proved, {counts['does not apply']} do not apply.</p>")


def _missing(result: dict) -> str:
    rows = not_assessed(result)
    if not rows:
        return ""
    return ("<div class='box alarm'><h3>Not assessed</h3><p>Nothing is known about these systems, so this report is not the whole truth.</p><ul>"
            + "".join(f"<li><b>{t(name)}</b>: {t(why)}</li>" for name, why in rows) + "</ul></div>")


def _changed(changed: dict) -> str:
    """First the people, then the faults. What nobody can say any more stands apart from what is repaired."""
    old = changed["old"]
    out = [f"<h2>What changed since {t(old['began'][:16].replace('T', ' '))} UTC</h2><div class=box><p>{t(headline(changed))}</p>"]
    if changed["left_out"]:
        out.append(f"<p>Not part of the newer run: {_some(changed['left_out'])}. Nothing about them counts as repaired.</p>")
    if changed["not_assessed"]:
        out.append(f"<p>Not assessed now: {_some(changed['not_assessed'])}. Nothing about them counts as repaired.</p>")
    out.append("</div>")
    for data in changed["reach"]:
        lines = people_lines(data)
        out.append(f"<div class='box{' alarm' if any(row['now'] == 'should not' for row in data['came']) else ''}'><h3>Who can reach {t(data['title'])}</h3><ul>" + "".join(f"<li>{t(line)}</li>" for line in lines[:MOST_ROWS]) + "</ul>" + _rest(lines) + "</div>")
    for title, name, kind in (("New", "opened", "alarm"), ("Unclear, nobody can say it any more", "unknown", "maybe"), ("Repaired", "repaired", "calm"), ("Still there", "open", "")):
        if rows := changed[name]:
            out.append(f"<details class='box {kind}'{' open' if name != 'open' else ''}><summary><b>{title} ({len(rows)})</b></summary><ul>"
                       + "".join(f"<li><span class='tag {t(row['weight'])}'>{t(row['weight'])}</span>{t(row['target'])}: {t(row['says'])} <code>{t(row['object'])}</code>{_accepted(row)}" + (f"<br><span class=soft>{t(row['why'])}</span>" if row.get("why") else "") + "</li>" for row in rows[:MOST_ROWS])
                       + "</ul>" + _rest(rows) + "</details>")
    if changed["no_longer_proven"]:
        out.append("<details class='box maybe' open><summary><b>Passed before and not decided now</b></summary><ul>" + "".join(f"<li>{t(row['target'])}, {t(row['adapter'])}: {t(row['why'])}<br><span class=soft>{t(', '.join(row['checks']), 2000)}</span></li>" for row in changed["no_longer_proven"][:MOST_ROWS]) + "</ul></details>")
    return "".join(out)


def _rest(rows: list) -> str:
    return f"<p>And {len(rows) - MOST_ROWS} more, see <code>usvaf report --since RUN --json</code>.</p>" if len(rows) > MOST_ROWS else ""


def _accepted(row: dict) -> str:
    return " <span class=soft>accepted by the owner</span>" if row["accepted"] and not row["accepted"]["over"] else ""


def _reach(result: dict) -> str:
    reach = result["reach"]
    if not reach:
        return "<div class=box><h3>Who can reach your data?</h3><p>You have not named the data that matters yet. Do it with <code>usvaf data add</code>: then this page begins with the answer.</p></div>"
    out = ["<h2>Who can reach the data that matters</h2>"]
    for data in reach["data"]:
        kind = {"open": "alarm", "possible": "maybe"}.get(data["verdict"], "calm" if data["asked"] and not data.get("unread") else "maybe")
        out.append(f"<div class='box {kind}'><h3>{t(data['title'])}</h3><p>{t(data_line(data))}</p>")
        if data["people"]:
            out.append(f"<p><b>Who:</b> {_some(data['people'])}</p>")
        if data["possible"]:
            out.append(f"<p><b>Perhaps:</b> {_some(data['possible'])}</p>")
        if data.get("if_given"):
            out.append(f"<p class=soft>Locked accounts, which nobody can sign in with today. They could reach it too, if somebody gives them a password or key: {_some(data['if_given'])}</p>")
        for number, way in enumerate(data["ways"]):
            out.append(f"<details{'' if number else ' open'}><summary>{t(counted(len(way['people']), 'person', 'people'))}: {t(', '.join(way['people'][:4]))}{' ...' if len(way['people']) > 4 else ''}, in {counted(len(way['steps']), 'step')}</summary><ol>"
                       + "".join(f"<li>{t(step['text'])}{_proof(step)}</li>" for step in way["steps"]) + "</ol></details>")
        if data["questions"]:
            out.append("<details><summary>Answers that are missing</summary><ul>" + "".join(f"<li>{t(q['question'])}<span class=soft>{t(how_to_answer(q))}</span></li>" for q in data["questions"][:15]) + "</ul></details>")
        if data["administrators"]:
            out.append(f"<p class=soft>Administrators who can reach it too: {_some(data['administrators'])}</p>")
        out.append("</div>")
    if reach.get("answered"):
        out.append("<div class=box><h3>Answered by you</h3><ul>" + "".join(f"<li>{t(row['question'])} <b>{t(row['answer'])}</b> <span class=soft>answered by {t(row['by'])} on {t(row['on'])}{'' if row['counts'] else ', older than a year, so it does not count any more' if row['over'] else ', nothing in this run asks for it'}</span></li>" for row in reach["answered"])
                   + "</ul><p class=soft>We take these answers as they are. Nobody checked them.</p></div>")
    if reach["plan"]:
        out.append("<div class=box><h3>Repairs that close the ways, best first</h3><ol>" + "".join(f"<li>{t(r['text'])} <span class=soft>({counted(r['left'], 'person', 'people')} left after it)</span></li>" for r in reach["plan"]) + "</ol></div>")
    return "".join(out)


def _more(number: int) -> str:
    return f" and {number} more" if number else ""


def _some(names: list[str], most: int = 30) -> str:
    return t(", ".join(names[:most]), 3000) + (f" and {len(names) - most} more" if len(names) > most else "")


def _repairs(result: dict) -> str:
    found = groups(result)
    accepted = [f for f in result["findings"] if f["accepted"] and not f["accepted"]["over"]]
    out = [f"<h2>What to repair ({len(found)})</h2>"] if found else ["<h2>What to repair</h2><p>Nothing was found in what was asked.</p>"]
    for g in found[:MOST_BOXES]:
        sure = "" if g["sure"] == "proven" else f"<p class=soft>to confirm: imported from {t('; '.join(g['imported']), 400)}. We did not look at this ourselves.</p>" if not g["ours"] else " <span class=soft>to confirm: this check was only tried on an example of its maker</span>"
        sure += f"<p class=soft>Also reported by {t('; '.join(g['imported']), 400)}.</p>" if g["ours"] and g["imported"] else ""
        over = "<p class=soft>This was accepted, but the time for that is over.</p>" if g["over"] else ""
        places = "".join(f"<li><code>{t(p['object'])}</code>{_seen(p)} <span class=soft>key {t(p['key'])}</span></li>" for p in g["places"][:25]) + (f"<li>and {len(g['places']) - 25} more, see result.json</li>" if len(g["places"]) > 25 else "")
        out.append(f"<div class=box><h3><span class='tag {t(g['weight'])}'>{t(g['weight'])}</span>{t(g['target'])}: {t(g['says'])}</h3>{sure}{over}<dl><dt>Where</dt><dd><ul>{places}</ul></dd>"
                   f"<dt>Repair</dt><dd>{t(g['fix'])}</dd><dt>What that can break</dt><dd>{t(g['breaks'])}</dd><dt>Look yourself</dt><dd><code>{t(g['confirm'])}</code></dd>{_belongs(g['class'])}</dl>"
                   f"<details><summary class=soft>What was asked</summary><p class=soft>{t(g['check'])}. Wanted: {t(g['want'])}. Tried on {t(g['tried']['on'])}, {t(g['tried']['date'])}.</p><ul>"
                   + "".join(f"<li><code>{t(line)}</code></li>" for line in g["asked"]) + "</ul></details></div>")
    if len(found) > MOST_BOXES:
        out.append(f"<p>And {len(found) - MOST_BOXES} more that weigh no more than these, see result.json.</p>")
    if accepted:
        out.append(f"<details class=box><summary>Accepted by the owner ({len(accepted)})</summary><ul>" + "".join(f"<li>{t(f['target'])}: {t(f['says'])}, <code>{t(f['object'])}</code>. {t(f['accepted']['by'])}: {t(f['accepted']['reason'])} (until {t(f['accepted']['until'][:10])})</li>" for f in accepted) + "</ul></details>")
    return "".join(out)


def _belongs(cls: str) -> str:
    said = belongs(cls)
    return f"<dt>Belongs to</dt><dd class=soft>{t(said)}</dd>" if said else ""


def _proof(step: dict) -> str:
    """Some steps follow from the one before, and there is nothing to show."""
    if not step["seen"]:
        return ""
    return f"<br><span class=soft>seen: <code>{t(step['seen'], 400)}</code>{' at ' + t(step['at']) if step['at'] else ''}{', asked: <code>' + t(step['asked'], 300) + '</code>' if step['asked'] else ''}</span>"


def _seen(place: dict) -> str:
    """What was seen, without what the name of the place says already."""
    where, seen = place["object"], place["seen"]
    if seen in where:
        return ""
    again = next((n for n in range(min(len(where), len(seen)), 7, -1) if where.endswith(seen[:n])), 0)
    return " " + t(seen[again:].lstrip(" :,"))


def _homes(result: dict) -> str:
    """Counts only. Where something lies is closed for the owner, and never on this page."""
    rows = result.get("homes")
    if not rows:
        return ""
    return "<h2>Passwords and pay data in home directories</h2>" + "".join("<div class=box><p>" + "<br>".join(t(line.strip()) for line in homes.summary(row)) + f"</p><p class=soft>Looked at on {t(row['at'][:10])}, allowed by approval {t(row['approval'])}. The places are closed for the person who allowed it: <code>usvaf homes open</code></p></div>" for row in rows)


def _imports(result: dict) -> str:
    """What came in, how old it is, and every computer in it that is not on our list."""
    out = []
    for one in result.get("imports") or ():
        fine, open_, here = sum(h["fine"] for h in one["hosts"]), sum(h["open"] for h in one["hosts"]), [h for h in one["hosts"] if not h["why"]]
        left = [h for h in one["hosts"] if h["why"]]
        out.append(f"<div class=box><h3>{t(one['says'])}</h3><p class=soft>From the file {t(one['file'])}{', ' + t(one['scope']) if one['scope'] else ''}.{'' if one['dated'] else ' The file does not say when it was made, so this is the date of the file itself.'}</p>")
        if one["old"]:
            out.append(f"<p>It is {t(one['days'])} days old. What it found may be repaired since, and newer faults are not in it.</p>")
        out += [f"<p>{t(why)}.</p>" for why in one["unread"]]
        out.append(f"<p>{counted(sum(h['findings'] for h in here), 'finding')} about {counted(len(here), 'system')} of this run." + (f" It saw no fault in {fine} other places. That is its opinion and no pass of ours." if fine else "") + (f" In {open_} places it could not decide, or somebody put the finding aside there." if open_ else "") + "</p>")
        if not any(h["findings"] for h in one["hosts"]):
            out.append("<p>This file names no fault at all. That proves nothing: we do not know what was looked at, and with which rights.</p>")
        if left:
            out.append(f"<details open><summary>Not part of this run ({len(left)})</summary><ul>" + "".join(f"<li><b>{t(h['called'] or 'without a name')}</b>: {t(h['why'])}. {counted(h['findings'], 'finding')}, {counted(h['ports'], 'open port')}{_worst(h)}</li>" for h in left[:200]) + (f"<li>and {len(left) - 200} more, see result.json</li>" if len(left) > 200 else "") + "</ul></details>")
        out.append("</div>")
    return "<h2>Imported from other scanners</h2>" + "".join(out) if out else ""


def _worst(host: dict) -> str:
    rows = "".join(f"<li><span class='tag {t(f['weight'])}'>{t(f['weight'])}</span>{t(f['title'])} <code>{t(f['object'])}</code></li>" for f in host["worst"])
    return f"<ul>{rows}</ul>" + (f"<span class=soft>and {host['findings'] - len(host['worst'])} more</span>" if host["findings"] > len(host["worst"]) else "") if rows else ""


def _visited(place: dict) -> str:
    if place["state"] != "looked":
        return ("closed for strangers" if place["state"] == "closed" else "nobody could look inside") + (f": {place['note']}" if place["note"] else "")
    said = [f"{counted(len(place['secrets']), 'place')} with passwords or keys" if place["secrets"] else "", f"{counted(place['private'], 'place')} with private data" if place["private"] else "",
            f"{place['by_chance']} of the opened files were taken by chance" if place["by_chance"] else "", place["note"]]
    return "; ".join(part for part in said if part) or "nothing that this program recognises"


def _targets(result: dict) -> str:
    out = ["<h2>System by system</h2>"]
    for target in result["targets"]:
        state = "" if target["assessed"] else " <span class='tag critical'>not assessed in full</span>"
        out.append(f"<details class=box><summary><b>{t(target['name'])}</b> <span class=soft>{t(target['at'])}, {t(', '.join(target['classes']))}</span>{state}</summary>")
        if target["ports"]:
            out.append("<div class=wide><table><tr><th>Open port</th><th>What answers</th><th>It says</th></tr>" + "".join(f"<tr><td>{t(p['port'])}</td><td>{t(p['service'])}</td><td>{t(p['says'])}</td></tr>" for p in target["ports"]) + "</table></div>")
        if target.get("places"):
            out.append("<div class=wide><table><tr><th>Open place</th><th>Names</th><th>Opened</th><th>What we saw</th></tr>" + "".join(f"<tr><td>{t(p['label'])}</td><td>{t(p['names'])}{'+' if p['more_names'] else ''}</td><td>{t(p['opened'])}</td><td>{t(_visited(p))}</td></tr>" for p in target["places"]) + "</table></div>")
        if target.get("first_passwords"):
            out.append("<div class=wide><table><tr><th>First password of the maker</th><th>Tried over</th><th>What came of it</th></tr>" + "".join(f"<tr><td>{t(p['label'])}</td><td>{t(p['over'])}</td><td>{t(p['says'])}</td></tr>" for p in target["first_passwords"]) + "</table></div>")
        for part in target["parts"]:
            out.append(f"<p><b>{t(part['title'] or 'Nothing')}</b>: " + (f"{counted(part['asked'], 'question')} asked." if part["state"] == "assessed" else t(part["why"])) + "</p>")
            if part["quiet"]:
                out.append(f"<p class=soft>{counted(part['quiet'], 'check')} of this tool saw nothing. That alone is no proof.</p>")
            if part["not_proved"]:
                out.append(f"<details><summary>Not proved ({len(part['not_proved'])})</summary><ul>" + "".join(f"<li>{t(n['want'])}<br><span class=soft>{t(n['check'])}: {t('; '.join(n['why']))}{_more(n['more'])}</span></li>" for n in part["not_proved"]) + "</ul></details>")
            if part["passed"]:
                out.append(f"<details><summary class=good>Passed ({len(part['passed'])})</summary><ul>" + "".join(f"<li>{t(p['want'])} <span class=soft>{t(p['check'])}</span></li>" for p in part["passed"]) + "</ul></details>")
            if part["incomplete"]:
                out.append(f"<p class=soft>There may be more places than those listed for {t(', '.join(part['incomplete']))}: part of the answers was missing.</p>")
        out.append("</details>")
    return "".join(out)


def _limits(result: dict) -> str:
    reach = result["reach"] or {}
    rows = [*reach.get("assumed", ()), "A pass means: at this moment, for the question that was asked, on the listed systems. It is evidence, not a certificate.",
            "Open ports are those that this computer could reach. From another network it may look different."]
    if not result["lock"]["ok"]:
        rows.insert(0, f"The lock around other programs does not work on this computer, so none was started. {result['lock']['why']} {result['lock']['advice']}")
    loose = "".join(f"<li>{t(kind)}: {t('; '.join(many), 1500)}</li>" for kind, many in reach.get("loose_ends", {}).items())
    rows.append("\"Belongs to\" names requirements of standards that ask for the opposite of the fault. That is our reading and technical evidence, never a certification.")
    log = result.get("log")
    return ("<h2>What this report does not know</h2><div class=box><ul>" + "".join(f"<li>{t(row)}</li>" for row in rows) + "</ul>" + (f"<details><summary>Loose ends</summary><ul>{loose}</ul></details>" if loose else "")
            + (f"<p class=soft>Run {t(result['run'])}. The log of everything that was asked ends at entry {t(log['seq'])}, <code>{t(log['hash'])}</code>. Keep this page elsewhere: with it, a shortened log can be noticed.</p>" if log else "") + "</div>")
