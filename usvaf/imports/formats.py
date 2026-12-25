"""Result files of other scanners, turned into one shape. Runs only in a process of its own in the cage: a file is foreign text.

Each reader gives a report: {tool, version, made, scope, hosts, unread}. A host is {names, addresses, ports, findings, fine, open}.
A finding is {id, title, weight, object, seen, fix, look, same}. `same` names a finding of our own checks, as class and object, and is
only filled where both look at exactly the same thing. Left out on purpose, because they can hold secrets or private text: requests,
answers, extracted values, plugin output and the lines around a found password. `usvaf report` says how much was found to be fine
elsewhere, but nothing in here can turn into a pass of ours.
"""

from __future__ import annotations

import datetime as dt
import json
import re
import resource
import sys
import xml.etree.ElementTree as ET
from collections.abc import Callable, Iterable
from typing import Any
from urllib.parse import urlsplit
from xml.parsers import expat

MOST_DEPTH, MOST_ELEMENTS, MOST_FINDINGS = 200, 5_000_000, 50_000
MOST_MEMORY = 1_000_000_000
LEVELS = {"critical": "critical", "high": "high", "important": "high", "medium": "medium", "moderate": "medium", "low": "low", "negligible": "low"}
NOTES = {"info", "informational", "information", "none"}     # the tool says itself that this is no fault
ORDER = ("critical", "high", "medium", "low")


class Unknown(Exception):
    """This is not a file that we can use. The text says why, and holds nothing of the file."""


# ---- XML and JSON from strangers


def xml(data: bytes) -> ET.Element:
    """Without entities, without references to anything outside, and with an end to depth and number. Prefixes of names are dropped."""
    parser, tree = expat.ParserCreate(), ET.TreeBuilder()
    depth = count = 0

    def begin(name: str, attributes: dict[str, str]) -> None:
        nonlocal depth, count
        depth, count = depth + 1, count + 1
        if depth > MOST_DEPTH or count > MOST_ELEMENTS:
            raise Unknown("the file is nested too deeply, or has too many parts")
        tree.start(name.rpartition(":")[2], attributes)

    def end(name: str) -> None:
        nonlocal depth
        depth -= 1
        tree.end(name.rpartition(":")[2])

    def doctype(name: str, system: str | None, public: str | None, inside: int) -> None:
        if system or public or inside:
            raise Unknown("the file wants to load or define something (DOCTYPE), which no scanner needs")

    def refuse(*_: object) -> None:
        raise Unknown("the file defines entities, which no scanner needs")

    parser.StartElementHandler, parser.EndElementHandler, parser.CharacterDataHandler = begin, end, tree.data
    parser.StartDoctypeDeclHandler, parser.EntityDeclHandler, parser.ExternalEntityRefHandler = doctype, refuse, refuse
    parser.buffer_text = True
    try:
        parser.Parse(data, True)
        return tree.close()
    except (expat.ExpatError, ValueError, AssertionError, LookupError):
        raise Unknown("the file is no whole XML") from None


def text_of(data: bytes) -> str:
    """PowerShell writes UTF-16."""
    try:
        return data.decode("utf-16" if data[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig")
    except UnicodeDecodeError:
        raise Unknown("the file is no text") from None


def _json(text: str) -> Any:
    try:
        return json.loads(text)
    except (ValueError, RecursionError):
        raise Unknown("the file is no whole JSON") from None


# ---- small helpers


def _host(names: Iterable[object] = (), addresses: Iterable[object] = ()) -> dict:
    clean = lambda many: list(dict.fromkeys(str(one).strip().lower().rstrip(".") for one in many if one and str(one).strip()))  # noqa: E731
    return {"names": clean(names), "addresses": clean(addresses), "ports": [], "findings": [], "fine": 0, "open": 0}


def _report(tool: str, version: object, made: object, scope: object, hosts: list[dict], unread: Iterable[str] = ()) -> dict:
    return {"tool": tool, "version": str(version or "").strip(), "made": _moment(made), "scope": str(scope or ""), "hosts": hosts, "unread": list(unread)}


def _moment(value: object) -> str:
    """A time as the tools write it: ISO, seconds since 1970, or `Tue Mar  1 10:00:00 2026`. Without a zone it counts as UTC. '' is unknown."""
    if not value:
        return ""
    text, moment = str(value).strip(), None
    try:
        if re.fullmatch(r"\d{9,11}", text):
            moment = dt.datetime.fromtimestamp(int(text), dt.timezone.utc)
        elif re.match(r"\d{4}-", text):
            moment = dt.datetime.fromisoformat(re.sub(r"(\.\d{6})\d+", r"\1", text).replace("Z", "+00:00"))
        else:
            moment = dt.datetime.strptime(" ".join(text.split()), "%a %b %d %H:%M:%S %Y")
        moment = moment if moment.tzinfo else moment.replace(tzinfo=dt.timezone.utc)
        return moment.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if moment.year > 2000 else ""
    except (ValueError, OverflowError, OSError):
        return ""


def _older(one: str, other: str) -> str:
    """Of several scans in one file the oldest says how old the file is."""
    return min(filter(None, (one, other)), default="")


def _finding(id_: object, title: object, weight: str, thing: object, seen: object = "", fix: object = "", look: object = "", same: tuple[tuple[str, str], ...] = ()) -> dict:
    return {"id": str(id_ or "without a name"), "title": str(title or id_ or "without a name"), "weight": weight, "object": str(thing or "the whole system"), "seen": str(seen or ""), "fix": str(fix or ""),
            "look": str(look or ""), "same": [list(pair) for pair in same]}


def _weight(word: object) -> str:
    """'' for a mere note. A word that we do not know counts as medium: dropping it would hide something."""
    word = str(word or "unknown").strip().lower()
    return "" if word in NOTES else LEVELS.get(word, "medium")


def _by_score(score: float) -> str:
    return "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low"


def _number(value: object) -> float | None:
    try:
        number = float(str(value)[:40])
    except ValueError:
        return None
    return number if number == number else None       # "not a number" is less than nothing, and would count as low


def _list(value: Any, key: str = "") -> list[dict]:
    """The objects in a list. A missing list is empty, because Go programs write null for that; anything else is odd."""
    value = value.get(key) if key else value
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(row, dict) for row in value):
        raise Unknown("a list in the file does not look as it should")
    return value


def _names(holes: list[str]) -> str:
    unique = list(dict.fromkeys(holes))
    return ", ".join(unique[:4]) + (f" and {len(unique) - 4} more" if len(unique) > 4 else "")


def _text(node: ET.Element | None, name: str = "") -> str:
    node = node.find(name) if name and node is not None else node
    return "" if node is None else " ".join("".join(node.itertext()).split())


def _packages(tool: str, rows: Iterable[dict]) -> list[dict]:
    """One finding for each package, because one update repairs all its holes together. A row is {package, installed, fixed, hole, weight, source}."""
    many: dict[tuple[str, bool], list[dict]] = {}
    for row in rows:
        many.setdefault((row["package"], bool(row["fixed"])), []).append(row)
    out = []
    for (package, fixed), holes in many.items():
        holes.sort(key=lambda row: ORDER.index(row["weight"]))
        first, names = holes[0], _names([row["hole"] for row in holes])
        if fixed:
            same = tuple((cls, first["source"]) for cls in ("package.attacked", "package.serious", "package.update")) if first["source"] else ()
            versions = _names([row["fixed"] for row in holes])
            out.append(_finding("update", "security updates are not installed", first["weight"], package, f"{first['installed']}, repaired in {versions}: {names}", "Install the update of this package, then restart what uses it.", "", same))
        else:
            out.append(_finding("no-update", "a package has known holes, and there is no update for them yet", first["weight"], package, f"{first['installed']}: {names}", "Watch for an update. Until then remove the package if nobody needs it, or keep strangers away from it."))
    return out


# ---- one reader for each format


def sarif(data: dict) -> dict:
    """SARIF 2.1.0, chapters 3.13 to 3.27 of the standard."""
    if str(data.get("version")) != "2.1.0":
        raise Unknown("this is SARIF, but not version 2.1.0")
    host, tools, made, unread = _host(), [], "", []
    for run in _list(data, "runs"):
        driver = run["tool"]["driver"]
        tools.append((str(driver["name"]), driver.get("semanticVersion") or driver.get("version") or ""))
        calls = _list(run, "invocations")
        made = _older(made, max((_moment(one.get("endTimeUtc") or one.get("startTimeUtc")) for one in calls), default=""))
        if any(one.get("executionSuccessful") is False for one in calls):
            unread.append(f"{driver['name']} says itself that it failed, so findings may be missing")
        if run.get("results") is None:      # chapter 3.14.23: then it did not look. An empty list would mean that it did
            unread.append(f"{driver['name']} wrote no list of results, so it did not come to look")
        rules = _list(driver, "rules")
        by_id = {rule["id"]: rule for rule in rules}
        for result in _list(run, "results"):
            number = result.get("ruleIndex")
            id_ = result.get("ruleId") or (result.get("rule") or {}).get("id") or (rules[number]["id"] if isinstance(number, int) and 0 <= number < len(rules) else "")
            rule = by_id.get(id_) or by_id.get(str(id_).partition("/")[0]) or {}
            _sarif_one(host, driver["name"], str(id_), rule, result)
    if not tools:
        raise Unknown("the file holds no run of a tool")
    names = list(dict.fromkeys(name for name, _ in tools))
    return _report(" and ".join(names[:3]), tools[0][1] if len(names) == 1 else "", made, "", [host], dict.fromkeys(unread))


def _sarif_one(host: dict, tool: str, id_: str, rule: dict, result: dict) -> None:
    kind, settled = result.get("kind", "fail"), [one for one in _list(result, "suppressions") if one.get("status", "accepted") == "accepted"]
    if kind in ("pass", "notApplicable", "informational") or result.get("baselineState") == "absent":
        host["fine"] += 1
        return
    if kind in ("open", "review") or settled:       # nobody decided it, or somebody put it aside there
        host["open"] += 1
        return
    level = result.get("level") or (rule.get("defaultConfiguration") or {}).get("level") or "warning"
    score = _number((rule.get("properties") or {}).get("security-severity"))
    weight = _by_score(score) if score is not None else {"error": "high", "warning": "medium", "note": "low", "none": ""}.get(level, "medium")
    if not weight:
        host["fine"] += 1
        return
    message, place = result.get("message") or {}, "the whole"
    for location in _list(result, "locations")[:1]:
        physical = location.get("physicalLocation") or {}
        uri, line = (physical.get("artifactLocation") or {}).get("uri"), (physical.get("region") or {}).get("startLine")
        logical = next((one.get("fullyQualifiedName") or one.get("name") for one in _list(location, "logicalLocations")), None)
        place = f"{uri}:{line}" if uri and line else uri or logical or place
    said = message.get("text") or ((rule.get("messageStrings") or {}).get(message.get("id")) or {}).get("text") or ""
    title = (rule.get("shortDescription") or {}).get("text") or rule.get("name") or id_
    host["findings"].append(_finding(id_, title, weight, place, said, (rule.get("help") or {}).get("text", ""), rule.get("helpUri", "")))


def trivy(data: dict) -> dict:
    """`trivy image|rootfs|fs|sbom --format json`, scheme 2. A whole system is only what was looked at from its root on."""
    if data.get("SchemaVersion") != 2:
        raise Unknown("this is an answer of Trivy in a scheme that we do not know")
    kind, name, host = data.get("ArtifactType", ""), str(data["ArtifactName"]), _host()
    whole = kind == "filesystem" and name == "/"
    before = "" if whole or kind == "filesystem" else f"{name}: "
    for result in _list(data, "Results"):
        target, own = str(result.get("Target", "")), result.get("Class") == "os-pkgs"
        sources = {(p.get("Name"), p.get("Arch")): p.get("SrcName") for p in _list(result, "Packages")}
        by_name = {name: source for (name, _), source in sources.items()}
        rows = []
        for hole in _list(result, "Vulnerabilities"):
            if hole.get("Status") == "not_affected":
                host["fine"] += 1
                continue
            source = by_name.get(hole["PkgName"]) if own and whole else None
            rows.append({"package": before + (hole["PkgName"] if own else f"{target}: {hole['PkgName']}"), "installed": hole["InstalledVersion"], "fixed": hole.get("FixedVersion", ""), "hole": hole["VulnerabilityID"],
                         "weight": _weight(hole.get("Severity")) or "low", "source": source})
        host["findings"] += _packages("trivy", rows)
        host["fine"] += int((result.get("MisconfSummary") or {}).get("Successes") or 0)
        for one in _list(result, "Misconfigurations"):
            if one.get("Status") == "FAIL" and (weight := _weight(one.get("Severity"))):
                host["findings"].append(_finding(one["ID"], one.get("Title"), weight, before + target, one.get("Message"), one.get("Resolution"), one.get("PrimaryURL")))
            else:
                host["fine"] += 1
        for one in _list(result, "Secrets"):        # never the line with it
            host["findings"].append(_finding(f"secret.{one['RuleID']}", f"a secret lies in a file: {one.get('Title') or one['RuleID']}", _weight(one.get("Severity")) or "medium", f"{before}{target}:{one.get('StartLine', '?')}", "",
                                             "Change this secret, then take it out of the file."))
    return _report("Trivy", (data.get("Trivy") or {}).get("Version"), data.get("CreatedAt"), name, [host])


def grype(data: dict) -> dict:
    """`grype -o json`."""
    source, about = data.get("source") or {}, data["descriptor"]
    target = source.get("target")
    name = str(target if isinstance(target, str) else (target or {}).get("userInput", ""))
    whole, rows, host = source.get("type") == "directory" and name == "/", [], _host()
    before = f"{name or 'image'}: " if source.get("type") == "image" else ""
    for match in _list(data, "matches"):
        hole, thing = match["vulnerability"], match["artifact"]
        own, fix = thing.get("type") in ("deb", "rpm"), hole.get("fix") or {}
        upstream = [one["name"] for one in _list(thing, "upstreams") if one.get("name")]
        place = next((one.get("path") for one in _list(thing, "locations")), "")
        rows.append({"package": before + (thing["name"] if own or not place else f"{place}: {thing['name']}"), "installed": thing["version"], "fixed": ", ".join(fix.get("versions") or []) if fix.get("state") == "fixed" else "",
                     "hole": hole["id"], "weight": _weight(hole.get("severity")) or "low", "source": (upstream[0] if upstream else thing["name"]) if own and whole else None})
    host["findings"], host["open"] = _packages("grype", rows), len(_list(data, "ignoredMatches"))
    return _report("Grype", about.get("version"), about.get("timestamp"), name, [host])


NMAP_BAD, NMAP_FINE = ("VULNERABLE", "LIKELY VULNERABLE", "VULNERABLE (Exploitable)"), ("NOT VULNERABLE", "NOT VULNERABLE, BUT AFFECTED VERSION")
NMAP_SAME = {"ssl-heartbleed": "heartbleed", "ssl-ccs-injection": "CCS"}      # our own checks name them so, see checks/nmap


def nmap(root: ET.Element) -> dict:
    """`nmap -oX`. Open ports are listed with the host, and only what a script calls vulnerable is a finding."""
    hosts, unread = [], []
    ended = root.find("runstats/finished")
    if ended is None or ended.get("exit") != "success":
        unread.append("Nmap did not come to its end, so hosts and ports may be missing")
    for node in root.iter("host"):
        state = node.find("status")
        if state is not None and state.get("state") == "down":
            continue
        addresses = [one.get("addr") for one in node.iter("address") if one.get("addrtype") in ("ipv4", "ipv6")]
        host = _host([one.get("name") for one in node.iter("hostname")], addresses)
        if node.get("timedout") == "true":
            unread.append("Nmap gave up on a host after its time was over")
        for port in node.iter("port"):
            at = f"{port.get('protocol', 'tcp')}/{port.get('portid', '?')}"
            if (opened := port.find("state")) is not None and opened.get("state") == "open":
                host["ports"].append(at)
            for script in port.iter("script"):
                _nmap_script(host, script, at)
        for script in node.iterfind("hostscript/script"):
            _nmap_script(host, script, "tcp/445" if "tcp/445" in host["ports"] and script.get("id", "").startswith("smb-vuln-") else "")
        hosts.append(host)
    return _report("Nmap", root.get("version"), (ended.get("time") if ended is not None else "") or root.get("start"), "", hosts, dict.fromkeys(unread))


def _nmap_script(host: dict, script: ET.Element, at: str) -> None:
    id_ = script.get("id", "")
    if id_ == "vulners" and (holes := re.findall(r"CVE-\d{4}-\d{4,7}", script.get("output", ""))):
        host["findings"].append(_finding(id_, "the release that this program names has known holes; its maker may have repaired them without a new number", "medium", at, _names(holes), "Compare the installed package with the maker's list, then update."))
        return
    for table in script.iter("table"):
        said = {elem.get("key"): _text(elem) for elem in table.findall("elem")}
        state = said.get("state", "")
        if state in NMAP_BAD:
            same = (("tls.hole", f"{at}: {NMAP_SAME[id_]}"),) if id_ in NMAP_SAME and at else (("nmap.hole", f"{at}: {id_}"),) if id_.startswith("smb-vuln-") and at else ()
            holes = [_text(elem) for one in table.findall("table") if one.get("key") == "ids" for elem in one.iter("elem")]
            host["findings"].append(_finding(id_, said.get("title"), "high", f"{at or 'host'}: {said.get('title') or id_}", f"{state} {_names(holes)}".strip(), "Install the update of the maker, or switch this function off.", f"nmap --script {id_} HOST", same))
        elif state in NMAP_FINE:
            host["fine"] += 1


# Only where the plugin and our own check look at the same thing. https://www.tenable.com/plugins/nessus/NUMBER
NESSUS_SAME = {"42263": "telnet.cleartext", "57608": "smb.signing", "15901": "tls.expired"}


def nessus(root: ET.Element) -> dict:
    """`.nessus`, version 2. Severity 0 is a note. The output of a plugin is left out: it repeats what the system said, sometimes secrets."""
    hosts, ends, unread = [], [], []
    for node in root.iter("ReportHost"):
        tags = {tag.get("name", ""): _text(tag) for tag in node.iterfind("HostProperties/tag")}
        names = [node.get("name"), *(tags.get(key) for key in ("host-fqdn", "host-rdns", "netbios-name"))]
        names, addresses = _split([name for name in names if name] + [tags.get("host-ip", "")])
        host = _host(names, addresses)
        ends.append(_moment(tags.get("HOST_END_TIMESTAMP") or tags.get("HOST_END")))
        for item in node.iterfind("ReportItem"):
            number, port = item.get("pluginID", ""), item.get("port", "0")
            weight = {"0": "", "1": "low", "2": "medium", "3": "high", "4": "critical"}.get(item.get("severity", ""), "medium")
            at = f"{item.get('protocol', 'tcp')}/{port}" if port != "0" else "the whole system"
            if port != "0" and item.get("protocol") in ("tcp", "udp") and at not in host["ports"]:
                host["ports"].append(at)
            if not weight:
                host["fine"] += 1
                continue
            holes = [_text(one) for one in item.iterfind("cve")]
            same = ((NESSUS_SAME[number], at),) if number in NESSUS_SAME and port != "0" else ()
            host["findings"].append(_finding(number, item.get("pluginName"), weight, at, " ".join(filter(None, (_text(item, "synopsis"), _names(holes)))), _text(item, "solution"), f"https://www.tenable.com/plugins/nessus/{number}" if number.isdigit() else "", same))
        hosts.append(host)
    report = root.find("Report")
    if report is None:
        raise Unknown("the file holds a policy of Nessus and no result")
    if open_ := ends.count(""):
        unread.append(f"Nessus did not come to its end on {open_} of {len(ends)} computers, so findings may be missing")
    made, first = max(ends, default=""), min(filter(None, ends), default="")
    if first and (dt.date.fromisoformat(made[:10]) - dt.date.fromisoformat(first[:10])).days > 7:
        unread.append(f"not every computer was looked at on the same day, the first one on {first[:10]}")
    return _report("Nessus", "", made, report.get("name"), hosts, unread)


def _split(given: Iterable[str]) -> tuple[list[str], list[str]]:
    """Names here, addresses there."""
    names, addresses = [], []
    for one in given:
        (addresses if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}|[0-9A-Fa-f:]*:[0-9A-Fa-f:.]+", (one or "")[:60]) else names).append(one)
    return names, addresses


SSG = "xccdf_org.ssgproject.content_rule_"
XCCDF_SAME = {"sshd_disable_empty_passwords": ("ssh.empty_password", "sshd")}


def xccdf(root: ET.Element) -> dict:
    """OpenSCAP: `--results` and `--results-arf` hold the same <TestResult>. The titles of the rules stand in the benchmark, when it is there."""
    results = list(root.iter("TestResult"))
    if not results:
        raise Unknown("the file holds rules and no result")
    rules = {rule.get("id"): rule for rule in root.iter("Rule")}
    hosts, made, unread = [], "", []
    for result in results:
        facts = [_text(one) for one in result.iterfind("target-facts/fact") if one.get("name", "").rpartition(":")[2] in ("host_name", "fqdn")]
        names, addresses = _split([_text(one) for one in result.iterfind("target")] + facts + [_text(one) for one in result.iterfind("target-address")])
        host = _host(names, addresses)
        made = max(made, _moment(result.get("end-time")))
        for one in result.iterfind("rule-result"):
            said, id_ = _text(one, "result"), one.get("idref", "")
            if said in ("pass", "fixed", "notapplicable", "notselected", "informational"):
                host["fine"] += said in ("pass", "fixed")
            elif said == "fail":
                rule, short = rules.get(id_), id_.removeprefix(SSG)
                host["findings"].append(_finding(short, _text(rule, "title") or short, _weight(one.get("severity")) or "low", short, _names([_text(ident) for ident in one.iterfind("ident")]) or "the rule is not kept",
                                                 _text(rule, "fixtext") or "Read what the guide says about this rule, then change the setting.", "", (XCCDF_SAME[short],) if id_.startswith(SSG) and short in XCCDF_SAME else ()))
            else:
                host["open"] += 1       # error, unknown, notchecked
        hosts.append(host)
    first = results[0]
    system = re.search(r"openscap:([\d.]+)", first.get("test-system", ""))
    profile = first.find("profile")
    return _report("OpenSCAP" if system else "a tool for XCCDF", system[1] if system else "", made, (profile.get("idref") if profile is not None else "") or (first.find("benchmark") is not None and first.find("benchmark").get("id")), hosts, unread)


def prowler(rows: list[dict]) -> dict:
    """Prowler 4 and 5, `--output-formats json-ocsf`: a list of Detection Findings. One host is one account."""
    hosts: dict[str, dict] = {}
    made, version = "", ""
    for row in rows:
        product = (row.get("metadata") or {}).get("product") or {}
        if product.get("name") != "Prowler":
            raise Unknown("this is OCSF, but not from Prowler, and other programs fill it differently")
        account = (row.get("cloud") or {}).get("account") or {}
        name = str(account.get("uid") or account.get("name") or "")
        host = hosts.setdefault(name, _host([name, account.get("name")]))
        version, made = product.get("version") or version, max(made, _moment((row.get("finding_info") or {}).get("created_time") or row.get("time")))
        said = row["status_code"]
        if said == "FAIL" and row.get("status") != "Suppressed" and (weight := _weight(row.get("severity"))):
            thing = next(iter(_list(row, "resources")), {})
            links = (row.get("remediation") or {}).get("references") or []
            host["findings"].append(_finding(row["metadata"]["event_code"], row["finding_info"]["title"], weight, thing.get("uid") or thing.get("name") or name, row.get("status_detail") or row.get("message"),
                                             (row.get("remediation") or {}).get("desc"), next((link for link in links if str(link).startswith("https://")), "")))
        elif said == "PASS":
            host["fine"] += 1
        else:
            host["open"] += 1
    return _report("Prowler", version, made, "", list(hosts.values()))


def lynis(text: str) -> dict:
    """`lynis-report.dat`: `name=value`, and `name[]=value` for lists. A warning is medium, a suggestion low: Lynis itself has no weights."""
    one: dict[str, str] = {}
    many: dict[str, list[str]] = {}
    for line in text.splitlines():
        name, sign, value = line.partition("=")
        if sign and name.endswith("[]"):
            many.setdefault(name[:-2], []).append(value.strip())
        elif sign:
            one[name] = value.strip()
    host = _host([one.get("hostname"), f"{one['hostname']}.{one['domainname']}" if one.get("hostname") and one.get("domainname") else ""], [*many.get("network_ipv4_address", ()), *many.get("network_ipv6_address", ())])
    for kind, weight in (("warning", "medium"), ("suggestion", "low")):
        for row in many.get(kind, ()):
            id_, title, details, solution = ([*row.split("|"), "", "", "", ""])[:4]
            clean = lambda cell: "" if cell == "-" else cell.removeprefix("text:")  # noqa: E731
            host["findings"].append(_finding(id_, title, weight, clean(details) or id_, title, clean(solution) or title, f"lynis show details {id_}"))
    for package in dict.fromkeys(many.get("vulnerable_package", ())):
        host["findings"].append(_finding("vulnerable_package", "security updates are not installed", "medium", package, "", "Install the updates, then restart what uses them."))
    unread = [] if one.get("finish") == "true" else ["Lynis did not come to its end, so findings may be missing"]
    return _report("Lynis", one.get("lynis_version"), one.get("report_datetime_end") or one.get("report_datetime_start"), "", [host], unread)


def kube_bench(data: dict) -> dict:
    """`kube-bench run --json`. It does not name the node, and it has no weights."""
    host, versions = _host(), []
    for control in _list(data, "Controls"):
        versions.append(str(control.get("version") or ""))
        for group in _list(control, "tests"):
            for test in _list(group, "results"):
                if test["status"] == "FAIL":
                    host["findings"].append(_finding(f"{control.get('version')}-{test['test_number']}", test["test_desc"], "medium", test["test_number"], test.get("reason") or f"the guide {control.get('version')} wants: {test.get('expected_result') or 'see its text'}", test.get("remediation")))
                elif test["status"] == "PASS":
                    host["fine"] += 1
                else:
                    host["open"] += 1       # WARN: a person has to look
    return _report("kube-bench", "", "", _names(versions), [host])


def kubescape(data: dict) -> dict:
    """`kubescape scan --format json`, form v2. One finding for each control and each thing in the cluster that fails it."""
    controls, host, version = data["summaryDetails"].get("controls") or {}, _host([data.get("clusterName")]), ((data.get("metadata") or {}).get("scanMetadata") or {}).get("kubescapeVersion")
    names = {one.get("resourceID"): _resource(one) for one in _list(data, "resources")}
    for result in _list(data, "results"):
        for control in _list(result, "controls"):
            id_, status = control["controlID"], control["status"]
            status = status.get("status") if isinstance(status, dict) else status
            if status == "failed":
                known = controls.get(id_) or {}
                score = _number(known.get("scoreFactor"))
                host["findings"].append(_finding(id_, control.get("name"), "medium" if score is None else _by_score(score), names.get(result["resourceID"]) or result["resourceID"], "the control fails", "Read what Kubescape says about this control.", f"kubescape scan control {id_}"))
            else:
                host["fine" if status == "passed" else "open"] += 1
    return _report("Kubescape", str(version or "").removeprefix("v"), data.get("generationTime"), data.get("clusterName"), [host])


def _resource(one: dict) -> str:
    thing = one.get("object") or {}
    about = thing.get("metadata") or {}
    return "/".join(str(part) for part in (thing.get("kind"), about.get("namespace"), about.get("name") or thing.get("name")) if part)


def nuclei(rows: list[dict]) -> dict:
    """`nuclei -jsonl` or `-json-export`. What it asked and what came back is left out."""
    hosts: dict[str, dict] = {}
    made = ""
    for row in rows:
        info, url = row["info"], urlsplit(str(row.get("url") or row.get("host") or ""))
        try:
            port, where = row.get("port") or url.port or {"https": 443, "http": 80}.get(url.scheme), url.hostname or str(row.get("host") or "").partition(":")[0]
        except ValueError:
            raise Unknown("an address in the file is no address") from None
        names, addresses = _split([where, str(row.get("ip") or "")])
        host = hosts.setdefault(where, _host(names, addresses))
        made = max(made, _moment(row.get("timestamp")))
        if row.get("matcher-status") is False or not (weight := _weight(info.get("severity"))):
            host["fine"] += 1
            continue
        path = urlsplit(str(row.get("matched-at") or "")).path
        thing = f"tcp/{port}" + (path if path not in ("", "/") else "") if port and row.get("type") != "dns" else row.get("matched-at") or where
        host["findings"].append(_finding(row["template-id"], info.get("name"), weight, thing, info.get("description") or row.get("matcher-name"), info.get("remediation"), f"nuclei -id {row['template-id']}"))
    return _report("Nuclei", "", made, "", list(hosts.values()))


def pingcastle(root: ET.Element) -> dict:
    """The XML of the health check. The result is about a domain, so the domain and its controllers are the names.
    PingCastle gives points, up to 100. We read 30 and more as high, 10 and more as medium."""
    domain, host = _text(root, "DomainFQDN"), None
    machines = [(_text(one, "DCName"), [_text(ip) for ip in one.iterfind("IP/string")]) for one in root.iterfind("DomainControllers/HealthcheckDomainController")]
    host = _host([domain, _text(root, "NetBIOSName"), *(name for name, _ in machines), *(f"{name}.{domain}" for name, _ in machines)], [ip for _, ips in machines for ip in ips])
    if root.find("RiskRules") is None:
        raise Unknown("the file of PingCastle holds no rules")
    for rule in root.iterfind("RiskRules/HealthcheckRiskRule"):
        points = _number(_text(rule, "Points")) or 0
        host["findings"].append(_finding(_text(rule, "RiskId"), _text(rule, "Rationale"), "high" if points >= 30 else "medium" if points >= 10 else "low", domain, f"{points:.0f} points, {_text(rule, 'Category')}",
                                         "The HTML report of PingCastle says for this rule what to do.", "https://pingcastle.com/PingCastleFiles/ad_hc_rules_list.html"))
    return _report("PingCastle", _text(root, "EngineVersion"), _text(root, "GenerationDate"), domain, [host])


TESTSSL_SAME = {"SSLv3": "tls.old", "TLS1": "tls.old", "TLS1_1": "tls.old"}
TESTSSL_HOLE = {"heartbleed", "CCS", "ticketbleed", "ROBOT", "secure_renego", "DROWN", "winshock", "starttls_injection"}       # as in checks/testssl
TESTSSL_WEAK = {"POODLE_SSL", "FREAK", "LOGJAM", "LOGJAM-common_primes"}


def testssl(given: list[dict] | dict) -> dict:
    """`--jsonfile` is one list, `--jsonfile-pretty` has one part for each server."""
    hosts: dict[str, dict] = {}
    pretty, version, made, rows = isinstance(given, dict), "", "", []
    if pretty:
        version, made = given.get("version"), given.get("startTime")
        for server in _list(given, "scanResult"):
            at = f"{server.get('targetHost', '')}/{server.get('ip', '')}"
            rows += [{**row, "ip": at, "port": server.get("port")} for part in server.values() if isinstance(part, list) for row in part if isinstance(row, dict)]
        unread = [] if "scanTime" in given else ["testssl.sh did not come to its end, so findings may be missing"]
    else:
        rows, unread = given, [] if any(row["id"] == "scanTime" for row in given) else ["the end of testssl.sh is not in the file: it was stopped, or told to write only its worst findings"]
    for row in rows:
        name, _, address = str(row.get("ip") or "").partition("/")
        if not (name or address) or row["id"] == "scanTime":
            continue
        port, id_, word = f"tcp/{row.get('port')}", row["id"], str(row["severity"]).upper()
        host = hosts.setdefault(f"{name}/{address}", _host(*_split([name, address])))
        if port not in host["ports"]:
            host["ports"].append(port)
        if word in ("WARN", "FATAL", "DEBUG"):
            host["open"] += 1
        elif word in ("OK", "INFO"):
            host["fine"] += 1
        else:
            old = (TESTSSL_SAME[id_], port) if id_ in TESTSSL_SAME else ("tls.expired", port) if id_.startswith("cert_expirationStatus") and "expired" in str(row["finding"]) else None
            same = ("tls.hole", f"{port}: {id_}") if id_ in TESTSSL_HOLE else ("tls.weak", f"{port}: {id_}") if id_ in TESTSSL_WEAK else old
            host["findings"].append(_finding(id_, f"testssl.sh reports a weak point in the encryption: {id_}", _weight(word), port, f"{row['finding']} {row.get('cve', '')}".strip(), "Update the TLS library, and allow only TLS 1.2 and 1.3 with ciphers of today.", "testssl.sh HOST:PORT", (same,) if same else ()))
    return _report("testssl.sh", version, made, "", list(hosts.values()), unread)


# ---- which one it is


XML: dict[str, Callable[[ET.Element], dict]] = {"nmaprun": nmap, "NessusClientData_v2": nessus, "HealthcheckData": pingcastle, "asset-report-collection": xccdf, "Benchmark": xccdf, "TestResult": xccdf}
KNOWN = "SARIF 2.1.0, OpenSCAP (ARF, XCCDF), Nessus (.nessus), Prowler (OCSF), Trivy, Grype, Nmap (XML), Lynis (report.dat), kube-bench, Kubescape, Nuclei (JSONL), PingCastle (XML), testssl.sh (JSON)"


def _from_json(value: Any) -> dict:
    if isinstance(value, dict):
        for fits, reader in ((("runs", "version"), sarif), (("SchemaVersion", "ArtifactName"), trivy), (("matches", "descriptor"), grype), (("Controls",), kube_bench), (("summaryDetails", "results"), kubescape),
                             (("scanResult", "Invocation"), testssl), (("node_type", "tests"), lambda one: kube_bench({"Controls": [one]}))):
            if all(key in value for key in fits):
                return reader(value)
        value = [value]
    rows = _list(value)
    if not rows:
        raise Unknown("the file is an empty list, and that says nothing: not even which tool wrote it")
    for fits, reader in ((("template-id", "info"), nuclei), (("finding_info", "metadata", "status_code"), prowler), (("id", "severity", "finding"), testssl)):
        if all(key in row for key in fits for row in rows):
            return reader(rows)
    raise Unknown(f"no format that we know. There is: {KNOWN}")


def read(data: bytes) -> dict:
    """The report in a file, whatever it is called."""
    head = data[:4000].lstrip(b"\xef\xbb\xbf\xff\xfe \t\r\n").replace(b"\0", b"")
    if head.startswith(b"<"):
        root = xml(data)
        if root.tag not in XML:
            raise Unknown(f"no format that we know. There is: {KNOWN}")
        return XML[root.tag](root)
    text = text_of(data)
    if "report_version_major=" in text[:4000]:
        return lynis(text)
    try:
        return _from_json(_json(text))
    except Unknown:
        lines = [line for line in text.splitlines() if line.strip()]
        if len(lines) < 2 or not all(line.lstrip().startswith("{") and line.rstrip().endswith("}") for line in lines):
            raise
        return _from_json([_json(line) for line in lines])


def _end_to_memory() -> None:
    """The cage sets this limit too. Where there is no cage, a small file could otherwise fill the whole memory."""
    hard = resource.getrlimit(resource.RLIMIT_AS)[1]
    if hard == resource.RLIM_INFINITY or hard > MOST_MEMORY:
        resource.setrlimit(resource.RLIMIT_AS, (MOST_MEMORY, MOST_MEMORY))


def main() -> None:
    """The file on standard input, the report or the reason on standard output."""
    try:
        _end_to_memory()
        out = read(sys.stdin.buffer.read())
        if sum(len(host["findings"]) for host in out["hosts"]) > MOST_FINDINGS:
            raise Unknown(f"the file has more than {MOST_FINDINGS:,} findings. Take a smaller part of it")
        reply = {"report": out}
    except Unknown as error:
        reply = {"why": str(error)}
    except MemoryError:
        reply = {"why": "the file is too large. Take a smaller part of it"}
    except Exception as error:  # noqa: BLE001 - foreign text can break a reader in any way
        reply = {"why": f"the file is not as its format says ({type(error).__name__})"}
    sys.stdout.write(json.dumps(reply))
