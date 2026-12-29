"""usvaf: what is weak, what lies open, and who can reach your data. Read-only.

  usvaf scan [NAME ...]      check the approved systems, one page at the end
  usvaf report [RUN]         the last page again, --since RUN: what changed
  usvaf accept KEY           accept a risk, with a reason and an end

First steps: usvaf target add, usvaf approve, usvaf credential add, usvaf doctor.
"""

from __future__ import annotations

import argparse
import difflib
import getpass
import json
import os
import sys
from pathlib import Path

from . import __version__, access, cage, config, engine, finding, imports, known_holes, passwords, policy, setup, tools
from .asking import shown
from .config import MAY, Config, Target
from .gateway import Gateway, port_of
from .keys import open_log, signer
from .leaks import homes, script
from .reach.names import key_of
from .report import change_words, compare, events, last_of_each, metrics, page, standard_page, standards, words
from .report.words import counted
from .util import Denied, UsvafError, iso, now, plain, write_private
from .vault import Vault, ask_passphrase


BEFORE = "the run before"        # --since without a name
MOST_RUNS = 200                  # so many older results say what was open before


class _Parser(argparse.ArgumentParser):
    """Says which word was perhaps meant."""

    def error(self, message: str) -> None:
        unknown = message.partition("unrecognized arguments: ")[2].split()
        close = [(word, near[0]) for word in unknown if word.startswith("-") and (near := difflib.get_close_matches(word.partition("=")[0], _options(self), 1, 0.7))]
        super().error(message + "".join(f"\nDid you mean {near} instead of {word}?" for word, near in close))


def _options(parser: argparse.ArgumentParser) -> list[str]:
    out = []
    for action in parser._actions:
        out += [text for text in action.option_strings if text.startswith("--")]
        for inner in dict.fromkeys(action.choices.values()) if isinstance(action, argparse._SubParsersAction) else ():
            out += _options(inner)
    return list(dict.fromkeys(out))


def _parser() -> argparse.ArgumentParser:
    top = _Parser(prog="usvaf", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    top.add_argument("--home", help="your folder, normally ~/.usvaf")
    top.add_argument("--passphrase-fd", type=int, help="read the passphrase from this open file, for runs without a person")
    top.add_argument("--version", action="version", version=f"usvaf {__version__}")
    verbs = top.add_subparsers(dest="verb", required=True, metavar="COMMAND")

    scan = verbs.add_parser("scan", help="check systems")
    scan.add_argument("targets", nargs="*", metavar="NAME", help="systems from targets.yaml; none means all that are approved")
    scan.add_argument("--depth", "--profile", choices=config.DEPTHS, default="standard")
    scan.add_argument("--only", action="append", default=[], metavar="PRODUCT", help="only these products, see `usvaf admin coverage`")
    scan.add_argument("--mode", choices=("all", "outside"), default="all", help="outside: only what a stranger sees, no credentials")
    scan.add_argument("--dry-run", action="store_true", help="show every question and send nothing")
    scan.add_argument("--output", help="folder for the results, normally ~/.usvaf/results")

    find = verbs.add_parser("find", help="look for systems that nobody listed, in networks with an approval for it")
    find.add_argument("networks", nargs="*", metavar="NETWORK", help="for example 192.0.2.0/24; none means all that are approved")
    find.add_argument("--leave-out", action="append", default=[], metavar="NETWORK", help="addresses that must not be touched")

    report = verbs.add_parser("report", help="show the last result")
    report.add_argument("run", nargs="?")
    report.add_argument("--json", action="store_true")
    form = report.add_mutually_exclusive_group()
    form.add_argument("--since", nargs="?", const=BEFORE, metavar="RUN", help="what changed since this run: new, repaired, still there, and what nobody can say any more. Without a name: since the run before")
    form.add_argument("--standard", choices=standards.NAMES, help="the evidence sorted by the requirements of a standard. No certification")
    form.add_argument("--events", action="store_true", help="for a SIEM: one JSON object for each finding and system, one per line")
    form.add_argument("--metrics", action="store_true", help="for Prometheus: numbers in its text format, for the textfile collector")

    bring = verbs.add_parser("import", help="add the result file of another scanner to the report: Nessus, Trivy, OpenSCAP, SARIF and nine more")
    bring.add_argument("files", nargs="*", metavar="FILE")
    bring.add_argument("--for", dest="target", default="", metavar="NAME", help="the system that it is about, for files that do not say it")
    bring.add_argument("--list", action="store_true", help="what was imported")
    bring.add_argument("--forget", default="", metavar="NAME", help="take one out again")

    accept = verbs.add_parser("accept", help="accept a risk for some time")
    accept.add_argument("key", help="the key of the finding, 12 signs")
    accept.add_argument("--reason", required=True)
    accept.add_argument("--until", required=True, metavar="DATE")
    accept.add_argument("--by", default="")

    target = verbs.add_parser("target", help="systems").add_subparsers(dest="what", required=True)
    add = target.add_parser("add")
    add.add_argument("name")
    add.add_argument("at", nargs="?", default="", help="address or name")
    add.add_argument("--file", help="answers that somebody collected there: the configuration of a switch, or what the script for Windows wrote")
    add.add_argument("--class", dest="classes", action="append", required=True, metavar="CLASS", help="what it is: ubuntu, rhel, ... may be given more than once")
    add.add_argument("--via", help="jump host, itself a system in this list")
    add.add_argument("--tag", dest="tags", action="append", default=[])
    add.add_argument("--login", help="name of its credential")
    add.add_argument("--root", action="store_true", help="the account may run the listed commands through sudo")
    add.add_argument("--port", action="append", default=[], metavar="WAY=NUMBER", help="for example ssh=2222")
    target.add_parser("list")
    target.add_parser("remove").add_argument("name")

    approve = verbs.add_parser("approve", help="write down who allowed what")
    approve.add_argument("targets", nargs="*", metavar="NAME")
    approve.add_argument("--may", action="append", choices=sorted(set(MAY) - {"homes"}), help="normally: services and login")
    approve.add_argument("--days", type=int, default=30)
    approve.add_argument("--depth", choices=config.DEPTHS, default="standard")
    approve.add_argument("--network", action="append", default=[], help="addresses that names may lead to")
    approve.add_argument("--reference", default="", help="ticket or contract")
    approve.add_argument("--by", default="", help="who allowed it")
    approve.add_argument("--unattended", action="store_true", help="default-passwords also in runs without a person, for example every week")
    approve.add_argument("--end", metavar="ID", help="end this approval now")
    approve.add_argument("--list", action="store_true")

    credential = verbs.add_parser("credential", help="encrypted credentials").add_subparsers(dest="what", required=True)
    new = credential.add_parser("add")
    new.add_argument("name")
    new.add_argument("--kind", required=True)
    new.add_argument("--for", dest="targets", action="append", required=True, metavar="NAME")
    new.add_argument("--until", required=True, metavar="DATE")
    new.add_argument("--user", default="")
    new.add_argument("--key-file", default="")
    new.add_argument("--replace", action="store_true", help="put it in the place of the credential with this name")
    new.add_argument("--secret-fd", type=int, help="read the secret from this open file, for a secret manager")
    change = credential.add_parser("passphrase", help="change the passphrase. The old one opens nothing any more, except older copies of the file")
    change.add_argument("--new-fd", type=int, help="read the new one from this open file, for a password manager")
    credential.add_parser("list")
    credential.add_parser("remove").add_argument("name")
    allow = credential.add_parser("allow")
    allow.add_argument("name")
    allow.add_argument("target")

    data = verbs.add_parser("data", help="the data that matters").add_subparsers(dest="what", required=True)
    more = data.add_parser("add")
    more.add_argument("id")
    more.add_argument("--title", default="")
    more.add_argument("--place", dest="places", action="append", required=True, metavar="NAME:/FOLDER")
    more.add_argument("--may", action="append", default=[], metavar="WHO", help="group:NAME or account:NAME. Needed for new data")
    reply = data.add_parser("answer", help="answer an open question of the report with yes or no, with your name")
    reply.add_argument("key", help="the 8 signs behind the question in the report")
    reply.add_argument("answer", choices=("yes", "no", "forget"), help="forget: the question is open again")
    reply.add_argument("--by", default="", help="your own name: you answer for this. Needed for yes and no")
    data.add_parser("list")

    private = verbs.add_parser("homes", help="loose passwords and pay data in home directories. For the owner alone").add_subparsers(dest="what", required=True)
    permit = private.add_parser("approve", help="allow it for one area on one server. Asks for the owner's passphrase")
    permit.add_argument("target", metavar="NAME")
    permit.add_argument("--area", required=True, help="the folder that holds the homes, for example /home")
    permit.add_argument("--by", required=True, help="your own full name: you answer for this")
    permit.add_argument("--reference", required=True, help="what allows it: the rule that people agreed to, the agreement with the works council")
    permit.add_argument("--days", type=int, default=14)
    permit.add_argument("--network", action="append", default=[], help="addresses that a name may lead to")
    paper = private.add_parser("script", help="write the script that the administrator of the server reads and runs")
    paper.add_argument("--area", required=True)
    paper.add_argument("--key-file", required=True, help="the public key for this alone, a file that ends with .pub")
    paper.add_argument("--leave-out", action="append", default=[], metavar="FOLDER", help="a folder directly below the area that is never looked at, for example that of the works council")
    paper.add_argument("--group", action="append", default=[], help="a group that every employee has: then the account sees what they see")
    paper.add_argument("--hours", type=int, default=4, help="the longest time for one run")
    paper.add_argument("--from", dest="source", default="", metavar="ADDRESS", help="the key only works from here")
    for word, says in (("run", "look through the area"), ("check", "is the reader on the server the right one, and is it ready? Looks at no home")):
        go = private.add_parser(word, help=says)
        go.add_argument("target", metavar="NAME")
        go.add_argument("--login", default="", help="name of the credential, normally NAME-homes")
    go.add_argument("--trust-first", action="store_true", help="store the host key without the question. Only where nobody can stand in between")
    show = private.add_parser("open", help="show a result. Asks for the owner's passphrase, and the log keeps that it was opened")
    show.add_argument("name", nargs="?", default="")
    show.add_argument("--all", action="store_true", help="also what a person should look at")
    private.add_parser("list", help="which results there are, with their counts")
    private.add_parser("forget", help="delete a result").add_argument("name")

    doctor = verbs.add_parser("doctor", help="is everything ready? Compares and stores the keys of your systems")
    doctor.add_argument("--trust-first", action="store_true", help="store unknown keys without asking. Only for practice systems")

    admin = verbs.add_parser("admin", help="stop switch, log, what is covered").add_subparsers(dest="what", required=True)
    admin.add_parser("stop", help="nothing is asked any more, at once")
    admin.add_parser("go", help="end the stop")
    admin.add_parser("log", help="check the log against all older reports")
    admin.add_parser("coverage", help="which products and which checks there are, and what they were tried on")
    kit = admin.add_parser("tools", help="programs of others that this one starts: Nmap, testssl.sh, ssh-audit")
    kit.add_argument("--fetch", action="store_true", help="get them, each only with the right checksum")
    kit.add_argument("--from", dest="file", help="take one from a file, for a computer without internet")
    small = admin.add_parser("access", help="write the script that makes the smallest account for a scan on a server")
    small.add_argument("classes", nargs="+", metavar="CLASS", help="what the server is: ubuntu, rhel, ...")
    small.add_argument("--key-file", required=True, help="the public key, a file that ends with .pub")
    small.add_argument("--account", default="usvaf")
    small.add_argument("--from", dest="source", default="", metavar="ADDRESS", help="the key only works from here")
    admin.add_parser("lists", help="get today's lists of known holes. Nothing about your systems is sent")
    groups = admin.add_parser("sets", help="optional groups of products, off until you switch them on")
    groups.add_argument("--on", action="append", default=[], metavar="NAME")
    groups.add_argument("--off", action="append", default=[], metavar="NAME")
    admin.add_parser("questions", help="every line that this program may send").add_argument("product", nargs="?")
    return top


def main(argv: list[str] | None = None) -> int:
    given = _parser().parse_args(argv)
    try:
        if os.geteuid() == 0:
            raise UsvafError("root", "do not run this as root: as root the lock around other programs cannot work, and nothing here needs it")
        os.umask(0o077)
        home = config.folder(given.home)
        return {"scan": _scan, "find": _find, "report": _report, "import": _import, "accept": _accept, "target": _target, "approve": _approve, "credential": _credential, "homes": _homes, "data": _data, "doctor": _doctor, "admin": _admin}[given.verb](given, home)
    except Denied as error:
        print(f"Refused: {error.message}", file=sys.stderr)
        return 3
    except UsvafError as error:
        print(f"{error.message}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("Stopped.", file=sys.stderr)
        return 130


def _vault(given: argparse.Namespace, home: Path) -> Vault:
    return Vault.open(home / "vault", ask_passphrase(given.passphrase_fd))


def _chosen(settings: Config, names: list[str]) -> list[Target]:
    if unknown := set(names) - set(settings.targets):
        raise UsvafError("unknown_target", f"{sorted(unknown)[0]} is not in targets.yaml. There is: {', '.join(settings.targets) or 'nothing yet'}")
    if names:
        return [settings.targets[name] for name in dict.fromkeys(names)]
    approved = {name for approval in settings.approvals for name in approval.targets}
    return [target for name, target in settings.targets.items() if name in approved]


def _scan(given: argparse.Namespace, home: Path) -> int:
    settings = config.load(home)
    targets, known = _chosen(settings, given.targets), engine.in_use(settings)
    if not targets:
        raise UsvafError("nothing_to_do", "no system is approved. Begin with: usvaf target add, then usvaf approve")
    if unknown := set(given.only) - set(known):
        raise UsvafError("unknown_product", f"{sorted(unknown)[0]} is no product here. There is: {', '.join(known)}")
    only = set(given.only) or set(known)
    if given.mode == "outside":
        only &= {name for name, adapter in known.items() if adapter.over in engine.WITHOUT_LOGIN}
    log = open_log(home)
    attended = given.passphrase_fd is None and sys.stdin.isatty()
    if given.dry_run:
        for row in engine.Run(settings, log, known, depth=given.depth, only=only, attended=attended).plan(targets):
            print(f"{row['target']}, {row['adapter']}: " + (f"refused, {row['refused']}" if row["refused"] else f"{len(row['questions'])} questions"))
            print("".join(f"    {line}\n" for line in row["questions"]) if row["over"] not in ("service", "places", "passwords") else "", end="")
        print("Nothing was sent.")
        return 0
    imports.stored(home)        # a damaged one is named now, not after an hour of work
    needs = any(target.login for target in targets) and any(known[name].over not in engine.WITHOUT_LOGIN for name in only)
    refused = {target.name: engine.Run(settings, log, known).refused(target) for target in targets}
    if all(refused[target.name] and not target.file for target in targets):
        log.write("refused", detail={"targets": [target.name for target in targets]}, outcome="not_approved")
        raise Denied("not_approved", ". ".join(dict.fromkeys(refused.values())) + ". Nothing was asked.")
    signs = "places" in only and any("open-places" in a.may and a.ends > now() for a in settings.approvals) and (home / "vault").exists() and (attended or given.passphrase_fd is not None)
    if signs and not needs:
        print("The passphrase signs what is found in open places. Without it nobody could tell later who wrote it.", file=sys.stderr)
    needs = needs or signs
    run = engine.Run(settings, log, known, vault=_vault(given, home) if needs else None, depth=given.depth, only=only, say=lambda text: print(text, file=sys.stderr, flush=True), attended=attended)
    result = run.go(targets)
    folder = Path(given.output).expanduser() if given.output else home / "results" / run.name
    result["homes"] = [row for row in homes.newest(home) if row["target"] in [target["name"] for target in result["targets"]]]
    write_private(folder / "result.json", json.dumps(result, indent=1, ensure_ascii=False, default=str))      # our own is safe before anything foreign is added
    imports.join(result, home, settings)
    write_private(folder / "result.json", json.dumps(result, indent=1, ensure_ascii=False, default=str))
    write_private(folder / "report.html", page(result))
    for name, text in run.whole_lists.items():
        write_private(folder / f"known-holes-{name}.csv", text)
    print("\n".join(plain(line, 1200) if not line.startswith("  ") else "  " + plain(line, 1200) for line in words(result)))
    print(f"\nReport: {folder / 'report.html'}")
    return engine.exit_code(result)


def _find(given: argparse.Namespace, home: Path) -> int:
    settings = config.load(home)
    networks = [config.network("find", text) for text in given.networks] or [n for a in settings.approvals if "find" in a.may and a.ends > now() for n in a.networks]
    if not networks:
        raise UsvafError("nothing_to_do", "no network is approved for this. Begin with: usvaf approve --may find --network 192.0.2.0/24")
    leave_out = [config.network("--leave-out", text) for text in given.leave_out]
    log, found, tell = open_log(home), {}, lambda text: print(text, file=sys.stderr, flush=True)
    for network in dict.fromkeys(networks):
        approval = policy.network_for(settings, network)
        tell(f"{network}: this can take {max(1, finding.seconds_for(network.num_addresses) // 60)} minutes")
        log.write("look for systems", approval=approval.id, detail={"network": str(network), "left_out": [str(n) for n in leave_out]})
        found |= {row["at"]: row for row in finding.look(settings, network, leave_out, tell)}
        log.write("looked for systems", approval=approval.id, detail={"network": str(network), "found": len(found)})
    new = [row for row in found.values() if not row["listed"]]
    write_private(home / "found.json", json.dumps({"at": iso(), "networks": [str(n) for n in networks], "found": list(found.values())}, indent=1))
    print(f"{counted(len(found), 'system')} found, {len(new)} of them not on your list.")
    for row in new:
        print(plain(f"  {row['at']:16} {row['name'] or '(no name)':30} {row['looks_like']}  ports {', '.join(map(str, row['ports'])) or 'none open'}", 200))
    if new:
        print(f"To check one: usvaf target add NAME {new[0]['at']} --class linux, then usvaf approve NAME")
    print("Systems that drop everything stay unseen, unless they are in the same network as this computer.")
    return 1 if new else 0


def _results(home: Path) -> list[Path]:
    return sorted((home / "results").glob("*/result.json"))


def _load(path: Path) -> dict:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise UsvafError("result", f"{path} cannot be read: {type(error).__name__}") from None


def _read(home: Path, run: str | None) -> dict:
    found = [path for path in _results(home) if not run or path.parent.name == run]
    if not found:
        raise UsvafError("no_result", f"there is no result {run}. RUN is the name of a folder in {home / 'results'}" if run and _results(home) else "there is no result yet. Start with: usvaf scan")
    result = _load(found[-1])
    return result if run else imports.join(result, home, config.load(home))        # what was imported since then belongs to the last one


def _older(home: Path, result: dict) -> list[Path]:
    """The results before this one, oldest first."""
    return [path for path in _results(home) if path.parent.name < result["run"]]


def _report(given: argparse.Namespace, home: Path) -> int:
    config.guard(home)
    try:
        return _show(given, home)
    except KeyError as error:       # the form of a result can change from release to release
        raise UsvafError("other_release", f"one of these results was written by another release and has no {error}. Scan once more, and compare from then on") from None


def _show(given: argparse.Namespace, home: Path) -> int:
    result = _read(home, given.run)
    folder = home / "results" / result["run"]
    if given.metrics:
        print(metrics(result), end="")
        return 0
    if given.events:
        older = [{**_load(path), "reach": None} for path in _older(home, result)[-MOST_RUNS:]]
        print("\n".join(events([*older, result])))
        return 0
    if given.standard:
        known = {(adapter.name, name): check["class"] for adapter in _products(home).values() for name, check in adapter.checks.items()}
        found = standards.evidence(result, given.standard, known)
        path, html, lines = folder / f"standard-{given.standard}.html", standard_page(found), standards.words(found)
    elif given.since:
        before = _older(home, result)
        if given.since == BEFORE and not before:
            raise UsvafError("no_result", f"there is no result before {result['run']}, so there is nothing to compare")
        old = last_of_each([_load(path) for path in before[-MOST_RUNS:]], result) if given.since == BEFORE else _read(home, given.since)
        if not old:
            raise UsvafError("no_result", f"no older result has one of the systems of {result['run']}, so there is nothing to compare")
        found = compare(old, result)
        path, html, lines = folder / f"since-{found['old']['run']}.html", page(result, found), change_words(found)
    else:
        found, path, html, lines = result, folder / "report.html", page(result), words(result)
    if given.json:
        print(json.dumps(found, indent=1, ensure_ascii=False))
        return 0
    write_private(path, html)
    print("\n".join("  " * line.startswith("  ") + plain(line, 1200) if not given.standard else line for line in lines) + f"\n\nReport: {path}")
    return 0


def _import(given: argparse.Namespace, home: Path) -> int:
    settings = config.load(home)
    if given.forget:
        imports.forget(home, given.forget)
        open_log(home).write("import forgotten", detail={"import": given.forget})
        print(f"{given.forget} is out.")
        return 0
    for name in given.files:
        row = imports.bring(Path(name).expanduser(), home, settings, given.target)
        found = sum(len(host["findings"]) for host in row["hosts"])
        open_log(home).write("imported", target=given.target, detail={"import": row["name"], "tool": row["tool"], "made": row["made"], "findings": found})
        print(plain(f"{imports.mark(row)}: {counted(found, 'finding')} about {counted(len(row['hosts']), 'computer')}." + (f" It replaces the result of {row['replaced'][:10]}." if row["replaced"] else "") + ("" if found else " That proves nothing: this program does not know what was looked at."), 300))
        fits = imports.Matcher(settings)
        for host in row["hosts"]:
            target, why = fits(host, given.target)
            if not target:
                print(plain(f"  {', '.join(host['names'][:2] + host['addresses'][:2])}: {why}. {counted(len(host['findings']), 'finding')}, listed at the end of the report", 300))
    if given.list or not given.files:
        for one in imports.stored(home):
            print(plain(f"{one['name']:28} {imports.mark(one)}, from {one['file']}" + (f", for {one['for']}" if one["for"] else ""), 300))
    else:
        print("See it with: usvaf report" if _results(home) else "It comes into the next report: usvaf scan")
    return 0


def _accept(given: argparse.Namespace, home: Path) -> int:
    settings = config.load(home)
    known = [f for f in _read(home, None)["findings"] if f["key"] == given.key]
    if not known:
        raise UsvafError("unknown_key", f"the last result has no finding {given.key}")
    row = {"key": given.key, "by": given.by or getpass.getuser(), "reason": given.reason, "until": given.until, "says": f"{known[0]['target']}: {known[0]['says']}"}
    setup.add(home, "accepted", "accepted", "key", row)
    open_log(settings.folder).write("risk accepted", by=row["by"], target=known[0]["target"], detail=row)
    print(f"Accepted until {given.until}: {row['says']}")
    return 0


def _target(given: argparse.Namespace, home: Path) -> int:
    if given.what == "add":
        config.make(home)
        if strange := set(given.classes) - (classes := engine.known_classes()):
            word = sorted(strange)[0]
            near = difflib.get_close_matches(word, sorted(classes), 1)
            raise UsvafError("unknown_class", f"no product knows the class {word}." + (f" Did you mean {near[0]}?" if near else "") + " All words are in docs/products.md. For a system that is none of these: --class other")
        ports = {}
        for text in given.port:
            way, _, number = text.partition("=")
            if not number.isdigit():
                raise UsvafError("port", "write a port like ssh=2222")
            ports[way] = int(number)
        row = {"name": given.name, "classes": given.classes, "at": given.at, "file": given.file and str(Path(given.file).expanduser().absolute()), "via": given.via, "tags": given.tags, "login": given.login, "root": given.root or None, "ports": ports}
        setup.add(home, "targets", "targets", "name", {key: value for key, value in row.items() if value})
        print(f"{given.name} is on the list." + (f" Nothing is asked before it is approved: usvaf approve {given.name}" if given.at else ""))
    elif given.what == "remove":
        if still := [a.id for a in config.load(home).approvals if given.name in a.targets and a.ends > now()]:
            raise UsvafError("still_approved", f"{still[0]} still allows something on {given.name}. End it first: usvaf approve --end {still[0]}")
        setup.drop(home, "targets", "targets", "name", given.name)
        print(f"{given.name} is off the list. Its credential stays: usvaf credential list")
    else:
        for target in config.load(home).targets.values():
            print(f"{target.name:20} {target.at or target.file:30} {', '.join(target.classes)}")
    return 0


def _approve(given: argparse.Namespace, home: Path) -> int:
    if given.list:
        for old in config.load(home).approvals:
            state = "ENDED" if old.ends <= now() else "not yet" if old.starts > now() else "valid"
            print(f"{old.id:14} {state:7} until {old.ends:%Y-%m-%d %H:%M}  by {old.by}: {', '.join(old.may)} on {', '.join(old.targets) or 'no system by name'}")
        return 0
    if given.end:
        setup.end(home, given.end)
        open_log(home).write("approval ended", by=getpass.getuser(), approval=given.end)
        print(f"{given.end} is over.")
        return 0
    may = given.may or ["services", "login"]
    if not given.targets and set(may) != {"find"}:
        raise UsvafError("nothing_to_do", "name the systems: usvaf approve NAME ...")
    if passwords.ACTION in may and not given.by.strip():
        raise UsvafError("no_name", "somebody has to answer for tries with a password: say who allowed it, with --by NAME")
    row = setup.approve(home, given.targets, may, given.days, given.depth, given.reference, given.network, given.by, {"unattended": True} if given.unattended else None)
    open_log(home).write("approved", by=row["by"], approval=row["id"], detail=row)
    print(f"Approval {row['id']}, valid until {row['until']}: " + "; ".join(MAY[word] for word in row["may"]))
    return 0


def _credential(given: argparse.Namespace, home: Path) -> int:
    config.guard(home)
    if given.what == "add" and not (home / "vault").exists():
        print("This is the first credential, so you choose a passphrase now. Nobody can restore it.", file=sys.stderr)
        vault = Vault.create(home / "vault", ask_passphrase(given.passphrase_fd, new=True))
    else:
        vault = _vault(given, home)
    if given.what == "passphrase":
        vault.change_passphrase(ask_passphrase(given.new_fd, new=True))
        open_log(home).write("passphrase changed", by=getpass.getuser())
        print("The passphrase is changed. Copies of ~/.usvaf/vault that were made before still open with the old one, so delete them or make new ones. A file for weekly runs needs the new one too.")
        return 0
    if given.what == "add":
        settings = config.load(home)
        if unknown := set(given.targets) - set(settings.targets):
            raise UsvafError("unknown_target", f"{sorted(unknown)[0]} is not in targets.yaml")
        old = next((item for item in vault.names() if item["name"] == given.name), None)
        if old and not given.replace:
            raise UsvafError("already_there", f"there is a credential {given.name} already, for {', '.join(old['for'])}. Nothing was changed. If the same key also opens {given.targets[0]}: usvaf credential allow {given.name} {given.targets[0]}. "
                             "If this is another one, give it another name, and write that name behind `login` in targets.yaml. To put it in the old one's place: --replace")
        for name in given.targets:
            _fits(home, settings.targets[name], given.kind)
        pins = {name: pin for name, pin in ((old or {}).get("pins") or {}).items() if name.partition("/")[0] in given.targets}
        vault.put(given.name, {**setup.ask_credential(given.kind, given.user, given.targets, given.until, given.key_file, given.secret_fd), **({"pins": pins} if pins else {})})
        print("Stored. Compare the keys of your systems next: usvaf doctor")
    elif given.what == "remove":
        vault.drop(given.name)
    elif given.what == "allow":
        item = next((dict(i) for n, i in vault._content["credentials"].items() if n == given.name), None)
        if item is None:
            raise UsvafError("credential", f"there is no credential {given.name}")
        vault.put(given.name, {**item, "for": sorted({*item["for"], given.target})})
    else:
        for item in vault.names():
            print(f"{item['name']:20} {item['kind']:12} until {item['until']}  for {', '.join(item['for'])}")
        return 0
    open_log(home).write(f"credential {given.what}", detail={"name": given.name})
    return 0


def _fits(home: Path, target: Target, kind: str) -> None:
    """Said here and not after an hour, in the scan."""
    takes = {word: None for adapter in _products(home).values() if set(adapter.serves) & set(target.classes) for word in adapter.sign_in}
    if takes and kind not in takes:
        raise UsvafError("wrong_kind", f"{target.name} is {', '.join(target.classes)}, and there we sign in with: {', '.join(takes)}. Not with: {kind}. Nothing was stored")


def _answer(given: argparse.Namespace, home: Path) -> int:
    """The owner answers what no system can tell. The next scan counts with it, and the report shows who said so."""
    old = setup.load_yaml(home / "data.yaml") if (home / "data.yaml").exists() else {}
    before, more = list(old.get("answers") or ()), {key: value for key, value in old.items() if key != "answers"}
    known = {key_of(row["question"]): row["question"] for row in before}
    reach = _read(home, None).get("reach") if _results(home) else None
    asked = {q["key"]: q for data in (reach or {}).get("data", ()) for q in data["questions"] if "key" in q}
    if given.key not in known and given.key not in asked:
        raise UsvafError("unknown_key", f"the last report has no open question {given.key}. See: usvaf report")
    if given.key in asked and not asked[given.key]["plain"] and given.answer != "forget":
        raise UsvafError("no_yes_or_no", f"\"{asked[given.key]['question']}\" has no yes or no. Let the scan read it: {asked[given.key]['at'] or 'the system'} has to be in targets.yaml, with a login that may ask")
    text = known.get(given.key) or asked[given.key]["question"]
    left = [row for row in before if row["question"] != text]
    if given.answer != "forget":
        if not given.by.strip():
            raise UsvafError("no_name", "somebody has to answer for this: say who, with --by NAME")
        left.append({"question": text, "answer": given.answer == "yes", "by": given.by.strip(), "on": now().date().isoformat()})
    elif given.key not in known:
        raise UsvafError("unknown_key", f"nobody has answered {given.key} yet")
    setup.store(home, "data", "answers", left, more)
    open_log(home).write("question answered", by=given.by.strip() or getpass.getuser(), detail={"question": text, "answer": given.answer})
    print(plain(f"{text}\n  {given.answer}" if given.answer != "forget" else f"This question is open again: {text}", 600))
    print("It counts from the next scan on, for one year. The report shows it with your name.")
    return 0


def _add_data(given: argparse.Namespace, home: Path) -> None:
    old = setup.load_yaml(home / "data.yaml") if (home / "data.yaml").exists() else {}
    rows = [dict(row) for row in old.get("data") or ()]
    row = next((row for row in rows if row["id"] == given.id), None)
    if row:         # one more place of the same data, or one more name on its list
        new = [place for place in given.places if place not in row["places"]], [who for who in given.may if who not in row["may"]]
        if not any(new):
            raise UsvafError("already_there", f"{given.id} has this place and this list already. Nothing was changed. To take something out, edit {home / 'data.yaml'}")
        row["places"], row["may"] = [*row["places"], *new[0]], [*row["may"], *new[1]]
        print(f"{given.id} was there already." + (f" New place: {', '.join(new[0])}." if new[0] else "") + (f" New on its list, so no longer counted as a stranger: {', '.join(new[1])}." if new[1] else ""))
    elif not given.may:
        raise UsvafError("nobody", "say who should get in, with --may group:NAME or --may account:NAME. The report then names everybody else")
    else:
        rows.append({"id": given.id, **({"title": given.title} if given.title else {}), "places": given.places, "may": given.may})
    setup.store(home, "data", "data", rows, {key: value for key, value in old.items() if key != "data"})


def _data(given: argparse.Namespace, home: Path) -> int:
    if given.what == "answer":
        config.guard(home)
        with setup.changing(home):
            return _answer(given, home)
    if given.what == "add":
        with setup.changing(home):
            _add_data(given, home)
    for row in config.load(home).data.get("data", ()):
        print(f"{row['id']}: {', '.join(row['places'])}, for {', '.join(row['may'])}")
    for row in config.load(home).data.get("answers", ()):
        print(plain(f"answered by {row['by']} on {row['on']:%Y-%m-%d}: {row['question']} {'Yes' if row['answer'] else 'No'}. [{key_of(row['question'])}]", 600))
    return 0


def _homes(given: argparse.Namespace, home: Path) -> int:
    if given.what == "script":
        try:
            key = Path(given.key_file).expanduser().read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            raise UsvafError("key", f"{given.key_file} cannot be read") from None
        print(script.write(key, given.area, given.leave_out, given.group, given.hours, source=given.source), end="")
        return 0
    settings, log = config.load(home), open_log(home)
    if old := homes.forget(home, log):
        print(f"{counted(len(old), 'result')} older than {homes.KEEP} days deleted.", file=sys.stderr)
    if given.what == "list":
        for name, row in homes.results(home):
            print(name + "\n  " + "\n  ".join(homes.summary(row)))
        return 0
    if given.what == "forget":
        print(f"{homes.forget(home, log, given.name)[0]} is deleted.")
        return 0
    vault = _vault(given, home)
    if given.what == "open":
        result = homes.open_result(home, vault, given.name)
        log.write("homes result opened", by=getpass.getuser(), approval=result["approval"], detail={"result": result["name"]})
        _show_homes(result, given.all)
        return 0
    _chosen(settings, [given.target])
    if given.what == "approve":
        row = homes.approve(home, vault, log, given.target, given.area, given.by, given.reference, given.days, given.network)
        print(f"Approval {row['id']}, valid until {row['until']}: look for passwords and pay data in {given.area} on {given.target}, allowed by {given.by}.")
        print("It reads what every colleague can read, and never shows a value. In many countries people or their works council have to know before. That is yours to settle, the program cannot.")
        return 0
    target = homes.login_of(settings.targets[given.target], given.login)
    approval = homes.permit(settings, vault, target)
    said = setup.pins(vault, settings, target, "ssh", given.what == "check" and given.trust_first, "homes")
    if "stored" not in said or "NOT" in said:
        raise UsvafError("other_key", f"{target.name}: {said}")
    gateway = Gateway(settings, log, f"homes-{now():%Y%m%d-%H%M%S}", vault)
    if given.what == "check":
        ready = homes.check(gateway, target, approval.areas[0])
        print(f"Ready. The reader on {target.name} is the right one" + ("." if ready.get("pdf") else ", but PDF files stay unread: the package poppler-utils is missing there."))
        return 0
    result = homes.look(gateway, target, approval, lambda text: print(text, file=sys.stderr, flush=True))
    name = homes.store(home, result, vault)
    log.write("homes looked through", approval=approval.id, detail={"result": name, **homes.counts(result)})
    print("\n".join(homes.summary(homes.counts(result))) + f"\n\nWhere they lie is closed for you alone. Open it with: usvaf homes open {name}")
    return 1 if result["found"] else 0


SURE = {"certain": "certain", "likely": "likely", "look": "please look"}


def _show_homes(result: dict, everything: bool) -> None:
    print("\n".join(homes.summary(homes.counts(result))) + f"\nAllowed by {plain(result['by'])}: {plain(result['reference']) or 'no reference given'}" + ("" if result["signed"] else "\nNobody signed this result, because it was made without the passphrase. Somebody who can write into the program's folder could have written it.") + "\n")
    for owner, rows in homes.by_owner(result):
        rows = [row for row in rows if everything or row["sure"] != "look"]
        if rows:
            print(plain(owner, 80))
        for row in rows:
            same = f", the same secret lies in {row['same_secret_in']} files" if row.get("same_secret_in") else ""
            print("  " + plain(f"{row['kind']} ({SURE[row['sure']]}): {result['area'] + '/' if result['area'] else ''}{row['place']}", 600))
            print("      " + plain(", ".join(part for part in (row.get("how", ""), f"{row.get('readable_by', '?')} can read it", f"changed {row['changed']}" if row.get("changed") else "") if part) + same, 300))
    for gap in result.get("gaps", ())[:200]:
        print("  Not looked through: " + plain(f"{gap['place']}: {gap['not_read']}", 300))
    print("\nWhat to do:" if result["area"] else "\nClose the places for strangers first. Then:")
    for kind in dict.fromkeys(row["kind"] for row in result["found"] if everything or row["sure"] != "look"):
        print(f"  {homes.KINDS[kind][0]}: {homes.KINDS[kind][1]}")


def _doctor(given: argparse.Namespace, home: Path) -> int:
    settings, fine = config.load(home), True
    lock = cage.probe()
    print(f"Lock around other programs: {'works' if lock.ok else 'does NOT work'}. {lock.why} {lock.advice}".rstrip())
    for tool in tools.all_tools(home):
        print(f"{tool.title}: {tool.why or 'here'}")
    print(known_holes.old_lists(home) or "The lists of known holes are fresh")
    known = engine.in_use(settings)
    print(f"{len(known)} products with {sum(len(a.checks) for a in known.values())} checks")
    vault = _vault(given, home) if any(t.login for t in settings.targets.values()) and (home / "vault").exists() else None
    for target in settings.targets.values():
        for action in ("services", *(["login"] if target.login else [])):
            try:
                print(f"{target.name}: {action} allowed by {policy.permit(settings, target, action).id}")
            except Denied as error:
                fine = False
                print(f"{target.name}: {error.message}")
        if target.login and vault:
            here = {a.over: port_of(target, a) for a in known.values() if set(a.serves) & set(target.classes) and a.over in ("ssh", "rest", "ldap")}
            for over, port in sorted(here.items()):
                try:
                    said = setup.pins(vault, settings, target, over, given.trust_first, usual=port)
                except UsvafError as error:
                    said = error.message
                fine &= "stored" in said and "NOT" not in said
                print(f"{target.name}: {over}, {said}")
    return 0 if fine and lock.ok else 1


def _products(home: Path) -> dict:
    """With the sets that are switched on, when there is a folder of the owner already."""
    return engine.in_use(config.load(home)) if home.exists() else engine.adapters()


def _sets(given: argparse.Namespace, home: Path) -> None:
    config.make(home)
    if given.on or given.off:
        with setup.changing(home):
            _switch(given, home)
    now_on = config.load(home).sets
    for name in config.all_sets():
        about = engine.about_set(name)
        print(f"{name:12} {'on ' if name in now_on else 'off'}  {about['title']}. For targets of the class {' or '.join(about['class'])}")


def _switch(given: argparse.Namespace, home: Path) -> None:
    before = config.load(home).sets
    after = [name for name in dict.fromkeys([*before, *given.on]) if name not in given.off]
    if unknown := set(given.off) - set(config.all_sets()):
        raise UsvafError("unknown_set", f"{sorted(unknown)[0]} is no set of this program. There is: {', '.join(config.all_sets())}")
    setup.store(home, "sets", "sets", after)
    open_log(home).write("sets changed", by=getpass.getuser(), detail={"before": list(before), "after": after})


def _admin(given: argparse.Namespace, home: Path) -> int:
    if given.what == "stop":
        if not home.is_dir():
            raise UsvafError("no_folder", f"{home} is not there, so nothing was stopped. With --home, name the folder of the run that has to stop")
        (home / policy.STOP).touch()
        print("Stopped. Nothing is asked any more, by any run. To go on: usvaf admin go")
    elif given.what == "go":
        (home / policy.STOP).unlink(missing_ok=True)
        print("Runs are possible again.")
    elif given.what == "log":
        from .audit import verify

        config.guard(home)
        heads = [log for path in _results(home) if (log := json.loads(path.read_text(encoding="utf-8")).get("log"))]
        report = verify(home / "log" / "log.jsonl", signer(home).verifier(), heads)
        print(f"{report['entries']} entries, compared with {len(heads)} reports: " + ("whole" if report["ok"] else "NOT whole\n  " + "\n  ".join(report["errors"][:20])))
        return 0 if report["ok"] else 1
    elif given.what == "tools":
        config.make(home)
        if given.file:
            print(tools.from_file(Path(given.file), home))
        for tool in tools.all_tools(home):
            print(tools.fetch(tool.name, home) if given.fetch else f"{tool.title}: {tool.why or 'version ' + tool.version}")
    elif given.what == "access":
        fits = [a for a in _products(home).values() if set(a.serves) & set(given.classes)]
        if not fits:
            raise UsvafError("unknown_class", f"no product serves {', '.join(given.classes)}")
        for title, account in access.others(fits):
            print(f"{title}: {account}", file=sys.stderr)
        if shells := [a for a in fits if a.over == "ssh"]:
            try:
                key = Path(given.key_file).expanduser().read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError):
                raise UsvafError("key", f"{given.key_file} cannot be read") from None
            print(access.install(shells, key, given.account, given.source), end="")
    elif given.what == "lists":
        config.make(home)
        print("This can take some minutes, the list of known holes is large.", file=sys.stderr)
        known_holes.refresh(home)
        for what, made in known_holes.ages(home):
            print(f"{what}: of {made:%Y-%m-%d %H:%M} UTC")
    elif given.what == "sets":
        _sets(given, home)
    elif given.what == "coverage":
        for adapter in _products(home).values():
            real = sum(check["tried"]["grade"] == "real" for check in adapter.checks.values())
            print(f"{adapter.name:12} {adapter.title:45} {len(adapter.checks):3} checks, {real} tried on the real product, {len(adapter.checks) - real} on a maker's example")
    else:
        for adapter in _products(home).values():
            if given.product in (None, adapter.name):
                print(f"{adapter.name}: {adapter.title}")
                if adapter.over == "passwords":
                    for product in passwords.published():
                        print("".join(f"    {product.name}, account {pair.account}: {pair.says}\n" for pair in product.pairs) + "".join(f"        sends {line}\n" for way in product.ways for line in passwords.sends(way)), end="")
                    continue
                if adapter.over == "service":
                    print("".join(f"    {name}: {line}\n" for name, lines in shown.sent().items() for line in lines), end="")
                    continue
                if adapter.over == "places":
                    print("    Only where the look from outside got something without a login: the lists of names there, then the beginning of some files.\n    docs/open-places.md says how far it goes in each kind of place")
                    continue
                print("".join(f"    {'(root) ' if q.root else ''}{q.line}{f'   for each of {q.each}, at most {q.most}' if q.each else ''}\n" for q in adapter.questions.values()), end="")
    return 0
