"""Sets: optional groups of products. Off unless the owner names them, and then they only add."""

from __future__ import annotations

import os
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

import pytest

from usvaf import cases, cli, config, engine
from usvaf.config import SETS, Target
from usvaf.judging import Bench, functions_of
from usvaf.manifest import load
from usvaf.reach import answer
from usvaf.reach.tables import Tables
from usvaf.shared import listening, listing
from usvaf.util import UsvafError

NAMES = config.all_sets()
OWN = set(engine.adapters())


def home_with(tmp_path: Path, text: str = "") -> Path:
    home = tmp_path / "home"
    config.make(home)
    if text:
        (home / "sets.yaml").write_text(text)
    return home


# ---- on and off


def test_nothing_of_a_set_shows_without_it(tmp_path):
    assert set(engine.in_use(config.load(home_with(tmp_path)))) == OWN
    ours = {cls for adapter in engine.adapters().values() for cls in adapter.serves}
    for name in NAMES:
        assert not set(engine.about_set(name)["class"]) & ours


@pytest.mark.parametrize("name", NAMES)
def test_a_set_adds_its_products_and_changes_no_other(name, tmp_path):
    before, known = engine.adapters(), engine.in_use(config.load(home_with(tmp_path, f"sets: [{name}]")))
    added = {path.parent.name for path in (SETS / name).glob("*/adapter.yaml")}
    assert set(known) - OWN == added and added
    assert all(known[one].manifest == before[one].manifest for one in OWN)


@pytest.mark.parametrize("name", NAMES)
def test_a_set_says_which_systems_it_is_for(name):
    about = engine.about_set(name)
    assert set(about) == {"title", "says", "class"}
    assert set(about["class"]) == {cls for path in (SETS / name).glob("*/adapter.yaml") for cls in load(path.parent).serves}
    assert "any" not in about["class"], "a set only looks at systems that the owner gave its class"


def test_the_names_of_all_products_differ():
    assert len(engine.adapters((engine.BUILT_IN, *(SETS / name for name in NAMES)))) == len(OWN) + sum(1 for _ in SETS.glob("*/*/adapter.yaml"))
    with pytest.raises(UsvafError, match="never replaces"):
        engine.adapters((engine.BUILT_IN, engine.BUILT_IN))


@pytest.mark.parametrize("text", ["sets: [bakery]", "sets: ['../checks']", "sets: [licenses, licenses]", "sets: licenses", "sets: [[licenses]]", "sets: [{a: b}]", "set: [licenses]", "sets: [1]"])
def test_an_odd_file_of_sets_is_refused(text, tmp_path):
    with pytest.raises(UsvafError):
        config.load(home_with(tmp_path, text))


def test_a_target_of_a_set_that_is_off_is_not_assessed_and_says_why(tmp_path):
    target = Target("lic1", ("license-server",), "192.0.2.30")
    run = engine.Run.__new__(engine.Run)
    run.known, run.only, run.say, run.refused = {}, set(), print, lambda _: ""         # approved
    part = run._target(target).parts[0]
    assert part.state == "not assessed" and "usvaf admin sets --on licenses" in part.why


def test_the_command(tmp_path, capsys):
    if os.geteuid() == 0:
        pytest.skip("the program refuses to run as root")
    home = str(tmp_path / "home")
    run = lambda *words: cli.main(["--home", home, "admin", *words])  # noqa: E731
    assert run("coverage") == 0 and "flexnet" not in capsys.readouterr().out
    assert run("sets") == 0 and " on " not in capsys.readouterr().out
    assert run("sets", "--on", "licenses") == 0
    assert run("coverage") == 0
    out = capsys.readouterr().out
    assert "flexnet" in out and "Subversion server" not in out
    assert run("questions", "flexnet") == 0 and "lmgrd" in capsys.readouterr().out
    assert run("sets", "--on", "bakery") == 2 and run("sets", "--off", "bakery") == 2
    assert config.load(Path(home)).sets == ("licenses",)
    assert run("sets", "--off", "licenses") == 0 and config.load(Path(home)).sets == ()
    assert "sets changed" in (Path(home) / "log" / "log.jsonl").read_text()


# ---- licence servers: nothing is ever sent to them


STOPS = ("lmstat", "lmutil", "lmdiag", "lmreread", "lmremove", "lmswitch", "rlmstat", "rlmutil", "rlmremove", "rlmreread")


def test_no_question_goes_to_a_licence_port_and_none_uses_their_programs():
    for path in (SETS / "licenses").glob("*/adapter.yaml"):
        adapter = load(path.parent)
        assert adapter.over == "ssh"
        for question in adapter.questions.values():
            assert question.line.split()[0] in ("ps", "ls", "ss", "grep") and not any(word in question.line for word in STOPS)


# ---- who gets at a design


def world(name: str, place: str, change: dict | None = None) -> dict:
    """The healthy example of a server, and one project whose folder lies on it. Mara may read it, Jonas is a stranger."""
    adapter = load(SETS / "chipdesign" / name)
    functions, texts = functions_of(adapter.source), adapter.cases["healthy"]
    for question, (old, new) in (change or {}).items():
        texts = cases.changed(texts, {question: (old, new)})
    got = Bench(adapter, functions, cases.target_of(adapter), cases.answers_of(adapter, functions, texts)).judge()
    facts = defaultdict(list)
    for table, row in got["facts"]:
        facts[table].append(row)
    assert not {"rows that could not be used", "unknown tables"} & set(Tables(facts).loose)
    host = cases.target_of(adapter)["name"]
    facts["host"].append({"at": host, "host": host, "names": [], "addresses": ["192.0.2.40"]})
    facts["account"] += [{"at": "dir1", "realm": "dir:dc=corp,dc=example", "name": n, "uid": u, "gid": 100, "person": True, "shell": True, "active": True} for n, u in (("mara", 2001), ("jonas", 2002))]
    return answer(facts, {"data": [{"id": "birch", "places": [f"{host}:{place}"], "may": ["account:mara"]}]}, datetime(2026, 12, 25, tzinfo=timezone.utc))["data"][0]


def strangers(out: dict) -> set[str]:
    return {person for way in out["ways"] for person in way["people"]}


SVN, GIT = "/srv/svn/chip", "/srv/git/open.git"


def test_a_closed_repository_lets_nobody_in():
    assert not strangers(world("subversion", SVN)) and not strangers(world("gitdaemon", GIT))


@pytest.mark.parametrize("name,place,change", [
    ("subversion", SVN, {"settings": ("anon-access = none", "anon-access = read")}),
    ("subversion", SVN, {"settings": ("anon-access = none\n", "")}),
    ("gitdaemon", GIT, {"listening": ("127.0.0.1:9418", "0.0.0.0:9418")}),
])
def test_a_repository_without_an_account_opens_the_project(name, place, change):
    out = world(name, place, change)
    assert "jonas" in str(strangers(out)) and out["verdict"] == "open"
    assert not strangers(world(name, "/srv/other/oak", change)), "another project on the same server is not opened by that"


def test_a_design_kit_below_a_folder_that_is_handed_out_whole():
    everything = {"listening": ("127.0.0.1:9418", "0.0.0.0:9418"), "servers": ("--reuseaddr", "--export-all")}
    assert strangers(world("gitdaemon", "/srv/git/kit.git", everything))


@pytest.mark.parametrize("line,wanted", [
    ("drwxrws---+ 2 0 3001 4096 Dec 25 09:14 /srv/a b", (0o2770, True, "/srv/a b")), ("-rwSr-xr-t 1 0 0 5 Dec 25  2024 /x", (0o5655, False, "/x"))])
def test_a_line_of_ls(line, wanted):
    row = listing(line)[0]
    assert (row["mode"], row["list"], row["path"]) == wanted


def test_an_open_port_is_only_here_when_it_is_loopback():
    text = "LISTEN 0 5 {} 0.0.0.0:* users:((\"x\",pid=1,fd=3))"
    here = {at: listening(text.format(at))[0]["only_here"] for at in ("127.0.0.1:1", "[::1]:1", "[::ffff:127.0.0.1]:1", "*:1", "[::]:1", "0.0.0.0:1", "192.0.2.4:1", "127.0.0.53%lo:1", "[fe80::1]%eth0:1")}
    assert [at for at, only in here.items() if only] == ["127.0.0.1:1", "[::1]:1", "[::ffff:127.0.0.1]:1", "127.0.0.53%lo:1"]
