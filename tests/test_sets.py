"""Sets: optional groups of products. Off unless the owner names them, and then they only add."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from usvaf import cli, config, engine
from usvaf.config import SETS, Target
from usvaf.manifest import load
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
    run.known, run.only, run.say = {}, set(), print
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
