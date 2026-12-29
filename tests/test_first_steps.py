"""What somebody meets who uses the program for the first time and only has the guides: each refusal says what to do next."""

import datetime as dt
import json
import os
import re
import subprocess

import pytest
import real
import yaml
from test_command import usvaf  # noqa: F401 - a fixture
from test_compare import data, result, target

from usvaf import engine
from usvaf.reach.names import key_of

pytestmark = pytest.mark.skipif(os.geteuid() == 0, reason="the command refuses root, so these tests need an ordinary user")


@pytest.fixture
def two(usvaf, tmp_path):  # noqa: F811
    """Two systems on the list, both approved, and a key that opens the first."""
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(tmp_path / "key")], check=True)
    for number, name in enumerate(("one", "two"), 10):
        usvaf("target", "add", name, f"192.0.2.{number}", "--class", "ubuntu", "--login", "check")
        usvaf("approve", name, "--by", "Owner")
    usvaf.key = ["credential", "add", "check", "--kind", "key", "--until", "2099-01-01", "--user", "x", "--key-file", tmp_path / "key"]
    assert usvaf(*usvaf.key, "--for", "one")[0] == 0
    return usvaf


def test_a_credential_is_never_replaced_in_silence(two):
    code, said = two(*two.key, "--for", "two")
    assert code == 2 and "there is a credential check already, for one" in said and "usvaf credential allow check two" in said and "--replace" in said
    assert "one" in two("credential", "list")[1] and "two" not in two("credential", "list")[1]
    assert two(*two.key, "--for", "two", "--replace")[0] == 0
    assert "two" in two("credential", "list")[1] and "one" not in two("credential", "list")[1]


def test_a_credential_that_cannot_work_there_is_refused_when_it_is_stored(two):
    code, said = two("credential", "add", "word", "--kind", "password", "--for", "one", "--until", "2099-01-01", "--user", "x")
    assert code == 2 and "sign in with: key" in said and "Nothing was stored" in said and "word" not in two("credential", "list")[1]


def test_data_that_lies_on_a_second_server(two):
    first = ("data", "add", "projects", "--place", "one:/srv/projects", "--may", "group:staff")
    assert two(*first)[0] == 0
    code, said = two("data", "add", "projects", "--place", "two:/srv/projects")
    assert code == 0 and "New place: two:/srv/projects" in said and "projects: one:/srv/projects, two:/srv/projects, for group:staff" in said
    code, said = two(*first)
    assert code == 2 and "already" in said and "Nothing was changed" in said
    code, said = two("data", "add", "projects", "--place", "one:/srv/projects", "--may", "account:mara")
    assert code == 0 and "New on its list, so no longer counted as a stranger: account:mara" in said
    code, said = two("data", "add", "plans", "--place", "one:/srv/plans")
    assert code == 2 and "--may" in said


def test_the_owner_answers_an_open_question(two):
    text = "Can somebody connect an own computer and get an address in 10.77.0.0/24?"
    question = {"key": key_of(text), "text": text, "question": text, "at": "one", "way": "nfs", "plain": True, "people": 8}
    deep = {**question, "key": "00000000", "question": "What does the list say?", "text": "What does the list say?", "plain": False}
    seen = result(1, targets=(target("one"),), data=[data(questions=[question, deep])])
    folder = two.home / "results" / seen["run"]
    folder.mkdir(parents=True)
    (folder / "result.json").write_text(json.dumps(seen), encoding="utf-8")
    assert two("data", "answer", key_of(text), "no")[0] == 2            # nobody answers for it
    code, said = two("data", "answer", "11111111", "no", "--by", "Ana Example")
    assert code == 2 and "no open question 11111111" in said
    code, said = two("data", "answer", "00000000", "no", "--by", "Ana Example")
    assert code == 2 and "has no yes or no" in said
    code, said = two("data", "answer", key_of(text), "no", "--by", "Ana Example")
    assert code == 0 and text in said and "from the next scan on" in said
    assert "answered by Ana Example on" in two("data", "list")[1]
    kept = yaml.safe_load((two.home / "data.yaml").read_text())["answers"]
    assert [(row["question"], row["answer"], row["by"]) for row in kept] == [(text, False, "Ana Example")]
    assert two("data", "answer", key_of(text), "forget")[0] == 0 and "answered" not in two("data", "list")[1]
    assert two("data", "answer", key_of(text), "forget")[0] == 2


@pytest.mark.parametrize("word,near", [("ubunto", "Did you mean ubuntu?"), ("zzzz", "docs/products.md")])
def test_a_class_with_a_slip_is_refused_at_once(usvaf, word, near):  # noqa: F811
    code, said = usvaf("target", "add", "box", "192.0.2.10", "--class", word)
    assert code == 2 and f"no product knows the class {word}" in said and near in said and not (usvaf.home / "targets.yaml").exists()


@pytest.mark.parametrize("word", ["license-server", "server", "other", "cloudstack"])
def test_a_class_of_a_set_that_is_off_is_known(usvaf, word):  # noqa: F811
    assert usvaf("target", "add", "box", "192.0.2.10", "--class", word)[0] == 0


@pytest.mark.parametrize("slip,meant", [("--dryrun", "--dry-run"), ("--depht", "--depth")])
def test_a_slip_in_a_word_gets_a_hint(usvaf, capsys, slip, meant):  # noqa: F811
    with pytest.raises(SystemExit) as stopped:
        usvaf("scan", slip)
    assert stopped.value.code == 2 and f"Did you mean {meant} instead of {slip}?" in capsys.readouterr().err


@pytest.mark.parametrize("days", [0, 366, -1])
def test_the_days_of_an_approval(two, days):
    code, said = two("approve", "one", "--by", "Owner", f"--days={days}")
    assert code == 2 and "--days is a number from 1 to 365" in said


def test_an_approval_that_has_not_begun_can_be_ended(two, tmp_path):
    two("target", "add", "later", "192.0.2.9", "--class", "linux")
    two("approve", "later", "--by", "Owner")
    path, = tmp_path.rglob("approvals.yaml")
    which, begins = f"{engine.now():%Y%m%d}-3", engine.now() + dt.timedelta(days=5)
    text = path.read_text().split(f"- id: {which}")
    path.write_text(text[0] + f"- id: {which}" + re.sub(r"from: .*", f"from: '{begins:%Y-%m-%d}'", text[1], count=1))
    assert [line.split()[1] for line in two("approve", "--list")[1].splitlines() if line.startswith(which)] == ["not"]
    assert two("approve", "--end", which)[0] == 0
    assert [line.split()[1] for line in two("approve", "--list")[1].splitlines() if line.startswith(which)] == ["ENDED"]


def test_an_ended_approval_is_marked_in_the_list(two):
    two("approve", "--end", f"{engine.now():%Y%m%d}-1")
    first, second = (line for line in two("approve", "--list")[1].splitlines() if line.startswith(f"{engine.now():%Y%m%d}"))
    assert "ENDED" in first and "valid" in second and "ENDED" not in second


def test_a_system_without_an_approval_is_refused_and_nothing_seems_to_run(two):
    two("target", "add", "three", "192.0.2.12", "--class", "ubuntu")
    code, said = two("scan", "three")
    assert code == 3 and "usvaf approve three" in said and "Nothing was asked." in said and "Linux" not in said
    assert not any((two.home / "results").glob("*"))


def test_what_is_sent_can_be_read_before(usvaf):  # noqa: F811
    said = usvaf("admin", "questions")[1]
    for word in ("getent passwd", "DBSIZE", "SessionService", "/manager/html"):
        assert word in said, word


def test_a_wrong_address_is_named_and_nobody_is_sent_to_compare_a_key(usvaf, tmp_path):  # noqa: F811
    """Nothing answers there. The advice to compare a host key would lead nowhere."""
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(tmp_path / "key")], check=True)
    port = real.free_port()
    usvaf("target", "add", "slip", "127.37.0.9", "--class", "ubuntu", "--login", "check", "--port", f"ssh={port}")
    usvaf("approve", "slip", "--network", "127.37.0.0/24", "--by", "Owner")
    usvaf("credential", "add", "check", "--kind", "key", "--for", "slip", "--until", "2099-01-01", "--user", "x", "--key-file", tmp_path / "key")
    code, said = usvaf("scan", "slip", "--depth", "fast", "--only", "services", "--only", "linux")
    assert code == 4 and f"nothing answered at 127.37.0.9 port {port}: check the address" in said and "host key" not in said
    assert f"no SSH server answered at 127.37.0.9 port {port}" in usvaf("doctor")[1]
