"""The script for the smallest account: it knows the questions of the gateway word for word, and nothing else."""

import random
import re
import shlex
import shutil
import subprocess

import pytest

from usvaf import access, engine
from usvaf.transports.ssh import BY_THE_ADMINISTRATOR, PREFIX
from usvaf.util import UsvafError

SHELLS = [adapter for adapter in engine.adapters().values() if adapter.over == "ssh"]
QUESTIONS = [question for adapter in SHELLS for question in adapter.questions.values() if not question.bill]
KEY = "ssh-ed25519 " + "A" * 68
VALUES = {"user": ["mara", "a", "svc_1.x@site"], "home": ["/home/mara", "/"], "folder": ["/srv/projects/a-b", "/x"], "port": ["22"], "server": ["5432/projects"], "uuid": ["6d1f0a52-3c0e-4b7e-9a53-0c6f2f1f7a11"], "group": ["staff", "chip-a.x@site"], "file": ["/etc/slurm/prolog.d/10-a.sh", "/"]}
EVIL = ["", "-x", "a b", "a;id", "$(id)", "`id`", "a\nid", "a'", 'a"', "../x", "/srv/../root", "a*", "a?", "/srv]", "/srv\\", "/srv|id", "/srv&", "/srv>x", "/srv\t", "~", "é", "/" + "a" * 3000]


@pytest.fixture(scope="module")
def ask(tmp_path_factory):
    """The script with every `exec` replaced: it says what it would start, one word on each line."""
    place = tmp_path_factory.mktemp("helper")
    text = access.helper(SHELLS)
    assert text.count("exec ") >= len({question.line for question in QUESTIONS})      # two readers may look at one answer
    said = re.sub(r"\bexec ", "say ", text).replace("no() {", "say() { for word; do printf '%s\\001' \"$word\"; done; exit 0; }\n\nno() {", 1).replace('"$(id -u)" = 0', '"${AS_ROOT-}" = 1')
    (place / "helper").write_text(said)

    def run(line, root=False, shell="sh"):
        command = [shell, str(place / "helper"), *([line] if root else [])]
        done = subprocess.run(command, env={"AS_ROOT": "1"} if root else {"SSH_ORIGINAL_COMMAND": line}, capture_output=True, check=False)
        return done.returncode, done.stdout.decode().split("\x01")[:-1]
    return run


def lines(question):
    return [question.line] if not question.names else [question.texts[0] + value + question.texts[1] for value in VALUES[question.names[0]]]


@pytest.mark.parametrize("shell", [name for name in ("dash", "bash", "busybox", "ksh") if shutil.which(name)])
@pytest.mark.parametrize("question", QUESTIONS, ids=lambda question: question.name)
def test_every_question_of_the_gateway_passes_unchanged(ask, question, shell):
    if shell == "busybox":
        pytest.skip("needs its name as first word")
    for line in lines(question):
        assert question.allows(line)
        if question.root:
            assert ask(f"{PREFIX}sudo -n {line}", shell=shell) == (0, ["sudo", "-n", access.HELPER, line])
        assert ask(line if question.root else PREFIX + line, root=question.root, shell=shell) == (0, shlex.split(line))


def test_what_the_gateway_refuses_is_refused_here_too(ask):
    seen = 0
    for question in QUESTIONS:
        for value in EVIL if question.names else ["x"]:
            line = question.texts[0] + value + question.texts[1] if question.names else f"{question.line} {value}"
            assert not question.allows(line)
            if any(other.allows(line) for other in QUESTIONS if other.root == question.root):
                continue        # one product asks for all groups, another one for a group by its name
            code, words = ask(line if question.root else PREFIX + line, root=question.root)
            assert code == BY_THE_ADMINISTRATOR and not words, line
            seen += 1
    assert seen > 100


def test_a_root_question_never_runs_without_sudo_and_no_other_way_round(ask):
    for question in QUESTIONS:
        line = lines(question)[0]
        assert ask(PREFIX + line if question.root else line, root=not question.root)[0] == BY_THE_ADMINISTRATOR


def test_random_lines_are_judged_alike_by_both_sides(ask):
    dice = random.Random(4)
    signs = "abz09_./@-;$ '\"*\n\\:=,"
    for question in [q for q in QUESTIONS if q.names]:
        for _ in range(60):
            line = question.texts[0] + "".join(dice.choice(signs) for _ in range(dice.randint(1, 5))) + question.texts[1]
            both = any(other.allows(line) for other in QUESTIONS if other.root == question.root), ask(line if question.root else PREFIX + line, root=question.root)[0] == 0
            assert both[0] == both[1], repr(line)


@pytest.mark.parametrize("key,account,source", [("x", "usvaf", ""), (KEY.replace("AA", 'A"', 1), "usvaf", ""), (KEY, "root", ""), (KEY, "a;b", ""), (KEY, "usvaf", 'x" ')])
def test_nothing_foreign_gets_into_the_script(key, account, source):
    with pytest.raises(UsvafError):
        access.install(SHELLS, key, account, source)


def test_the_script_for_the_administrator():
    text = access.install(SHELLS, KEY + " somebody@somewhere", source="192.0.2.5")
    assert "somebody" not in text and 'restrict,from="192.0.2.5",command="/usr/local/sbin/usvaf-read" ssh-ed25519' in text
    assert subprocess.run(["sh", "-n"], input=text.encode(), check=False).returncode == 0
    assert text.count("NOPASSWD") == 1 and "NOPASSWD: /usr/local/sbin/usvaf-read\n" in text
