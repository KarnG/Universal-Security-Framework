"""The whole command, as a person uses it, against a real SSH server on this computer."""

import getpass
import json
import os
import re
import subprocess
import threading
import time

import pytest
import real

from usvaf import cli, engine, vault
from usvaf.report import page

WORDS = "copper window eleven rivers"
pytestmark = pytest.mark.skipif(os.geteuid() == 0, reason="the command refuses root, so these tests need an ordinary user")


@pytest.fixture
def usvaf(tmp_path, monkeypatch, capsys):
    monkeypatch.setitem(vault.COST, "n", 2 ** 15)
    home = tmp_path / "home"

    def run(*words):
        read, write = os.pipe()
        os.write(write, WORDS.encode() + b"\n")
        os.close(write)
        code = cli.main(["--home", str(home), "--passphrase-fd", str(read), *map(str, words)])
        out = capsys.readouterr()
        return code, out.out + out.err
    run.home = home
    return run


@pytest.fixture
def box(usvaf, tmp_path):
    """One system on the list, approved, with a key, and its host key compared."""
    folder = tmp_path / "server"
    folder.mkdir()
    with real.sshd(folder) as (port, _, _), real.open_store():
        _prepare(usvaf, port, folder / "user")
        yield usvaf


def _prepare(usvaf, port, key):
    usvaf("target", "add", "box", "127.0.0.1", "--class", "ubuntu", "--login", "check", "--port", f"ssh={port}")
    usvaf("approve", "box", "--network", "127.0.0.1", "--by", "Owner")
    usvaf("credential", "add", "check", "--kind", "key", "--for", "box", "--until", "2099-01-01", "--user", getpass.getuser(), "--key-file", key)
    usvaf.port = port


def result(usvaf):
    return json.loads(usvaf("report", "--json")[1])


def test_a_whole_run(box):
    code, said = box("doctor", "--trust-first")
    assert "the key is stored now" in said
    code, said = box("scan", "box")
    assert code == 1, said
    seen = result(box)
    states = {part["adapter"]: part["state"] for part in seen["targets"][0]["parts"]}
    assert states.pop("nmap") in ("assessed", "left out")  # as this computer has it or not
    assert seen["targets"][0]["assessed"] and states == {"services": "assessed", "sshaudit": "left out", "testssl": "left out", "places": "left out", "passwords": "left out", "linux": "assessed", "packages": "assessed"}
    assert box.port in [port["port"] for port in seen["targets"][0]["ports"]]
    assert seen["counts"]["pass"] and seen["log"]["seq"]
    text = next((box.home / "results").glob("*/report.html")).read_text()
    assert "<script" not in text and "default-src 'none'" in text
    assert box("admin", "log")[0] == 0


def test_without_root_the_answer_is_not_a_pass(box):
    box("doctor", "--trust-first")
    box("scan", "--only", "linux")
    part = result(box)["targets"][0]["parts"][0]
    open_ = {row["check"] for row in part["not_proved"]}
    assert {"LNX-KEY-WEAK", "LNX-NO-PASSWORD"} <= open_


def test_nobody_signs_in_before_the_key_was_compared(box):
    code, said = box("scan", "--only", "linux")
    assert code == 4 and "NOT ASSESSED" in said and "No check was made" in said
    code, said = box("scan", "--depth", "fast", "--only", "services", "--only", "linux")          # the look at the ports finds the server, so the address is right
    assert code == 4 and "is not known yet" in said and "usvaf doctor" in said and "nothing answered" not in said and "stumbled" not in said


def test_a_scan_account_without_its_script_is_no_empty_server(usvaf, tmp_path):
    """The key works, but nothing behind it answers. Every program then looks as if it were not installed."""
    folder = tmp_path / "server"
    folder.mkdir()
    with real.sshd(folder, "ForceCommand /nowhere/usvaf-read") as (port, _, _):
        _prepare(usvaf, port, folder / "user")
        usvaf("doctor", "--trust-first")
        code, said = usvaf("scan", "box", "--only", "linux", "--only", "packages")
    assert code == 4 and "is not on the server any more" in said
    assert not any(result(usvaf)["counts"].values())


@pytest.mark.parametrize("shell", ["sh", "bash"])
def test_a_program_that_the_script_does_not_find_is_only_not_there(tmp_path, shell):
    from usvaf.transports.ssh import SCRIPT_GONE

    script = tmp_path / "usvaf-read"
    script.write_text("exec no-such-program\n")
    said = subprocess.run([shell, str(script)], capture_output=True, text=True, check=False).stderr
    assert "no-such-program" in said and not SCRIPT_GONE.search(said)
    gone = subprocess.run([shell, "-c", str(tmp_path / "gone/usvaf-read")], capture_output=True, text=True, check=False)
    assert gone.returncode == 127 and SCRIPT_GONE.search(gone.stderr)


def test_a_system_can_leave_the_list_when_its_approval_is_over(usvaf):
    usvaf("target", "add", "box", "192.0.2.10", "--class", "ubuntu")
    usvaf("approve", "box", "--by", "Owner")
    code, said = usvaf("target", "remove", "box")
    assert code == 2 and "End it first: usvaf approve --end" in said
    usvaf("approve", "--end", f"{engine.now():%Y%m%d}-1")
    assert usvaf("target", "remove", "box")[0] == 0
    assert "box" not in usvaf("target", "list")[1] and "box" in usvaf("approve", "--list")[1]


def test_a_class_that_nobody_knows_is_said(box):
    file = box.home / "targets.yaml"
    file.write_text(file.read_text().replace("- ubuntu", "- ubunto"))
    code, said = box("scan", "box")
    assert code == 4 and "no product knows the class ubunto" in said
    file.write_text(file.read_text().replace("- ubunto", "- license-server"))
    assert "usvaf admin sets --on licenses" in box("scan", "box")[1]


@pytest.mark.parametrize("words,locked", [("", False), ("four secret words", True)])
def test_a_key_with_a_passphrase_of_its_own_is_refused_at_once(usvaf, tmp_path, words, locked):
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", words, "-f", str(tmp_path / "key")], check=True)
    usvaf("target", "add", "box", "192.0.2.10", "--class", "ubuntu")
    code, said = usvaf("credential", "add", "check", "--kind", "key", "--for", "box", "--until", "2099-01-01", "--user", "x", "--key-file", tmp_path / "key")
    assert (code == 2 and "passphrase of its own" in said) if locked else code == 0


def test_an_approval_that_ended_stops_everything(box):
    which = re.search(r"\d{8}-1", box("approve", "--list")[1])[0]
    assert box("approve", "--end", which)[0] == 0
    code, said = box("scan", "box")
    assert code == 3 and "ended on" in said and "usvaf approve box" in said and "Nothing was asked." in said
    assert "failed" not in said and not any((box.home / "results").glob("*"))         # no lines of work that never began


def test_a_stop_that_would_stop_nothing_says_so(usvaf):
    code, said = usvaf("admin", "stop")
    assert code == 2 and "nothing was stopped" in said


def test_the_stop_switch_ends_a_long_look_at_open_ports(box, tmp_path):
    """All 65,535 ports take minutes. A stop has to count in the middle of that, not after it."""
    box("approve", "--end", f"{engine.now():%Y%m%d}-1")
    box("approve", "box", "--network", "127.0.0.1", "--by", "Owner", "--depth", "deep")
    timer = threading.Timer(3, lambda: (box.home / "STOP").touch())
    timer.start()
    began = time.monotonic()
    code, said = box("scan", "box", "--depth", "deep", "--only", "services")
    assert code == 4 and "everything is stopped" in said and time.monotonic() - began < 15


def test_the_stop_switch(box):
    box("admin", "stop")
    code, said = box("scan", "box")
    assert code == 3 and "everything is stopped" in said and "usvaf admin go" in said and not any((box.home / "results").glob("*"))
    box("admin", "go")


def test_a_dry_run_sends_nothing(box):
    code, said = box("scan", "--dry-run")
    assert code == 0 and "getent passwd" in said and "Nothing was sent." in said
    assert "look from outside" not in (box.home / "log" / "log.jsonl").read_text()


def test_only_a_strangers_look_needs_no_passphrase(box):
    code, said = box("scan", "--mode", "outside")
    assert code in (0, 1) and {part["adapter"] for part in result(box)["targets"][0]["parts"]} == {"services", "nmap", "places", "passwords", "sshaudit", "testssl"}


def test_accepting_a_risk(box):
    box("scan", "--mode", "outside")
    found = result(box)["findings"]
    assert found
    assert box("accept", "nosuchkey", "--reason", "x", "--until", "2099-01-01")[0] == 2
    for finding in found:
        assert box("accept", finding["key"], "--reason", "a practice system", "--until", f"{vault.now().year}-12-31", "--by", "Owner")[0] in (0, 2)


def test_what_a_target_says_is_never_markup():
    """A target writes names, banners and rules. None of them may become part of the page."""
    evil = "<img src=x onerror=alert(1)>\"'`<!--\x1b[2J\u202e"
    finding = {"key": evil, "target": evil, "check": evil, "adapter": "x", "class": "c", "object": evil, "weight": "high", "sure": "proven", "says": evil, "seen": evil, "want": evil, "fix": evil, "breaks": evil,
               "confirm": evil, "tried": {"on": evil, "grade": "real", "date": evil}, "also": [], "asked": [evil], "accepted": None}
    part = {"adapter": evil, "title": evil, "state": "assessed", "why": evil, "asked": 1, "not_proved": [{"check": evil, "says": evil, "want": evil, "why": [evil], "more": 2}],
            "passed": [{"check": evil, "want": evil, "seen": 1}], "incomplete": [evil], "quiet": 1, "counts": {}}
    way = {"people": [evil], "steps": [{"text": evil, "seen": evil, "asked": evil, "at": evil}], "repair": ""}
    data = {"id": evil, "title": evil, "owner": None, "verdict": "open", "people": [evil], "possible": [], "ways": [way], "kinds": {"nfs": "asked"}, "asked": 1, "questions": [{"question": evil, "at": "", "settles": 1}],
            "administrators": [evil], "newcomers": [], "listed_without_access": [], "good_until": ""}
    text = page({"began": evil, "run": evil, "depth": evil, "counts": {"fail": 1, "pass": 1, "not proved": 1, "does not apply": 0}, "findings": [finding], "lock": {"ok": False, "why": evil, "advice": evil},
                 "targets": [{"name": evil, "at": evil, "classes": [evil], "assessed": False, "places": [{"label": evil, "names": 1, "more_names": True, "opened": 1, "state": "closed", "note": evil, "secrets": [], "private": 0, "by_chance": 0}], "ports": [{"port": 1, "service": evil, "says": evil}], "parts": [part, {**part, "state": "not assessed"}]}],
                 "reach": {"data": [data], "plan": [{"id": evil, "text": evil, "left": 0}], "assumed": [evil], "loose_ends": {evil: [evil]}}, "log": {"seq": 1, "hash": evil},
                 "homes": [{"target": evil, "area": evil, "at": evil, "approval": evil, "stopped": evil, "what": "homes", "kinds": {"password": 1, evil: 1}, "files": 1, "homes_with": 1, "to_look_at": 1, "homes": 2, "open_homes": 1, "files_not_readable": 1, "files_waiting": 1}]})
    assert "<img" not in text and "<!--" not in text and "\x1b" not in text and "\u202e" not in text
    assert "&lt;img src=x" in text


def test_every_adapter_loads_and_says_what_it_was_tried_on():
    known = engine.adapters()
    assert {"linux", "services"} <= set(known)
    assert all(check["tried"]["on"] for adapter in known.values() for check in adapter.checks.values())
