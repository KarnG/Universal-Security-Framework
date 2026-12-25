"""The look through home directories, as its owner uses it, against a real SSH server. All homes, people and passwords here are invented."""

import getpass
import json
import os
import subprocess
import time

import pytest
import real
import yaml
from test_command import usvaf  # noqa: F401 - a fixture
from test_look import FOUND

from usvaf import access, cli
from usvaf.leaks import homes, look, script
from usvaf.util import UsvafError
from usvaf.vault import COST, Vault

VALUE = "Kite!Harbor42"
KEY = "ssh-ed25519 " + "A" * 68
FILES = {"anna/notes.txt": f"server birch07\nuser: anna\npassword: {VALUE}\n", "anna/shopping.txt": "milk, bread\n", "ben/old/.env": f"DB_PASSWORD={VALUE}\n",
         "ben/raises.csv": "Employee,Current CTC,New CTC\nAnna Birkholm,54000,58000\nBen Ashdown,61000,64000\nCarla Mendrisio,47000,51000\nDavid Orlowek,70000,72000\nEva Lindmark,52000,55000\n"}
APPROVE = ("homes", "approve", "files", "--by", "Owner", "--reference", "rule 7, told to everybody", "--network", "127.0.0.1", "--area")
needs_an_ordinary_user = pytest.mark.skipif(os.geteuid() == 0, reason="the command refuses root, so these tests need an ordinary user")


@pytest.fixture
def server(usvaf, tmp_path, monkeypatch):  # noqa: F811
    """A server with homes. The reader has another place for its settings here, because the real one belongs to root."""
    area, settings, reader = tmp_path / "homes", tmp_path / "homes.json", tmp_path / "usvaf-look"
    for name, text in FILES.items():
        (area / name).parent.mkdir(parents=True, exist_ok=True)
        (area / name).write_text(text)
    settings.write_text(json.dumps({"areas": [str(area)], "own_files": True}))
    settings.chmod(0o644)
    reader.write_text(homes.LOOK.read_text().replace(f'"{look.SETTINGS}"', json.dumps(str(settings))))
    reader.chmod(0o755)
    monkeypatch.setattr(homes, "LOOK", reader)
    monkeypatch.setattr(homes, "THERE", str(reader))
    gate, folder = tmp_path / "gate", tmp_path / "server"
    gate.write_text(access.helper([homes.adapter()]))
    gate.chmod(0o755)
    folder.mkdir()
    with real.sshd(folder, f"ForceCommand {gate}") as (port, _, _):
        usvaf("target", "add", "files", "127.0.0.1", "--class", "ubuntu", "--login", "check", "--port", f"ssh={port}")
        usvaf("credential", "add", "files-homes", "--kind", "key", "--for", "files", "--until", "2099-01-01", "--user", getpass.getuser(), "--key-file", folder / "user")
        usvaf.area, usvaf.reader, usvaf.settings = area, reader, settings
        yield usvaf


def compare(server, monkeypatch):
    monkeypatch.setattr(cli.setup, "yes", lambda question: True)
    return server("homes", "check", "files")


@needs_an_ordinary_user
def test_from_the_approval_to_the_repair(server, monkeypatch):
    assert server("homes", "run", "files")[0] == 3
    code, said = server(*APPROVE, server.area)
    assert code == 0 and "never shows a value" in said
    code, said = compare(server, monkeypatch)
    assert code == 0 and "Ready." in said, said
    code, said = server("homes", "run", "files")
    assert code == 1, said
    assert "3 files with something" in said and "passwords: 2 files" in said and "in 2 of 2 homes" in said
    assert "anna" not in said and "raises" not in said and VALUE not in said
    everything = b"".join(path.read_bytes() for path in server.home.rglob("*") if path.is_file())
    for word in (VALUE, "anna/notes", "raises.csv", ".env"):
        assert word.encode() not in everything
    code, said = server("homes", "open")
    assert code == 0 and "anna/notes.txt" in said and "ben/raises.csv" in said and "lies in 2 files" in said and "Change the password" in said, said
    assert VALUE not in said and "shopping" not in said and "Birkholm" not in said and said.count("notes.txt") == 1
    log = (server.home / "log" / "log.jsonl").read_text()
    assert "homes result opened" in log and "homes looked through" in log and "notes.txt" not in log
    assert server("admin", "log")[0] == 0
    server("scan", "files", "--mode", "outside")
    server("approve", "files", "--network", "127.0.0.1", "--by", "Owner")
    server("scan", "files", "--mode", "outside")
    page = max((server.home / "results").glob("*/report.html")).read_text()
    assert "Passwords and pay data in home directories" in page and "notes.txt" not in page and "raises" not in page
    name = homes.results(server.home)[0][0]
    assert server("homes", "forget", name)[0] == 0 and not list((server.home / "homes").iterdir())


@needs_an_ordinary_user
def test_only_the_owner_can_allow_it(server, monkeypatch):
    """Whoever can write the file with the approvals still cannot make one, change its area, or make it last longer."""
    with pytest.raises(SystemExit):
        server("approve", "files", "--may", "homes")
    server(*APPROVE, server.area)
    assert compare(server, monkeypatch)[0] == 0
    path = server.home / "approvals.yaml"
    good = path.read_text()
    for change in ({"areas": ["/home"]}, {"until": "2099-01-01"}, {"by": "Somebody"}, {"signature": ""}, {"signature": "AAAA"}, {"reference": "x"}, {"networks": ["127.0.0.0/8"]}):
        rows = yaml.safe_load(good)
        rows["approvals"][0].update(change)
        path.write_text(yaml.safe_dump(rows))
        code, said = server("homes", "run", "files")
        assert code not in (0, 1) and "Looking through" not in said, change
    path.write_text(good)
    assert server("homes", "run", "files")[0] == 1


@needs_an_ordinary_user
def test_another_reader_is_never_started(server, monkeypatch):
    server(*APPROVE, server.area)
    assert compare(server, monkeypatch)[0] == 0
    ours = server.reader.read_text()
    changed = server.reader.with_name("changed")
    changed.write_text(ours)
    monkeypatch.setattr(homes, "LOOK", changed)
    server.reader.write_text(ours + "# one more line\n")
    code, said = server("homes", "run", "files")
    assert code not in (0, 1) and "is not the one that belongs to this version" in said
    log = (server.home / "log" / "log.jsonl").read_text()
    assert log.count('"question":"look"') + log.count('"question": "look"') == 0


@needs_an_ordinary_user
def test_an_area_that_the_server_does_not_allow(server, monkeypatch, tmp_path):
    other = tmp_path / "other"
    other.mkdir()
    server(*APPROVE, other)
    code, said = compare(server, monkeypatch)
    assert code not in (0, 1) and "not one of the areas" in said


@needs_an_ordinary_user
def test_the_stop_switch_ends_a_run(server, monkeypatch):
    for number in range(3000):
        (server.area / "anna" / f"file{number}.txt").write_text("nothing to see\n")
    server.settings.write_text(json.dumps({"areas": [str(server.area)], "own_files": True, "files_second": 1}))
    server(*APPROVE, server.area)
    compare(server, monkeypatch)
    began = homes._Watch.run

    def stop_soon(self):
        time.sleep(2)
        (server.home / "STOP").touch()
        began(self)
    monkeypatch.setattr(homes._Watch, "run", stop_soon)
    start = time.monotonic()
    code, said = server("homes", "run", "files")
    assert code not in (0, 1) and "it was stopped" in said and time.monotonic() - start < 30, said
    for _ in range(40):
        left = subprocess.run(["pgrep", "-f", str(server.reader)], capture_output=True, text=True, check=False).stdout.split()
        if not left:
            break
        time.sleep(0.5)
    assert not left


def test_what_a_server_says_is_only_data():
    """A server can answer anything. Only known kinds and plain values are taken over."""
    lines = [{"type": "found", "place": "a/b", "kind": "password", "how": "x", "sure": "certain", "value": "SECRET"}, {"type": "found", "place": "a", "kind": "odd", "sure": "certain"}, {"type": "found", "place": ["a"], "kind": "password", "sure": "certain"},
             {"type": "found", "place": "a", "kind": "password", "sure": "certain", "owner": {"a": 1}}, {"type": "home", "place": "a", "others_can": "fly"}, [1], 5, {"type": "end", "homes": 3}]
    got = homes.read("\n".join(json.dumps(line) for line in lines) + "\nno json\n")
    assert [row["place"] for row in got["found"]] == ["a/b", "a"] and "SECRET" not in str(got) and "owner" not in got["found"][1]
    assert got["open_homes"] == [] and got["end"] == {"homes": 3}


RESULT = {"target": "files", "area": "/home", "approval": "a", "by": "Owner", "reference": "r", "at": "2026-12-25T10:00:00+00:00", "minutes": 1, "stopped": "", "start": {}, "end": {"homes": 2}, "open_homes": [],
          "found": [{"place": "anna/notes.txt", "kind": "password", "how": "x", "sure": "certain", "owner": "anna", "readable_by": "everyone", "changed": "2026-12-01", "count": 1}]}


def test_a_result_is_the_owners_or_it_says_so(tmp_path, monkeypatch):
    monkeypatch.setitem(COST, "n", 2 ** 15)
    vault = Vault.create(tmp_path / "vault", "four words that differ")
    (tmp_path / "keys" / "seal.pub").write_bytes(b"A" * 43 + b"=")  # somebody swapped it: with the open vault that changes nothing
    name = homes.store(tmp_path, RESULT, vault)
    got = homes.open_result(tmp_path, vault, name)
    assert got["signed"] and got["found"] == RESULT["found"]
    (tmp_path / "keys" / "seal.pub").write_bytes(vault.seal_key())
    forged = {**RESULT, "at": "2026-12-25T11:00:00+00:00", "area": "/home2"}
    monkeypatch.setattr(homes, "now", lambda: homes.parse_time("2030-01-01T00:00:00+00:00"))
    assert not homes.open_result(tmp_path, vault, homes.store(tmp_path, forged))["signed"]
    box = max((tmp_path / "homes").glob("*.sealed")).read_bytes()
    (tmp_path / "homes" / f"{name}.sealed").write_bytes(box)
    with pytest.raises(UsvafError, match="somebody changed"):
        homes.open_result(tmp_path, vault, name)


def test_gaps_are_told():
    text = "\n".join(json.dumps(row) for row in ({"type": "start", "homes": 3}, {"type": "home", "place": "mallory", "not_read": "its names could not be listed"}, {"type": "end", "homes": 2, "homes_not_read": 1}))
    result = {**RESULT, **homes.read(text)}
    said = " ".join(homes.summary(homes.counts(result)))
    assert "1 homes, because their names" in said and "a part of 1 homes" in said and "mallory" not in said


def test_the_script_for_the_administrator():
    text = script.write(KEY + " somebody@somewhere", "/srv/homes", ["works council"], ["staff"], 4, source="192.0.2.5")
    assert subprocess.run(["sh", "-n"], input=text.encode(), check=False).returncode == 0
    assert 'restrict,from="192.0.2.5",command="/usr/local/sbin/usvaf-homes"' in text and "somebody@" not in text and "sudoers" not in text
    assert homes.LOOK.read_text() in text and '"works council"' in text
    assert "END_OF_READER" not in homes.LOOK.read_text()


@pytest.mark.parametrize("change", [{"area": "/"}, {"area": "/home/../etc"}, {"area": "/a;id"}, {"area": "home"}, {"area": "/home\n"}, {"key": "x"}, {"groups": ["a b"]}, {"groups": ["-x"]}, {"leave_out": ["a\nEND_OF_SETTINGS"]}, {"leave_out": ["a/b"]},
                                    {"hours": 0}, {"account": "root"}, {"source": '"'}])
def test_nothing_strange_gets_into_the_script(change):
    with pytest.raises(UsvafError):
        script.write(**{"key": KEY, "area": "/home", "leave_out": [], "groups": [], "hours": 4, **change})


def test_every_kind_has_words_and_a_repair():
    assert {kind for _, _, kind in FOUND} | set(look.KEYFILE.values()) <= set(homes.KINDS)
