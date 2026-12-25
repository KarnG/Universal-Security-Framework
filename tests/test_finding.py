"""Looking for systems that nobody listed: only in approved networks, only a connect, and the list says what is new."""

import datetime as dt
import json
import os
import socket

import pytest

from usvaf import cli, config, finding, policy
from usvaf.asking.ports import CALM
from usvaf.util import Denied, UsvafError

TARGETS = "targets:\n  - {name: known, classes: [ubuntu], at: 10.9.8.2}\n  - {name: robot, classes: [plc], at: 10.9.8.6, tags: [ot]}\n"
TODAY = dt.date.today()
FIND = f"{{id: a1, by: Owner, from: {TODAY - dt.timedelta(1)}, until: {TODAY + dt.timedelta(30)}, networks: [10.9.8.0/28], may: [find]}}"
NETWORK = config.network("test", "10.9.8.0/28")
asked = []


@pytest.fixture
def home(tmp_path, monkeypatch):
    """A network with a listed server, an unknown one, one that only refuses, one behind a firewall, and a machine."""
    place = tmp_path / "usvaf"
    config.make(place)
    (place / "targets.yaml").write_text(TARGETS)
    (place / "approvals.yaml").write_text(f"approvals:\n  - {FIND}\n")
    alive = {"10.9.8.2": {22: "open"}, "10.9.8.3": {2049: "open", 22: "closed"}, "10.9.8.4": {80: "closed"}, "10.9.8.6": {443: "open"}}
    asked.clear()

    def scan(at, ports, pace, *, at_once, timeout):
        asked.append(at)
        return [{"port": port, "state": alive.get(at, {}).get(port, "silent")} for port in ports]

    def nobody(at):
        raise OSError
    monkeypatch.setattr(finding, "scan", scan)
    monkeypatch.setattr(finding, "_neighbours", lambda: {"10.9.8.5", "10.1.1.1"})
    monkeypatch.setattr(socket, "gethostbyaddr", nobody)
    return place


def test_what_is_new_and_what_is_known(home):
    rows = {row["at"]: row for row in finding.look(config.load(home), NETWORK)}
    assert set(rows) == {"10.9.8.2", "10.9.8.3", "10.9.8.4", "10.9.8.5"}
    assert rows["10.9.8.2"]["listed"] == "known" and not rows["10.9.8.3"]["listed"] and rows["10.9.8.3"]["looks_like"] == "NFS file server"
    assert "answers nobody" in rows["10.9.8.5"]["looks_like"]
    assert not {"10.9.8.6", "10.9.8.0", "10.9.8.15"} & set(asked), "a machine that moves things and the broadcast address get nothing"


def test_only_what_was_approved(home):
    settings = config.load(home)
    for text in ("10.9.9.0/28", "10.9.8.0/27"):
        with pytest.raises(Denied):
            finding.look(settings, config.network("test", text))
    finding.look(settings, NETWORK, [config.network("test", "10.9.8.0/29")])
    assert "10.9.8.3" not in asked and "10.9.8.9" in asked


def test_the_stop_switch_ends_a_look_in_its_middle(home, monkeypatch):
    settings, before = config.load(home), finding.scan

    def then_stop(at, ports, pace, **more):
        (home / policy.STOP).touch()
        return before(at, ports, pace, **more)
    monkeypatch.setattr(finding, "scan", then_stop)
    monkeypatch.setattr(finding, "AT_ONCE", 1)
    with pytest.raises(Denied, match="stopped"):
        finding.look(settings, NETWORK)
    assert len(asked) == 1


def test_ports_of_machines_and_huge_networks_are_not_tried():
    assert not set(finding.FIRST + finding.SECOND) & set(CALM)
    with pytest.raises(UsvafError, match="too many"):
        finding.addresses(config.network("test", "fd00::/64"))
    assert finding.addresses(config.network("test", "10.9.8.7/32")) == ["10.9.8.7"]


@pytest.mark.skipif(os.geteuid() == 0, reason="the command refuses root")
def test_the_command(home, capsys):
    assert cli.main(["--home", str(home), "find"]) == 1
    said = capsys.readouterr().out
    assert "4 systems found, 3 of them not on your list" in said and "10.9.8.3" in said and "10.9.8.2" not in said
    assert len(json.loads((home / "found.json").read_text())["found"]) == 4
