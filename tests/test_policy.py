"""Configuration and approvals: whatever is unclear, unknown, too wide or over is refused."""

import datetime as dt
import os

import pytest

from usvaf import config, policy
from usvaf.util import Denied, UsvafError

NOW = dt.datetime(2026, 12, 25, 12, tzinfo=dt.timezone.utc)
TARGETS = "targets:\n  - {name: web1, classes: [ubuntu], at: 192.0.2.10}\n  - {name: press, classes: [plc], at: 192.0.2.99, tags: [ot]}\n"
APPROVAL = "{id: a1, by: Owner, from: 2026-12-01, until: 2027-02-01, targets: [web1, press], may: [services, login]}"


@pytest.fixture
def home(tmp_path):
    place = tmp_path / "usvaf"
    config.make(place)

    def write(targets=TARGETS, *approvals, **more):
        (place / "targets.yaml").write_text(targets)
        (place / "approvals.yaml").write_text("approvals:\n" + "".join(f"  - {a}\n" for a in approvals or [APPROVAL]))
        for name, text in more.items():
            (place / f"{name}.yaml").write_text(text)
        return config.load(place)
    write.place = place
    return write


def test_what_is_written_is_allowed_and_nothing_else(home):
    c = home()
    assert policy.permit(c, c.targets["web1"], "login", "standard", NOW).id == "a1"
    for action in ("default-passwords", "open-places", "homes", "find", ""):
        with pytest.raises(Denied):
            policy.permit(c, c.targets["web1"], action, "fast", NOW)
    with pytest.raises(Denied, match="depth"):
        policy.permit(c, c.targets["web1"], "login", "deep", NOW)


@pytest.mark.parametrize("day,code", [("2026-11-30", "approval_over"), ("2027-02-01", "approval_over"), ("2026-12-01", "")])
def test_an_approval_begins_and_ends(home, day, code):
    c = home()
    moment = dt.datetime.fromisoformat(day).replace(tzinfo=dt.timezone.utc)
    if code:
        with pytest.raises(Denied) as told:
            policy.permit(c, c.targets["web1"], "login", "fast", moment)
        assert told.value.code == code
    else:
        assert policy.permit(c, c.targets["web1"], "login", "fast", moment)


def test_two_approvals_are_one_too_many(home):
    c = home(TARGETS, APPROVAL, APPROVAL.replace("a1", "a2"))
    with pytest.raises(Denied, match="Keep one"):
        policy.permit(c, c.targets["web1"], "login", "fast", NOW)


def test_the_stop_file_wins(home):
    c = home()
    (home.place / policy.STOP).touch()
    with pytest.raises(Denied, match="stopped"):
        policy.permit(c, c.targets["web1"], "login", "fast", NOW)


def test_a_machine_that_moves_things_gets_a_connect_at_most(home):
    c = home()
    with pytest.raises(Denied, match="sensitive"):
        policy.permit(c, c.targets["press"], "services", "fast", NOW)
    c = home(TARGETS, APPROVAL.replace("}", ", sensitive: plant manager}"))
    assert policy.permit(c, c.targets["press"], "services", "fast", NOW)
    with pytest.raises(Denied, match="connect"):
        policy.permit(c, c.targets["press"], "login", "fast", NOW)


@pytest.mark.parametrize("at,networks,found,ok", [
    ("192.0.2.10", "", [], True),
    ("192.0.2.10", "networks: [192.0.2.0/24]", [], True),
    ("192.0.2.10", "networks: [198.51.100.0/24]", [], False),
    ("srv.example", "", ["192.0.2.10"], False),                                # a name may lead anywhere
    ("srv.example", "networks: [192.0.2.0/24]", ["192.0.2.10"], True),
    ("srv.example", "networks: [192.0.2.0/24]", ["203.0.113.9"], False),
    ("srv.example", "networks: [192.0.2.0/24]", [], False),
    ("127.0.0.1", "", [], False),
    ("127.0.0.1", "networks: [127.0.0.1]", [], True),
    ("srv.example", "networks: [192.0.2.0/24]", ["169.254.169.254"], False),
    ("169.254.169.254", "networks: [169.254.169.254]", [], False),
    ("::ffff:169.254.169.254", "", [], False),
    ("64:ff9b::a9fe:a9fe", "", [], False),
    ("0.0.0.0", "", [], False), ("224.0.0.1", "", [], False), ("255.255.255.255", "", [], False),
])
def test_only_an_approved_address_is_used(home, at, networks, found, ok):
    c = home(TARGETS.replace("192.0.2.10", f'"{at}"'), APPROVAL.replace("}", f", {networks}}}" if networks else "}"))
    approval = policy.permit(c, c.targets["web1"], "login", "fast", NOW)
    if ok:
        assert policy.address_of(c.targets["web1"], approval, lambda name: found) == (found or [at])[0]
    else:
        with pytest.raises(Denied):
            policy.address_of(c.targets["web1"], approval, lambda name: found)


@pytest.mark.parametrize("targets,approval,said", [
    (TARGETS + "  - {name: web1, classes: [ubuntu], at: 192.0.2.11}\n", APPROVAL, "twice"),
    (TARGETS.replace("at: 192.0.2.10", "att: 192.0.2.10"), APPROVAL, "unknown word"),
    (TARGETS.replace("at: 192.0.2.10", "at: 'x; id'"), APPROVAL, "no address"),
    (TARGETS.replace("at: 192.0.2.10", "at: 192.0.2.300"), APPROVAL, "no address"),
    (TARGETS.replace("at: 192.0.2.10", "at: -oProxyCommand=x"), APPROVAL, "no address"),
    (TARGETS.replace("name: web1", "name: ../web1"), APPROVAL, "not possible"),
    (TARGETS.replace("at: 192.0.2.10", "at: 192.0.2.10, base: '/a?b=c'"), APPROVAL, "path"),
    (TARGETS.replace("at: 192.0.2.10", "at: 192.0.2.10, via: nobody"), APPROVAL, "via"),
    (TARGETS, APPROVAL.replace("web1", "web9"), "not in targets"),
    (TARGETS, APPROVAL.replace("until: 2027-02-01", "until: 2029-02-01"), "one year"),
    (TARGETS, APPROVAL.replace("until: 2027-02-01", "until: 2026-02-01"), "after"),
    (TARGETS, APPROVAL.replace("until: 2027-02-01, ", ""), "missing"),
    (TARGETS, APPROVAL.replace("login]", "everything]"), "not one of"),
    (TARGETS, APPROVAL.replace("targets: [web1, press], ", ""), "names no targets"),
    (TARGETS, APPROVAL.replace("}", ", networks: [0.0.0.0/1]}"), "smaller"),
    (TARGETS, APPROVAL.replace("}", ", networks: [10.0.0.0/8]}"), "smaller"),
    (TARGETS, APPROVAL.replace("}", ", networks: [8.8.0.0/16]}"), "smaller"),
    (TARGETS, APPROVAL.replace("login]", "homes], areas: [/srv/home]"), "of their own"),
    (TARGETS, APPROVAL.replace("[services, login]", "[find]"), "networks"),
    (TARGETS, APPROVAL.replace("id: a1", "id: a1, id: a2"), "twice"),
])
def test_a_slip_of_the_pen_is_named(home, targets, approval, said):
    with pytest.raises(UsvafError, match=said):
        home(targets, approval)


def test_a_folder_that_others_can_open_is_refused(home):
    home()
    os.chmod(home.place, 0o750)
    with pytest.raises(UsvafError, match="chmod 700"):
        config.load(home.place)


def test_a_folder_behind_a_link_is_refused(home, tmp_path):
    home()
    (tmp_path / "link").symlink_to(home.place)
    with pytest.raises(UsvafError):
        config.load(tmp_path / "link")


def test_a_switch_of_the_tests_is_no_switch_of_the_owner(home):
    """`_practice` sends signed requests to another address. Only a test may do that."""
    with pytest.raises(UsvafError, match="tests"):
        home(TARGETS.replace("at: 192.0.2.10}", "at: 192.0.2.10, options: {_practice: 'http://192.0.2.7'}}"))
