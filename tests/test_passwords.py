"""The makers' first passwords: every rule that keeps this from becoming a guessing machine has a test that fails without it.

The servers here are small stand-ins on 127.24.0.x. The real programs that this was tried on are named in checks/passwords/adapter.yaml."""

import argparse
import contextlib
import dataclasses
import datetime as dt
import json
import os
import re
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from usvaf import audit, cli, config, engine, outside, passwords, vault
from usvaf.asking.line import Closed
from usvaf.audit import AuditLog
from usvaf.passwords import ways
from usvaf.signing import Signer
from usvaf.util import Denied, UsvafError, now

HOST = "127.24.0.40"
APPROVAL = "{id: a1, by: Owner, from: 2026-12-01, until: 2027-02-01, targets: [box], networks: [127.24.0.0/24], may: [services, default-passwords]}"
SPOT = ways.Spot({"over": "ssh"}, 22, False, "")


@pytest.fixture(autouse=True)
def quick(monkeypatch):
    monkeypatch.setattr(passwords, "PAUSE", 0)
    monkeypatch.setattr(passwords, "now", lambda: dt.datetime(2026, 12, 25, 12, tzinfo=dt.timezone.utc))


@pytest.fixture
def place(tmp_path, monkeypatch):
    """A folder of the owner with one system. `place.at` is the moment, for approvals and for the log."""
    home = tmp_path / "home"
    config.make(home)
    signer = Signer(Ed25519PrivateKey.generate())

    class Place:
        at = dt.datetime(2026, 12, 25, 12, tzinfo=dt.timezone.utc)
        folder, path = home, home / "log" / "log.jsonl"

        def settings(self, *approvals, target=f"{{name: box, classes: [cumulus], at: {HOST}}}", more=""):
            (home / "targets.yaml").write_text(f"targets:\n  - {target}\n{more}")
            (home / "approvals.yaml").write_text("approvals:\n" + "".join(f"  - {a}\n" for a in approvals or [APPROVAL]))
            return config.load(home)

        def log(self):
            return AuditLog(self.path, signer)
    place = Place()
    for module in (passwords, passwords.policy, config):
        monkeypatch.setattr(module, "now", lambda: place.at)
    monkeypatch.setattr(audit, "iso", lambda moment=None: (moment or place.at).strftime("%Y-%m-%dT%H:%M:%SZ"))
    return place


@pytest.fixture
def sent(monkeypatch):
    """Every way answers what `sent.says` holds, and `sent` lists what went out."""
    class Sent(list):
        says = ways.Answer("refused")
        ready = ways.READY
    sent = Sent()

    def send(address, at, spot, account, password):
        sent.append((address, spot.over, account, password))
        return sent.says(account, password) if callable(sent.says) else sent.says
    monkeypatch.setattr(ways, "WAYS", {name: ways.Way(lambda *a: sent.ready, send) for name in ways.WAYS})
    return sent


def seen(*open_ports, answers=()):
    return {"ports": [{"port": port, "state": "open"} for port in open_ports], "answers": list(answers)}


def answered(service, port, **fields):
    return {"service": service, "port": port, "state": "answered", "fields": fields}


def look(place, settings, found=None, name="box", attended=True, log=None):
    target = settings.targets[name]
    return passwords.look(settings, target, target.at, found or seen(22), log or place.log(), "r1", attended)


# ---- who may


def test_only_an_approval_that_says_it_for_this_very_system(place, sent):
    settings = place.settings(APPROVAL.replace(", default-passwords", ""))
    with pytest.raises(Denied, match="says `default-passwords`"):
        passwords.allowed(settings, settings.targets["box"], True)
    settings = place.settings(APPROVAL, more=f"  - {{name: other, classes: [cumulus], at: {HOST}}}\n")
    assert passwords.allowed(settings, settings.targets["box"], True).id == "a1"
    with pytest.raises(Denied, match="nobody has allowed anything on other"):
        passwords.allowed(settings, settings.targets["other"], True)
    place.at += dt.timedelta(days=60)
    with pytest.raises(Denied, match="ended on"):
        passwords.allowed(settings, settings.targets["box"], True)


@pytest.mark.parametrize("target", ["classes: [cumulus], tags: [ot]", "classes: [cumulus], tags: [semi]", "classes: [cumulus, ad]", "classes: [openldap]", "classes: [freeipa]", "classes: [kdc]",
                                    "classes: [cumulus], tags: [central-login]"])
def test_no_machine_and_no_directory_even_when_it_is_approved(place, target):
    settings = place.settings(APPROVAL.replace("may:", "sensitive: Plant manager, may:"), target=f"{{name: box, at: {HOST}, {target}}}")
    with pytest.raises(Denied) as told:
        passwords.allowed(settings, settings.targets["box"], True)
    assert told.value.code in ("sensitive", "directory")


@pytest.mark.parametrize("found", [seen(22, 389), seen(22, 88), seen(22, 3268), seen(22, answers=[answered("ldap", 1389)])])
def test_a_directory_that_nobody_named_is_seen_by_its_ports(place, sent, found):
    with pytest.raises(Denied, match="a directory answers"):
        look(place, place.settings(), found)
    assert not sent


def test_without_a_person_only_when_the_approval_says_so(place, sent):
    assert "nobody sits at the terminal" in look(place, place.settings(), attended=False)[0]["note"] and not sent
    assert look(place, place.settings(APPROVAL.replace("may:", "unattended: true, may:")), attended=False)[0]["state"] == "refused" and sent
    with pytest.raises(UsvafError, match="only has a meaning"):
        place.settings(APPROVAL.replace("may:", "unattended: true, may:").replace(", default-passwords", ""))


def test_a_run_is_unattended_unless_somebody_says_otherwise():
    assert engine.Run.__init__.__kwdefaults__["attended"] is False


@pytest.mark.parametrize("what,why", [("stop", "everything is stopped"), ("end", "ended on")])
def test_a_stop_and_the_end_of_the_approval_count_between_two_tries(place, sent, what, why):
    settings = place.settings()

    def says(account, password):
        if what == "stop":
            (place.folder / "STOP").touch()
        else:
            place.at += dt.timedelta(days=60)
        return ways.Answer("refused")
    sent.says = says
    row, = look(place, settings)
    assert len(sent) == 1 and why in row["note"] and row["tried"] == 1


def test_the_command_wants_a_name(tmp_path, monkeypatch, capsys):
    if os.geteuid() == 0:
        pytest.skip("the command refuses root")
    home = tmp_path / "home"
    run = lambda *words: cli.main(["--home", str(home), *words])  # noqa: E731
    run("target", "add", "box", HOST, "--class", "cumulus")
    assert run("approve", "box", "--may", "default-passwords") == 2 and "--by NAME" in capsys.readouterr().err
    assert run("approve", "box", "--may", "default-passwords", "--by", "Owner", "--unattended") == 0
    approval, = config.load(home).approvals
    assert approval.unattended and approval.may == {"default-passwords"}
    assert run("approve", "box") == 0 and "default-passwords" not in config.load(home).approvals[1].may       # never without being asked for


# ---- the list


def test_the_list_keeps_its_rules():
    many = passwords.published()
    assert 10 <= len({pair.says for product in many for pair in product.pairs}) and len(many) >= 20
    for product in many:
        accounts = [pair.account.lower() for pair in product.pairs]
        assert all(accounts.count(name) <= 2 for name in accounts) and len(accounts) <= 5
        assert all(re.match(r"https://[\w.-]+\.\w+/\S+$", pair.says) for pair in product.pairs)
        assert not product.classes & passwords.DIRECTORIES
        assert all(way["over"] != "basic" or way["proof"] for way in product.ways)


@pytest.mark.parametrize("change,why", [
    ({"pairs": [{"account": "a", "password": str(n), "says": "https://maker.example/a"} for n in range(3)]}, "more than 2"),
    ({"pairs": [{"account": "EXAMPLE\\a", "password": "a", "says": "https://maker.example/a"}]}, "local to a device"),
    ({"pairs": [{"account": "a@corp.example", "password": "a", "says": "https://maker.example/a"}]}, "local to a device"),
    ({"classes": ["openldap"]}, "local to a device"),
    ({"pairs": [{"account": "a", "password": "a", "says": "somebody told me"}]}, "page of its maker"),
    ({"ways": [{"over": "telnet", "ports": [23]}]}, "page of its maker")])
def test_an_entry_that_breaks_a_rule_is_refused(change, why):
    row = {"product": "X", "classes": ["x"], "ways": [{"over": "ssh", "ports": [22]}], "pairs": [{"account": "a", "password": "a", "says": "https://maker.example/a"}]}
    assert passwords._product(row)
    with pytest.raises(ValueError, match=why):
        passwords._product({**row, **change})


def test_nobody_can_bring_a_list(place, sent, monkeypatch):
    """No option of the command, no field of a target, no file and no variable leads to another list."""
    words, todo = [], [cli._parser()]
    while todo:
        for action in todo.pop()._actions:
            words += action.option_strings
            if isinstance(action, argparse._SubParsersAction):
                todo += action.choices.values()
    assert not [word for word in words if re.search(r"password|wordlist|pairs|user-?list", word)]
    before = passwords.published()
    for name in ("published.yaml", "passwords.yaml"):
        (place.folder / name).write_text("- {product: Mine, classes: [cumulus], ways: [{over: ssh, ports: [22]}], pairs: [{account: x, password: own-word, says: 'https://x.example/'}]}")
    monkeypatch.setenv("USVAF_PASSWORDS", str(place.folder / "passwords.yaml"))
    passwords.published.cache_clear()
    settings = place.settings(target=f"{{name: box, classes: [cumulus], at: {HOST}, options: {{passwords: [own-word], pairs: own-word, password: own-word}}}}")
    look(place, settings)
    assert [p.name for p in passwords.published()] == [p.name for p in before] and "own-word" not in str(list(sent)) and len(sent) == 2


def test_only_products_that_were_named_or_seen():
    target = config.Target("box", ("server",), HOST)
    assert passwords.fitting(target, seen(22, 80)) == []
    assert [p.name for p in passwords.fitting(target, seen(answers=[answered("web", 9000, title="x", server="MinIO")]))] == ["MinIO"]
    assert [p.name for p in passwords.fitting(target, seen(answers=[answered("console", 443, product="Dell iDRAC")]))] == ["Dell iDRAC"]
    assert passwords.fitting(target, seen(answers=[answered("console", 443, product="HPE iLO")])) == []


# ---- the caps


def test_two_for_an_account_in_a_day_whatever_the_run(place, sent):
    settings = place.settings()
    assert look(place, settings)[0]["state"] == "refused" and len(sent) == 2
    again, = look(place, settings)
    assert len(sent) == 2 and again["state"] == "not tried" and "within 24 hours" in again["note"]
    place.at += dt.timedelta(hours=23)
    look(place, settings)
    assert len(sent) == 2
    place.at += dt.timedelta(hours=2)
    look(place, settings)
    assert len(sent) == 4


def test_the_same_address_under_another_name_is_the_same_system(place, sent):
    settings = place.settings(APPROVAL.replace("[box]", "[box, twin]"), more=f"  - {{name: twin, classes: [cumulus], at: {HOST}}}\n")
    look(place, settings)
    place.at += dt.timedelta(hours=2)       # so that only the cap of the system can stop it
    assert "within 24 hours" in look(place, settings, name="twin")[0]["note"] and len(sent) == 2


def test_five_for_a_system_in_a_day(place, sent):
    settings = place.settings(target=f"{{name: box, classes: [cumulus, grafana, tomcat, rabbitmq, minio], at: {HOST}}}")
    rows = look(place, settings, seen(22, 3000, 8080, 15672, 9000))
    assert len(sent) == 5 and sum("5 tries were made here" in row["note"] for row in rows) == 1


def test_two_for_one_name_on_all_systems_in_an_hour(place, sent):
    names = ["box", "b2", "b3"]
    settings = place.settings(APPROVAL.replace("[box]", str(names)), target=f"{{name: box, classes: [grafana], at: {HOST}}}",
                              more="".join(f"  - {{name: {name}, classes: [{kind}], at: 127.24.0.{50 + n}}}\n" for n, (name, kind) in enumerate([("b2", "harbor"), ("b3", "zabbix")])))
    found = seen(3000, 443)
    assert [look(place, settings, found, name=name)[0]["state"] for name in names] == ["refused", "refused", "not tried"] and len(sent) == 2       # `Admin` is the same name as `admin`
    place.at += dt.timedelta(minutes=61)
    assert look(place, settings, found, name="b3")[0]["state"] == "refused"


def test_the_try_stands_in_the_log_before_it_is_made(place, sent):
    """The program dies in the middle of a try. The next run counts that try."""
    def die(account, password):
        assert json.loads(place.path.read_text().splitlines()[-1])["event"] == passwords.EVENT
        raise KeyboardInterrupt
    settings, sent.says = place.settings(), die
    for _ in range(4):
        with contextlib.suppress(KeyboardInterrupt):
            look(place, settings)
    assert len(sent) == 2


@pytest.mark.parametrize("harm", ["changed", "gone", "cut", "changed with a new hash", "end changed with a new hash"])
def test_no_try_when_the_log_cannot_be_read(place, sent, harm):
    settings, log = place.settings(), place.log()
    for n in range(3):
        log.write("something", detail={"n": n})
    lines = place.path.read_text().splitlines(keepends=True)
    if harm == "changed":
        lines[0] = lines[0].replace('"n":0', '"n":7')
    if "new hash" in harm:
        which = -1 if harm.startswith("end") else 0
        entry = json.loads(lines[which])
        entry["detail"], signature, _ = {"n": 7}, entry.pop("signature"), entry.pop("hash")
        lines[which] = json.dumps({**entry, "hash": audit.digest(entry), "signature": signature}, sort_keys=True, separators=(",", ":")) + "\n"
    place.path.write_text("".join(lines[1:] if harm == "gone" else lines[:-1] if harm == "cut" else lines))
    with pytest.raises(UsvafError) as told:
        look(place, settings, log=log)
    assert told.value.code == "audit_integrity" and not sent


def test_no_try_when_the_log_cannot_be_written(place, sent):
    log = place.log()
    log.close()
    with pytest.raises(UsvafError):
        look(place, place.settings(), log=log)
    assert not sent


def test_one_at_a_time(place, sent, monkeypatch):
    """Four systems at once, as in a scan. The pause belongs to the turn."""
    now_in, most = [], []
    monkeypatch.setattr(passwords, "PAUSE", 0.05)

    def says(account, password):
        now_in.append(1)
        most.append(len(now_in))
        threading.Event().wait(0.05)
        now_in.pop()
        return ways.Answer("refused")
    sent.says = says
    kinds = ["cumulus", "raritan", "powervault", "flashsystem"]
    settings = place.settings(APPROVAL.replace("[box]", "[box, b1, b2, b3]"), more="".join(f"  - {{name: b{n}, classes: [{kinds[n]}], at: 127.24.0.{60 + n}}}\n" for n in (1, 2, 3)))
    log = place.log()
    crowd = [threading.Thread(target=look, args=(place, settings), kwargs={"name": name, "log": log}) for name in ("box", "b1", "b2", "b3")]
    [one.start() for one in crowd]
    [one.join() for one in crowd]
    assert len(most) == 5 and max(most) == 1


# ---- when it stops


def test_the_first_success_ends_it_for_the_account(place, sent):
    sent.says = ways.Answer("accepted")
    row, = look(place, place.settings())
    assert len(sent) == 1 and row["state"] == "accepted" and row["tried"] == 1


def test_a_success_for_one_account_does_not_hide_the_others(place, sent):
    sent.says = ways.Answer("accepted")
    rows = look(place, place.settings(target=f"{{name: box, classes: [cumulus, grafana], at: {HOST}}}"), seen(22, 3000))
    assert [row["state"] for row in rows] == ["accepted", "accepted"]


@pytest.mark.parametrize("says", [ways.Answer("unclear", "it speaks of a lock"), "broken"])
def test_any_sign_of_a_lock_ends_it_for_the_system(place, sent, says):
    def broken(account, password):
        raise Closed("hung up")
    sent.says = broken if says == "broken" else says
    rows = look(place, place.settings(target=f"{{name: box, classes: [cumulus, grafana, minio], at: {HOST}}}"), seen(22, 3000, 9000))
    assert len(sent) == 1 and [row["state"] for row in rows] == ["unclear", "not tried", "not tried"] and "stopped after" in rows[1]["note"]


def test_where_nobody_asks_for_a_password_none_is_sent_and_none_is_counted(place, sent):
    sent.ready = "SSH takes no passwords there"
    row, = look(place, place.settings())
    assert not sent and row["state"] == "not tried" and "takes no passwords" in row["note"] and not place.path.read_text().count(passwords.EVENT)
    sent.ready = ways.OPEN
    row, = look(place, place.settings())
    assert not sent and row["state"] == "accepted" and "without any password" in passwords.told(row)


# ---- what is said


def verdict(rows):
    adapter = engine.adapters()["passwords"]
    from usvaf.judging import Judge, about
    from usvaf.truth import decide
    with Judge(adapter) as judge:
        got = judge.judge(about("box", ["cumulus"], [], now(), places=[], ports=[], elsewhere=[]), passwords.raw_answers(rows), set())["checks"]["PWD-FIRST"]
    return decide(got["opinions"], got["gaps"], grade="real", empty="na")


def test_a_refusal_is_good_for_what_was_tried_and_no_more(place, sent):
    settings = place.settings()
    rows = look(place, settings)
    assert verdict(rows).verdict == "pass" and passwords.told(rows[0]).startswith("refused: 2 of 2 published for it; release 4.2 and later, release 4.1 and before")
    place.at += dt.timedelta(hours=25)

    def second(account, password):
        return ways.Answer("refused") if len(sent) % 2 else ways.Answer("unclear", "x")
    sent.says = second
    assert verdict(look(place, settings)).verdict == "not proved"
    assert verdict(look(place, settings)).verdict == "not proved"       # the cap
    place.at += dt.timedelta(hours=25)
    sent.says = ways.Answer("accepted")
    bad = verdict(look(place, settings))
    assert bad.verdict == "fail" and "cumulus" in bad.bad[0].object and bad.bad[0].object.endswith("/22")


def test_a_refusal_over_a_way_that_only_a_stand_in_knows_is_no_pass(place, sent):
    rows = look(place, place.settings(target=f"{{name: box, classes: [idrac], at: {HOST}}}"), seen(443))
    assert rows[0]["state"] == "refused" and verdict(rows).verdict == "not proved"


# ---- the ways, against small stand-ins


@pytest.fixture
def server():
    """`server(answer)` starts one: answer(method, path, headers, body) gives (status, headers, body). `server.got` lists what came."""
    running = []

    def start(answer):
        got = []

        class Handler(BaseHTTPRequestHandler):
            def do(self):
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                got.append((self.command, self.path, dict(self.headers), body))
                status, headers, text = answer(self.command, self.path, self.headers, body)
                self.send_response(status)
                for name, value in headers:
                    self.send_header(name, value)
                self.send_header("Content-Length", str(len(text)))
                self.end_headers()
                self.wfile.write(text)
            do_GET = do_POST = do_DELETE = do

            def log_message(self, *a):
                pass
        web = ThreadingHTTPServer((HOST, 0), Handler)
        running.append(web)
        threading.Thread(target=web.serve_forever, args=(0.02,), daemon=True).start()
        return web.server_port, got
    yield start
    for web in running:
        web.shutdown()
        web.server_close()


def go(name, port, password=None):
    product = next(p for p in passwords.published() if p.name == name)
    spot, pair = ways.Spot(product.ways[0], port, False, ""), product.pairs[0]
    way = ways.WAYS[spot.over]
    assert way.ready(HOST, HOST, spot, pair.account) == ways.READY
    return way.send(HOST, HOST, spot, pair.account, pair.password if password is None else password)


def test_redfish_signs_in_and_out_and_does_nothing_else(server):
    place = "/redfish/v1/SessionService/Sessions/7"

    def bmc(method, path, headers, body):
        if method == "GET":
            return 200, [], b'{"RedfishVersion": "1.17.0"}'
        if method == "DELETE":
            return (204 if path == place and headers["X-Auth-Token"] == "t0k" else 401), [], b""
        return (201, [("X-Auth-Token", "t0k"), ("Location", place)], b"{}") if json.loads(body) == {"UserName": "root", "Password": "calvin"} else (401, [], b"{}")
    port, got = server(bmc)
    assert go("Dell iDRAC", port) == ("accepted", "")
    assert [(m, p) for m, p, *_ in got] == [("GET", "/redfish/v1/"), ("POST", "/redfish/v1/SessionService/Sessions"), ("DELETE", place)]
    assert go("Dell iDRAC", port, "other") == ("refused", "")


def test_what_is_sent_is_told_before(server):
    """The list of `usvaf admin questions` against what really arrived."""
    assert set(ways.SENDS) == set(ways.WAYS)
    port, got = server(lambda method, path, headers, _: (200, [], b'"login":"admin"') if "Authorization" in headers else (401, [], b""))
    go("Grafana", port)
    way = next(p for p in passwords.published() if p.name == "Grafana").ways[0]
    assert [line.partition(",")[0] for line in passwords.sends(way)] == [f"{m} {p}" for m, p, *_ in got] == ["GET /api/user"] * 2
    port, got = server(lambda method, *_: (200, [], b'{"RedfishVersion": "1.1"}') if method == "GET" else (401, [], b""))
    go("OpenBMC", port)
    assert all(any(line.startswith(f"{m} {p}") for line in ways.SENDS["redfish"]) for m, p, *_ in got)


def test_one_address_is_one_address_however_it_is_written(place, sent):
    settings, log = place.settings(), place.log()
    ledger = passwords.Ledger(log, "r1")
    target, approval = settings.targets["box"], settings.approvals[0]
    other = dataclasses.replace(target, name="twin")
    for number in range(passwords.PER_TARGET):
        assert ledger.take(target, HOST, approval, f"user{number}", SPOT, "x") == ""
    assert "more are never made" in ledger.take(other, f"::ffff:{HOST}", approval, "root", SPOT, "x") and "more are never made" in ledger.take(other, "::ffff:7f18:28", approval, "root", SPOT, "x")
    assert ledger.take(other, "127.24.0.41", approval, "root", SPOT, "x") == ""


def test_an_approval_that_somebody_ends_stops_the_next_try(place, sent):
    """`usvaf approve --end` runs in another terminal. The run holds the approvals from its beginning, so it has to look again."""
    settings = place.settings()

    def end(account, password):
        place.settings(APPROVAL.replace("until: 2027-02-01", "until: 2026-12-25"))       # this is what --end does
        return ways.Answer("refused")
    sent.says = end
    rows = look(place, settings)
    assert len(sent) == 1 and "ended on" in rows[-1]["note"] + rows[0]["note"]


def test_a_session_that_leads_elsewhere_is_not_followed(server):
    port, got = server(lambda method, *_: (200, [], b'{"RedfishVersion": "1.1"}') if method == "GET" else (201, [("X-Auth-Token", "t"), ("Location", "http://192.0.2.1/redfish/v1/Systems/1")], b""))
    assert go("OpenBMC", port) == ("accepted", ways.NOT_CLOSED) and [m for m, *_ in got] == ["GET", "POST"]


@pytest.mark.parametrize("status,body,state", [
    (200, b'{"login":"admin"}', "accepted"), (401, b"no", "refused"), (200, b"<html>Sign in</html>", "unclear"), (302, b"", "unclear"), (500, b"", "unclear"), (403, b"", "unclear"),
    (429, b"", "unclear"), (401, b"account is locked", "unclear"), (401, b"too many failed attempts", "unclear"), (403, b"your address is blocked", "unclear")])
def test_only_a_clear_yes_is_a_yes(server, status, body, state):
    port, _ = server(lambda method, path, headers, _: (status, [], body) if "Authorization" in headers else (401, [], b""))
    assert go("Grafana", port).state == state


def test_a_page_that_is_open_to_all_is_no_success(server):
    port, got = server(lambda *_: (200, [], b'{"login":"admin"}'))
    spot = ways.Spot(next(p for p in passwords.published() if p.name == "Grafana").ways[0], port, False, "")
    assert "does not ask" in ways._basic_ready(HOST, HOST, spot, "admin")


def test_cloudstack_and_zabbix_end_their_sessions(server):
    def cloud(method, path, headers, body):
        if "listCapabilities" in path:
            return 401, [], b'{"listcapabilitiesresponse":{"errorcode":401}}'
        if "logout" in path:
            return (200 if "sessionkey=k%2B1" in path and "JSESSIONID=j1" in headers["Cookie"] else 401), [], b""
        return (200, [("Set-Cookie", "JSESSIONID=j1; Path=/client; HttpOnly"), ("Set-Cookie", "sessionkey=k; Path=/")], b'{"loginresponse":{"sessionkey":"k+1"}}') if b"password=password" in body else (531, [], b"Failed to authenticate user")
    port, got = server(cloud)
    assert go("Apache CloudStack", port) == ("accepted", "") and "logout" in got[-1][1]
    assert go("Apache CloudStack", port, "other") == ("refused", "")

    def zabbix(method, path, headers, body):
        ask = json.loads(body)
        good = ask["params"] and ask["params"].get("password") == "zabbix"
        out = {"apiinfo.version": {"result": "7.0.1"}, "user.logout": {"result": headers.get("Authorization") == "Bearer " + "a" * 32},
               "user.login": {"result": "a" * 32} if good else {"error": {"data": "Incorrect user name or password or account is temporarily blocked."}}}[ask["method"]]
        return 200, [], json.dumps(out).encode()
    port, got = server(zabbix)
    assert go("Zabbix", port) == ("accepted", "")
    assert go("Zabbix", port, "other").state == "unclear"


def test_the_password_goes_to_the_approved_address_only(place, server, monkeypatch):
    """A name in the request may be anything, the connection goes to the address. A page that sends us on is not followed."""
    port, got = server(lambda method, path, headers, _: (302, [("Location", "http://192.0.2.1/")], b"") if "Authorization" in headers else (401, [], b""))
    spot = ways.Spot({"over": "basic", "path": "/x", "proof": "x"}, port, False, "")
    assert ways._basic(HOST, "elsewhere.example", spot, "a", "b").state == "unclear" and len(got) == 1 and got[0][2]["Host"].startswith("elsewhere.example")


def test_the_password_is_in_no_report_no_log_and_no_error(place, server, monkeypatch):
    """The other side sends back everything that it got."""
    monkeypatch.setattr(outside, "look", lambda *a, **k: {"ports": [{"port": port, "state": "open"}], "answers": [answered("web", port, title="RabbitMQ Management", server="x")], "locked": True})
    seen_words = []

    def echo(method, path, headers, body):
        word = headers.get("Authorization", "")
        seen_words.append(word)
        return (401, [], b"") if not word else (599, [("X-Echo", word)], b"Harbor12345 " + word.encode())
    port, _ = server(echo)
    settings = place.settings(target=f"{{name: box, classes: [harbor], at: {HOST}, ports: {{web: {port}}}}}")
    known = {name: adapter for name, adapter in engine.adapters().items() if name in ("services", "passwords")}
    result = engine.Run(settings, place.log(), known, attended=True).go(list(settings.targets.values()))
    everything = json.dumps(result, default=str) + place.path.read_text()
    from usvaf.report import page, words
    everything += page(result) + "\n".join(words(result))
    assert any(seen_words) and "Harbor" in everything
    for word in ("Harbor12345", seen_words[-1].removeprefix("Basic ")):
        assert word and word not in everything
    assert "Harbor12345" not in repr(passwords.published())


# ---- SSH: the client is the real one, the words that it says are from OpenSSH 9.6


REFUSED = "carol@127.24.0.40: Permission denied (publickey,password)."


@pytest.mark.parametrize("said,asked,state", [
    ('Authenticated to h ([h]:22) using "password".', ["p"], "accepted"), (REFUSED, ["p"], "refused"), (REFUSED, [], "unclear"), ("Connection closed by h", ["p"], "unclear"),
    ("Received disconnect from h: 2: Too many authentication failures\n" + REFUSED, ["p"], "unclear"), ("Account locked.\n" + REFUSED, ["p"], "unclear"),
    ("", ["(a@h) Password: ", "(a@h) Current password: "], "accepted"), ("", ["(a@h) Password: ", "(a@h) New password: "], "accepted"), ("", ["(a@h) Password: ", "Verification code: "], "unclear")])
def test_what_ssh_says(monkeypatch, said, asked, state):
    calls = []

    def run(address, port, account, method, password=None):
        calls.append((method, password))
        return (REFUSED, []) if password is None else (said, asked)
    monkeypatch.setattr(ways, "_ssh_run", run)
    assert ways._ssh(HOST, HOST, SPOT, "a", "w").state == state and calls == [("none", None), ("password", "w")]       # one method, so one try


@pytest.mark.parametrize("questions,answers", [(["a@h's password: ", "a@h's password: "], ["word", ""]), (["(a@h) Password: ", "(a@h) New password: "], ["word", ""]), (["Enter a new password: "], [""]),
                                               (["(a@h) One-time code: "], [""]), (["Enter a@h's old password: "], [""])])
def test_the_helper_answers_once_and_never_sets_a_new_password(tmp_path, questions, answers):
    helper = tmp_path / "helper"
    helper.write_text(ways.HELPER)
    helper.chmod(0o700)
    (tmp_path / "word").write_text("word\n")
    for question, wanted in zip(questions, answers):
        # the shell in between is what `ssh` is otherwise: the helper ends it when it does not answer
        done = subprocess.run(["sh", "-c", '"$0" "$1"; echo still here', str(helper), question], capture_output=True, text=True)
        assert done.stdout == ("word\nstill here\n" if wanted else "")


def test_ssh_asks_for_no_session(monkeypatch):
    seen_argv = []

    class Stop(Exception):
        pass

    def popen(argv, **more):
        seen_argv.append((argv, more["env"]))
        raise Stop
    monkeypatch.setattr(ways.subprocess, "Popen", popen)
    with pytest.raises(Stop):
        ways._ssh_run(HOST, 22, "a", "password", "very-public")
    argv, env = seen_argv[0]
    assert "-N" in argv and argv[-2:] == ["--", HOST] and "very-public" not in str(argv) + str(env)
    assert "NumberOfPasswordPrompts=1" in argv and "ConnectionAttempts=1" in argv and "PubkeyAuthentication=no" in argv


def test_snmp_silence_is_no_no(monkeypatch, place):
    from usvaf.asking.line import Silent

    def silent(*a, **k):
        raise Silent("x")
    monkeypatch.setattr(ways, "read_one", silent)
    assert ways._snmp(HOST, HOST, ways.Spot({"over": "snmp"}, 161, False, ""), "x", "private").state == "unclear"
    target = config.Target("ups", ("apc",), HOST)
    product = next(p for p in passwords.published() if p.ways[0]["over"] == "snmp")
    assert passwords.spots(target, seen(), product) == [] and [pair.password for pair in product.pairs] == ["private"]        # "public" is asked from outside


# ---- the look from outside, when packets stay without an answer


def test_a_slow_part_of_the_look_gets_its_order_once():
    code, out, why = outside._without_lock(["/bin/sh", "-c", "sleep 1.2; cat"], b"order", 10, lambda: False)
    assert (code, out, why) == (0, b"order", "")


# ---- the passphrase


@pytest.fixture
def box(tmp_path, monkeypatch):
    monkeypatch.setitem(vault.COST, "n", 2 ** 15)
    made = vault.Vault.create(tmp_path / "vault", "copper window eleven rivers")
    made.put("read", {"kind": "basic", "user": "r", "password": "pl4nted", "for": ["store"], "until": "2099-01-01"})
    made.owner()
    return made


def test_a_new_passphrase_keeps_everything_and_ends_the_old_one(box):
    sealed, signer = vault.seal(b"private", box.path.parent / "keys" / "seal.pub"), box.owner()
    box.change_passphrase("seven green ladders fall")
    with pytest.raises(UsvafError, match="wrong"):
        vault.Vault.open(box.path, "copper window eleven rivers")
    new = vault.Vault.open(box.path, "seven green ladders fall")
    assert new._content == box._content and new.unseal(sealed) == b"private" and new.owner().verifier().ok("x", "0" * 64, signer.sign("x", "0" * 64))
    assert new._head["salt"] != box._head["salt"] and sorted(p.name for p in box.path.parent.iterdir()) == ["keys", "vault"] and box.path.stat().st_mode & 0o077 == 0


@pytest.mark.parametrize("breaks", ["write", "read back", "other content", "replace"])
def test_the_old_file_stays_until_the_new_one_was_read_back(box, monkeypatch, breaks):
    before, real_open = box.path.read_bytes(), vault.Vault.open

    def fail(*a, **k):
        raise OSError("disk full")
    if breaks == "write":
        monkeypatch.setattr(vault, "write_private", fail)
    elif breaks == "read back":
        monkeypatch.setattr(vault.Vault, "open", fail)
    elif breaks == "other content":
        def less(path, words):
            other = real_open(path, words)
            other._content["credentials"] = {}
            return other
        monkeypatch.setattr(vault.Vault, "open", less)
    else:
        monkeypatch.setattr(vault.os, "replace", fail)
    with pytest.raises((OSError, UsvafError)):
        box.change_passphrase("seven green ladders fall")
    monkeypatch.undo()
    assert box.path.read_bytes() == before and not box.path.with_name("vault.new").exists()


@pytest.mark.parametrize("words,why", [("short", "at least 12"), ("copper window eleven rivers", "already")])
def test_a_weak_or_the_same_passphrase_is_refused(box, words, why):
    with pytest.raises(UsvafError, match=why):
        box.change_passphrase(words)


def test_the_command_changes_it(box, tmp_path, monkeypatch, capsys):
    if os.geteuid() == 0:
        pytest.skip("the command refuses root")
    tmp_path.chmod(0o700)

    def fd(text):
        read, write = os.pipe()
        os.write(write, text.encode() + b"\n")
        os.close(write)
        return str(read)
    old, new = "copper window eleven rivers", "seven green ladders fall"
    assert cli.main(["--home", str(tmp_path), "--passphrase-fd", fd("wrong words here now"), "credential", "passphrase", "--new-fd", fd(new)]) == 2
    assert cli.main(["--home", str(tmp_path), "--passphrase-fd", fd(old), "credential", "passphrase", "--new-fd", fd(new)]) == 0
    assert vault.Vault.open(tmp_path / "vault", new) and "passphrase changed" in (tmp_path / "log" / "log.jsonl").read_text()
    assert new not in (tmp_path / "log" / "log.jsonl").read_text() + capsys.readouterr().out
