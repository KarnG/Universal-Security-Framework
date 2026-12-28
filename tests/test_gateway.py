"""The gateway against real servers: only listed lines go out, only to the approved address, only with the right key."""

import json
import socket
import subprocess
import threading
import time
from dataclasses import replace

import pytest
import real

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from usvaf import config, policy, vault
from usvaf.audit import AuditLog
from usvaf.gateway import Gateway, follow_link
from usvaf.manifest import build
from usvaf.signing import Signer
from usvaf.util import Denied, UsvafError

HEAD = {"adapter": "sample", "title": "Sample", "for": ["sample"], "pages": "none", "checks": {}}
SHELL = build({**HEAD, "over": "ssh", "sign_in": ["key"], "calm": {"per_second": 1000, "seconds": 3},
               "values": {"user": {"of": "name", "first": "a-z_", "chars": "a-z0-9_-", "most": 32}},
               "ask": {"accounts": {"ask": "getent passwd", "as": "passwd"}, "who": {"ask": "id <user>", "each": "accounts"}, "gone": "no-such-program --list", "nothing": "getent passwd nobody-of-this-name",
                       "root": {"ask": "id -u", "root": True}, "slow": "sleep 30", "much": "head -c 60000000 /dev/zero", "words": "printenv LC_ALL PATH", "odd": "echo 'a  b;c'"}}, "", {})
PAGES = {"rows": "records", "next": "next", "count": "total"}
WEB = build({**HEAD, "over": "rest", "sign_in": ["basic", "bearer", "session", "signed", "header"], "pages": PAGES, "calm": {"per_second": 1000, "seconds": 2, "stop_after": 3},
             "session": {"begin": "/login", "send": "api-token", "get": "x-auth-token", "end": "/logout"},
             "ask": {"shares": "/shares?fields=name", "forbidden": "/forbidden", "missing": "/missing", "moved": "/moved", "slow": "/slow", "error": "/error", "drip": "/drip"}}, "", {})
DIRECTORY = build({**HEAD, "over": "ldap", "sign_in": ["bind"], "calm": {"per_second": 1000, "seconds": 10},
                   "ask": {"people": "ldap:///dc=corp,dc=example?uid,uidNumber,userPassword?sub?(objectClass=posixAccount)", "closed": "ldap:///ou=closed,dc=corp,dc=example?ou?base?(objectClass=*)",
                           "root": "ldap:///?namingContexts?base?(objectClass=*)"}}, "", {})
WORDS = "copper window eleven rivers"


@pytest.fixture
def world(tmp_path, monkeypatch):
    """A gateway with one target, `box`, and whatever credential the test gives it."""
    monkeypatch.setitem(vault.COST, "n", 2 ** 15)
    place = tmp_path / "usvaf"
    config.make(place)
    box = vault.Vault.create(place / "vault", WORDS)
    log = AuditLog(place / "log" / "log", Signer(Ed25519PrivateKey.generate()))
    made = []

    def make(kind, port, credential, pin="", *, may="login", found=None, **more):
        target = config.Target("box", ("sample",), "localhost", {kind.over: port}, login="cred", **more)
        (place / "targets.yaml").write_text("targets: [{name: box, classes: [sample], at: localhost}]")
        (place / "approvals.yaml").write_text(f"approvals:\n  - {{id: a1, by: Owner, from: 2020-01-01, until: 2020-12-01, targets: [box], networks: [127.0.0.1], may: [{may}]}}\n".replace("2020-01-01", policy.now().strftime("%Y-01-01")).replace("2020-12-01", policy.now().strftime("%Y-12-31T23:59:59")))
        settings = config.load(place)
        settings = replace(settings, targets={"box": target})
        box.put("cred", {"for": ["box"], "until": "2099-01-01", **({"pins": {f"box/{kind.over}": pin}} if pin else {}), **credential})
        gateway = Gateway(settings, log, "run1", box, lambda name: found or ["127.0.0.1"])
        made.append(gateway)
        return gateway, target
    make.place, make.log = place, log
    yield make
    for gateway in made:
        gateway.close()


def logged(world, event):
    return [row for row in world.log.tail() if row["event"] == event]


# ---- SSH ----


@pytest.fixture(scope="module")
def ssh_server(tmp_path_factory):
    if not real.SSHD:
        pytest.skip("no sshd here")
    with real.sshd(tmp_path_factory.mktemp("sshd")) as server:
        yield server


@pytest.fixture
def shell(world, ssh_server):
    port, pin, key = ssh_server
    gateway, target = world(SHELL, port, {"kind": "key", "user": real.ME, "private_key": key}, pin)
    with gateway.session(target, SHELL) as session:
        yield session


def test_a_command_comes_back_with_its_answer(shell, world):
    out = shell.ask("accounts", ["getent passwd"])["getent passwd"]
    assert out["state"] == "ok" and out["bodies"][0].startswith("root:")
    assert logged(world, "ask")[-1]["lines"] == ["getent passwd"] and logged(world, "ask")[-1]["approval"] == "a1"


@pytest.mark.parametrize("name,state", [("gone", "absent"), ("nothing", "ended"), ("slow", "failed"), ("words", "ok"), ("odd", "ok")])
def test_what_happened_to_a_command(shell, name, state):
    line = shell.adapter.questions[name].line
    out = shell.ask(name, [line])[line]
    assert out["state"] == state, out
    if name == "words":
        assert out["bodies"] == ["C\n/usr/sbin:/usr/bin:/sbin:/bin\n"]
    if name == "odd":
        assert out["bodies"] == ["a  b;c\n"]


def test_endless_output_is_cut(shell):
    line = shell.adapter.questions["much"].line
    out = shell.ask("much", [line])[line]
    assert out["cut"] and len(out["bodies"][0]) == 50_000_000


@pytest.mark.parametrize("line", ["id root; id", "id root\nid", "id $(id)", "id -u", "id ", "id", "getent passwd", "id ../x", "id a b", "id Root", "rm -rf x"])
def test_a_line_that_is_not_in_the_list_is_never_sent(shell, world, line):
    with pytest.raises(Denied):
        shell.ask("who", [line])
    assert logged(world, "refused")


def test_the_stop_file_and_the_end_of_an_approval_work_in_the_middle(shell, world, monkeypatch):
    (world.place / policy.STOP).touch()
    with pytest.raises(Denied, match="stopped"):
        shell.ask("accounts", ["getent passwd"])
    (world.place / policy.STOP).unlink()
    later = policy.now().replace(year=policy.now().year + 1)
    monkeypatch.setattr(policy, "now", lambda: later)
    with pytest.raises(Denied, match="ended on"):
        shell.ask("accounts", ["getent passwd"])


def test_another_host_key_is_refused_before_anything_is_sent(world, ssh_server):
    port, pin, key = ssh_server
    for wrong in ("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI" + "B" * 43, ""):
        gateway, target = world(SHELL, port, {"kind": "key", "user": real.ME, "private_key": key}, wrong)
        with pytest.raises(UsvafError) as told:
            gateway.session(target, SHELL)
        assert told.value.code in ("other_key", "no_pin")


def test_a_key_that_the_server_does_not_know(world, ssh_server, tmp_path):
    import subprocess
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(tmp_path / "k")], check=True)
    port, pin, _ = ssh_server
    gateway, target = world(SHELL, port, {"kind": "key", "user": real.ME, "private_key": (tmp_path / "k").read_text()}, pin)
    with pytest.raises(UsvafError, match="did not accept"):
        gateway.session(target, SHELL)
    assert logged(world, "not signed in")[-1]["outcome"] == "sign_in_refused"


def test_sudo_without_rights_is_said_as_such(world, ssh_server):
    port, pin, key = ssh_server
    gateway, target = world(SHELL, port, {"kind": "key", "user": real.ME, "private_key": key}, pin, root=True)
    with gateway.session(target, SHELL) as session:
        said = session.ask("root", ["id -u"])["id -u"]["state"]
    allowed = subprocess.run(["sudo", "-n", "id", "-u"], capture_output=True, check=False).returncode == 0      # whoever runs the tests may have the right
    assert said == "ok" if allowed else said in ("refused", "absent")


def test_nothing_of_the_key_stays_on_the_disk(world, ssh_server):
    port, pin, key = ssh_server
    gateway, target = world(SHELL, port, {"kind": "key", "user": real.ME, "private_key": key}, pin)
    with gateway.session(target, SHELL) as session:
        folder = session._link.folder
        assert not any(b"PRIVATE" in p.read_bytes() for p in folder.iterdir() if p.is_file())
    assert not folder.exists()


def test_one_computer_behind_another(world, ssh_server, tmp_path):
    """The web server is only asked through the SSH server. The jump host needs its own approval and key."""
    port, pin, key = ssh_server
    with real.https(tmp_path, lambda h: (200, {}, {"records": [], "total": 0})) as (web, web_pin, _):
        gateway, target = world(WEB, web, {"kind": "basic", "user": "u", "password": "p"}, web_pin, via="jump")
        jump = config.Target("jump", ("linux",), "localhost", {"ssh": port}, login="jumpkey")
        gateway.config.targets["jump"] = jump
        gateway._vault.put("jumpkey", {"kind": "key", "user": real.ME, "private_key": key, "for": ["jump"], "until": "2099-01-01", "pins": {"jump/ssh": pin}})
        with pytest.raises(Denied, match="nobody has allowed"):
            gateway.session(target, WEB)
        gateway.config = replace(gateway.config, approvals=(replace(gateway.config.approvals[0], targets=("box", "jump")),))
        with gateway.session(target, WEB) as session:
            assert session.ask("shares", ["/shares?fields=name"])["/shares?fields=name"]["state"] == "ok"


# ---- HTTPS ----


def replies(handler):
    path = handler.path.partition("?")[0]
    if path == "/login":
        return (200, {"x-auth-token": "t0ken"}, "") if handler.headers.get("api-token") == "pl4nted" else (401, {}, "")
    if path == "/shares":
        if "page=2" in handler.path:
            return 200, {}, {"records": [{"name": "b"}], "total": 2, "next": None}
        return 200, {}, {"records": [{"name": "a"}], "total": 2, "next": "/shares?fields=name&page=2"}
    if path == "/forbidden":
        return 403, {}, "Forbidden: pl4nted"
    if path == "/moved":
        return 302, {"Location": "https://192.0.2.1/"}, ""
    if path == "/error":
        return 500, {}, "x"
    if path == "/slow":
        time.sleep(4)
        return 200, {}, "{}"
    if path == "/drip":
        handler.send_response(200)
        handler.end_headers()
        for _ in range(60):
            handler.wfile.write(b"x")
            handler.wfile.flush()
            time.sleep(0.1)
        return None
    if path == "/logout":
        return 200, {}, ""
    return 404, {}, ""


@pytest.fixture(scope="module")
def web(tmp_path_factory):
    with real.https(tmp_path_factory.mktemp("web"), replies) as server:
        yield server


BASIC = {"kind": "basic", "user": "reader", "password": "pl4nted"}


def test_states_of_answers(world, web):
    gateway, target = world(WEB, web[0], BASIC, web[1])
    with gateway.session(target, WEB) as session:
        states = {name: session.ask(name, [session.adapter.questions[name].line])[session.adapter.questions[name].line]["state"] for name in ("shares", "forbidden", "missing", "moved")}
    assert states == {"shares": "ok", "forbidden": "refused", "missing": "absent", "moved": "failed"}
    assert all(row[0] == "GET" for row in web[2])


@pytest.mark.parametrize("name", ["slow", "drip"])
def test_a_slow_answer_ends(world, web, name):
    gateway, target = world(WEB, web[0], BASIC, web[1])
    begun = time.monotonic()
    with gateway.session(target, WEB) as session:
        out = session.ask(name, [f"/{name}"])[f"/{name}"]
    assert out["state"] == "failed" and "no end after 2" in out["why"] and time.monotonic() - begun < 3.5


def test_a_target_in_trouble_is_left_alone(world, web):
    gateway, target = world(WEB, web[0], BASIC, web[1])
    before = len(web[2])
    with gateway.session(target, WEB) as session:
        for _ in range(6):
            out = session.ask("error", ["/error"])["/error"]
    assert "in a row" in out["why"] and len(web[2]) - before == 3


def test_a_session_begins_and_ends(world, web):
    gateway, target = world(WEB, web[0], {"kind": "session", "token": "pl4nted"}, web[1])
    with gateway.session(target, WEB) as session:
        assert session.ask("missing", ["/missing"])["/missing"]["state"] == "absent"
    assert web[2][-2][2].get("x-auth-token") == "t0ken" and web[2][-1][1] == "/logout"
    gateway, target = world(WEB, web[0], {"kind": "session", "token": "wrong"}, web[1])
    with pytest.raises(UsvafError, match="did not accept"):
        gateway.session(target, WEB)


@pytest.mark.parametrize("session, begin, later", [
    ({"begin": "/api/session", "send": "basic", "get": "body", "use": "vmware-api-session-id", "end": "/api/session", "end_with": "DELETE"}, ("Authorization", "Basic cmVhZGVyOnBsNG50ZWQ="), ("vmware-api-session-id", "m4rk")),
    ({"begin": "/api/token", "send": {"grant_type": "password", "username": "<user>", "password": "<password>"}, "as": "form", "with": {"x-api-version": "1.2"}, "get": "body.access_token", "use": "Authorization: Bearer", "end": "/logout"},
     ("x-api-version", "1.2"), ("Authorization", "Bearer m4rk")),
    ({"begin": "/api/json", "send": {"UserName": "<user>", "Password": "<password>"}, "get": "X-Auth-Token", "end": "/logout"}, ("Content-Type", "application/json"), ("X-Auth-Token", "m4rk"))])
def test_a_session_that_begins_with_a_name_and_a_password(world, tmp_path, session, begin, later):
    """The mark stands in the body or in a header, and the password is not sent again."""
    bodies = []

    def reply(handler):
        if handler.command == "POST":
            bodies.append(handler.rfile.read(int(handler.headers["Content-Length"])).decode())
        if handler.path == "/api/session" and handler.command == "POST":
            return (201, {}, json.dumps("m4rk")) if handler.headers.get("Authorization") == begin[1] else (401, {}, "")
        if handler.path == "/api/token":
            return (200, {}, {"access_token": "m4rk"}) if bodies[-1] == "grant_type=password&username=reader&password=pl4nted" else (401, {}, "")
        if handler.path == "/api/json":
            return (201, {"X-Auth-Token": "m4rk"}, "") if json.loads(bodies[-1]) == {"UserName": "reader", "Password": "pl4nted"} else (401, {}, "")
        return 200, {}, {"records": [], "total": 0, "next": None}
    kind = build({**WEB.manifest, "sign_in": ["basic"], "session": session}, "", {})
    with real.https(tmp_path, reply) as (port, print_, seen):
        gateway, target = world(kind, port, BASIC, print_)
        with gateway.session(target, kind) as link:
            assert link.ask("shares", ["/shares?fields=name"])["/shares?fields=name"]["state"] == "ok"
        assert [(m, p) for m, p, _ in seen] == [("POST", session["begin"]), ("GET", "/shares?fields=name"), (session.get("end_with", "POST"), session["end"])]
        assert seen[0][2][begin[0]] == begin[1] and seen[1][2][later[0]] == later[1] and "cmVhZGVy" not in str(seen[1:]) and "pl4nted" not in str(seen[1:])
        gateway, target = world(kind, port, {**BASIC, "password": "wrong"}, print_)
        with pytest.raises(UsvafError, match="did not accept the account"):
            gateway.session(target, kind)


def test_an_error_that_the_manifest_expects_is_no_trouble(world, web):
    kind = build({**WEB.manifest, "ask": {"error": {"ask": "/error", "none_if": "answer 500"}}}, "", {})
    gateway, target = world(kind, web[0], BASIC, web[1])
    with gateway.session(target, kind) as session:
        assert {session.ask("error", ["/error"])["/error"]["state"] for _ in range(5)} == {"absent"}


@pytest.mark.parametrize("sign_in, session, said", [
    (["basic"], {"send": "api-token", "get": "x-auth-token"}, "goes with the kind"), (["session"], {"send": "basic", "get": "x"}, "goes with the kind"), (["basic"], {"send": "basic", "get": "body"}, "needs `use`")])
def test_a_session_that_does_not_fit_is_refused(sign_in, session, said):
    with pytest.raises(UsvafError, match=said):
        build({**WEB.manifest, "sign_in": sign_in, "session": {"begin": "/b", "end": "/e", **session}}, "", {})


def test_a_certificate_must_be_the_stored_one_or_a_known_one(world, web, tmp_path):
    for pin, code in (("sha256:" + "0" * 64, "other certificate"), ("", "cannot be checked")):
        gateway, target = world(WEB, web[0], BASIC, pin)
        before = len(web[2])
        with gateway.session(target, WEB) as session:
            out = session.ask("shares", ["/shares?fields=name"])["/shares?fields=name"]
        assert out["state"] == "failed" and ("another certificate" in out["why"] or "cannot be checked" in out["why"]), code
        assert len(web[2]) == before


def test_pages_are_followed_and_joined(world, web):
    gateway, target = world(WEB, web[0], BASIC, web[1])
    with gateway.session(target, WEB) as session:
        line = "/shares?fields=name"
        first = session.ask("shares", [line])[line]
        both = session.next("shares", line, first, json.loads(first["bodies"][0])["next"])
        assert len(both["bodies"]) == 2 and not both["cut"]
        lost = session.next("shares", line, first, "https://192.0.2.1/shares?fields=name")
        assert lost["cut"] and "somewhere else" in lost["why"]


@pytest.mark.parametrize("mark", ["//192.0.2.1/shares?fields=name", "/shares/../secrets?fields=name", "/secrets?fields=name", "/shares?fields=name&fields=password", "/shares?fields=password&page=2", "/shares?fields=name&command=delete",
                                  "/shares?fields=name#x", "http:/shares?fields=name", "/shares?fields=name\r\nX: y", "x" * 5000])
def test_a_page_link_cannot_lead_anywhere_else(mark):
    with pytest.raises(Denied):
        follow_link(WEB.questions["shares"], "/shares?fields=name", mark)


def test_an_answer_never_carries_the_password_into_a_message(world, tmp_path):
    with real.https(tmp_path, lambda h: (_ for _ in ()).throw(ConnectionError)) as (port, pin, _):
        gateway, target = world(WEB, port, BASIC, pin)
        with gateway.session(target, WEB) as session:
            out = session.ask("shares", ["/shares?fields=name"])["/shares?fields=name"]
    assert out["state"] == "failed" and "pl4nted" not in json.dumps(out) + json.dumps(world.log.tail())


def test_a_server_that_never_finishes_the_handshake(world):
    with socket.create_server(("127.0.0.1", 0)) as server:
        held = []
        threading.Thread(target=lambda: held.append(server.accept()), daemon=True).start()
        gateway, target = world(WEB, server.getsockname()[1], BASIC, "sha256:" + "0" * 64)
        begun = time.monotonic()
        with gateway.session(target, WEB) as session:
            assert session.ask("shares", ["/shares?fields=name"])["/shares?fields=name"]["state"] == "failed"
        assert time.monotonic() - begun < 4


@pytest.mark.parametrize("change,said", [({"may": "services"}, "login"), ({"found": ["192.0.2.7"]}, "not in the networks of its approval")])
def test_without_the_right_approval_nobody_signs_in(world, web, change, said):
    gateway, target = world(WEB, web[0], BASIC, web[1], **change)
    before = len(web[2])
    with pytest.raises(Denied, match=said):
        gateway.session(target, WEB)
    assert len(web[2]) == before and logged(world, "refused")


# ---- LDAP ----


@pytest.fixture(scope="module")
def directory(tmp_path_factory):
    if not real.SLAPD:
        pytest.skip("no slapd here")
    with real.slapd(tmp_path_factory.mktemp("slapd")) as server:
        yield server


BIND = {"kind": "bind", "user": "cn=reader,dc=corp,dc=example", "password": "reader-Secret-2"}


@pytest.mark.parametrize("starttls", [False, True])
def test_a_directory_is_read_whole_and_without_passwords(world, directory, starttls):
    from usvaf.judging import read

    gateway, target = world(DIRECTORY, directory[1 if starttls else 0], BIND, directory[2], options={"starttls": starttls})
    with gateway.session(target, DIRECTORY) as session:
        line = DIRECTORY.questions["people"].line
        out = session.ask("people", [line])[line]
        rows, why = read(DIRECTORY.questions["people"], out, {})
        assert len(rows) == 1200 and not why and "hidden" not in out["bodies"][0] and "userpassword" not in rows[0]["a"]
        line = DIRECTORY.questions["closed"].line
        assert session.ask("closed", [line])[line]["state"] in ("absent", "refused")


@pytest.mark.parametrize("credential,pin,said", [({**BIND, "password": "wrong"}, None, "did not accept"), (BIND, "sha256:" + "0" * 64, "another certificate"), (BIND, "", "cannot be checked")])
def test_a_directory_that_is_not_the_right_one(world, directory, credential, pin, said):
    for port, options in ((directory[0], {}), (directory[1], {"starttls": True})):
        gateway, target = world(DIRECTORY, port, credential, directory[2] if pin is None else pin, options=options)
        with pytest.raises(UsvafError, match=said):
            gateway.session(target, DIRECTORY)
