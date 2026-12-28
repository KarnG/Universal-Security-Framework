"""Questions to open ports: at stand-ins, at hostile servers, at real programs. All of it in networks that have only loopback."""

from __future__ import annotations

import collections
import contextlib
import ctypes
import importlib.util
import itertools
import json
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import types
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
import yaml

from proving import services
from proving.services import CONNECTIONS, HOSTILE, PACKETS, StandIn, Talk
from usvaf.asking import line as lines
from usvaf.asking import questions, shown, tls
from usvaf.asking.__main__ import Order, look
from usvaf.asking.connect import connect_scan
from usvaf.asking.line import Closed, Cut, Line, NotAsked, NotThis, Pace, Silent, ask_udp
from usvaf.asking.ports import CALM, INDUSTRIAL, STANDARD, TLS_FIRST, UDP, usual
from usvaf.asking.registry import ALL

ROOT = Path(__file__).resolve().parents[1]
HERE = "127.0.0.1"
NEW_NETWORK = 0x40000000  # CLONE_NEWNET
FAST = Pace(100_000)
OPEN_HERE = "answers_without_login"


@pytest.fixture(scope="module", autouse=True)
def own_network() -> Iterator[None]:
    """This process goes into a network where there is only loopback, and comes back at the end."""
    libc = ctypes.CDLL(None)
    with open("/proc/thread-self/ns/net") as home:
        if libc.unshare(NEW_NETWORK):
            pytest.skip("a network of its own needs root")
        services.network({})
        yield
        libc.setns(home.fileno(), NEW_NETWORK)


@pytest.fixture(autouse=True)
def what_goes_out_stands_in_the_list(monkeypatch) -> Iterator[None]:
    """`usvaf admin questions` promises every message. So each one that a test here sends has to be in the list."""
    real, strange = questions.row, set()

    def row(line, service, *more, **fields):
        strange.update((service, text) for text in line.sent if not shown.listed(service, text))
        return real(line, service, *more, **fields)
    monkeypatch.setattr(questions, "row", row)
    yield
    assert not strange, "usvaf/asking/sent.yaml does not have it"


def test_the_list_has_every_question_and_no_other():
    assert set(shown.sent()) - {shown.EVERY} == set(ALL)
    assert shown.listed("redis", "*1 | $6 | DBSIZE") and not shown.listed("redis", "*1 | $8 | FLUSHALL") and not shown.listed("tomcat", "GET /manager/text/stop HTTP/1.1 | Host: x")


def ask(question: str, port: int, address: str = HERE, name: str = "") -> dict:
    return questions.ask(Line(address, port, FAST, name=name), question)


# ---- every question at its own service, open and closed

CLOSED = {OPEN_HERE: False}
HOME, PROJECTS = {"path": "/srv/home", "clients": []}, {"path": "/srv/projects", "clients": ["10.77.0.0/24", "build-a"]}
EXPORTS = {"exports": [HOME, PROJECTS], "exports_to_everyone": ["/srv/home"]}, {"exports": [PROJECTS], "exports_to_everyone": []}
MAIL = {"starttls": False, "password_in_clear_text": True}, {"starttls": True, "password_in_clear_text": False}
STAND_INS: dict[str, tuple[dict, dict | None]] = {  # None: the service hides who it is, so nothing may be said about it
    "amqp": ({OPEN_HERE: "signed in as ANONYMOUS"}, CLOSED),
    "console": ({"product": "Dell iDRAC", "kind": "management controller"}, {"product": "Proxmox VE", "version": "8.2.7"}),
    "consul": ({OPEN_HERE: "the settings of the agent"}, CLOSED),
    "dns": ({"recursion": True, "version": "9.18.28-practice"}, {"recursion": False}),
    "dns_udp": ({"recursion": True, "version": "9.18.28-practice"}, {"recursion": False}),
    "elasticsearch": ({OPEN_HERE: "the names of 2 indices", "version": "8.15.2"}, CLOSED),
    "etcd": ({OPEN_HERE: "the number of its keys: 7"}, CLOSED),
    "ftp": ({OPEN_HERE: 'signed in as the guest "anonymous"', "tls": False}, CLOSED | {"tls": True}),
    "grafana": ({OPEN_HERE: "its panels, as a guest"}, CLOSED),
    "imap": MAIL,
    "ipmi": ({"cipher_zero": True, "anonymous_user": True}, {"cipher_zero": False, "anonymous_user": False}),
    "jupyter": ({OPEN_HERE: "its 1 running kernels"}, CLOSED),
    "kafka": ({OPEN_HERE: "the names of 2 topics"}, CLOSED),
    "kubelet": ({OPEN_HERE: "the list of pods with their settings"}, CLOSED),
    "kubernetes": ({OPEN_HERE: "the names of the namespaces"}, CLOSED | {"version": "v1.31.2"}),
    "memcached": ({OPEN_HERE: "stats: 3 items"}, CLOSED),
    "mongodb": ({OPEN_HERE: "names of 2 databases"}, CLOSED | {"version": "5.0.29"}),
    "mountd": EXPORTS,
    "mqtt": ({OPEN_HERE: "connected without a name"}, CLOSED),
    "mysql": ({"tls": False}, {"tls": True}),
    "ntp": ({OPEN_HERE: "its settings"}, CLOSED | {"stratum": 2}),
    "pop3": MAIL,
    "prometheus": ({OPEN_HERE: "the names of 2 watched jobs"}, None),
    "rdp": ({"sign_in_first": False, "old_encryption": True}, {"sign_in_first": True, "old_encryption": False}),
    "registry": ({OPEN_HERE: "the names of 2 images"}, CLOSED),
    "rpcbind": EXPORTS,
    "rsync": ({OPEN_HERE: "the module backup"}, CLOSED | {"modules": ["backup", "tools"]}),
    "smb": ({OPEN_HERE: "the names of 3 shares", "signing_required": False, "smb1": True}, CLOSED | {"signing_required": True, "smb1": False}),
    "smtp": MAIL,
    "telnet": ({OPEN_HERE: "a prompt for commands", "clear_text": True}, CLOSED | {"clear_text": True}),
    "tftp": ({"clear_text": True}, {"clear_text": True}),
    "tomcat": ({OPEN_HERE: "the manager, which installs programs"}, CLOSED | {"manager": "asks for a password"}),
    "vault": ({OPEN_HERE: "the setup, which makes the first administrator"}, CLOSED | {"sealed": False}),
    "web": ({"lists_files": 2}, {"lists_files": False, "sign_in": True}),
    "winrm": ({"password_in_clear_text": True}, {"password_in_clear_text": False, "sign_in_with": ["Kerberos", "Negotiate"]}),
    "zookeeper": ({OPEN_HERE: "its state, with 5 nodes"}, CLOSED),
}
MORE_STATES = [
    ("kafka", "empty", {"limited_without_login": "the broker talks with strangers and names no topic"}),
    ("mysql", "refused", CLOSED | {"refuses_this_address": True}),
    ("smb", "refused", CLOSED | {"signing_required": False}),
    ("smb", "old", {"version": "1", "smb1": True}),
]
ON_THE_GROUND = {"docker", "jdwp", "ldap", "node_debug", "postgresql", "redis", "rmi", "snmp", "ssh", "tls", "vnc", "web", "x11"}
BY_HAND = {"etcd", "ftp", "mongodb", "mountd", "registry", "rpcbind", "rsync", "smb"}       # asked real servers on 2026-12-25, here a stand-in plays them


@contextlib.contextmanager
def stand_in(name: str, state: str, **more) -> Iterator[StandIn]:
    """With the mount service on its own port, where the portmapper says that it is."""
    helper = StandIn(CONNECTIONS["mountd"], state, port=20048) if name == "rpcbind" else contextlib.nullcontext()
    with helper, StandIn((CONNECTIONS | PACKETS)[name], state, **more) as there:
        yield there


def both_states() -> list[tuple[str, str, dict | None]]:
    return [(name, state, facts) for name, pair in STAND_INS.items() for state, facts in zip(("open", "closed"), pair)] + MORE_STATES


@pytest.mark.parametrize(("name", "state", "facts"), both_states())
def test_each_question_at_its_stand_in(name: str, state: str, facts: dict | None) -> None:
    with stand_in(name, state) as there:
        answer = ask(name, there.port)
    assert there.complaints == []
    if facts is None:
        assert (answer["state"], answer["fields"]) == ("other", {})
    else:
        assert answer["state"] == "answered"
        assert facts.items() <= answer["fields"].items()


def test_every_question_was_tried_somewhere() -> None:
    """On a real program, which the ground below shows, or on a stand-in. Only a question that never met a real program is graded an example."""
    assert {name for name, question in ALL.items() if question.grade == "real"} == ON_THE_GROUND | BY_HAND
    assert ALL.keys() - ON_THE_GROUND == STAND_INS.keys() - {"web"}


# ---- the stand-ins keep to the protocols: other people's programs see the same difference

OTHER_PROGRAMS = [  # the question, a script of Nmap, and what it says about one of the two states only
    ("amqp", "amqp-info", "open", "ANONYMOUS"),
    ("dns_udp", "dns-nsid", "open", "9.18.28-practice"),
    ("ftp", "ftp-anon", "open", "Anonymous FTP login allowed"),
    ("imap", "imap-capabilities", "closed", "LOGINDISABLED"),
    ("ipmi", "ipmi-cipher-zero", "open", "State: VULNERABLE"),
    ("memcached", "memcached-info", "open", "Process ID"),
    ("mongodb", "mongodb-databases", "open", "name = orders"),
    ("mqtt", "mqtt-subscribe", "closed", "Not Authorized"),
    ("mysql", "mysql-info", "closed", "SwitchToSSLAfterHandshake"),
    ("ntp", "ntp-info", "open", "stratum: 2"),
    ("pop3", "pop3-capabilities", "open", "SASL(PLAIN)"),
    ("rdp", "rdp-enum-encryption", "open", "Native RDP: SUCCESS"),
    ("rpcbind", "nfs-showmount", "open", "/srv/home"),
    ("smb", "smb-protocols", "open", "SMBv1"),
    ("smb", "smb2-security-mode", "closed", "signing enabled and required"),
    ("smtp", "smtp-commands", "open", "AUTH PLAIN LOGIN"),
]


@pytest.mark.skipif(not shutil.which("nmap"), reason="Nmap is not here")
@pytest.mark.parametrize(("name", "script", "only", "words"), OTHER_PROGRAMS)
def test_other_programs_agree_with_the_stand_ins(name: str, script: str, only: str, words: str) -> None:
    port = next(port for port in UDP.get(name) or usual_ports(name) if port not in TLS_FIRST)
    argv = ["nmap", "-n", "-Pn", "-sU" if name in PACKETS else "-sT", "-p", str(port), "--script", script, HERE]
    for state in ("open", "closed"):
        with stand_in(name, state, port=port):
            seen = subprocess.run(argv, capture_output=True, text=True, timeout=120, check=False).stdout
        assert (words in seen) == (state == only), seen


def usual_ports(name: str) -> list[int]:
    return [port for port in STANDARD if name in usual(port)]


# ---- every question at every other service, and at servers that nobody should trust


@pytest.fixture
def impatient(monkeypatch: pytest.MonkeyPatch) -> None:
    for module, name, value in ((lines, "ANSWER_SECONDS", 0.5), (questions, "ANSWER_SECONDS", 0.5), (lines, "QUESTION_SECONDS", 3.0)):
        monkeypatch.setattr(module, name, value)


def test_no_question_believes_a_stranger(impatient: None) -> None:
    """Every question at every service that it is not for, and at every hostile server.

    None may break. None may say that it found its own service, except for the start page of whatever speaks HTTP. And what
    a row says about the trouble has to be a sentence of ours, never words of the other side.
    """
    our_words = "".join(path.read_text() for path in (ROOT / "usvaf/asking").glob("*.py"))
    servers = [(name, state, serve) for name, serve in CONNECTIONS.items() for state in ("open", "closed")]
    servers += [(name, state, CONNECTIONS[name]) for name, state, _ in MORE_STATES] + [(name, "open", serve) for name, serve in HOSTILE.items()]
    with contextlib.ExitStack() as running, ThreadPoolExecutor(48) as pool:
        there = {(name, state): running.enter_context(StandIn(serve, state)) for name, state, serve in servers}
        pairs = [(server, name) for server, name in itertools.product(there, ALL) if name not in UDP and name != server[0]]
        answers = pool.map(lambda pair: ask(pair[1], there[pair[0]].port), pairs)
        for (server, name), answer in zip(pairs, answers):
            wrong = answer["state"] == "failed" or answer["state"] == "answered" and name != "web" or answer["fields"].get(OPEN_HERE)
            assert not wrong, (server, name, answer)
            assert answer["note"] in our_words, (server, name, answer["note"])
    assert len(pairs) > 3000


def test_packets_from_strangers(impatient: None, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(lines, "UDP_SECONDS", 0.3)
    noise = {"echo": lambda data, _: data, "noise": lambda data, _: b"\xff" * 400, "nothing": lambda data, _: None, "empty": lambda data, _: b""}
    for (what, serve), name in itertools.product((PACKETS | noise).items(), UDP):
        if what == name:
            continue
        monkeypatch.setitem(PACKETS, "now", serve)
        with StandIn(serve) as there:
            answer = ask(name, there.port)
        assert answer["state"] in ("other", "silent", "cut", "closed"), (what, name, answer)


def test_real_limits_at_hostile_servers() -> None:
    """With the limits of everyday use. The longest is a server that takes every connection and says nothing."""

    def visit(serve) -> tuple[list[dict], float]:
        with StandIn(serve) as there:
            began = time.monotonic()
            return questions.ask_port(Line(HERE, there.port, FAST)), time.monotonic() - began

    with ThreadPoolExecutor(len(HOSTILE)) as pool:
        for name, (answers, seconds) in zip(HOSTILE, pool.map(visit, HOSTILE.values())):
            assert seconds < 20, name
            assert not any(answer["state"] == "failed" or answer["fields"].get(OPEN_HERE) for answer in answers), name
            assert name in ("endless_page", "deep_data", "refuses_everybody", "welcomes_everybody") or answers[0]["state"] != "answered", name


def test_one_question_has_an_end(monkeypatch: pytest.MonkeyPatch) -> None:
    """By time, however slowly the answer drips. By bytes. By connections."""
    monkeypatch.setattr(lines, "ANSWER_SECONDS", 0.7)
    with StandIn(HOSTILE["drips"]) as there, Line(HERE, there.port, FAST) as line:
        line.open()
        began = time.monotonic()
        with pytest.raises(Cut):
            line.until(b"end")
        assert time.monotonic() - began < 1.5
    with StandIn(HOSTILE["endless_zeros"]) as there, Line(HERE, there.port, FAST) as line:
        line.open()
        assert len(line.rest(50_000_000)) <= lines.QUESTION_BYTES + 65536
    one_too_many = pytest.raises(Cut, match="more connections")
    with StandIn(HOSTILE["closes_after_the_question"]) as there, Line(HERE, there.port, FAST) as line, one_too_many:
        for _ in range(lines.QUESTION_CONNECTIONS + 1):
            line.open()
            line.send(b"x")


def test_texts_of_strangers_cannot_give_orders_to_a_terminal() -> None:
    def serve(talk: Talk, state: str) -> None:
        talk.take(1)
        talk.say(b"HTTP/1.1 200 OK\r\nServer: a\x1b]0;x\x07b\r\nConnection: close\r\n\r\n<title>\x1b[2Jred \xe2\x80\xae" + b"x" * 9000 + b"</title>")

    with StandIn(serve) as there:
        fields = ask("web", there.port)["fields"]
    assert fields["title"].startswith("[2Jred") and len(fields["title"]) <= 200
    assert all(text.isprintable() for text in (fields["title"], fields["server"]))


# ---- the runner: who is at this port?

KNOWN_ANYWHERE = [
    *("amqp", "console", "consul", "elasticsearch", "ftp", "grafana", "imap", "jupyter", "kubernetes", "memcached", "mongodb", "mysql"),
    *("pop3", "prometheus", "rsync", "smtp", "telnet", "tomcat", "vault", "web"),
]


@pytest.fixture(scope="module")
def server_tls() -> Iterator[ssl.SSLContext]:
    with tempfile.TemporaryDirectory() as folder:
        services.Authority().issue(Path(folder), "box", HERE)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(f"{folder}/box.crt", f"{folder}/box.key")
        yield context


def answered(address: str, port: int, wanted: set[str] | None = None) -> dict[str, dict]:
    rows = questions.ask_port(Line(address, port, FAST), wanted)
    return {row["service"]: row["fields"] for row in rows if row["state"] == "answered"}


def test_services_are_found_at_their_usual_port(server_tls: ssl.SSLContext) -> None:
    names = [name for name in STAND_INS if name in CONNECTIONS]

    def visit(number: int) -> dict[str, dict]:
        port = usual_ports(names[number])[0]
        with stand_in(names[number], "open", address=f"127.2.0.{number + 1}", port=port, tls=server_tls if port in TLS_FIRST else None) as there:
            return answered(there.address, port)

    with ThreadPoolExecutor(len(names)) as pool:
        for name, found in zip(names, pool.map(visit, range(len(names)))):
            missing = STAND_INS[name][0].keys() - found.get(name, {}).keys()
            assert not missing or name == "rpcbind", (name, found)  # whose mount service is at another address here


@pytest.mark.parametrize("inside", [False, True], ids=["plain", "tls"])
def test_services_are_found_at_any_port(inside: bool, server_tls: ssl.SSLContext) -> None:
    def visit(name: str) -> dict[str, dict]:
        with StandIn(CONNECTIONS[name], tls=server_tls if inside else None) as there:
            return answered(HERE, there.port)

    with ThreadPoolExecutor(len(KNOWN_ANYWHERE)) as pool:
        for name, found in zip(KNOWN_ANYWHERE, pool.map(visit, KNOWN_ANYWHERE)):
            assert name in found, (name, found)
            assert ("tls" in found) == inside, (name, found)
            assert not (inside and (found[name].get("password_in_clear_text") or found[name].get("clear_text"))), (name, found)


def test_only_the_wanted_question_is_asked() -> None:
    with StandIn(CONNECTIONS["consul"]) as there:
        assert answered(HERE, there.port, {"consul"}).keys() == {"consul"}
        assert answered(HERE, there.port, {"redis"}) == {}


def test_ipv6() -> None:
    if not Path("/proc/net/if_inet6").exists():
        pytest.skip("this kernel has no IPv6")
    heard = []

    def serve(talk: Talk, state: str) -> None:
        heard.extend(talk.row() for _ in range(2))
        talk.say(b"HTTP/1.0 200 OK\r\n\r\n<title>six</title>")

    with StandIn(serve, address="::1") as there:
        assert ask("web", there.port, "::1")["fields"]["title"] == "six"
        assert heard[1] == b"Host: [::1]:%d" % there.port
        assert connect_scan("::1", [there.port], per_second=100, at_once=1, timeout=1) == [{"port": there.port, "state": "open"}]


# ---- the connect scan, and the ports that get nothing else


def free_port() -> int:
    with socket.create_server((HERE, 0)) as line:
        return line.getsockname()[1]


@contextlib.contextmanager
def silent_port() -> Iterator[int]:
    """A server whose waiting room is full. Loopback then drops every further call, as a firewall does."""
    with socket.create_server((HERE, 0), backlog=0) as line, contextlib.ExitStack() as waiting:
        for _ in range(3):
            guest = waiting.enter_context(socket.socket())
            guest.setblocking(False)
            guest.connect_ex(line.getsockname())
        time.sleep(0.1)
        yield line.getsockname()[1]


def write_down(heard: list) -> StandIn:
    """Notes every connection, and what comes over it."""

    def serve(talk: Talk, state: str) -> None:
        heard.append("a connection")
        heard.append(talk.take(1))

    return StandIn(serve)


def test_connect_scan() -> None:
    heard: list = []
    refused = free_port()
    with write_down(heard) as there, silent_port() as silent:
        rows = connect_scan(HERE, [silent, there.port, refused, refused], per_second=1000, at_once=8, timeout=0.5)
        time.sleep(0.1)
    assert {row["port"]: row["state"] for row in rows} == {there.port: "open", refused: "closed", silent: "silent"}
    assert heard == ["a connection"]


def test_connect_scan_keeps_its_pace() -> None:
    began = time.monotonic()
    connect_scan(HERE, range(20000, 20011), per_second=20, at_once=10, timeout=1)
    assert 0.5 <= time.monotonic() - began < 1.5


def order(address: str, ports: list[int], names: list[str] | None = None) -> dict:
    return {"address": address, "name": "", "ports": ports, "questions": names, "per_second": 500, "seconds": 60}


def test_calm_ports_get_a_connect_and_nothing_else() -> None:
    """One port of each calm kind but the industrial ones. A port without a name keeps quiet too, next to a licence server."""
    heard: list = []
    ports = {kind: port for port, kind in reversed(CALM.items()) if kind != INDUSTRIAL}
    unknown = next(port for port in range(40000, 41000) if port not in CALM and not usual(port))
    with contextlib.ExitStack() as running:
        for port in (*ports.values(), unknown):
            running.enter_context(StandIn(write_down(heard).serve, address="127.3.0.1", port=port))
        result = look(Order.read(json.dumps(order("127.3.0.1", [*ports.values(), unknown]))))
        time.sleep(0.1)
    assert {row["state"] for row in result["ports"]} == {"open"}
    assert {(row["state"], len(row["sent"])) for row in result["answers"]} == {("not asked", 0)}
    assert heard == ["a connection"] * (len(ports) + 1)
    with pytest.raises(NotAsked):
        Line(HERE, ports["scheduler"], FAST)


def test_an_industrial_port_silences_the_whole_address() -> None:
    heard: list = []
    machine = next(port for port, kind in CALM.items() if kind == INDUSTRIAL)
    with StandIn(write_down(heard).serve, address="127.3.0.2", port=machine), StandIn(write_down(heard).serve, address="127.3.0.2", port=6379):
        rows = connect_scan("127.3.0.2", [6379, machine], per_second=100, at_once=4, timeout=1)
        result = look(Order.read(json.dumps(order("127.3.0.2", [6379, machine]))))
        time.sleep(0.1)
    assert {row["port"]: row["state"] for row in rows} == {6379: "not asked", machine: "open"} == {row["port"]: row["state"] for row in result["ports"]}
    assert heard == ["a connection"] * 2  # one for each of the two scans, both at the machine


def test_no_question_has_a_calm_port() -> None:
    assert not [port for port in CALM if ALL.keys() & set(usual(port))]
    assert not CALM.keys() & {port for ports in UDP.values() for port in ports}


# ---- one packet out, at most four in


@contextlib.contextmanager
def packets(replies: list[bytes]) -> Iterator[tuple[int, list[bytes]]]:
    """Answers the first packet with all of these."""
    heard: list[bytes] = []
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as line:
        line.bind((HERE, 0))

        def serve() -> None:
            with contextlib.suppress(OSError):
                data, sender = line.recvfrom(100)
                heard.append(data)
                for reply in replies:
                    line.sendto(reply, sender)
                line.settimeout(0.3)
                heard.append(line.recvfrom(100)[0])

        thread = threading.Thread(target=serve)
        thread.start()
        yield line.getsockname()[1], heard
        thread.join()


def test_ask_udp(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(lines, "UDP_SECONDS", 0.4)
    for replies, good in (([b"no"] * 3 + [b"yes"], True), ([b"no"] * 4 + [b"yes"], False)):
        with packets(replies) as (port, heard), contextlib.nullcontext() if good else pytest.raises(NotThis):
            assert ask_udp(HERE, port, b"hello", lambda reply: reply == b"yes") == b"yes"
        assert heard == [b"hello"]
    with packets([]) as (port, _), pytest.raises(Silent):
        ask_udp(HERE, port, b"hello")
    with pytest.raises(Closed):
        ask_udp(HERE, free_port(), b"hello")


# ---- the entry point


def asker(text: str, *before: str) -> subprocess.CompletedProcess:
    """The process as the cage starts it. `-I` keeps the folder of the program off the path, so it is named here."""
    program = f"import runpy, sys; sys.path.insert(0, {str(ROOT)!r}); runpy.run_module('usvaf.asking', run_name='__main__')"
    argv = [*before, sys.executable, "-I", "-B", "-c", program]
    return subprocess.run(argv, input=text, capture_output=True, text=True, timeout=300, cwd="/", check=False)


def test_entry_point() -> None:
    refused = free_port()
    with StandIn(CONNECTIONS["memcached"]) as there, StandIn(HOSTILE["closes_at_once"]) as relayed:
        done = asker(json.dumps(order(HERE, [there.port, refused, relayed.port])))
    assert (done.returncode, done.stderr) == (0, "")
    result = json.loads(done.stdout)
    assert {row["port"]: row["state"] for row in result["ports"]} == {there.port: "open", refused: "closed", relayed.port: "closed"}
    row = next(row for row in result["answers"] if row["port"] == there.port)
    assert row.keys() == {"port", "service", "state", "fields", "sent", "note"}
    assert (row["service"], row["state"], row["fields"][OPEN_HERE]) == ("memcached", "answered", "stats: 3 items")


@pytest.mark.parametrize("change", [
    {"address": "localhost"}, {"address": "10.0.0.0/8"}, {"ports": [0]}, {"ports": ["22"]}, {"ports": [True]}, {"ports": 22}, {"questions": ["nobody"]},
    {"questions": "redis"}, {"per_second": 0}, {"per_second": float("nan")}, {"seconds": float("inf")}, {"password": "x"},
])
def test_entry_point_refuses_a_bad_order(change: dict) -> None:
    done = asker(json.dumps(order(HERE, [22]) | change))
    assert (done.returncode, done.stdout) == (2, "")
    assert done.stderr.startswith("This order for questions cannot be used: ") and done.stderr.count("\n") == 1


@pytest.mark.parametrize("text", ["", "[]", "{", "[" * 200_000, '{"address": "' + "x" * 2_000_000])
def test_entry_point_refuses_what_is_no_order(text: str) -> None:
    done = asker(text)
    assert (done.returncode, done.stdout) == (2, "")
    assert "Traceback" not in done.stderr


# ---- TLS, with OpenSSL as the other side

ANY = ["-cipher", "ALL:eNULL:@SECLEVEL=0"]
TLS_SETTINGS = {
    "1.3 only": (["-tls1_3"], ["TLS 1.3"], []),
    "1.2 with one good cipher": (["-tls1_2", "-cipher", "ECDHE-RSA-AES256-GCM-SHA384"], ["TLS 1.2"], []),
    "1.1 only": (["-tls1_1", *ANY], ["TLS 1.1"], ["no certificate", "no encryption"]),
    "1.0 only": (["-tls1", "-cipher", "AES128-SHA:@SECLEVEL=0"], ["TLS 1.0"], []),
    "everything": (ANY, ["TLS 1.0", "TLS 1.1", "TLS 1.2", "TLS 1.3"], ["no certificate", "no encryption"]),
    "wants a certificate": (["-Verify", "1", "-verify_return_error"], ["TLS 1.2", "TLS 1.3"], []),
}


@pytest.fixture(scope="module")
def certificate() -> Iterator[list[str]]:
    if not shutil.which("openssl"):
        pytest.skip("OpenSSL is not here")
    with tempfile.TemporaryDirectory() as folder:
        files = ["-key", f"{folder}/key.pem", "-cert", f"{folder}/crt.pem"]
        make = ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", files[1], "-out", files[3], "-days", "30", "-subj", "/CN=box"]
        subprocess.run([*make, "-addext", "subjectAltName=DNS:*.example.com,IP:127.0.0.1"], check=True, capture_output=True)
        yield files


@pytest.mark.parametrize("setting", TLS_SETTINGS)
def test_tls(setting: str, certificate: list[str]) -> None:
    options, versions, weak = TLS_SETTINGS[setting]
    port = free_port()
    argv = ["openssl", "s_server", "-accept", f"{HERE}:{port}", "-quiet", *certificate, *options]
    server = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env={"OPENSSL_CONF": "/dev/null"})
    try:
        while connect_scan(HERE, [port], per_second=100, at_once=1, timeout=1)[0]["state"] != "open":
            assert server.poll() is None
        fields = ask("tls", port, name="www.example.com")["fields"]
    finally:
        server.kill()
        server.wait()
    assert (fields["versions"], fields["weak_ciphers"]) == (versions, weak)
    assert fields["old_versions"] == [version for version in versions if version in ("TLS 1.0", "TLS 1.1")]
    assert (fields["days_left"], fields["key"], fields["key_bits"], fields["self_signed"]) == (29, "RSA", 2048, True)
    assert (fields["names"], fields["fits_name"]) == (["*.example.com", "127.0.0.1"], True)


@pytest.mark.parametrize(("old", "new", "lost"), [
    ("0603551d0e", "0603551d11", {"names"}),  # the same extension twice
    ("2a8648ce3d040302", "2a8648ce3d04037f", {"signature"}),  # nobody knows this way to sign
    ("2a8648ce3d030107", "2a8648ce3d03017f", {"key", "key_bits"}),  # nor this curve
])
def test_an_odd_certificate_keeps_its_other_facts(old: str, new: str, lost: set[str], tmp_path: Path) -> None:
    services.Authority().issue(tmp_path, "box", HERE)
    good = ssl.PEM_cert_to_DER_cert((tmp_path / "box.crt").read_text())

    class Shown(Line):
        def open(self, tls: bool | None = None) -> None:
            pass

        def certificates(self) -> list[bytes]:
            return [self.shown]

    line = Shown(HERE, 1, FAST)
    line.shown = good
    whole = tls._certificate(line)
    line.shown = good.replace(bytes.fromhex(old), bytes.fromhex(new))
    assert whole.keys() - tls._certificate(line).keys() == lost
    assert whole["days_left"] == 199


# ---- the judges in checks/services

SERVICES = ROOT / "checks/services"
MANIFEST = yaml.safe_load((SERVICES / "adapter.yaml").read_text())
HEALTHY = yaml.safe_load((SERVICES / "cases.yaml").read_text())["healthy"]


def core() -> types.ModuleType:
    """`usvaf/truth.py`, or the two names out of it that the judges need, as docs/design.md describes them."""
    with contextlib.suppress(ImportError):
        from usvaf import truth

        return truth
    truth = types.ModuleType("usvaf.truth")
    truth.Judged = collections.namedtuple("Judged", "good seen")
    truth.NotProved = type("NotProved", (Exception,), {})
    return truth


TRUTH = core()
with pytest.MonkeyPatch.context() as patch:
    patch.setitem(sys.modules, "usvaf.truth", TRUTH)
    _spec = importlib.util.spec_from_file_location("checks_services", SERVICES / "checks.py")
    JUDGES = importlib.util.module_from_spec(_spec)
    _spec.loader.exec_module(JUDGES)


class Row:
    """One row, which gives out no value that is missing."""

    def __init__(self, held: dict, may_miss: tuple[str, ...] = ()):
        self.held, self.may_miss = held, may_miss

    def _find(self, path: str):
        value = self.held
        for name in path.split("."):
            value = value.get(name) if isinstance(value, dict) else None
        return value

    def __getitem__(self, path: str):
        if (value := self._find(path)) is None:
            raise TRUTH.NotProved(path)
        return value

    def maybe(self, path: str):
        assert path in self.may_miss, f"the manifest does not say that {path} may miss"
        return self._find(path)


def judged(check: str, answers: dict[str, list[dict]]) -> tuple[str, list[str]]:
    """The verdict after the rules in docs/design.md, without the grade, and the objects of what is bad."""
    entry, judge = MANIFEST["checks"][check], getattr(JUDGES, check.lower().replace("-", "_"))
    source, bad, good, unsure = MANIFEST["tables"].get(entry["each"], {}).get("each", entry["each"]), [], 0, False
    for held in answers.get(source, []):
        try:
            rows = [held] if source == entry["each"] else list(getattr(JUDGES, entry["each"])(Row(held), None))
            for row in rows:
                if result := judge(Row(row, tuple(path.partition(".")[2] for path in entry.get("may_miss", ()))), None):
                    good += result.good
                    bad += [] if result.good else [entry["object"].format(**row)]
        except TRUTH.NotProved:
            unsure = True
    return "fail" if bad else "not proved" if unsure else "pass" if good else {"na": "does not apply"}[entry["empty"]], bad


def changed(change: dict[str, list[str]]) -> dict[str, list[dict]]:
    """The healthy answers with one place changed."""
    texts = dict(HEALTHY)
    for question, (old, new) in change.items():
        assert texts[question].count(old) == 1, (question, old)
        texts[question] = texts[question].replace(old, new)
    return {question: json.loads(text) for question, text in texts.items()}


def test_the_manifest_fits_the_code() -> None:
    assert MANIFEST["ask"].keys() == HEALTHY.keys() <= ALL.keys()
    assert all(entry["ask"] == name for name, entry in MANIFEST["ask"].items())
    for check, entry in MANIFEST["checks"].items():
        source = MANIFEST["tables"].get(entry["each"], {}).get("each", entry["each"])
        assert entry["tried"]["grade"] == ALL[source].grade, check
        assert entry["object"].startswith("udp/") == (source in UDP), check
        assert len(entry["fix"]) > 20 and entry["says"][0].islower() or entry["says"][:4].isupper() or entry["says"][0].isupper(), check


@pytest.mark.parametrize("check", MANIFEST["checks"])
def test_each_judge_sees_its_fault_and_its_absence(check: str) -> None:
    entry = MANIFEST["checks"][check]
    assert judged(check, changed({}))[0] in ("pass", "does not apply")
    assert judged(check, changed(entry["broken_by"]))[0] == "fail"
    for more in entry.get("also", []):
        assert judged(check, changed(more["change"]))[0] == more["want"], more["what"]


@pytest.mark.parametrize("check", MANIFEST["checks"])
def test_no_judge_calls_a_missing_answer_fine(check: str) -> None:
    entry = MANIFEST["checks"][check]
    (question, _), = entry["broken_by"].items()
    row = changed(entry["broken_by"])[question][0]
    for state, wanted in {"silent": "not proved", "cut": "not proved", "not asked": "not proved", "failed": "not proved",
                          "closed": "does not apply", "other": "does not apply"}.items():
        assert judged(check, {question: [row | {"state": state, "fields": {}}]})[0] == wanted
    assert judged(check, {question: [row | {"fields": {}}]})[0] == "not proved"
    for name in row["fields"]:
        without = {key: value for key, value in row["fields"].items() if key != name}
        assert judged(check, {question: [row | {"fields": without}]})[0] in ("fail", "not proved"), name


ALWAYS_BAD = {"SVC-TELNET-CLEARTEXT"}  # Telnet has no good state
ELSEWHERE = {"SVC-WEB-FORGOTTEN", "SVC-WEB-CLEARTEXT"}  # the first needs PHP, for the second the "closed" page is the bad one


@pytest.mark.parametrize("name", STAND_INS)
def test_judges_and_stand_ins_agree(name: str) -> None:
    """Every fault that a stand-in has in its open state is seen, and none in its closed state."""
    checks = [check for check, entry in MANIFEST["checks"].items() if name in (entry["each"], MANIFEST["tables"].get(entry["each"], {}).get("each"))]
    for state in ("open", "closed"):
        with stand_in(name, state) as there:
            answers = {name: [ask(name, there.port)]}
        for check in set(checks) - ELSEWHERE:
            assert (judged(check, answers)[0] == "fail") == (state == "open" or check in ALWAYS_BAD), (check, state, answers)


# ---- the ground: real programs with planted faults, and their harmless twins


@pytest.fixture(scope="module")
def ground() -> Iterator[subprocess.Popen]:
    """All practice hosts, in a network of their own. Every fault and every twin was proven with other programs before we ask."""
    if gone := services.missing():
        pytest.skip(f"these programs are not here: {', '.join(gone)}")
    with tempfile.TemporaryDirectory(prefix="usvaf-ground-") as folder:
        Path(folder).chmod(0o755)  # the services run as other users
        alone = ["unshare", "--net", "--mount", "--pid", "--fork", "--kill-child", "--mount-proc"]
        argv = [*alone, sys.executable, "-B", str(ROOT / "proving/services.py"), f"{folder}/ground"]
        process = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, cwd="/")
        try:
            proven = json.loads(process.stdout.readline())["proven"]
            assert all(proven.values()), [item for item, true in proven.items() if not true]
            yield process
            print("again", file=process.stdin, flush=True)
            proven = json.loads(process.stdout.readline())["proven"]
            assert all(proven.values()), f"our questions changed something: {[item for item, true in proven.items() if not true]}"
        finally:
            process.stdin.close()
            process.wait(30)


def findings(host: str, ports: list[int], ground: subprocess.Popen) -> tuple[set[tuple[str, str, str]], set[str]]:
    """Asks one host through the entry point and lets the judges look. Returns (host, object, class) and who answered."""
    answers = collections.defaultdict(list)
    for wanted in (order(services.ADDRESS[host], ports), order(services.ADDRESS[host], [161], ["snmp"])):
        done = asker(json.dumps(wanted | {"name": host}), "nsenter", f"--net=/proc/{ground.pid}/ns/net")
        assert (done.returncode, done.stderr) == (0, "")
        for row in json.loads(done.stdout)["answers"]:
            assert row["state"] != "failed", row
            answers[row["service"]].append(row)
    found = {(host, thing, entry["class"]) for check, entry in MANIFEST["checks"].items() for thing in judged(check, answers)[1]}
    return found, {name for name, rows in answers.items() if any(row["state"] == "answered" for row in rows)}


def listening(ground: subprocess.Popen) -> dict[str, set[int]]:
    """All open TCP ports of each address, as the kernel of the ground knows them. Some programs listen on all addresses."""
    ports = collections.defaultdict(set)
    for row in Path(f"/proc/{ground.pid}/net/tcp").read_text().splitlines()[1:]:
        _, local, _, state, *_ = row.split()
        if state == "0A":
            address, port = local.split(":")
            ports[socket.inet_ntoa(bytes.fromhex(address)[::-1])].add(int(port, 16))
    return {address: ports[address] | ports["0.0.0.0"] for address in services.ADDRESS.values()}


def place(item: services.Item) -> tuple[str, str, str]:
    return item.host, f"{'udp' if item.port == 161 else 'tcp'}/{item.port}", item.topic


@pytest.mark.parametrize(("which", "misses"), [("the usual ports", {"F02"}), ("all open ports", set())])
def test_the_ground(which: str, misses: set[str], ground: subprocess.Popen, capsys: pytest.CaptureFixture) -> None:
    """Every fault has to be found, no twin flagged, and nothing else said. F02 waits at an unusual port."""
    open_ports = listening(ground)
    with ThreadPoolExecutor(8) as pool:
        ports = [STANDARD if which == "the usual ports" else sorted(open_ports[address]) for address in services.ADDRESS.values()]
        found, answered = (set().union(*parts) for parts in zip(*pool.map(findings, services.ADDRESS, ports, itertools.repeat(ground))))
    faults, twins = ([item for item in services.TRUTH if item.fault == wanted] for wanted in (True, False))
    missed = {item.id for item in faults if place(item) not in found}
    wrong = {item.id for item in twins if place(item) in found}
    with capsys.disabled():
        print(f"\n{which}: {len(faults) - len(missed)} of {len(faults)} faults found, {len(wrong)} of {len(twins)} twins wrongly flagged")
        for item in services.TRUTH:
            word = ("missed" if item.id in missed else "found") if item.fault else ("WRONGLY FLAGGED" if item.id in wrong else "left alone")
            print(f"  {item.id}  {word:16}{item.host:10}{item.port:<7}{item.says}")
    assert (missed, wrong) == (misses, set())
    assert found <= {place(item) for item in faults}
    assert answered >= ON_THE_GROUND
