"""What lies in places that let everybody in. The servers are real programs where they are installed; people and passwords are invented."""

import contextlib
import http.server
import json
import os
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from functools import partial
from pathlib import Path

import pytest
import real
from test_command import usvaf  # noqa: F401 - a fixture

from usvaf import cage, cases, engine
from usvaf.asking.line import Pace
from usvaf.asking.web import lists_files
from usvaf.config import Target
from usvaf.judging import Bench, functions_of
from usvaf.leaks import homes, open_places
from usvaf.leaks.places import files, stores, walk, web

VALUE = "Kite!Harbor42"
SHARE = {"docs/notes.txt": f"server birch07\nuser: anna\npassword: {VALUE}\n", "docs/old/list.txt": "milk, bread\n", "scripts/.env": f"DB_PASSWORD={VALUE}\n", "docs/my file [1].txt": f"login: anna\npassword: {VALUE}\n",
         "hr/raises 2026.csv": "Employee,Current CTC,New CTC\nAnna Birkholm,54000,58000\nBen Ashdown,61000,64000\nCarla Mendrisio,47000,51000\nDavid Orlowek,70000,72000\nEva Lindmark,52000,55000\n"}
EXPECTED = {("docs/notes.txt", "password"), ("scripts/.env", "password"), ("docs/my file [1].txt", "password"), ("hr/raises 2026.csv", "pay list")}


@pytest.fixture
def share():
    """Not below the usual folder of a test: the servers run as another user, who may not go in there."""
    with tempfile.TemporaryDirectory() as folder:
        yield _filled(Path(folder))


def _filled(place):
    top = place / "share"
    for name, text in SHARE.items():
        (top / name).parent.mkdir(parents=True, exist_ok=True)
        (top / name).write_text(text)
    (top / "docs" / "big.log").write_bytes(b"nothing here\n" * 100_000)
    for folder in (place, top):
        folder.chmod(0o755)
    return top


@pytest.fixture
def start():
    running = []

    def run(argv, port, **more):
        if not shutil.which(argv[0]):
            pytest.skip(f"no {argv[0]} here")
        running.append(subprocess.Popen([shutil.which(argv[0]), *map(str, argv[1:])], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True, **more))
        real.wait_for(port, running[-1])
        return port
    yield run
    for process in running:
        with contextlib.suppress(ProcessLookupError):
            os.killpg(process.pid, signal.SIGKILL)  # with its helpers: Samba has several, and does not always go when asked
        process.wait()


def line(port):
    return walk.LongLine("127.0.0.1", port, Pace(1000))


def visited(place, monkeypatch):
    monkeypatch.setattr(walk, "PAUSE", 0)
    out = walk.visit(place, walk.SCAN)
    assert VALUE not in json.dumps(out) and "Birkholm" not in json.dumps(out)
    return out, {(row["place"].removeprefix(place.label).lstrip("/"), row["kind"]) for row in out["rows"] if row["sure"] != "look"}


@pytest.fixture
def web_server(share):
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), partial(type("Quiet", (http.server.SimpleHTTPRequestHandler,), {"log_message": lambda *a: None}), directory=str(share)))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server.server_port
    server.shutdown()


def test_a_web_folder(web_server, monkeypatch):
    out, found = visited(web.Folder("web folder", "http://files", line(web_server)), monkeypatch)
    assert found == EXPECTED and out["names"] == out["opened"] == 6 and out["parts"] == 1 and out["state"] == "looked"


@pytest.mark.skipif(os.geteuid() != 0, reason="vsftpd shows one folder only when root starts it")
def test_ftp(share, start, tmp_path, monkeypatch):
    port = real.free_port()
    (tmp_path / "empty").mkdir()
    (tmp_path / "ftp.conf").write_text(f"listen=YES\nlisten_address=127.0.0.1\nlisten_port={port}\nbackground=NO\nanonymous_enable=YES\nanon_root={share}\n"
                                       f"secure_chroot_dir={tmp_path}/empty\nseccomp_sandbox=NO\n")
    place = files.Ftp("FTP", "ftp://files", line(start(["vsftpd", tmp_path / "ftp.conf"], port)))
    out, found = visited(place, monkeypatch)
    assert found == EXPECTED and out["opened"] == 6 and out["parts"] == 1


def test_rsync(share, start, tmp_path, monkeypatch):
    port = real.free_port()
    (tmp_path / "rsyncd.conf").write_text(f"port = {port}\naddress = 127.0.0.1\nuse chroot = no\n[pub]\npath = {share}\n[locked]\npath = {share}\nauth users = x\nsecrets file = /nonexistent\n")
    start(["rsync", "--daemon", "--no-detach", f"--config={tmp_path}/rsyncd.conf"], port)
    monkeypatch.chdir(tmp_path)
    place = files.Rsync("rsync module", "rsync://files/pub", line(port))
    place.module = "pub"
    assert visited(place, monkeypatch)[1] == EXPECTED
    place = files.Rsync("rsync module", "rsync://files/locked", line(port))
    place.module = "locked"
    assert visited(place, monkeypatch)[0]["state"] == "closed"


@pytest.mark.skipif(os.geteuid() != 0, reason="Samba starts as root only")
def test_smb(share, start, tmp_path, monkeypatch):
    port = real.free_port()
    folders = "".join(f" {name} = {tmp_path}/smb\n" for name in ("lock directory", "state directory", "cache directory", "pid directory", "private dir", "ncalrpc dir"))
    (tmp_path / "smb").mkdir()
    (tmp_path / "smb.conf").write_text(f"[global]\n smb ports = {port}\n interfaces = 127.0.0.1\n bind interfaces only = yes\n map to guest = Bad User\n disable netbios = yes\n log file = {tmp_path}/log\n{folders}"
                                       f"[pub]\n path = {share}\n guest ok = yes\n[locked]\n path = {share}\n")
    start(["smbd", "-s", tmp_path / "smb.conf", "-F", "--no-process-group"], port)
    for name, state in (("pub", "looked"), ("locked", "closed")):
        place = files.Smb("Windows share", f"smb://files/{name}", line(port))
        place.share = name
        out, found = visited(place, monkeypatch)
        assert out["state"] == state and found == (EXPECTED if state == "looked" else set())


def test_redis_gives_names_only(start, monkeypatch):
    port = start(["redis-server", "--port", port := real.free_port(), "--bind", "127.0.0.1", "--save", ""], port)
    with socket.create_connection(("127.0.0.1", port)) as link:
        link.sendall(b"".join(b"SET session:%d:Xk9!abcDEF77 secret-value\r\n" % n for n in range(700)) + b"SET color blue\r\n")
        while link.recv(65536).count(b"OK") == 0:
            pass
        time.sleep(0.3)
    place = stores.Keys("Redis", "redis://cache", line(port))
    place.names_only = "names only"
    out, _ = visited(place, monkeypatch)
    assert out["names"] == 701 and out["opened"] == 0 and out["rows"][0]["place"] == "redis://cache/session*" and out["rows"][0]["count"] == 700
    assert "Xk9" not in json.dumps(out)


def test_a_finding_from_names_alone_says_so():
    adapter = engine.adapters()["places"]
    healthy = json.loads(adapter.cases["healthy"]["visited"])
    found = [{"place": "redis://cache/session*", "kind": "token", "how": "names that belong to sign-ins or secrets", "sure": "likely"}]
    for names_only in (True, False):
        row = {**healthy[0], "secrets": found, "names_only": names_only}
        answers = cases.answers_of(adapter, functions_of(adapter.source), {**adapter.cases["healthy"], "visited": json.dumps([row])})
        said = Bench(adapter, functions_of(adapter.source), cases.target_of(adapter), answers).judge()["checks"]["PLC-SECRET"]
        assert "session*" in str(said) and ("Only the names say so, no value was read" in str(said)) is names_only


# ---- servers that want us to do harm, or never let us go


def test_only_links_downwards_are_followed():
    below = web.Folder._below
    assert below("/a/", "b.txt") == "/a/b.txt" and below("/a/", "/a/b/") == "/a/b/" and below("/a/", "x%20y") == "/a/x y"
    for link in ("../x", "/etc/passwd", "//evil/x", "http://evil/x", "?C=N", "b?delete=1", "%2e%2e/%2e%2e/x/../y", "a/../../b", "javascript:x", "", "./", "b%0d%0aX: y", "c#d"):
        assert below("/a/", link) == "", link


class Endless(http.server.BaseHTTPRequestHandler):
    """Every folder holds another one, and every file never ends."""

    protocol_version, asked = "HTTP/1.1", []

    def log_message(self, *_):
        pass

    def do_GET(self):
        self.asked.append(self.path)
        self.send_response(200)
        self.end_headers()
        self.close_connection = True
        try:
            if self.path.endswith("/"):
                self.wfile.write(b"<title>Index of /</title>" + b"".join(b'<a href="f%d.txt">f</a>' % n for n in range(20)) + b'<a href="more/">more</a><a href="/admin/delete">x</a>')
            else:
                while True:
                    self.wfile.write(b"password: \n" * 1000)
        except OSError:
            pass


def test_a_server_without_an_end(monkeypatch):
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Endless)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setattr(walk, "NAMES", 500)
    monkeypatch.setattr(walk, "RANKED", 20)
    monkeypatch.setattr(walk, "RANDOM", 10)
    out, _ = visited(web.Folder("web folder", "http://files", line(server.server_port)), monkeypatch)
    server.shutdown()
    assert out["names"] == 500 and out["more_names"] and out["opened"] == 30, out
    assert out["by_chance"] == 10 and out["bytes"] <= 30 * walk.FIRST_BYTES
    assert "/admin/delete" not in Endless.asked


class Answers(http.server.BaseHTTPRequestHandler):
    """Gives what the test wants for each path."""

    wanted: dict = {}

    def log_message(self, *_):
        pass

    def do_GET(self):
        status, body = self.wanted.get(self.path, (404, b""))
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        with contextlib.suppress(OSError):
            self.wfile.write(body)


@pytest.fixture
def web_answers():
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Answers)
    threading.Thread(target=server.serve_forever, daemon=True).start()

    def give(**answers):
        Answers.wanted = answers.pop("paths")
        return line(server.server_port)
    yield give
    server.shutdown()


INDEX = b"<title>Index of /</title>"


@pytest.mark.parametrize("paths, names, more", [
    ({"/": (200, INDEX + b'<a href="a.txt">a</a><a href="?C=N;O=D">N</a><a href="../">up</a>'), "/a.txt": (200, b"milk")}, 1, False),
    ({"/": (200, INDEX + b'<a href="a.txt">a</a><a href="b/">b</a>'), "/a.txt": (200, b"milk"), "/b/": (503, b"")}, 1, True),
    ({"/": (200, INDEX + b'<a href="a.txt">a</a><a href="b/">b</a>'), "/a.txt": (200, b"milk"), "/b/": (200, b"<p>welcome")}, 2, True),
    ({"/": (200, INDEX + b'<a href="My%20Files/">b</a>'), "/My%20Files/": (200, INDEX + b'<a href="b%C3%BC.txt">b</a>'), "/My%20Files/b%C3%BC.txt": (200, b"milk")}, 1, False),
    ({"/": (200, INDEX + b'<a href="a.txt">a</a><a href="get?file=b">b</a>'), "/a.txt": (200, b"milk")}, 1, True),
    ({"/": (200, INDEX + b'<a href="a.txt">a</a>' + b" " * 5_000_000), "/a.txt": (200, b"milk")}, 1, True),
])
def test_a_list_that_was_not_whole_says_so(web_answers, monkeypatch, paths, names, more):
    out, _ = visited(web.Folder("web folder", "http://files", web_answers(paths=paths)), monkeypatch)
    assert (out["names"], out["more_names"], out["unread"]) == (names, more, {})


@pytest.mark.parametrize("body", [b"no JSON", b"5", b"[5]", b'[{"index": 5}]', b"[" * 100_000, b""])
def test_odd_answers_end_one_place_and_not_the_program(web_answers, monkeypatch, body):
    out, _ = visited(web.Search("search index", "elasticsearch://files", web_answers(paths={"/_cat/indices?h=index&format=json": (200, body)})), monkeypatch)
    assert out["state"] == "not looked" and out["note"]


def test_a_file_that_our_own_code_stumbles_over_was_not_read(web_answers, monkeypatch):
    def stumble(*_):
        raise RuntimeError(VALUE)
    monkeypatch.setattr(walk.look, "judge_bytes", stumble)
    out, _ = visited(web.Folder("web folder", "http://files", web_answers(paths={"/": (200, INDEX + b'<a href="a.txt">a</a>'), "/a.txt": (200, b"password")})), monkeypatch)
    assert out["unread"] == {"this program stumbled over it": 1}


def test_a_long_page_of_a_bucket_is_read_quickly(web_answers, monkeypatch):
    page = b"<ListBucketResult>" + b"<Contents>" * 300_000
    began = time.monotonic()
    place = web.Bucket("bucket", "http://files/b", web_answers(paths={"/b?list-type=2&max-keys=1000": (200, page)}))
    place.bucket = "b"
    out, _ = visited(place, monkeypatch)
    assert time.monotonic() - began < 10 and out["more_names"] is False and out["state"] == "looked" or out["names"] == 0


def test_every_place_is_named_even_when_it_is_not_visited(web_server, tmp_path):
    """Sixty shares at a port that no longer answers do not hide what lies at the next one."""
    order = {"address": "127.0.0.1", "name": "", "door": 0, "buckets": [], "per_second": 1000, "seconds": 60,
             "spots": [{"service": "smb", "port": real.free_port(), "tls": False, "names": [f"s{n}" for n in range(60)] + ["IPC$", "old$"]}, {"service": "web", "port": web_server, "tls": False, "names": []}]}
    done = subprocess.run([sys.executable, "-m", "usvaf.leaks.places"], input=json.dumps(order).encode(), capture_output=True, cwd=Path(walk.__file__).parents[3], timeout=60)
    rows = [json.loads(row) for row in done.stdout.splitlines()]
    assert done.returncode == 0 and [row["service"] for row in rows if row.get("done")] == ["smb", "web"]
    smb = [row for row in rows if row["service"] == "smb" and "label" in row]
    assert len(smb) == 51 and smb[-1]["label"].startswith("11 more") and "old$" in smb[-1]["label"] and {row["state"] for row in smb} == {"not looked"}
    assert any(row["place"].endswith("docs/notes.txt") for row in rows if row["service"] == "web" and "label" in row for row in row["rows"])


def test_what_was_found_stays_when_the_program_ends_early(monkeypatch):
    row = {"port": 21, "service": "ftp", "kind": "FTP", "label": "ftp://files", "state": "looked", "note": "", "names": 1, "opened": 1, "rows": [{"place": "ftp://files/a", "kind": "password", "how": "x", "sure": "certain", "count": 1}]}
    out = "\n".join(json.dumps(r) for r in (row, {"port": 21, "service": "ftp", "done": True})) + '\n{"port": 9200, "serv'
    monkeypatch.setattr(open_places.cage, "probe", lambda: cage.Probe(True, {}, "", ""))
    monkeypatch.setattr(open_places.cage, "run", lambda *a, **k: cage.Ended(None, out.encode(), b"", 1.0, "time"))
    got = open_places.look(Target("files", ("server",), "127.0.0.1"), "127.0.0.1", {"answers": ROWS})
    assert got[0]["secrets"] and [(r["service"], r["state"], r["note"]) for r in got[1:]] == [("elasticsearch", "not looked", "the time was up"), ("nfs", "not looked", "the time was up")]


def test_requests_have_a_brake(monkeypatch):
    monkeypatch.setattr(walk, "TURNS", Pace(20))
    with socket.create_server(("127.0.0.1", 0)) as server, line(server.getsockname()[1]) as there:
        began = time.monotonic()
        for _ in range(11):
            there.send(b"x")
    assert time.monotonic() - began > 0.45


def test_a_place_with_many_closed_doors_is_left(monkeypatch):
    class Doors(walk.Place):
        tried = 0

        def names(self):
            yield from (walk.Name(f"{n}.txt", 5) for n in range(100))

        def read(self, name, most):
            self.tried += 1
            self.shut()
            raise walk.Cut("closed")
    place = Doors("x", "x://x", line(9))
    out, _ = visited(place, monkeypatch)
    assert place.tried == out["closed"] == walk.CLOSED_DOORS


# ---- the way there


ROWS = [{"port": 21, "service": "ftp", "state": "answered", "fields": {"answers_without_login": "x"}}, {"port": 2121, "service": "ftp", "state": "answered", "fields": {"answers_without_login": False}},
        {"port": 445, "service": "smb", "state": "answered", "fields": {"version": "3.1.1"}}, {"port": 111, "service": "rpcbind", "state": "answered", "fields": {"mountd_port": 20048, "exports": [{"path": "/a", "clients": []}]}},
        {"port": 9200, "service": "web", "state": "answered", "fields": {"tls": False}}, {"port": 9200, "service": "elasticsearch", "state": "answered", "fields": {"answers_without_login": "x"}},
        {"port": 6379, "service": "redis", "state": "silent", "fields": {}}, {"port": 443, "service": "web", "state": "answered", "fields": {"tls": True, "client_certificate": "needed"}}]


def test_nobody_goes_where_strangers_got_nothing():
    assert [(row["service"], row["port"]) for row in open_places.spots({"answers": ROWS})] == [("ftp", 21), ("elasticsearch", 9200), ("nfs", 2049)]


def test_what_the_cage_says_is_only_data():
    row = {"port": 1, "service": "ftp", "kind": "FTP", "label": "l", "state": "looked", "note": "", "names": 1, "opened": 1, "rows": [
        {"place": "a", "kind": "password", "how": "x", "sure": "likely", "count": 1, "value": VALUE}, {"place": "b", "kind": "pay list", "how": "x", "sure": "certain"}, {"place": "c", "kind": "evil", "sure": "certain"}, {"place": 5, "kind": "password", "sure": "certain"}]}
    got = open_places._row(row)
    assert [r["place"] for r in got["secrets"]] == ["a"] and [r["place"] for r in got["private"]] == ["b"] and VALUE not in json.dumps(got)
    told = json.loads(open_places.raw_answers([got])["visited"]["bodies"][0])[0]
    assert told["private"] == {"pay list": 1}


@pytest.mark.skipif(not cage.probe().ok, reason="no lock here")
def test_the_door_for_ftp_leads_to_high_ports_only(tmp_path):
    """The program in the cage asks for a port. It gets one of the same address, from 1024 up, and none that is on the list of never."""
    with socket.create_server(("127.0.0.1", 0)) as high, socket.create_server(("127.0.0.1", 0)) as never:
        ask = ("import socket,struct,sys\nfor p in map(int, sys.argv[1:]):\n s=socket.create_connection(('127.0.0.1',1),5)\n s.sendall(struct.pack('!H',p))\n"
               " try: print(p, s.recv(10))\n except OSError: print(p, 'broken')\n")
        threading.Thread(target=lambda: high.accept()[0].sendall(b"hello"), daemon=True).start()
        ports = [high.getsockname()[1], never.getsockname()[1], 22]
        relay = cage.Relay("127.0.0.1", [], per_second=50, max_bytes=1000, door=1, never=ports[1:2])
        done = cage.run(["/usr/bin/python3", "-c", ask, *map(str, ports)], folder=tmp_path, relay=relay, timeout=20)
    said = done.out.decode().split("\n")
    assert said[0] == f"{ports[0]} b'hello'" and "hello" not in "".join(said[1:]) and struct.pack("!H", 1) and len(said) == 4


@pytest.mark.skipif(not cage.probe().ok or os.geteuid() == 0, reason="needs the lock, and an ordinary user")
def test_the_whole_way(usvaf, web_server):  # noqa: F811
    usvaf("target", "add", "files", "127.0.0.1", "--class", "server", "--port", f"web={web_server}")
    usvaf("approve", "files", "--network", "127.0.0.1", "--may", "services", "--by", "Owner")
    usvaf("scan", "files", "--only", "services", "--only", "places")
    first = json.loads(usvaf("report", "--json")[1])
    assert first["targets"][0]["places"] == [] and "nobody allowed it yet" in first["targets"][0]["parts"][1]["why"]
    usvaf("approve", "files", "--network", "127.0.0.1", "--may", "open-places", "--by", "Owner")
    key = usvaf.home / "keys" / "seal.pub"
    if not key.exists():
        (usvaf.home.parent / "k").write_text("-----BEGIN OPENSSH PRIVATE KEY-----\nx\n-----END OPENSSH PRIVATE KEY-----\n")
        usvaf("credential", "add", "x", "--kind", "key", "--for", "files", "--until", "2099-01-01", "--user", "x", "--key-file", usvaf.home.parent / "k")
    code, said = usvaf("scan", "files", "--only", "services", "--only", "places")
    assert code == 1 and "holds passwords or keys" in said and "private data of people" in said
    text = max((usvaf.home / "results").glob("*/report.html"), key=lambda p: p.stat().st_mtime).read_text() + usvaf("report", "--json")[1]
    assert "docs/notes.txt" in text and "raises" not in text and VALUE not in text
    assert "raises" not in (usvaf.home / "log" / "log.jsonl").read_text()
    code, said = usvaf("homes", "open")
    assert code == 0 and "raises 2026.csv" in said and "Birkholm" not in said
    assert "Allowed by Owner: no reference given" in said and "Nobody signed" not in said       # there is a passphrase, so the scan asked for it and signed
    assert homes.newest(usvaf.home) == []


def test_a_list_is_recognised_by_its_words():
    assert lists_files(web.Page(200, {}, b"<title>Index of /</title><a href='a'>a</a>", False)) == 1
