"""Programs of others: only the file that we know gets in, and what they say is a finding to confirm at most."""

import hashlib
import io
import json
import os
import shutil
import socket
import tarfile
import threading
from contextlib import contextmanager

import pytest
import real

from usvaf import cage, cli, engine, tools, vault
from usvaf.outside import ports_for_tools
from usvaf.util import UsvafError

ordinary = pytest.mark.skipif(os.geteuid() == 0 or not cage.probe().ok, reason="needs an ordinary user and the lock")


def packed(*files):
    """An archive as projects publish it: everything in one folder."""
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:gz") as archive:
        for name, text, kind in files:
            member = tarfile.TarInfo(name)
            member.type, member.size, member.mode = kind, len(text), 0o755
            member.linkname = "/etc/passwd" if kind != tarfile.REGTYPE else ""
            archive.addfile(member, io.BytesIO(text))
    return out.getvalue()


@pytest.fixture
def one(monkeypatch):
    """A list with one tool in it, whose file is `data`."""
    def make(data, **more):
        given = {"title": "Echo", "version": "1.0", "url": "https://192.0.2.1/echo.tar.gz", "sha256": hashlib.sha256(data).hexdigest(), "run": ["python", "-B", "-m", "echo"], "python_path": ".", **more}
        monkeypatch.setattr(tools, "_list", lambda: {"echo": given})
    return make


def test_a_changed_file_is_thrown_away(one, tmp_path):
    good = packed(("echo-1.0/echo.py", b"print(1)", tarfile.REGTYPE))
    one(good)
    with pytest.raises(UsvafError, match="thrown away"):
        tools.unpack("echo", good + b"x", tmp_path)
    assert not (tmp_path / "tools").exists()
    (tmp_path / "file").write_bytes(good + b"x")
    with pytest.raises(UsvafError, match="none of the files"):
        tools.from_file(tmp_path / "file", tmp_path)


def test_an_archive_writes_only_into_its_own_folder(one, tmp_path):
    data = packed(("echo-1.0/echo.py", b"print(1)", tarfile.REGTYPE), ("echo-1.0/../../outside", b"x", tarfile.REGTYPE), ("/etc/usvaf-test", b"x", tarfile.REGTYPE),
                  ("echo-1.0/link", b"", tarfile.SYMTYPE), ("echo-1.0/hard", b"", tarfile.LNKTYPE), ("echo-1.0/pipe", b"", tarfile.FIFOTYPE))
    one(data)
    (tmp_path / "file").write_bytes(data)
    assert "right checksum" in tools.from_file(tmp_path / "file", tmp_path)
    found = {str(path.relative_to(tmp_path)) for path in tmp_path.rglob("*") if not path.is_dir()}
    assert found == {"file", "tools/echo-1.0/echo.py", "tools/echo-1.0/etc/usvaf-test"} and not os.path.exists("/etc/usvaf-test")
    assert (tmp_path / "tools/echo-1.0/echo.py").stat().st_mode & 0o077 == 0


def test_a_tool_that_is_not_here_says_how_to_get_it(one, tmp_path):
    one(b"")
    assert not tools.find("echo", tmp_path).command and "--fetch" in tools.find("echo", tmp_path).why


def test_which_ports_the_tools_get():
    seen = {"ports": [{"port": 22, "state": "open"}, {"port": 443, "state": "open"}, {"port": 7000, "state": "open"}, {"port": 80, "state": "closed"}, {"port": 502, "state": "open"}],
            "answers": [{"service": "ssh", "port": 22, "state": "answered"}, {"service": "tls", "port": 443, "state": "answered"}, {"service": "http", "port": 7000, "state": "refused"}]}
    rows = {row["port"]: row for row in ports_for_tools(seen)}
    assert set(rows) == {22, 443, 7000}, "closed ports and those of machines stay out"
    assert rows[22]["ssh"] and not rows[22]["unknown"]
    assert rows[443]["tls"] and rows[443]["unknown"] and rows[7000]["unknown"]


# ---- the whole way, with a server that has faults ----

@pytest.fixture
def scan(tmp_path, monkeypatch, capsys):
    monkeypatch.setitem(vault.COST, "n", 2 ** 15)
    home = tmp_path / "home"

    def run(*words):
        code = cli.main(["--home", str(home), *map(str, words)])
        out = capsys.readouterr()
        return code, out.out + out.err

    def go(port, *more):
        run("target", "add", "box", "127.0.0.1", "--class", "ubuntu", "--port", f"ssh={port}")
        run("approve", "box", "--network", "127.0.0.1", "--by", "Owner")
        run("scan", "--mode", "outside", *more)
        return json.loads(run("report", "--json")[1])
    go.home = home
    return go


@contextmanager
def talker(reply):
    """A server that answers every connection with the same bytes and counts the connections."""
    with socket.create_server(("127.0.0.1", 0)) as server:
        seen = []

        def serve():
            while True:
                try:
                    link, _ = server.accept()
                except OSError:
                    return
                with link:
                    seen.append(1)
                    try:
                        link.settimeout(1)
                        link.sendall(reply)
                        link.recv(1000)
                    except OSError:
                        pass
        threading.Thread(target=serve, daemon=True).start()
        yield server.getsockname()[1], seen
        server.shutdown(socket.SHUT_RDWR)


@ordinary
def test_a_tool_reports_and_our_page_says_to_confirm(scan, one, tmp_path):
    report = {"kex": [{"algorithm": "old-group", "notes": {"fail": ["using small 1024-bit modulus"]}}], "key": [], "enc": []}
    data = packed(("a/echo.py", f"import socket, sys\nsocket.create_connection(('127.0.0.1', int(sys.argv[-2])), 5).close()\nprint('''{json.dumps(report)}''')\n".encode(), tarfile.REGTYPE))
    one(data)
    listed = tools._list()["echo"]
    with pytest.MonkeyPatch.context() as patch, real.sshd(tmp_path) as (port, _, _):
        patch.setattr(tools, "_list", lambda: {"ssh-audit": listed, "testssl": listed, "nmap": {**listed, "version": "0"}})
        (tmp_path / "home").mkdir(mode=0o700)
        tools.unpack("ssh-audit", data, scan.home)
        seen = scan(port, "--only", "services", "--only", "sshaudit")
    found = [f for f in seen["findings"] if f["adapter"] == "sshaudit"]
    assert seen["targets"][0]["parts"][1]["state"] == "assessed", seen["targets"][0]["parts"]
    assert f"tcp/{port}: old-group" in [f["object"] for f in found] and {f["sure"] for f in found} == {"to confirm"}


@ordinary
@pytest.mark.skipif(not shutil.which("nmap"), reason="Nmap is not installed")
def test_nmap_names_an_unknown_port_and_proves_nothing(scan):
    with talker(b"220 mail.example.test ESMTP Postfix\r\n") as (port, _):
        seen = scan(port, "--only", "services", "--only", "nmap", "--depth", "deep")
    part = next(p for p in seen["targets"][0]["parts"] if p["adapter"] == "nmap")
    assert part["state"] in ("assessed", "left out") and not part["passed"], part
    assert not [f for f in seen["findings"] if f["adapter"] == "nmap"]


@ordinary
def test_without_the_lock_no_tool_starts(scan, monkeypatch, tmp_path):
    real_probe = cage.probe()
    monkeypatch.setattr(cage, "probe", lambda: real_probe._replace(ok=False, why="no lock here"))
    with real.sshd(tmp_path) as (port, _, _):
        seen = scan(port)
    states = {p["adapter"]: (p["state"], p["why"]) for p in seen["targets"][0]["parts"]}
    assert states["services"][0] == "assessed" and states["sshaudit"][0] == "left out" and "no lock here" in states["sshaudit"][1]
    assert engine.adapters()["sshaudit"].over == "tool"
