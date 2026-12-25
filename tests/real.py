"""Real servers for the tests, started by an ordinary user on this computer, on free ports."""

import datetime as dt
import getpass
import http.server
import json
import shutil
import socket
import socketserver
import ssl
import subprocess
import threading
import time
from contextlib import contextmanager

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

SSHD = shutil.which("sshd", path="/usr/sbin:/usr/bin")
SLAPD = shutil.which("slapd", path="/usr/sbin:/usr/bin:/usr/lib/openldap")
ME = getpass.getuser()


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_for(port, process=None):
    for _ in range(200):
        with socket.socket() as sock:
            if sock.connect_ex(("127.0.0.1", port)) == 0:
                return
        if process and process.poll() is not None:
            break
        time.sleep(0.05)
    raise RuntimeError("the server did not start")


def certificate(folder, name="localhost"):
    key = ec.generate_private_key(ec.SECP256R1())
    who = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = dt.datetime.now(dt.timezone.utc)
    made = (x509.CertificateBuilder().subject_name(who).issuer_name(who).public_key(key.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(1))
            .not_valid_after(now + dt.timedelta(30)).add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), False).add_extension(x509.BasicConstraints(True, None), True).sign(key, hashes.SHA256()))
    (folder / "cert.pem").write_bytes(made.public_bytes(serialization.Encoding.PEM))
    (folder / "key.pem").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return "sha256:" + made.fingerprint(hashes.SHA256()).hex()


@contextmanager
def sshd(folder, *settings):
    """Yields the port, the host key line and the private key that signs in."""
    if not SSHD:
        pytest.skip("no OpenSSH server here")
    for name in ("host", "user"):
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(folder / name)], check=True)
    (folder / "authorized").write_text((folder / "user.pub").read_text())
    port = free_port()
    (folder / "config").write_text("\n".join([
        f"Port {port}", "ListenAddress 127.0.0.1", f"HostKey {folder}/host", f"AuthorizedKeysFile {folder}/authorized", "PidFile none", "UsePAM no", "StrictModes no", "PasswordAuthentication no",
        "KbdInteractiveAuthentication no", *settings]) + "\n")
    process = subprocess.Popen([SSHD, "-D", "-e", "-f", str(folder / "config")], stderr=open(folder / "sshd.log", "w"))  # noqa: SIM115
    try:
        wait_for(port, process)
        yield port, " ".join((folder / "host.pub").read_text().split()[:2]), (folder / "user").read_text()
    finally:
        process.terminate()
        process.wait()


@contextmanager
def https(folder, reply):
    """`reply(handler)` returns status, headers and body, or None when it has answered by itself."""
    print_ = certificate(folder)
    seen = []

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def _any(self):
            seen.append((self.command, self.path, dict(self.headers)))
            out = reply(self)
            if out is None:
                return
            status, headers, body = out
            body = body.encode() if isinstance(body, str) else json.dumps(body).encode() if not isinstance(body, bytes) else body
            self.send_response(status)
            for name, value in {"Content-Type": "application/json", **headers, "Content-Length": str(len(body))}.items():
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(body)

        do_GET = do_POST = do_DELETE = _any

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    server.handle_error = lambda *args: None
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(folder / "cert.pem", folder / "key.pem")
    server.socket = context.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield server.server_port, print_, seen
    finally:
        server.shutdown()
        server.server_close()


@contextmanager
def open_store():
    """Answers like a Redis without a password at its usual port, so that a scan of this computer always has something to find."""
    replies = {b"DBSIZE": b":3\r\n", b"INFO": b"$19\r\nredis_version:7.0.1\r\n"}

    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            while data := self.request.recv(1000):
                self.request.sendall(next((reply for word, reply in replies.items() if word in data), b"-ERR unknown command\r\n"))

    class Server(socketserver.ThreadingTCPServer):
        allow_reuse_address, daemon_threads = True, True
    try:
        server = Server(("127.0.0.1", 6379), Handler)
    except OSError:
        yield       # a real one is already there
        return
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield
    finally:
        server.shutdown()
        server.server_close()


@contextmanager
def slapd(folder, people=1200):
    if not SLAPD:
        pytest.skip("no OpenLDAP server here")
    print_ = certificate(folder)
    (folder / "db").mkdir()
    schema = "/etc/ldap/schema" if __import__("os").path.isdir("/etc/ldap/schema") else "/etc/openldap/schema"
    port, plain = free_port(), free_port()
    (folder / "slapd.conf").write_text(f"""include {schema}/core.schema
include {schema}/cosine.schema
include {schema}/nis.schema
modulepath /usr/lib/ldap
moduleload back_mdb
pidfile {folder}/pid
TLSCertificateFile {folder}/cert.pem
TLSCertificateKeyFile {folder}/key.pem
sizelimit size.soft=500 size.hard=500 size.pr=500 size.prtotal=unlimited
database mdb
suffix "dc=corp,dc=example"
rootdn "cn=admin,dc=corp,dc=example"
rootpw planted-Secret-1
directory {folder}/db
access to attrs=userPassword by anonymous auth by * none
access to dn.subtree="ou=closed,dc=corp,dc=example" by * none
access to * by users read by anonymous none
""")
    rows = ["dn: dc=corp,dc=example\nobjectClass: dcObject\nobjectClass: organization\no: Corp\ndc: corp\n",
            "dn: ou=people,dc=corp,dc=example\nobjectClass: organizationalUnit\nou: people\n",
            "dn: cn=reader,dc=corp,dc=example\nobjectClass: organizationalRole\nobjectClass: simpleSecurityObject\ncn: reader\nuserPassword: reader-Secret-2\n"]
    rows += [f"dn: uid=user{n},ou=people,dc=corp,dc=example\nobjectClass: account\nobjectClass: posixAccount\nuid: user{n}\ncn: User {n}\nuidNumber: {10000 + n}\ngidNumber: 100\nhomeDirectory: /home/user{n}\nuserPassword: hidden{n}\n" for n in range(people)]
    (folder / "data.ldif").write_text("\n".join(rows))
    subprocess.run([SLAPD, "-T", "add", "-q", "-f", str(folder / "slapd.conf"), "-l", str(folder / "data.ldif")], check=True, capture_output=True)
    process = subprocess.Popen([SLAPD, "-d", "0", "-f", str(folder / "slapd.conf"), "-h", f"ldaps://127.0.0.1:{port} ldap://127.0.0.1:{plain}"], stderr=subprocess.DEVNULL)
    try:
        wait_for(port, process)
        yield port, plain, print_
    finally:
        process.terminate()
        process.wait()
