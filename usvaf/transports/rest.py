"""HTTPS requests that only read. The address is fixed, the certificate is checked, nothing is followed, sizes and times are limited."""

from __future__ import annotations

import base64
import hashlib
import hmac
import http.client
import ssl
import tempfile
import urllib.parse
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from ..manifest import Question
from . import MOST_BYTES, NotReached, SignInFailed, Way, answer, at_most, hang_up


class Https(http.client.HTTPSConnection):
    """Speaks over a socket that is already there. The certificate is compared before the first byte of a request."""

    def __init__(self, way: Way, context: ssl.SSLContext):
        super().__init__(way.host, way.port, context=context, timeout=way.seconds)
        self._way, self._tls, self.raw = way, context, None

    def connect(self) -> None:
        raw = self._way.connect()
        self.raw = raw.dup()  # wrap_socket takes `raw` over; this one stays to end a handshake that never ends
        self.sock = self._tls.wrap_socket(raw, server_hostname=self._way.host)
        if self._way.pin and fingerprint(self.sock.getpeercert(True)) != self._way.pin:
            self.sock.close()
            raise SignInFailed("other_key", f"{self._way.host} shows another certificate than the stored one. Either it was renewed, or somebody stands in between. Nothing was sent")


def fingerprint(certificate: bytes | None) -> str:
    return "sha256:" + hashlib.sha256(certificate or b"").hexdigest()


def tls(way: Way) -> ssl.SSLContext:
    """A stored certificate counts by itself. Without one the usual rules hold: a known authority and the right name."""
    if way.pin:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
    else:
        context = ssl.create_default_context(cafile=way.ca or None)
    if way.credential and way.credential["kind"] == "certificate":
        with tempfile.TemporaryDirectory(prefix="usvaf-") as folder:  # the library takes files only
            place = Path(folder, "pair")
            place.touch(mode=0o600)
            place.write_text(way.credential["certificate"].strip() + "\n" + way.credential["private_key"].strip() + "\n")
            context.load_cert_chain(place)
    return context


class Rest:
    def __init__(self, way: Way):
        self.way, self._tls = way, tls(way)
        self._headers = {"Accept": "application/json", "User-Agent": "usvaf"}
        self._session: dict | None = None
        self._signature_counts = False      # CloudStack answers 401 to a wrong signature and to a command that the role does not have. After one good answer it is the role
        credential, kind = way.credential or {}, (way.credential or {}).get("kind")
        if kind == "basic":
            self._headers["Authorization"] = "Basic " + base64.b64encode(f"{credential['user']}:{credential['password']}".encode()).decode()
        elif kind == "bearer":
            self._headers["Authorization"] = "Bearer " + credential["token"]
        elif kind == "header":
            self._headers[credential["name"]] = credential["token"]
        elif kind == "session":
            self._begin(way.adapter.manifest["session"], credential["token"])

    def _begin(self, session: dict, token: str) -> None:
        """A product that wants a sign-in first: its manifest names the one path and the two headers."""
        status, headers, _ = self._send("POST", session["begin"], {session["send"]: token, "Content-Length": "0"})
        if status != 200 or session["get"].lower() not in headers:
            raise SignInFailed("sign_in_refused", f"{self.way.host} did not accept the token (answer {status})")
        self._session = session
        self._headers[session["get"]] = headers[session["get"].lower()]

    def _send(self, method: str, path: str, headers: dict[str, str]) -> tuple[int, dict[str, str], bytes]:
        link = Https(self.way, self._tls)
        try:
            with at_most(self.way.seconds, lambda: link.raw and hang_up(link.raw)) as late:
                try:
                    link.request(method, self.way.base + path, headers=headers)
                    reply = link.getresponse()
                    data = reply.read(MOST_BYTES + 1)
                except (OSError, http.client.HTTPException, ValueError) as error:
                    if late():
                        raise NotReached("too_slow", f"no end after {self.way.seconds:.0f} seconds") from None
                    if isinstance(error, ssl.SSLCertVerificationError):
                        raise SignInFailed("certificate", f"the certificate of {self.way.host} cannot be checked ({error.verify_message}). Give its authority as `ca`, or compare and store it with: usvaf doctor") from None
                    if isinstance(error, ssl.SSLError):
                        raise NotReached("tls", f"{self.way.host}: no TLS connection ({error.reason})") from None
                    raise NotReached("not_reached", f"{self.way.host}: the answer broke off ({type(error).__name__})") from None
            if late():
                raise NotReached("too_slow", f"no end after {self.way.seconds:.0f} seconds")
            return reply.status, {name.lower(): value for name, value in reply.getheaders()}, data
        finally:
            link.close()
            if link.raw:
                link.raw.close()

    def ask(self, question: Question, line: str) -> dict:
        if (self.way.credential or {}).get("kind") == "signed":
            line = _signed(line, self.way.credential, datetime.now(timezone.utc))
        try:
            status, headers, data = self._send("GET", line, self._headers)
        except NotReached as error:
            if error.code == "too_slow":
                return answer("failed", why=error.message)
            raise
        if len(data) > MOST_BYTES:
            return answer("ok", data[:MOST_BYTES].decode("utf-8", "replace"), code=status, cut=True)
        text = data.decode("utf-8", "replace")
        if status == 401 and self._signature_counts:
            return answer("refused", code=status, why="the role of the account does not allow this command (answer 401)")
        if status == 401:
            raise SignInFailed("sign_in_refused", f"{self.way.host} did not accept the credential (answer 401)")
        if status == 403:
            return answer("refused", code=status, why="the account may not read this (answer 403)")
        if status in (404, 405, 501):
            return answer("absent", code=status, why=f"the product does not have this (answer {status})")
        if not 200 <= status < 300:
            return answer("failed", code=status, why=f"answer {status}")
        self._signature_counts = (self.way.credential or {}).get("kind") == "signed"
        return answer("ok", text, code=status)

    def close(self) -> None:
        if self._session:
            try:
                self._send(self._session.get("end_with", "POST"), self._session["end"], {**self._headers, "Content-Length": "0"})
            except (NotReached, SignInFailed, KeyError):
                pass  # the product ends it by itself after a while


def _signed(line: str, credential: dict[str, Any], now: datetime | None = None) -> str:
    """Apache CloudStack signs the sorted query. HMAC-SHA1 is what its API defines. With `now` the request is worth nothing after
    ten minutes, which a server that enforces timestamps asks for (it allows fifteen)."""
    path, _, query = line.partition("?")
    pairs = [*urllib.parse.parse_qsl(query, keep_blank_values=True), ("apiKey", credential["access_key"]), ("response", "json")]
    if now:
        pairs += [("signatureVersion", "3"), ("expires", f"{now + timedelta(minutes=10):%Y-%m-%dT%H:%M:%S+0000}")]
    text = "&".join(f"{name}={urllib.parse.quote(value, safe='*').replace('~', '%7E')}" for name, value in sorted(pairs))      # the order and the letters of the server's own Java
    mark = base64.b64encode(hmac.new(credential["secret_key"].encode(), text.lower().encode(), hashlib.sha1).digest()).decode()
    return f"{path}?{text}&signature={urllib.parse.quote(mark, safe='')}"


def certificate(way: Way) -> str:
    """The fingerprint that a TLS port shows, without sending anything."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
    with way.connect() as raw, context.wrap_socket(raw, server_hostname=way.host) as sock:
        return fingerprint(sock.getpeercert(True))
