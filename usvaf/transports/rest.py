"""HTTPS requests that only read. The address is fixed, the certificate is checked, nothing is followed, sizes and times are limited."""

from __future__ import annotations

import base64
import hashlib
import hmac
import http.client
import json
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
        session = way.adapter.manifest.get("session")
        if kind == "basic" and session and "session" not in way.adapter.sign_in:
            self._begin(session, credential)
        elif kind == "basic":
            self._headers["Authorization"] = _basic(credential)
        elif kind == "bearer":
            self._headers["Authorization"] = "Bearer " + credential["token"]
        elif kind == "header":
            self._headers[credential["name"]] = credential["token"]
        elif kind == "session":
            self._begin(session, credential)

    def _begin(self, session: dict, credential: dict) -> None:
        """A product that wants a sign-in first: its manifest names the one path, how the credential is sent and where the mark of the session stands."""
        self._headers.update(session.get("with", {}))
        headers, body = dict(self._headers), None
        if isinstance(session["send"], dict):
            body, kind = _filled(session, credential)
            headers["Content-Type"] = kind
        elif session["send"] == "basic":
            headers["Authorization"] = _basic(credential)
        else:
            headers[session["send"]] = credential["token"]
        status, got, data = self._send("POST", session["begin"], {**headers, "Content-Length": str(len(body or b""))}, body)
        mark = _mark(session["get"], got, data) if status in (200, 201) else ""
        if not mark:
            raise SignInFailed("sign_in_refused", f"{self.way.host} did not accept the {'token' if 'token' in credential else 'account'} (answer {status})")
        name, _, word = session.get("use", session["get"]).partition(": ")
        self._session = session
        self._headers[name] = f"{word} {mark}" if word else mark

    def _send(self, method: str, path: str, headers: dict[str, str], body: bytes | None = None) -> tuple[int, dict[str, str], bytes]:
        link = Https(self.way, self._tls)
        try:
            with at_most(self.way.seconds, lambda: link.raw and hang_up(link.raw)) as late:
                try:
                    link.request(method, self.way.base + path, body=body, headers=headers)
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
            if _expected(question.none_if, f"answer {status}"):      # the manifest says that this product answers so when there is nothing
                return answer("absent", code=status, why=f"the product has nothing here (answer {status})")
            return answer("failed", code=status, why=f"answer {status}")
        self._signature_counts = (self.way.credential or {}).get("kind") == "signed"
        return answer("ok", text, code=status)

    def close(self) -> None:
        if self._session:
            try:
                self._send(self._session.get("end_with", "POST"), self._session["end"], {**self._headers, "Content-Length": "0"})
            except (NotReached, SignInFailed, KeyError):
                pass  # the product ends it by itself after a while


def _basic(credential: dict[str, Any]) -> str:
    return "Basic " + base64.b64encode(f"{credential['user']}:{credential['password']}".encode()).decode()


def _filled(session: dict, credential: dict[str, Any]) -> tuple[bytes, str]:
    """The body of the sign-in, as JSON or as a form. `<user>` and `<password>` are filled in, everything else is fixed text."""
    fields = {name: credential[value[1:-1]] if value in ("<user>", "<password>") else value for name, value in session["send"].items()}
    if session.get("as") == "form":
        return urllib.parse.urlencode(fields).encode(), "application/x-www-form-urlencoded"
    return json.dumps(fields).encode(), "application/json"


def _mark(where: str, headers: dict[str, str], data: bytes) -> str:
    """The mark of a session: in a header, as the whole body, or in one field of it. Anything else than plain letters is no mark."""
    if where.partition(".")[0] != "body":
        found: Any = headers.get(where.lower(), "")
    else:
        try:
            found = json.loads(data)
        except (ValueError, RecursionError):
            return ""
        for part in where.split(".")[1:]:
            found = found.get(part) if isinstance(found, dict) else ""
    return found if isinstance(found, str) and found.isascii() and found.isprintable() and len(found) <= 16_000 else ""


def _expected(none_if: Any, said: str) -> bool:
    return said in (none_if if isinstance(none_if, list) else [none_if])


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
