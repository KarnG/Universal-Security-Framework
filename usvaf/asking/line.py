"""One open port of a stranger. Every limit lies here, so that no question can forget one."""

from __future__ import annotations

import contextlib
import ipaddress
import socket
import ssl
import threading
import time
from collections.abc import Callable

from .ports import CALM

ANSWER_SECONDS = 6.0  # the longest wait for one answer, however slowly it drips in
QUESTION_SECONDS = 25.0  # everything that one question does on one port
QUESTION_BYTES = 1_000_000
QUESTION_CONNECTIONS = 16
UDP_SECONDS = 2.0
UDP_PACKETS = 4
_MOST_HEARD = 500
_RECEIVE_ERRORS = {4: (socket.IPPROTO_IP, 11), 6: (socket.IPPROTO_IPV6, 25)}  # IP_RECVERR: tell us when a UDP port is closed


class Trouble(Exception):
    """No answer that can be used. `state` goes into the result. The text is ours and never holds what the other side said."""

    state = "failed"


class Closed(Trouble):
    state = "closed"


class Silent(Trouble):
    state = "silent"


class Cut(Trouble):
    """The answer broke off or is too long. Nothing says yet that it came from the service that was asked for."""

    state = "cut"


class Unusable(Cut):
    """It is the service that was asked for, but what it says does not answer the question."""


class NotThis(Trouble):
    """Something answered, but it is not the service that was asked for."""

    state = "other"


class NotAsked(Trouble):
    state = "not asked"


class CertificateNeeded(Trouble):
    """The other side ends the connection because we show no certificate. Nobody without one gets anything."""

    state = "other"


class Pace:
    """Lets through so many new connections a second, all ports of an address together, until the time is up or `stop` says so."""

    def __init__(self, per_second: float, seconds: float = 3600, stop: Callable[[], bool] | None = None):
        self.end, self._stop = time.monotonic() + seconds, stop
        self._gap, self._next, self._lock = 1 / per_second, 0.0, threading.Lock()

    def wait(self) -> None:
        if self._stop and self._stop():
            raise NotAsked("everything was stopped")
        with self._lock:
            begin = max(time.monotonic(), self._next)
            if begin >= self.end:
                raise NotAsked("the time for this address was up")
            self._next = begin + self._gap
        time.sleep(max(0.0, begin - time.monotonic()))


def connect(address: str, port: int, seconds: float) -> socket.socket:
    """An address, never a name: a name could lead somewhere else than the approval says."""
    ipaddress.ip_address(address)
    return socket.create_connection((address, port), seconds)


def strangers_tls() -> ssl.SSLContext:
    """Talks to old and self-signed servers too. We look at strangers and send them nothing that is secret."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
    context.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
    context.set_ciphers("ALL:@SECLEVEL=0")
    context.options |= getattr(ssl, "OP_LEGACY_SERVER_CONNECT", 0x4)
    return context


def show(data: bytes) -> str:
    """What was sent, for people: text as text, anything else as hex, both cut."""
    text = data.decode("ascii", "replace").strip("\r\n").replace("\r\n", " | ").replace("\n", " | ")
    if text and all(" " <= sign <= "~" for sign in text):
        return text if len(text) <= 300 else f"{text[:300]}... ({len(data)} bytes)"
    return f"hex {data[:40].hex()}" + (f"... ({len(data)} bytes)" if len(data) > 40 else "")


class Line:
    """Owns the socket. `tls` says how new connections are opened. `sent` is the record of what went out."""

    def __init__(self, address: str, port: int, pace: Pace, *, name: str = "", tls: bool = False):
        if port in CALM:
            raise NotAsked(f"port {port} is one of a {CALM[port]} and gets a connect, nothing else")
        self.address, self.port, self.name, self.tls, self.pace = address, port, name, tls, pace
        self.sent: list[str] = []
        self.pages: dict[str, object] = {}  # web pages that were already fetched here
        self.heard = b""  # the first bytes that the other side said on the last connection
        self.recognised = False  # by the last question: it is the service that the question is for
        self._socket: socket.socket | None = None
        self._ahead = bytearray()
        self._touched = False
        self.reached = False  # somebody took a connection here
        self.begin()

    def begin(self) -> None:
        """A new question starts: its limits are fresh, and so is the record."""
        self.sent, self.heard, self.recognised = [], b"", False
        self._end = min(time.monotonic() + QUESTION_SECONDS, self.pace.end)
        self._bytes, self._connections = QUESTION_BYTES, QUESTION_CONNECTIONS

    def __enter__(self) -> Line:
        return self

    def __exit__(self, *_) -> None:
        self.close()

    # ---- connections

    def open(self, tls: bool | None = None) -> None:
        """A new connection, or the present one when nothing was said on it yet."""
        tls = self.tls if tls is None else tls
        fresh = self._socket is not None and not self._touched
        if fresh and isinstance(self._socket, ssl.SSLSocket) == tls:
            return
        if not fresh or not tls:
            self._connect()
        if tls:
            self.start_tls()

    def _connect(self, again: bool = True) -> None:
        self.close()
        self.heard = b""
        if self._connections <= 0:
            raise Cut("more connections than one question may open")
        self._connections -= 1
        self.pace.wait()
        try:
            self._socket = connect(self.address, self.port, self._patience(ANSWER_SECONDS))
        except TimeoutError:
            raise Silent("no answer to a connect") from None
        except OSError:
            if not (self.reached and again):
                raise Closed("the connection was refused") from None
            time.sleep(0.5)  # some take one guest at a time and need a moment after the last one
            return self._connect(again=False)
        self.reached = True

    def start_tls(self) -> None:
        """Turns the present connection into a TLS one."""
        assert self._socket is not None
        self.sent.append("TLS hello")
        self._touched = True
        self._socket.settimeout(self._patience(ANSWER_SECONDS))
        try:
            self._socket = strangers_tls().wrap_socket(self._socket, server_hostname=self.name or None)
        except TimeoutError:
            raise Silent("no answer to a TLS hello") from None
        except ssl.SSLError as error:
            raise _tls_trouble(error) from None
        except (OSError, ValueError):
            raise Closed("hung up after a TLS hello") from None
        self._touched = False

    def close(self) -> None:
        if self._socket is not None:
            self._socket.close()
        self._socket, self._touched = None, False
        self._ahead.clear()

    # ---- talking

    def send(self, data: bytes, says: str = "") -> None:
        """`says` names a message that people cannot read."""
        if self._socket is None:
            self.open()
        self.sent.append(f"{says}: {show(data)}" if says else show(data))
        self._touched = True
        self._socket.settimeout(self._patience(ANSWER_SECONDS))
        try:
            self._socket.sendall(data)
        except TimeoutError:
            raise Silent("does not take what we send") from None
        except ssl.SSLError as error:
            raise _tls_trouble(error) from None
        except OSError:
            raise Closed("hung up") from None

    def listen(self, seconds: float) -> bytes:
        """What the other side says before it is asked. Nothing is sent. Empty when it waits for us.

        What was heard stays here for the question that comes next, on the same connection.
        """
        self.open()
        try:
            self._ahead += self._receive(time.monotonic() + seconds)
        except Silent:
            return b""
        except Trouble:
            self.close()
            raise
        self._touched = False
        return bytes(self._ahead)

    def meanwhile(self, seconds: float) -> bytes:
        """Whatever else comes within this time, maybe nothing."""
        end = time.monotonic() + seconds
        with contextlib.suppress(Closed, Silent):
            while len(self._ahead) < 65536:
                self._ahead += self._receive(end)
        return self._cut_off(len(self._ahead))

    def take(self, size: int) -> bytes:
        """Exactly so many bytes."""
        self._fill(lambda: len(self._ahead) >= size, size)
        return self._cut_off(size)

    def until(self, mark: bytes, most: int = 65536) -> bytes:
        """Everything up to and with the mark."""
        self._fill(lambda: mark in self._ahead, most)
        return self._cut_off(self._ahead.index(mark) + len(mark))

    def some(self, most: int = 65536) -> bytes:
        """Whatever comes next, at least one byte."""
        self._fill(lambda: bool(self._ahead), 1)
        return self._cut_off(min(most, len(self._ahead)))

    def rest(self, most: int = 65536) -> bytes:
        """Everything until the other side closes, falls silent, or `most` is reached."""
        try:
            self._fill(lambda: len(self._ahead) >= most, most)
        except (Closed, Silent, Cut):
            if not self._ahead:
                raise
        return self._cut_off(min(most, len(self._ahead)))

    def _cut_off(self, size: int) -> bytes:
        data = bytes(self._ahead[:size])
        del self._ahead[:size]
        return data

    def _fill(self, enough: Callable[[], bool], most: int) -> None:
        """Reads until there is enough. The clock runs for the whole answer, not for each piece."""
        end = time.monotonic() + ANSWER_SECONDS
        while not enough():
            if len(self._ahead) > most:
                raise Cut("the answer is longer than it may be")
            try:
                self._ahead += self._receive(end)
            except (Closed, Silent):
                if self._ahead:
                    raise Cut("the answer broke off") from None
                raise

    def _receive(self, end: float) -> bytes:
        if self._socket is None:
            raise Closed("there is no connection")
        if self._bytes <= 0:
            raise Cut("more bytes than one question may read")
        left = min(end, self._end) - time.monotonic()
        if left <= 0:
            raise Silent("no answer in time")
        self._socket.settimeout(left)
        try:
            data = self._socket.recv(min(65536, self._bytes))
        except TimeoutError:
            raise Silent("no answer in time") from None
        except ssl.SSLError as error:
            raise _tls_trouble(error) from None
        except OSError:
            raise Closed("hung up") from None
        if not data:
            raise Closed("hung up")
        self._bytes -= len(data)
        self.heard += data[: _MOST_HEARD - len(self.heard)] if len(self.heard) < _MOST_HEARD else b""
        self._touched = True
        return data

    def _patience(self, seconds: float) -> float:
        left = min(self._end - time.monotonic(), seconds)
        if left <= 0:
            raise Silent("the time for this question was up")
        return left

    # ---- other ways

    def certificates(self) -> list[bytes]:
        """The chain that the other side showed on the present TLS connection, its own certificate first."""
        if not isinstance(self._socket, ssl.SSLSocket):
            raise NotThis("no TLS here")
        if hasattr(self._socket, "get_unverified_chain"):
            return list(self._socket.get_unverified_chain())
        chain = self._socket._sslobj.get_unverified_chain() or []  # Python 3.10 to 3.12 have it, but not in the open
        return [ssl.PEM_cert_to_DER_cert(part.public_bytes()) for part in chain]

    def beside(self, port: int) -> Line:
        """Another port of the same address, for services that live on two."""
        other = Line(self.address, port, self.pace, name=self.name)
        other.sent = self.sent
        return other

    def packet(self, data: bytes, says: str, accept: Callable[[bytes], bool]) -> bytes:
        """The same question over UDP."""
        self.sent.append(f"UDP {says}: {show(data)}")
        self.pace.wait()
        return ask_udp(self.address, self.port, data, accept)


def _tls_trouble(error: ssl.SSLError) -> Trouble:
    """The alert of the other side in our own words."""
    reason = (error.reason or "").upper()
    if "CERTIFICATE_REQUIRED" in reason or "BAD_CERTIFICATE" in reason:
        return CertificateNeeded("wants a certificate from us before it says anything")
    if isinstance(error, ssl.SSLZeroReturnError | ssl.SSLEOFError):
        return Closed("hung up")
    return NotThis("no TLS that we understand")


def ask_udp(address: str, port: int, data: bytes, accept: Callable[[bytes], bool] = bool) -> bytes:
    """One packet out, at most four in. Returns the first that comes from this address and that `accept` recognises.

    The answer may come from another port, as TFTP does it. A lost packet looks like silence, so silence proves nothing.
    """
    ip = ipaddress.ip_address(address)
    end = time.monotonic() + UDP_SECONDS
    with socket.socket(socket.AF_INET6 if ip.version == 6 else socket.AF_INET, socket.SOCK_DGRAM) as line:
        line.setsockopt(*_RECEIVE_ERRORS[ip.version], 1)
        try:
            line.sendto(data, (address, port))
            for _ in range(UDP_PACKETS):
                line.settimeout(max(0.001, end - time.monotonic()))
                reply, sender = line.recvfrom(65535)
                if ipaddress.ip_address(sender[0]) == ip and accept(reply):
                    return reply
        except TimeoutError:
            raise Silent("no answer to a UDP packet") from None
        except OSError:
            raise Closed("the UDP port is closed") from None
    raise NotThis("UDP packets that do not answer the question")
