"""Directory searches over TLS. There is no function here that writes."""

from __future__ import annotations

import base64
import re
import ssl
from urllib.parse import unquote

import ldap3
from ldap3.core.exceptions import LDAPException

from ..manifest import Question
from . import NotReached, SignInFailed, Way, answer
from .rest import fingerprint, tls

SCOPES = {"base": ldap3.BASE, "one": ldap3.LEVEL, "sub": ldap3.SUBTREE}
# Never asked for and never handed on, whatever a manifest says.
NEVER = re.compile(r"userpassword|unicodepwd|.*(nt|lm)password|krbprincipalkey|olcrootpw|ms-mcs-admpwd|(ms)?laps.*|supplementalcredentials|msds-(managed|groupmsa)password.*|.*recoverypassword|authpassword|sshprivatekey", re.I)
PAGED = "1.2.840.113556.1.4.319"
MOST = 200_000
CUT = (3, 4, 11)  # time limit, size limit, administrative limit


class _Tls(ldap3.Tls):
    def __init__(self, way: Way):
        super().__init__(validate=ssl.CERT_REQUIRED)
        self._way, self._context, self.other_key = way, tls(way), False

    def wrap_socket(self, connection, do_handshake=False) -> None:  # noqa: ANN001, ARG002 - ldap3 calls it like this
        connection.socket = self._context.wrap_socket(connection.socket, server_hostname=self._way.host)
        if self._way.pin and fingerprint(connection.socket.getpeercert(True)) != self._way.pin:
            self.other_key = True  # the library wraps every error of its own, so this is said on the side
            connection.socket.close()
            raise LDAPException("another certificate")


class Ldap:
    def __init__(self, way: Way):
        self.way, credential = way, way.credential
        plain_port = bool(way.options.get("starttls"))
        host = way.address
        if way.jump:
            raise NotReached("no_way", "a directory behind a jump host cannot be asked yet. Run the tool on a computer that reaches it")
        guard = _Tls(way)
        self._server = ldap3.Server(host, port=way.port, use_ssl=not plain_port, tls=guard, connect_timeout=min(way.seconds, 10), get_info=ldap3.NONE)
        who = {"user": credential["user"], "password": credential["password"], "authentication": ldap3.SIMPLE} if credential else {"authentication": ldap3.ANONYMOUS}
        self._link = ldap3.Connection(self._server, read_only=True, receive_timeout=way.seconds, auto_referrals=False, raise_exceptions=False, **who)
        try:
            self._link.open()
            if plain_port and not self._link.start_tls(read_server_info=False):
                raise SignInFailed("no_tls", f"{way.host} does not offer StartTLS, and a password never goes over a plain line")
            if not self._link.bind():
                raise SignInFailed("sign_in_refused", f"{way.host} did not accept the sign-in ({self._link.result.get('description')})")
        except LDAPException as error:
            if guard.other_key:
                raise SignInFailed("other_key", f"{way.host} shows another certificate than the stored one. Either it was renewed, or somebody stands in between. No password was sent") from None
            text = str(error)
            if "CERTIFICATE_VERIFY_FAILED" in text or "certificate verify failed" in text or "Hostname mismatch" in text:
                raise SignInFailed("certificate", f"the certificate of {way.host} cannot be checked. Give its authority as `ca`, or compare and store it with: usvaf doctor") from None
            raise NotReached("not_reached", f"{way.host} port {way.port}: no connection to the directory") from None

    def ask(self, question: Question, line: str) -> dict:
        """`ldap:///BASE?attributes?scope?filter`, as RFC 4516 writes it."""
        base, names, scope, wanted = (unquote(part) for part in line.removeprefix("ldap:///").split("?", 3))
        attributes = [name for name in names.split(",") if name and not NEVER.fullmatch(name)]
        if not attributes or {"*", "+"} & set(attributes) or scope not in SCOPES:
            return answer("failed", why="a search has to name its attributes and its scope")
        out: list[str] = []
        cookie, count = None, 0
        try:
            while True:
                paged = {"paged_size": 500, "paged_cookie": cookie} if scope != "base" else {}
                self._link.search(base, wanted, SCOPES[scope], attributes=attributes, time_limit=int(self.way.seconds), **paged)
                result = self._link.result
                code = result["result"]
                for entry in self._link.response or []:
                    if entry["type"] == "searchResEntry":
                        out.append(_ldif(entry["dn"], entry["raw_attributes"]))
                        count += 1
                cookie = ((result.get("controls") or {}).get(PAGED) or {}).get("value", {}).get("cookie")
                if code in CUT or count >= MOST:
                    return answer("ok", "\n".join(out), code=code, cut=True)
                if code == 32:
                    return answer("absent", code=code, why="there is nothing at this place of the directory")
                if code in (48, 50, 53):
                    return answer("refused", code=code, why=f"the account may not read this ({result['description']})")
                if code:
                    return answer("failed", code=code, why=f"the directory answered {result['description']}")
                if not cookie:
                    return answer("ok", "\n".join(out))
        except LDAPException as error:
            return answer("failed", why=f"the connection to the directory broke off ({type(error).__name__})")

    def close(self) -> None:
        try:
            self._link.unbind()
        except LDAPException:
            pass


def _ldif(dn: str, attributes: dict[str, list[bytes]]) -> str:
    lines = [_line("dn", dn.encode("utf-8", "surrogatepass"))]
    lines += [_line(name.split(";")[0], value) for name, values in attributes.items() if not NEVER.fullmatch(name.split(";")[0]) for value in values]
    return "\n".join(lines) + "\n"


def _line(name: str, value: bytes) -> str:
    """Whatever could end a line or look like a mark of the format is written in base64."""
    if value and re.fullmatch(rb"[!-9;=-~][ -~]*", value) and not value.endswith(b" "):
        return f"{name}: {value.decode()}"
    return f"{name}:: {base64.b64encode(value).decode()}"
