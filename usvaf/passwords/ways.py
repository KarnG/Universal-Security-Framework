"""One sign-in with one published password, in the few ways where the maker documents it, and the end of the session at once.

The password is public, so it may go to a system whose certificate or host key nobody has compared yet: that is allowed here and
nowhere else in this program. It still goes only to the address that was approved, and a page that leads elsewhere is not followed.

`ready` asks without a password whether there is a sign-in now. `send` is the one try. No text of the other side is handed on.
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import hmac
import ipaddress
import json
import re
import selectors
import subprocess
import tempfile
import time
import urllib.parse
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import NamedTuple

from ..asking import web
from ..asking.line import Line, Pace, Silent, Trouble
from ..asking.registry import ODD
from ..asking.udp import read_one

READY, OPEN = "ready", "open"
LOCK = re.compile(rb"(?i)too many|lock(ed|out)\b|temporar|blocked|try again (later|in)|rate.?limit|exceeded")
SYS_NAME = bytes.fromhex("2b06010201010500")  # 1.3.6.1.2.1.1.5.0
SAYS = {"redfish": "Redfish session", "basic": "HTTP basic", "ssh": "SSH", "snmp": "SNMP", "cloudstack": "the CloudStack API", "zabbix": "the Zabbix API", "s3": "a signed S3 request"}
# What each way sends, for `usvaf admin questions`. tests/test_passwords.py compares it with what arrives. ACCOUNT and PASSWORD are those of the maker's page
SENDS = {
    "basic": ["GET PATH", "GET PATH, with the header Authorization: Basic ACCOUNT:PASSWORD"],
    "redfish": ["GET /redfish/v1/", 'POST /redfish/v1/SessionService/Sessions {"UserName": ACCOUNT, "Password": PASSWORD}', "DELETE of the session that was opened, when the password fits"],
    "cloudstack": ["GET /client/api?command=listCapabilities&response=json", "POST /client/api command=login&username=ACCOUNT&password=PASSWORD&domain=/&response=json", "GET /client/api?command=logout, when the password fits"],
    "zabbix": ["POST /api_jsonrpc.php method apiinfo.version", "POST /api_jsonrpc.php method user.login with ACCOUNT and PASSWORD", "POST /api_jsonrpc.php method user.logout, when the password fits"],
    "s3": ["GET /", "GET /, signed with ACCOUNT and PASSWORD (AWS Signature Version 4). The password itself is not sent"],
    "ssh": ["an SSH sign-in as ACCOUNT with the method none", "an SSH sign-in as ACCOUNT with PASSWORD. No shell is opened and no command is sent"],
    "snmp": ["SNMP version 1, one GET for the name of the device (1.3.6.1.2.1.1.5.0) with PASSWORD as the community"],
}
REAL = {"basic", "ssh", "snmp", "s3"}      # tried on a real program. A refusal over another way is never a pass, because only a stand-in said it so far
SECONDS = 30


class Answer(NamedTuple):
    """accepted, refused, or unclear. `note` is in our own words."""

    state: str
    note: str = ""


@dataclass(frozen=True)
class Spot:
    way: dict
    port: int
    tls: bool
    base: str

    @property
    def over(self) -> str:
        return self.way["over"]

    @property
    def says(self) -> str:
        return SAYS[self.over]


class Way(NamedTuple):
    ready: Callable[[str, str, Spot, str], str]
    send: Callable[[str, str, Spot, str, str], Answer]


# ---- over the web


def _line(address: str, at: str, spot: Spot) -> Line:
    """The address that was approved. A name only goes into the request."""
    try:
        ipaddress.ip_address(at)
        at = ""
    except ValueError:
        pass
    return Line(address, spot.port, Pace(5, SECONDS), name=at, tls=spot.tls)


def _limit(page: web.Page) -> Answer | None:
    """A lock or a limit has many forms. Anything that sounds like one counts, because one stop too many does no harm."""
    if page.status in (423, 429) or "retry-after" in page.headers or page.status >= 400 and LOCK.search(page.body):
        return Answer("unclear", "it speaks of a lock or of too many tries")
    return None


def _unclear(page: web.Page) -> Answer:
    return Answer("unclear", f"an answer that is neither yes nor no (status {page.status})")


def _basic_ready(address: str, at: str, spot: Spot, account: str) -> str:
    page = web.get(_line(address, at, spot), spot.base + spot.way["path"])
    if page.status == 401 or "closed" in spot.way and page.status == 200 and re.search(spot.way["closed"].encode(), page.body):
        return READY
    return f"it does not ask for a password there (status {page.status})"


def _basic(address: str, at: str, spot: Spot, account: str, password: str) -> Answer:
    word = base64.b64encode(f"{account}:{password}".encode()).decode()
    page = web.get(_line(address, at, spot), spot.base + spot.way["path"], headers={"Authorization": f"Basic {word}"})
    if page.status == 200 and re.search(spot.way["proof"].encode(), page.body):
        return Answer("accepted")
    return _limit(page) or (Answer("refused") if page.status == 401 else _unclear(page))


_SESSIONS = "/redfish/v1/SessionService/Sessions"


def _redfish_ready(address: str, at: str, spot: Spot, account: str) -> str:
    """The root of the interface is for everybody (DSP0266)."""
    page = web.get(_line(address, at, spot), "/redfish/v1/")
    return READY if page.status == 200 and web.dig(page.json(), "RedfishVersion") else f"no Redfish interface (status {page.status})"


def _redfish(address: str, at: str, spot: Spot, account: str, password: str) -> Answer:
    body = json.dumps({"UserName": account, "Password": password}).encode()
    page = web.get(_line(address, at, spot), _SESSIONS, body=body, headers={"Content-Type": "application/json"})
    if page.status in (200, 201) and (mark := page.headers.get("x-auth-token")):
        place = urllib.parse.urlsplit(page.headers.get("location", "")).path
        closed = bool(re.fullmatch(_SESSIONS + r"/[\w.-]{1,200}/?", place) and mark.isprintable()) and _quietly(
            lambda: web.get(_line(address, at, spot), place, method="DELETE", headers={"X-Auth-Token": mark}).status < 300)
        return Answer("accepted", "" if closed else NOT_CLOSED)
    if page.status == 403 and b"PasswordChangeRequired" in page.body:
        return Answer("accepted", "it wants a new password first")
    return _limit(page) or (Answer("refused") if page.status == 401 else _unclear(page))


NOT_CLOSED = "the session could not be closed and ends by its own time"


def _quietly(end: Callable[[], bool]) -> bool:
    try:
        return end()
    except (Trouble, *ODD):
        return False


def _cloudstack_ready(address: str, at: str, spot: Spot, account: str) -> str:
    page = web.get(_line(address, at, spot), f"{spot.base or '/client'}/api?command=listCapabilities&response=json")
    return READY if page.status == 401 and b"listcapabilitiesresponse" in page.body else f"no CloudStack API that asks for a password (status {page.status})"


def _cloudstack(address: str, at: str, spot: Spot, account: str, password: str) -> Answer:
    """The command `login` of the API, in the domain of the installation itself."""
    path = f"{spot.base or '/client'}/api"
    body = urllib.parse.urlencode({"command": "login", "username": account, "password": password, "domain": "/", "response": "json"}).encode()
    page = web.get(_line(address, at, spot), path, body=body, headers={"Content-Type": "application/x-www-form-urlencoded"})
    if page.status == 200 and b'"sessionkey"' in page.body:
        cookies = re.findall(r"(?:^|, )((?:JSESSIONID|sessionkey)=[^;,\s]{1,300})", page.headers.get("set-cookie", ""))
        key = web.dig(page.json(), "loginresponse", "sessionkey")
        out = lambda: web.get(_line(address, at, spot), f"{path}?command=logout&response=json&sessionkey={urllib.parse.quote(key, safe='')}", headers={"Cookie": "; ".join(cookies)}).status == 200  # noqa: E731
        return Answer("accepted", "" if _quietly(out) else NOT_CLOSED)
    return _limit(page) or (Answer("refused") if page.status in (401, 531) else _unclear(page))


def _zabbix_call(address: str, at: str, spot: Spot, method: str, params: object, mark: str = "") -> web.Page:
    body = json.dumps({"jsonrpc": "2.0", "method": method, "params": params, "id": 1}).encode()
    return web.get(_line(address, at, spot), f"{spot.base}/api_jsonrpc.php", body=body, headers={"Content-Type": "application/json-rpc", **({"Authorization": f"Bearer {mark}"} if mark else {})})


def _zabbix_ready(address: str, at: str, spot: Spot, account: str) -> str:
    page = _zabbix_call(address, at, spot, "apiinfo.version", [])
    return READY if page.status == 200 and re.match(r"\d+\.\d+", web.dig(page.json(), "result")) else f"no Zabbix API (status {page.status})"


def _zabbix(address: str, at: str, spot: Spot, account: str, password: str) -> Answer:
    """Since 5.4 the name goes as `username`. A session ends with a header since 6.4, so an older one stays until its time."""
    page = _zabbix_call(address, at, spot, "user.login", {"username": account, "password": password})
    reply = page.json() if page.status == 200 else {}
    if isinstance(mark := reply.get("result"), str) and re.fullmatch(r"[0-9a-zA-Z]{16,128}", mark):
        return Answer("accepted", "" if _quietly(lambda: _zabbix_call(address, at, spot, "user.logout", [], mark).json().get("result") is True) else NOT_CLOSED)
    if b"temporarily blocked" in page.body:
        return Answer("unclear", "it refused, but Zabbix says the same when the account is blocked for some seconds")
    return _limit(page) or (Answer("refused") if b"password is incorrect" in page.body or b"Incorrect user name or password" in page.body else _unclear(page))


def _s3_ready(address: str, at: str, spot: Spot, account: str) -> str:
    page = web.get(_line(address, at, spot), "/")
    return READY if page.status == 403 and b"<Code>AccessDenied</Code>" in page.body else f"no S3 interface that asks for a password (status {page.status})"


def _s3(address: str, at: str, spot: Spot, account: str, password: str) -> Answer:
    """Asks for the list of buckets with a signature (AWS Signature Version 4). The password itself does not travel."""
    line = _line(address, at, spot)
    host = (line.name or web.number_as_host(line)) + ("" if spot.port == (443 if spot.tls else 80) else f":{spot.port}")
    moment, nothing = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ"), hashlib.sha256(b"").hexdigest()
    names, scope = "host;x-amz-content-sha256;x-amz-date", f"{moment[:8]}/us-east-1/s3/aws4_request"
    request = f"GET\n/\n\nhost:{host}\nx-amz-content-sha256:{nothing}\nx-amz-date:{moment}\n\n{names}\n{nothing}"
    key = f"AWS4{password}".encode()
    for part in (*scope.split("/"), f"AWS4-HMAC-SHA256\n{moment}\n{scope}\n{hashlib.sha256(request.encode()).hexdigest()}"):
        key = hmac.new(key, part.encode(), hashlib.sha256).digest()
    page = web.get(line, "/", headers={"x-amz-date": moment, "x-amz-content-sha256": nothing, "Authorization": f"AWS4-HMAC-SHA256 Credential={account}/{scope}, SignedHeaders={names}, Signature={key.hex()}"})
    if page.status == 200 and b"ListAllMyBucketsResult" in page.body:
        return Answer("accepted")
    return _limit(page) or (Answer("refused") if page.status == 403 and re.search(rb"<Code>(InvalidAccessKeyId|SignatureDoesNotMatch)</Code>", page.body) else _unclear(page))


# ---- SSH

# Answers once, and only when a password is asked for. A second question is most often "New password:", and an answer to that
# would change the password of the device. So the whole client ends there. What was asked stays in a file for us.
HELPER = """#!/bin/sh
cd "${0%/*}" || exit 1
printf '%s\\n' "$1" >> asked
case "$1" in *[Nn][Ee][Ww]*[Pp]assword*|*[Oo]ld*[Pp]assword*) ;; *[Pp]assword*|*PASSWORD*) mkdir once 2>/dev/null && exec cat word ;; esac
kill "$PPID"
exit 1
"""
_IN = re.compile(r'(?m)^Authenticated to .* using "([\w-]+)"')
_METHODS = re.compile(r"Permission denied \(([\w,@.-]+)\)")
_BY_WORD = ("password", "keyboard-interactive")


def _ssh_run(address: str, port: int, account: str, method: str, password: str | None = None) -> tuple[str, list[str]]:
    """What the client said, and which questions it was asked. `-N` opens no session on the device at all: no shell, no command.

    The host key is taken as it comes and forgotten, see the head of this file."""
    with tempfile.TemporaryDirectory(prefix="usvaf-") as folder:
        helper = Path(folder, "helper")
        helper.write_text(HELPER)
        helper.chmod(0o700)
        Path(folder, "word").write_text(f"{password or ''}\n")
        options = {"PreferredAuthentications": method, "PubkeyAuthentication": "no", "NumberOfPasswordPrompts": 1, "StrictHostKeyChecking": "no", "UserKnownHostsFile": f"{folder}/hosts", "GlobalKnownHostsFile": "/dev/null",
                   "UpdateHostKeys": "no", "IdentityFile": "none", "IdentityAgent": "none", "ClearAllForwardings": "yes", "ConnectTimeout": 10, "ConnectionAttempts": 1, "LogLevel": "VERBOSE", "BatchMode": "yes" if password is None else "no"}
        argv = ["ssh", "-F", "none", "-N", "-T", "-p", str(port), "-l", account, *(part for name, value in options.items() for part in ("-o", f"{name}={value}")), "--", address]
        env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C.UTF-8", "HOME": folder, "SSH_ASKPASS": str(helper), "SSH_ASKPASS_REQUIRE": "force", "DISPLAY": ":"}
        with subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, env=env) as process, selectors.DefaultSelector() as ready:
            ready.register(process.stderr, selectors.EVENT_READ)
            said, end = b"", time.monotonic() + SECONDS
            while time.monotonic() < end and len(said) < 100_000 and not _IN.search(said.decode("utf-8", "replace")):
                if ready.select(0.5):
                    if not (part := process.stderr.read1(4096)):
                        break
                    said += part
            process.kill()
        asked = Path(folder, "asked")
        return said.decode("utf-8", "replace"), asked.read_text("utf-8", "replace").splitlines() if asked.exists() else []


def _ssh_methods(address: str, spot: Spot, account: str) -> list[str]:
    """What the server offers this account. The method `none` hands over nothing."""
    said, _ = _ssh_run(address, spot.port, account, "none")
    if _IN.search(said):
        return [OPEN]
    found = _METHODS.findall(said)
    if not found:
        raise Silent("SSH gave no list of its ways to sign in")
    return [method for method in _BY_WORD if method in found[-1].split(",")]


def _ssh_ready(address: str, at: str, spot: Spot, account: str) -> str:
    methods = _ssh_methods(address, spot, account)
    return OPEN if methods == [OPEN] else READY if methods else "SSH takes no passwords there"


def _ssh(address: str, at: str, spot: Spot, account: str, password: str) -> Answer:
    method = _ssh_methods(address, spot, account)[0]
    said, asked = _ssh_run(address, spot.port, account, method, password)
    if _IN.search(said):
        return Answer("accepted")
    if any(re.search(r"(?i)(new|old|current).*password|expired|change", text) for text in asked[1:]):
        return Answer("accepted", "it wants a new password first")
    if LOCK.search(said.encode()):
        return Answer("unclear", "it speaks of a lock or of too many tries")
    if len(asked) == 1 and _METHODS.search(said):
        return Answer("refused")
    return Answer("unclear", "SSH broke off, or asked for something else than one password")


# ---- SNMP


def _snmp(address: str, at: str, spot: Spot, account: str, password: str) -> Answer:
    """Reads the name of the device. An agent is silent to a wrong word, and a lost packet looks the same, so silence is no "no"."""
    try:
        read_one(Line(address, spot.port, Pace(5, SECONDS)), 0, password, SYS_NAME, "the name of the device, with the maker's community")
    except Silent:
        return Answer("unclear", "silence, which most often means no, but a lost packet looks the same")
    return Answer("accepted")


WAYS = {"basic": Way(_basic_ready, _basic), "redfish": Way(_redfish_ready, _redfish), "cloudstack": Way(_cloudstack_ready, _cloudstack), "zabbix": Way(_zabbix_ready, _zabbix),
        "s3": Way(_s3_ready, _s3), "ssh": Way(_ssh_ready, _ssh), "snmp": Way(lambda address, at, spot, account: READY, _snmp)}
