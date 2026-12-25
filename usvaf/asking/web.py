"""Asking over HTTP, and the question that every web server gets: its start page."""

from __future__ import annotations

import functools
import html
import http.client
import io
import json
import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from .line import Closed, Cut, Line, NotThis
from .registry import extra, question

MOST_PAGE = 200_000


@dataclass(frozen=True)
class Page:
    """One answer. `headers` has the names in small letters. `cut` says that the body was longer than we read."""

    status: int
    headers: dict[str, str]
    body: bytes
    cut: bool

    @functools.cached_property
    def title(self) -> str:
        """The title, or the first heading where a page has none."""
        found = re.search(rb"(?is)<(?:title|h1)[^<>]{0,200}>\s*([^<\s][^<]{0,300})", self.body)
        return html.unescape(found[1].decode("utf-8", "replace")).strip() if found else ""

    @property
    def server(self) -> str:
        return self.headers.get("server", "")

    @property
    def redirect(self) -> str:
        """Where it sends us, without the part behind `?`, which can hold a token."""
        if not 300 <= self.status < 400:
            return ""
        try:
            place = urlsplit(self.headers.get("location", ""))
        except ValueError:
            return ""
        return f"{place.scheme}://{place.netloc}{place.path}" if place.netloc else place.path

    def json(self) -> Any:
        """The body as data. A page that was cut, or that is no JSON, is not the answer of the service that was asked for."""
        if self.cut:
            raise Cut("the answer is longer than it may be")
        return json.loads(self.body)


def dig(value: Any, *names: str, kind: type = str) -> Any:
    """`dig(answer, "version", "number")`: the value at that place, when it is there and of that kind."""
    for name in names:
        if not isinstance(value, dict) or name not in value:
            raise NotThis("an answer without the field that belongs there")
        value = value[name]
    if not isinstance(value, kind):
        raise NotThis("an answer with another kind of value than belongs there")
    return value


class _Body(io.RawIOBase):
    """Lets Python's own HTTP reader read from a `Line`, so that all limits stay in force."""

    def __init__(self, line: Line):
        self.line = line

    def readable(self) -> bool:
        return True

    def readinto(self, room) -> int:
        try:
            data = self.line.some(len(room))
        except Closed:
            return 0
        room[: len(data)] = data
        return len(data)

    def makefile(self, _mode: str) -> io.BufferedReader:
        return io.BufferedReader(self)


def get(line: Line, path: str, *, body: bytes | None = None, headers: dict[str, str] | None = None, most: int = MOST_PAGE, host: str = "", method: str = "") -> Page:
    """One request on a connection of its own. With a body it is a POST, unless `method` says otherwise. The same GET is not sent twice to one port."""
    if body is None and path in line.pages:
        return line.pages[path]
    host = host or line.name or number_as_host(line)
    host += "" if line.port == (443 if line.tls else 80) else f":{line.port}"
    lines = [f"{method or ('GET' if body is None else 'POST')} {path} HTTP/1.1", f"Host: {host}", "User-Agent: usvaf", "Accept: */*"]
    lines += [f"{name}: {value}" for name, value in (headers or {}).items()]
    lines += [f"Content-Length: {len(body)}"] if body is not None else []
    line.open()
    line.send("\r\n".join([*lines, "Connection: close", "", ""]).encode() + (body or b""))
    page = _read(line, most)
    line.close()
    if body is None:
        line.pages[path] = page
    return page


def number_as_host(line: Line) -> str:
    return f"[{line.address}]" if ":" in line.address else line.address


def _read(line: Line, most: int) -> Page:
    reader = http.client.HTTPResponse(_Body(line))
    try:
        reader.begin()
        data = reader.read(most + 1)
    except http.client.RemoteDisconnected:
        raise Closed("hung up") from None
    except (http.client.HTTPException, ValueError):
        raise NotThis("not the language of the web") from None
    names: dict[str, list[str]] = {}
    for name, value in reader.getheaders():
        names.setdefault(name.lower(), []).append(value)
    return Page(reader.status, {name: ", ".join(values) for name, values in names.items()}, data[:most], len(data) > most)


# ---- the start page

_SIGN_IN = re.compile(rb"<input[^>]{0,500}type\s?=\s?[\"']?password", re.IGNORECASE)
_SIGN_IN_PATH = re.compile(r"/(log-?in|sign-?in|sign_in|auth|sso|saml|oauth2?|cas|adfs)\b", re.IGNORECASE)
_LISTINGS = re.compile(
    r"^(index of /|directory listing for /|directory listing for \[/|directory: /|files within |listing directory /)|^[\w.-]+ - /$", re.IGNORECASE
)
_PHP_PAGES = ("/phpinfo.php", "/info.php", "/test.php")


@question("web", over="http", tried="Python 3 http.server, Node 22, PHP 8.3", reply=rb"HTTP/\d\.\d \d{3}")
def web(line: Line) -> dict:
    """Title, server, sign-in, list of files. Then a few pages that administrators forget, when the server is one that has them."""
    page = get(line, "/")
    asks_here = bool(_SIGN_IN.search(page.body)) or page.status == 401 and "basic" in page.headers.get("www-authenticate", "").lower()
    facts = {
        "status": page.status,
        "title": page.title,
        "server": page.server,
        "redirect": page.redirect,
        "tls": line.tls,
        "sign_in": page.status == 401 or asks_here or bool(_SIGN_IN_PATH.search(page.redirect)),
        "password_in_clear_text": asks_here and not line.tls,
        "lists_files": lists_files(page),
    }
    with extra():
        facts["forgotten_pages"] = _forgotten(line, page)
    return facts


def lists_files(page: Page) -> int | bool:
    """The number of entries when the server made a list of a folder. Only the words of the servers themselves count."""
    if page.status != 200 or not (_LISTINGS.search(page.title) or b"[To Parent Directory]" in page.body):
        return False
    links = re.findall(rb"(?i)<a[^<>]{0,200}href\s?=\s?[\"']([^\"'<>]{1,1000})[\"']", page.body)
    return len({link for link in links if not link.startswith((b"?", b"/", b"..", b"http:", b"https:", b"#"))})


def _forgotten(line: Line, page: Page) -> list[str]:
    """Pages that show the inside of the server. Judged by what is on them, never by the status 200 alone."""
    found = []
    if "php" in (page.headers.get("x-powered-by", "") + page.server + page.headers.get("set-cookie", "")).lower():
        found += [path for path in _PHP_PAGES if get(line, path).title.endswith("phpinfo()")]
    if page.server.lower().startswith("apache"):
        found += [path for path in ("/server-status",) if get(line, path).title.startswith("Apache Status")]
    return found
