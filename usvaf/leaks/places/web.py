"""Places that speak HTTP: lists of files, buckets, search indices, image registries and etcd."""

from __future__ import annotations

import base64
import html
import json
import re
from collections.abc import Iterator
from urllib.parse import quote, unquote

from ...asking.web import Page, dig, get, lists_files
from .walk import Cut, Name, Place, Refused

CLOSED = {401, 403}
FOLDERS = 2000


def fetch(line, path: str, **more) -> Page:
    line.pages.clear()  # a place is long: nothing is kept
    del line.sent[:]
    return get(line, path, **more)


def part(line, path: str, most: int) -> tuple[bytes, bool]:
    """The beginning of a file. A server that does not know "Range" gets hung up on."""
    page = fetch(line, path, headers={"Range": f"bytes=0-{most - 1}"}, most=most)
    if page.status in CLOSED:
        raise Refused("closed")
    if page.status == 416:
        return b"", True
    if page.status not in (200, 206):
        raise Cut("another status than a file gives")
    total = re.search(r"/(\d+)$", page.headers.get("content-range", ""))
    return page.body, not page.cut and (page.status == 200 or bool(total) and int(total[1]) <= len(page.body))


class Folder(Place):
    """A list of files that a web server made. Only links downwards are followed, none with a question mark.

    `more` is set whenever a list was not given, was cut or holds something that is not followed: then finding nothing proves nothing.
    """

    def names(self) -> Iterator[Name]:
        todo, seen, visited = ["/"], {"/"}, 0
        while todo and visited < FOLDERS:
            here, visited = todo.pop(0), visited + 1
            page = fetch(self.line, quote(here), most=5_000_000)
            if here == "/" and lists_files(page) is False:
                raise Refused("no list of files")
            if page.status in CLOSED:
                self.shut()
                continue
            if lists_files(page) is False:
                if page.status == 200:
                    yield Name(here)  # a page of its own in place of the list: read like a file
                self.more = True
                continue
            links = re.findall(rb"(?i)<a\b[^<>]{0,200}?href\s?=\s?[\"']([^\"'<>]{1,1000})[\"']", page.body)
            self.more |= page.cut or len(links) < len(re.findall(rb"(?i)<a\b[^<>]{0,200}?href\b", page.body))
            for link in links:
                text = html.unescape(link.decode("utf-8", "replace"))
                path = self._below(here, text)
                if not path:
                    self.more |= not self._harmless(here, text)
                    continue
                if path in seen:
                    continue
                if path.endswith("/"):
                    seen.add(path)
                    todo.append(path)
                else:
                    seen.add(path)
                    yield Name(path)
        self.more |= bool(todo)

    @staticmethod
    def _below(here: str, link: str) -> str:
        """The path of a link, when it leads downwards on this server."""
        if "?" in link or "#" in link or link.startswith("//") or ":" in link.split("/")[0]:
            return ""
        path = unquote(link if link.startswith("/") else here + link.removeprefix("./"))
        return path if path.startswith(here) and path != here and "/../" not in path and path.isprintable() else ""

    @staticmethod
    def _harmless(here: str, link: str) -> bool:
        """A link that is not followed and hides nothing: the order of the list, the folder above, this folder, another server, a mark on the page."""
        if re.fullmatch(r"\?(?:[CO]=[A-Z](?:[;&]|$)){1,2}|\?(?:sort|order)=[\w&=]*|#.*|mailto:.*|javascript:.*", link) or re.match(r"https?://|//", link):
            return True
        path = unquote(link)
        return path in ("", ".", "./", "..", "../") or path.startswith("/") and "?" not in path and here.startswith(path)

    def read(self, name: Name, most: int) -> tuple[bytes, bool]:
        try:
            return part(self.line, quote(name.path), most)
        except Refused:
            self.shut()
            raise Cut("closed") from None


def _texts(tag: str, body: str) -> list[str]:
    return [html.unescape(text) for text in re.findall(rf"<{tag}>([^<]*)</{tag}>", body)]


def buckets(line) -> list[str]:
    """The names of all buckets, where a server for buckets tells them to strangers."""
    page = fetch(line, "/", most=1_000_000)
    text = page.body.decode("utf-8", "replace")
    return _texts("Name", text) if page.status == 200 and "<ListAllMyBucketsResult" in text else []


class Bucket(Place):
    """S3 without a signature: exactly what everybody can do."""

    bucket = ""

    def names(self) -> Iterator[Name]:
        mark = ""
        while True:
            page = fetch(self.line, f"/{quote(self.bucket)}?list-type=2&max-keys=1000" + (f"&continuation-token={quote(mark, safe='')}" if mark else ""), most=5_000_000)
            if page.status in CLOSED:
                raise Refused("the bucket lists nothing for strangers")
            text = page.body.decode("utf-8", "replace")
            if page.status != 200 or "<ListBucketResult" not in text:
                raise Cut("this is no bucket")
            for entry in text.split("<Contents>")[1:]:
                entry = entry.split("</Contents>", 1)[0]
                key, size = _texts("Key", entry), _texts("Size", entry)
                if key and not key[0].endswith("/"):
                    yield Name(key[0], int(size[0]) if size and size[0].isdigit() else None)
                self.more |= not key
            self.more |= page.cut
            marks = _texts("NextContinuationToken", text)
            if "<IsTruncated>true" not in text:
                return
            if not marks or marks[0] == mark:
                self.more = True
                return
            mark = marks[0]

    def read(self, name: Name, most: int) -> tuple[bytes, bool]:
        try:
            return part(self.line, f"/{quote(self.bucket)}/{quote(name.path)}", most)
        except Refused:
            self.shut()
            raise Cut("closed") from None


class Search(Place):
    """Elasticsearch and OpenSearch: 20 entries of each index, as the server gives them."""

    def names(self) -> Iterator[Name]:
        page = fetch(self.line, "/_cat/indices?h=index&format=json", most=5_000_000)
        if page.status in CLOSED:
            raise Refused("the list of indices is closed")
        for row in page.json():
            yield Name(dig(row, "index"))

    def read(self, name: Name, most: int) -> tuple[bytes, bool]:
        page = fetch(self.line, f"/{quote(name.path, safe='')}/_search?size=20&timeout=2s&_source_excludes=*vector*,*embedding*", most=1_000_000)
        if page.status in CLOSED:
            if not name.path.startswith("."):  # the product's own are often closed one by one
                self.shut()
            raise Cut("closed")
        rows = [hit.get("_source") for hit in dig(page.json(), "hits", "hits", kind=list) if isinstance(hit, dict)]
        return json.dumps(rows, ensure_ascii=False, indent=1).encode(), False


class Images(Place):
    """An image registry. Of each image only the settings are read: its variables and the commands that built it."""

    def names(self) -> Iterator[Name]:
        page = fetch(self.line, "/v2/_catalog?n=1000", most=1_000_000)
        if page.status in CLOSED:
            raise Refused("the list of images is closed")
        for name in dig(page.json(), "repositories", kind=list):
            if isinstance(name, str) and re.fullmatch(r"[a-z0-9][a-z0-9._/-]{0,200}", name):
                yield Name(name)
            else:
                self.more = True
        self.more |= "link" in page.headers  # the next part of the list

    def read(self, name: Name, most: int) -> tuple[bytes, bool]:
        tags = dig(fetch(self.line, f"/v2/{name.path}/tags/list", most=1_000_000).json(), "tags", kind=list)
        tag = "latest" if "latest" in tags else str(tags[-1])
        if not re.fullmatch(r"[\w][\w.-]{0,127}", tag):
            raise Cut("an odd tag")
        settings = self._manifest(name.path, tag)
        config = fetch(self.line, f"/v2/{name.path}/blobs/{settings}", most=1_000_000).json()
        lines = [str(item) for item in (config.get("config") or {}).get("Env") or []]
        lines += [str(step.get("created_by", "")) for step in config.get("history") or [] if isinstance(step, dict)]
        lines += [f"{key}={value}" for key, value in ((config.get("config") or {}).get("Labels") or {}).items()]
        return "\n".join(lines).encode(), False

    def _manifest(self, name: str, which: str, again: bool = True) -> str:
        kinds = ("application/vnd.oci.image.index.v1+json", "application/vnd.docker.distribution.manifest.list.v2+json", "application/vnd.oci.image.manifest.v1+json", "application/vnd.docker.distribution.manifest.v2+json")
        data = fetch(self.line, f"/v2/{name}/manifests/{which}", headers={"Accept": ", ".join(kinds)}, most=1_000_000).json()
        if again and data.get("manifests"):
            return self._manifest(name, self._digest(data["manifests"][0]["digest"]), again=False)
        return self._digest(dig(data, "config", "digest"))

    @staticmethod
    def _digest(text: str) -> str:
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", str(text)):
            raise Cut("an odd checksum")
        return text


class Etcd(Place):
    """The names of its keys, no value. Kubernetes keeps its secrets here."""

    def names(self) -> Iterator[Name]:
        first = b"\0"
        while True:
            body = json.dumps({"key": base64.b64encode(first).decode(), "range_end": "AA==", "keys_only": True, "limit": 5000}).encode()
            page = fetch(self.line, "/v3/kv/range", body=body, headers={"Content-Type": "application/json"}, most=5_000_000)
            if page.status in CLOSED or b"user name is empty" in page.body:
                raise Refused("the list of keys is closed")
            data = page.json()
            keys = [base64.b64decode(row["key"]) for row in data.get("kvs") or []]
            for key in keys:
                yield Name(key.decode("utf-8", "replace"))
            if not keys or not data.get("more"):
                return
            first = keys[-1] + b"\0"


def is_buckets(page: Page) -> bool:
    return b"<ListAllMyBucketsResult" in page.body or b"<Error>" in page.body and b"<Code>" in page.body or "minio" in page.server.lower()


__all__ = ["Bucket", "Etcd", "Folder", "Images", "Search", "buckets", "is_buckets"]
