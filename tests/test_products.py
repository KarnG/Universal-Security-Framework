"""Every product with a web interface, end to end: the whole command signs in to a practice server over HTTPS that gives the texts of `cases.yaml`.

The other tests hand those texts to the checks directly. Here they go the long way: account, certificate, session, pages, refusals, report.
"""

import base64
import json
import os
import urllib.parse

import pytest
import real
from test_command import WORDS, result, usvaf  # noqa: F401 - a fixture

from usvaf import cases, engine
from usvaf.gateway import follow_link
from usvaf.judging import functions_of
from usvaf.manifest import dig

pytestmark = pytest.mark.skipif(os.geteuid() == 0, reason="the command refuses root, so these tests need an ordinary user")
PRODUCTS = {name: adapter for name, adapter in engine.adapters().items() if adapter.over == "rest"}
SECRET = "practice-only-9f"      # what every practice server wants to hear
SIGNED = {"apikey", "response", "signatureversion", "expires", "signature"}


def same(line):
    """A question without what a signature adds, whatever the order of its parameters."""
    path, _, query = line.partition("?")
    return path, tuple(sorted(pair for pair in urllib.parse.parse_qsl(query, keep_blank_values=True) if pair[0].lower() not in SIGNED))


def put(data, path, value):
    for part in path.split(".")[:-1]:
        data = data.setdefault(part, {})
    data[path.split(".")[-1]] = value


def in_pages(question, line, text):
    """Two pages where the product has pages and there is something to divide. Yields every line with its body."""
    how = question.pages
    rows = dig(json.loads(text), how["rows"]) if isinstance(how, dict) else None
    if not isinstance(rows, list) or len(rows) < 2:
        yield line, text
        return
    mark = "2" if "number" in how else "1" if "skip" in how else "next one/+" if how.get("mark") else f"{line}&start.name=x"
    for here, part, more in ((line, rows[:1], mark), (follow_link(question, line, mark), rows[1:], None)):
        body = json.loads(text)
        put(body, how["rows"], part)
        if "next" in how:
            put(body, how["next"], more) if more else None
        yield here, json.dumps(body)


def replies(adapter, texts):
    """Every line that the practice server knows, with its body. None stands for `there is no such thing`."""
    out = {}
    answers = cases.answers_of(adapter, functions_of(adapter.source), texts)
    for name, question in adapter.questions.items():
        for line, raw in (answers.get(name, {}) if question.each else {question.line: answers.get(name)}).items():
            for here, body in in_pages(question, line, raw["bodies"][0]) if raw and raw["state"] == "ok" else [(line, None)]:
                out[same(here)] = body
    return out


def signed_in(adapter, headers, path):
    """Whether this request carries what the product asks for."""
    session = adapter.manifest.get("session")
    if session:
        name, _, word = session.get("use", session["get"]).partition(": ")
        return headers.get(name) == f"{word} mark-of-the-session".strip() and all(headers.get(key) == value for key, value in session.get("with", {}).items())
    if "signed" in adapter.sign_in:
        return f"apiKey={SECRET}" in path and "signature=" in path
    said = headers.get("Authorization", "")
    return SECRET in said or said.startswith("Basic ") and SECRET in base64.b64decode(said[6:]).decode()


def server(adapter, texts, folder):
    known, session = replies(adapter, texts), adapter.manifest.get("session") or {}

    def reply(handler):
        size = int(handler.headers.get("Content-Length") or 0)
        sent = f"{handler.headers}{handler.rfile.read(size).decode()}"
        if handler.command == "POST" and handler.path == session.get("begin"):
            assert SECRET in sent or base64.b64encode(f"check:{SECRET}".encode()).decode() in sent
            where = session["get"]
            body = {}
            if where.startswith("body."):
                put(body, where[5:], "mark-of-the-session")
            return 200, {} if where.startswith("body") else {where: "mark-of-the-session"}, '"mark-of-the-session"' if where == "body" else json.dumps(body)
        if not signed_in(adapter, handler.headers, handler.path):
            return 401, {}, "{}"
        if handler.command != "GET":
            return (200 if handler.path == session.get("end") else 500), {}, "{}"
        body = known.get(same(handler.path), 404)
        return (404, {}, "{}") if body in (404, None) else (200, {}, body)
    return real.https(folder, reply)


def scan(usvaf, adapter, port):  # noqa: F811 - the fixture
    kind = next(k for k in ("basic", "bearer", "header", "session", "signed") if k in adapter.sign_in)
    usvaf("target", "add", "box", "127.0.0.1", "--class", adapter.serves[0], "--login", "check", "--port", f"rest={port}")
    usvaf("approve", "box", "--network", "127.0.0.1", "--by", "Owner", "--depth", "deep")
    read, write = os.pipe()
    os.write(write, f"{'PVEAPIToken=check@pve!scan=' if kind == 'header' else ''}{SECRET}\n".encode())
    os.close(write)
    try:
        words = ["credential", "add", "check", "--kind", kind, "--for", "box", "--until", "2099-01-01", "--secret-fd", read]
        assert usvaf(*words, *(["--user", "check"] if kind == "basic" else []))[0] == 0
    finally:
        os.close(read)
    assert "the key is stored now" in usvaf("doctor", "--trust-first")[1]
    code, said = usvaf("scan", "box", "--only", adapter.name, "--depth", "deep")
    assert code in (0, 1), said
    return next(part for part in result(usvaf)["targets"][0]["parts"] if part["adapter"] == adapter.name), result(usvaf)["findings"]


@pytest.fixture(autouse=True)
def typed(monkeypatch):
    """The two names that a person would type."""
    monkeypatch.setattr("builtins.input", lambda text: "Authorization" if text.startswith("Name") else SECRET)


@pytest.mark.parametrize("name", PRODUCTS)
def test_a_healthy_system(name, usvaf, tmp_path):  # noqa: F811 - the fixture
    adapter = PRODUCTS[name]
    with server(adapter, adapter.cases["healthy"], tmp_path) as (port, _, seen):
        part, findings = scan(usvaf, adapter, port)
    assert part["state"] == "assessed", part["why"]
    assert not findings, [(f["check"], f["seen"]) for f in findings]
    other = {row["check"]: row["why"] for row in part["not_proved"] if not adapter.checks[row["check"]].get("never_pass") and not all("only tried on a maker" in why for why in row["why"])}
    assert not other, other
    assert {command for command, _, _ in seen} <= {"GET", "POST", "DELETE"} and SECRET not in json.dumps(result(usvaf))


@pytest.mark.parametrize("name", PRODUCTS)
def test_a_planted_fault_is_reported(name, usvaf, tmp_path):  # noqa: F811 - the fixture
    adapter = PRODUCTS[name]
    check, item = next(iter(adapter.checks.items()))
    with server(adapter, cases.changed(adapter.cases["healthy"], item["broken_by"]), tmp_path) as (port, _, _):
        _, findings = scan(usvaf, adapter, port)
    assert check in [finding["check"] for finding in findings]
