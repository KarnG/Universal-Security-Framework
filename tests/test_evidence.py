"""Files that somebody collected: what they may say, and what they may not."""

from __future__ import annotations

import datetime as dt
import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from usvaf import engine
from usvaf.audit import AuditLog
from usvaf.config import Config, Target
from usvaf.evidence import Evidence
from usvaf.manifest import build
from usvaf.signing import Signer
from usvaf.util import UsvafError

MANIFEST = {"adapter": "switch", "title": "A switch", "for": ["switch"], "over": "file", "sign_in": [], "pages": "none", "ask": {"lines": {"ask": "all", "as": "text"}, "more": {"ask": "show users", "as": "text"}},
            "ways": {"nfs": ["lines"]},
            "checks": {"SW-TELNET": {"each": "lines", "object": "vty", "class": "telnet.open", "weight": "high", "says": "telnet", "want": "ssh", "fix": "transport input ssh", "breaks": "nothing", "confirm": "show run",
                                     "tried": {"on": "a file", "grade": "real", "date": "2026-12-25"}, "broken_by": {"lines": ["input ssh", "input telnet"]}}}}
SOURCE = '''from usvaf.truth import Judged


def sw_telnet(row, see):
    return Judged("telnet" not in row["text"], "seen")
'''
SWITCH = build(MANIFEST, SOURCE, {"healthy": {"lines": "transport input ssh\n", "more": "x\n"}})
KEY = Ed25519PrivateKey.generate()
NOW = dt.datetime.now(dt.timezone.utc)


def read(tmp_path: Path, content: bytes | str, days: int = 0) -> Evidence:
    path = tmp_path / "file"
    path.write_bytes(content.encode() if isinstance(content, str) else content)
    if days:
        import os
        past = (NOW - dt.timedelta(days=days)).timestamp()
        os.utime(path, (past, past))
    return Evidence(Target("sw1", ("switch",), "", file="file"), SWITCH, "standard", tmp_path, NOW)


def collection(made: dt.datetime = NOW, **answers) -> str:
    return json.dumps({"usvaf": 1, "made": made.isoformat(), "of": "sw1", "answers": {line: {"out": out, "code": 0} for line, out in answers.items()}})


def test_one_text_and_nothing_else(tmp_path):
    for content in ("line vty 0 4\n", "line vty 0 4\n".encode("utf-16"), b"\xef\xbb\xbfline vty 0 4\n"):
        said = read(tmp_path, content).ask("lines", ["all", "show users"])
        assert said["all"]["bodies"] == ["line vty 0 4\n"] and said["show users"]["state"] == "failed"


def test_a_collection_answers_line_by_line(tmp_path):
    said = read(tmp_path, collection(**{"show users": "mara"})).ask("more", ["show users", "all"])
    assert said["show users"]["bodies"] == ["mara"] and said["all"]["state"] == "failed"


@pytest.mark.parametrize("content", ["", "  \n", '{"usvaf": 1}', '{"usvaf": 1, "made": "yesterday", "answers": {}}', '{"usvaf": 1, "made": "2026-12-01T00:00:00", "answers": {}}',
                                     '{"usvaf": 1, "made": "2026-12-01T00:00:00Z", "answers": {"all": "x"}}', '{"usvaf": 1, "made": "2026-12-01T00:00:00Z", "answers": {"all": {"out": 1, "code": 0}}}',
                                     '{"usvaf": 1, "made": "2026-12-01T00:00:00Z", "answers": {"all": {"out": "x", "code": true}}}', '{"usvaf": 1, "made": "2126-12-01T00:00:00Z", "answers": {}}'])
def test_a_damaged_file_is_refused(tmp_path, content):
    with pytest.raises(UsvafError):
        read(tmp_path, content)


def test_a_link_or_a_device_is_not_opened(tmp_path):
    (tmp_path / "secret").write_text("x")
    (tmp_path / "link").symlink_to(tmp_path / "secret")
    for name in ("link", "/dev/zero", "missing", "."):
        with pytest.raises(UsvafError):
            Evidence(Target("sw1", ("switch",), "", file=name), SWITCH, "standard", tmp_path, NOW)


def whole(tmp_path: Path, content: str, days: int = 0) -> tuple[dict, dict]:
    read(tmp_path, content, days)
    target = Target("sw1", ("switch",), "", file=str(tmp_path / "file"))
    run = engine.Run(Config(tmp_path, {"sw1": target}, (), {}, ()), AuditLog(tmp_path / "log", Signer(KEY)), {"switch": SWITCH})
    assert not run.plan([target])[0]["refused"]
    result = run.go([target])
    return result, result["targets"][0]["parts"][0]


def test_a_file_is_judged_without_an_address_an_approval_or_a_credential(tmp_path):
    result, part = whole(tmp_path, "transport input telnet\n")
    assert part["state"] == "assessed" and [f["check"] for f in result["findings"]] == ["SW-TELNET"], part
    result, part = whole(tmp_path, "transport input ssh\n")
    assert result["counts"]["pass"] == 1 and "from a file" in part["why"]


def test_an_old_file_shows_faults_but_never_that_all_is_fine(tmp_path):
    result, part = whole(tmp_path, "transport input ssh\n", days=45)
    assert result["counts"]["pass"] == 0 and "45 days old" in str(part["not_proved"])
    result, _ = whole(tmp_path, "transport input telnet\n", days=45)
    assert len(result["findings"]) == 1
