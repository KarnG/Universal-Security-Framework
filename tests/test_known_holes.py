"""Known holes in packages: the bill, the comparison in the cage, and what is said when a part of it is missing."""

import datetime as dt
import hashlib
import io
import json
import os
import shutil
import tarfile
from pathlib import Path
from types import SimpleNamespace

import pytest

from usvaf import cage, engine, known_holes, tools
from usvaf.gateway import Session
from usvaf.judging import Bench, about, functions_of
from usvaf.util import Denied, now

ordinary = pytest.mark.skipif(os.geteuid() == 0 or not cage.probe().ok, reason="needs an ordinary user and the lock")
ADAPTER = engine.adapters()["packages"]
OPENSSH = "openssh-server|(none)|8.7p1|{0}|x86_64|openssh-8.7p1-{0}.src.rpm|1700000000\n"
KERNEL = "kernel-core|(none)|5.14.0|{0}|x86_64|kernel-5.14.0-{0}.src.rpm|1700000000\n"
# a stand-in for Trivy: it knows one hole in `helper`, and the decoys when the file `knows` lies beside the list
FAKE = '''
import json, os, sys
bill = json.load(open(sys.argv[-1]))
place = sys.argv[sys.argv.index("--cache-dir") + 1]
names = [part["name"] for part in bill["components"]]
if "json" in sys.argv:
    out = json.dumps({"Metadata": {"OS": {}}, "Results": [{"Vulnerabilities": [{"VulnerabilityID": "x"}] if os.path.exists(place + "/knows") else []}]})
else:
    out = "".join(f"{hole}|{name}|1.0|1.1|HIGH|fixed|{links}\\n" for name in names if name == "=helper" for hole, links in (("CVE-2026-0001", ""), ("SUSE-SU-2026:1-1", "https://x/CVE-2026-0002 y")))
open("result", "w").write(out)
'''


def ok(text):
    return {"state": "ok", "code": 0, "bodies": [text], "why": ""}


def bench(system, release, **more):
    answers = {name: {"state": "absent", "code": 127, "bodies": [], "why": "not installed"} for name in ("deb", "rpm", "modules", "policy", "repos")}
    answers |= {"release": ok(f'ID={system}\nVERSION_ID="{release}"\n'), "kernel": ok("5.14.0-427.el9.x86_64"), **{name: ok(text) for name, text in more.items()}}
    return Bench(ADAPTER, functions_of(ADAPTER.source), about("box", ["linux"], [], now()), answers)


def bill(system, release, **more):
    made = bench(system, release, **{"modules": "a|1|1|noarch|(none)", **more}).follow()["bills"]["holes"]
    assert made["bill"], made["why"]
    return made["bill"]


def parts(bill):
    return {part["name"]: part for part in bill["parts"]["components"][1:]}


def test_only_the_running_kernel_counts():
    found = bill("rocky", "9.4", rpm=KERNEL.format("427.el9") + KERNEL.format("503.el9") + KERNEL.format("427.el9_4") + OPENSSH.format("1.el9"))
    assert [part["version"] for part in found["parts"]["components"][1:]] == ["5.14.0-427.el9", "8.7p1-1.el9"]


def test_the_names_that_suse_and_debian_need():
    assert parts(bill("sles", "15.5", rpm=OPENSSH.format("1")))["openssh-server"]["purl"].startswith("pkg:rpm/suse/")
    made = bench("debian", "12", deb="ii |linux-image-6.1.0-18-amd64|6.1.76-1|amd64|linux-signed-amd64|6.1.76+1\n")
    made.answers["kernel"] = ok("6.1.0-18-amd64")
    made = Bench(ADAPTER, made.functions, dict(made.target), made.answers).follow()["bills"]["holes"]["bill"]
    assert {"name": "aquasecurity:trivy:SrcName", "value": "linux"} in parts(made)["linux-image-6.1.0-18-amd64"]["properties"]


@pytest.mark.parametrize("repository,sets,ended", [("baseos-eus-rpms", "baseos-eus-rpms__9_DOT_2", True), ("baseos-e4s-rpms", "baseos-e4s-rpms__9_DOT_2", False), ("baseos-rpms", "baseos-rpms", False)])
def test_extended_support_of_red_hat(repository, sets, ended):
    made = bill("rhel", "9.2", rpm=OPENSSH.format("30.el9_2.4"), repos=f"[{repository}]\nenabled = 1\n[other]\nenabled = 0\n")
    assert [row["value"] for row in parts(made)["openssh-server"]["properties"] if row["name"].endswith("ContentSet")] == [sets]
    assert made["ended"] is ended


def test_an_unknown_system_is_said_and_not_passed():
    made = bench("fedora", "43", rpm=OPENSSH.format("1")).follow()["bills"]["holes"]
    assert made["bill"] is None and "nobody publishes" in made["why"]


@pytest.mark.parametrize("older,newer", [("6.8.0-9.9", "6.8.0-90.91"), ("1.0~rc1", "1.0"), ("1.0", "1.0.1"), ("9.0", "1:1.0"), ("5.14.0-427.el9", "5.14.0-503.el9"), ("1.0a", "1.0.1")])
def test_versions_have_an_order(older, newer):
    order = functions_of(ADAPTER.source)["order"]
    assert order(older) < order(newer)


# ---- the comparison ----

@pytest.fixture
def home(tmp_path, monkeypatch):
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w:gz") as archive:
        member = tarfile.TarInfo("trivy.py")
        member.size = len(FAKE.encode())
        archive.addfile(member, io.BytesIO(FAKE.encode()))
    given = {"title": "T", "version": "1", "url": "", "sha256": hashlib.sha256(data.getvalue()).hexdigest(), "run": ["python", "-B", "-m", "trivy"], "python_path": ".", "flat": True}
    monkeypatch.setattr(tools, "_list", lambda: {"trivy": given})
    tools.unpack("trivy", data.getvalue(), tmp_path)
    lists = known_holes.folder(tmp_path)
    (lists / "db").mkdir(parents=True)
    (lists / "db" / "trivy.db").write_text("x")
    (lists / "db" / "metadata.json").write_text(json.dumps({"UpdatedAt": now().isoformat()}))
    (lists / "attacked.json").write_text(json.dumps({"made": now().isoformat(), "holes": {"CVE-2026-0002": "2026-12-01"}}))
    (lists / "knows").touch()
    return tmp_path


def named(*names):
    return {"parts": {"components": [{"name": "os"}, *({"name": name} for name in names)]}, "decoys": {"components": [{"name": "openssl"}]}, "ended": False}


@ordinary
def test_holes_that_attackers_use_are_found_behind_the_name_of_a_notice(home):
    answer = known_holes.compare(named("=helper", "other"), home)
    body = json.loads(answer["bodies"][0])
    assert {(hole["id"], hole["attacked_as"]) for hole in body["holes"]} == {("CVE-2026-0001", ""), ("SUSE-SU-2026:1-1", "CVE-2026-0002")} and body["packages"] == 2
    assert "'=helper" in known_holes.table(answer) and "\n=" not in known_holes.table(answer) and ",=" not in known_holes.table(answer)


@ordinary
def test_when_the_decoys_go_unnoticed_nothing_is_proved(home):
    (known_holes.folder(home) / "knows").unlink()
    answer = known_holes.compare(named("other"), home)
    assert answer["state"] == "failed" and "did not notice" in answer["why"]


@ordinary
def test_a_list_that_was_just_fetched_is_not_asked_for_again(home, monkeypatch):
    """The newest published list may be some days old itself. To fetch it once more brings the same one."""
    monkeypatch.setattr(known_holes, "ages", lambda _: [("known holes in packages", now()), ("holes that attackers use", now() - dt.timedelta(days=5))])
    said = known_holes.old_lists(home)
    assert "The newest published list of holes that attackers use is of" in said and "usvaf admin lists" not in said
    week = (now() - dt.timedelta(days=7)).timestamp()
    os.utime(known_holes.folder(home) / "attacked.json", (week, week))
    assert "usvaf admin lists" in known_holes.old_lists(home)


@ordinary
def test_a_missing_list_or_program_is_said(home):
    shutil.rmtree(home / "lists")
    assert "usvaf admin lists" in known_holes.compare(named(), home)["why"] and "older than three days" in known_holes.old_lists(home)
    shutil.rmtree(home / "tools")
    assert "--fetch" in known_holes.compare(named(), home)["why"]


def test_a_question_that_we_answer_here_never_goes_to_the_server():
    session = object.__new__(Session)
    session.adapter, session.target, session.depth = ADAPTER, SimpleNamespace(classes=["linux"], name="box"), "standard"
    session._record = lambda *a, **k: None
    with pytest.raises(Denied):
        session._one(ADAPTER.questions["holes"], ADAPTER.questions["holes"].line)


REAL = Path(os.environ.get("USVAF_REAL_HOME", "~/.usvaf")).expanduser()


@ordinary
@pytest.mark.skipif(not (REAL / "lists" / "db" / "trivy.db").exists(), reason="needs `usvaf admin tools --fetch` and `usvaf admin lists` first")
@pytest.mark.parametrize("release,reported", [("30.el9_2.1", True), ("30.el9_2.4", False)])
def test_the_real_trivy_knows_a_repaired_package_of_extended_support(release, reported):
    """CVE-2024-6387 in OpenSSH, repaired in 8.7p1-30.el9_2.4 for this release and only much later in the ordinary one."""
    made = bill("rhel", "9.2", rpm=OPENSSH.format(release), repos="[rhel-9-for-x86_64-baseos-eus-rpms]\nenabled = 1\n[rhel-9-for-x86_64-appstream-eus-rpms]\nenabled = 1\n")
    answer = known_holes.compare(made, REAL)
    assert answer["state"] == "ok", answer["why"]
    assert ("CVE-2024-6387" in {hole["id"] for hole in json.loads(answer["bodies"][0])["holes"]}) is reported
