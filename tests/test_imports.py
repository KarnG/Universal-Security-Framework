"""Results of other scanners: what is taken over, whom it is about, what it never does, and files that want to do harm."""

from __future__ import annotations

import datetime as dt
import json
import os
from pathlib import Path

import pytest

from usvaf import cli, engine, imports
from usvaf.config import Config, Target
from usvaf.imports import formats
from usvaf.report import page, words
from usvaf.truth import PASS, finding_key
from usvaf.util import UsvafError, load_yaml

SAMPLES = Path(__file__).with_name("imports")
NOW = dt.datetime(2026, 12, 25, tzinfo=dt.timezone.utc)
SECRET = "Winter-2026"
WHAT = {        # file: tool, version, made, findings, fine, open
    "code.sarif": ("Example Scan", "1.4.0", "2026-12-20T08:00:00Z", 2, 1, 1),
    "xccdf.xml": ("OpenSCAP", "1.3.9", "2026-12-20T09:03:00Z", 2, 1, 1),
    "weekly.nessus": ("Nessus", "", "2026-12-20T10:05:00Z", 3, 1, 0),
    "prowler.ocsf.json": ("Prowler", "5.55.0", "2026-12-20T09:46:40Z", 1, 1, 1),
    "trivy.json": ("Trivy", "0.77.0", "2026-12-20T11:00:00Z", 4, 21, 0),
    "grype.json": ("Grype", "0.124.0", "2026-12-20T11:30:00Z", 2, 0, 0),
    "nmap.xml": ("Nmap", "7.94SVN", "2026-12-20T09:48:20Z", 3, 0, 0),
    "lynis-report.dat": ("Lynis", "3.1.7", "2026-12-20T12:01:00Z", 3, 0, 0),
    "kube-bench.json": ("kube-bench", "", "", 1, 1, 1),
    "kubescape.json": ("Kubescape", "4.0.23", "2026-12-20T13:00:00Z", 1, 1, 0),
    "nuclei.jsonl": ("Nuclei", "", "2026-12-20T14:30:37Z", 1, 1, 0),
    "pingcastle.xml": ("PingCastle", "4.1.3.0", "2026-12-20T13:00:00Z", 2, 0, 0),
    "testssl.json": ("testssl.sh", "", "", 2, 2, 1),
}


def read(name: str) -> dict:
    return formats.read((SAMPLES / name).read_bytes())


def found(report: dict) -> list[dict]:
    return [finding for host in report["hosts"] for finding in host["findings"]]


@pytest.mark.parametrize("name", WHAT)
def test_each_format_gives_what_it_holds(name):
    report = read(name)
    fine, open_ = sum(host["fine"] for host in report["hosts"]), sum(host["open"] for host in report["hosts"])
    made = report["made"][:18] + "7Z" if name == "nuclei.jsonl" else report["made"]
    assert (report["tool"], report["version"], made, len(found(report)), fine, open_) == WHAT[name] and not report["unread"]


@pytest.mark.parametrize("name", WHAT)
def test_no_password_and_no_answer_of_a_system_comes_along(name):
    assert SECRET not in json.dumps(read(name)) and "echo never shown" not in json.dumps(read(name))


@pytest.mark.parametrize("name", WHAT)
def test_a_file_that_is_cut_off_is_refused_or_says_so(name):
    data = (SAMPLES / name).read_bytes()
    try:
        report = formats.read(data[: len(data) * 2 // 3])
    except formats.Unknown:
        return
    assert report["unread"], "half a file looked like a whole one"


def test_what_is_the_same_as_a_check_of_ours():
    same = lambda name: {tuple(pair) for finding in found(read(name)) for pair in finding["same"]}  # noqa: E731
    assert same("weekly.nessus") == {("telnet.cleartext", "tcp/23")}
    assert same("nmap.xml") == {("tls.hole", "tcp/443: heartbleed"), ("nmap.hole", "tcp/445: smb-vuln-ms17-010")}
    assert same("testssl.json") == {("tls.old", "tcp/443"), ("tls.hole", "tcp/443: heartbleed")}
    assert same("xccdf.xml") == {("ssh.empty_password", "sshd")}
    assert ("package.serious", "openssl") in same("trivy.json") and ("package.serious", "openssl") in same("grype.json")
    for name in set(WHAT) - {"weekly.nessus", "nmap.xml", "testssl.json", "xccdf.xml", "trivy.json", "grype.json"}:
        assert not same(name)


def test_every_class_that_an_import_names_is_one_of_our_checks():
    ours = {(check["class"]) for adapter in engine.adapters().values() for check in adapter.checks.values()}
    used = {*formats.NESSUS_SAME.values(), *formats.TESTSSL_SAME.values(), *(cls for cls, _ in formats.XCCDF_SAME.values()), "tls.hole", "tls.weak", "tls.expired", "nmap.hole", "package.attacked", "package.serious", "package.update"}
    assert used <= ours


def test_the_packages_of_an_image_are_not_those_of_the_server():
    given = json.loads((SAMPLES / "trivy.json").read_text())
    given |= {"ArtifactName": "shop:1", "ArtifactType": "container_image"}
    rows = found(formats.trivy(given))
    assert not any(row["same"] for row in rows) and all(row["object"].startswith("shop:1: ") for row in rows)


# ---- files that want to do harm


@pytest.mark.parametrize("bad", [
    b'<?xml version="1.0"?><!DOCTYPE nmaprun [<!ENTITY a "aaaa">]><nmaprun>&a;</nmaprun>',
    b'<?xml version="1.0"?><!DOCTYPE nmaprun [<!ENTITY a SYSTEM "file:///etc/passwd">]><nmaprun>&a;</nmaprun>',
    b'<?xml version="1.0"?><!DOCTYPE nmaprun SYSTEM "http://192.0.2.1/x.dtd"><nmaprun></nmaprun>',
    b'<?xml version="1.0"?><!DOCTYPE nmaprun [<!ELEMENT a ANY>]><nmaprun></nmaprun>',
    b"<nmaprun>" + b"<a>" * 100_000, b"<nmaprun>" + b"<a>" * 300 + b"</a>" * 300 + b"</nmaprun>",
    b"[" * 100_000, b'{"runs": 1, "version": "2.1.0"}', b"[]", b"{}", b"null", b"\x00\x01\x02\xff", b"<html></html>", b"1" * 5000, b'{"a": NaN}'])
def test_a_hostile_or_foreign_file_brings_nothing(bad):
    with pytest.raises(formats.Unknown):
        formats.read(bad)


def test_utf_16_as_powershell_writes_it():
    assert formats.read((SAMPLES / "trivy.json").read_text().encode("utf-16"))["tool"] == "Trivy"
    assert formats.read((SAMPLES / "pingcastle.xml").read_text().replace("utf-8", "utf-16").encode("utf-16"))["tool"] == "PingCastle"


# ---- whom it is about, and what comes into the report


def settings(home: Path, *targets: Target, accepted: tuple = ()) -> Config:
    return Config(home, {t.name: t for t in targets}, (), {}, accepted)


WEB = Target("web1", ("linux",), "192.0.2.10")


def ours(check: str, cls: str, thing: str, target: str = "web1") -> dict:
    return {"key": finding_key(target, cls, thing), "target": target, "check": check, "adapter": "services", "class": cls, "object": thing, "weight": "high", "sure": "proven", "says": "ours", "seen": "", "want": "", "fix": "", "breaks": "",
            "confirm": "", "tried": {"on": "x", "date": "2026-12-25"}, "also": [], "asked": [], "accepted": None}


def result(*findings: dict, targets: tuple[str, ...] = ("web1",)) -> dict:
    return {"usvaf": "1", "run": "r", "began": "2026-12-25T00:00:00Z", "depth": "standard", "findings": list(findings), "counts": {"fail": len(findings), PASS: 3, "not proved": 0, "does not apply": 0}, "reach": None, "lock": {"ok": True, "why": "", "advice": ""},
            "targets": [{"name": name, "at": "", "classes": ["linux"], "assessed": True, "ports": [], "places": [], "parts": []} for name in targets]}


def bring(tmp_path: Path, *names: str, target: str = "", known: Config | None = None) -> Config:
    known = known or settings(tmp_path, WEB)
    for name in names:
        imports.bring(SAMPLES / name, tmp_path, known, target)
    return known


def test_a_host_is_known_by_its_address_and_the_others_are_listed(tmp_path):
    known = bring(tmp_path, "weekly.nessus")
    out = imports.join(result(), tmp_path, known, NOW)
    assert {f["check"] for f in out["findings"]} == {"Nessus: 42263", "Nessus: 900001"} and all(f["sure"] == "to confirm" and f["target"] == "web1" for f in out["findings"])
    left = [host for host in out["imports"][0]["hosts"] if host["why"]]
    assert left[0]["called"] == "192.0.2.77" and left[0]["worst"][0]["title"] == "Invented system without support"
    assert out["counts"][PASS] == 3, "an import adds no pass"
    text = page(out)
    assert "192.0.2.77" in text and "imported from Nessus, made on 2026-12-20" in text and "no pass of ours" in text and SECRET not in text
    assert any("Nessus, made on 2026-12-20" in line for line in words(out))


def test_two_systems_that_fit_are_none(tmp_path):
    fits = imports.Matcher(settings(tmp_path, WEB, Target("shop", ("linux",), "web1.example")))
    assert fits({"names": ["web1.example"], "addresses": ["192.0.2.10"]}, "")[0] == ""
    assert fits({"names": [], "addresses": ["192.0.2.10"]}, "")[0] == "web1"
    assert fits({"names": ["web1.other.example"], "addresses": []}, "")[0] == "", "a short name that is the same proves nothing"


def test_the_same_fault_is_one_finding(tmp_path):
    known = bring(tmp_path, "weekly.nessus", "nmap.xml", "testssl.json")
    out = imports.join(result(ours("SVC-TELNET-CLEARTEXT", "telnet.cleartext", "tcp/23")), tmp_path, known, NOW)
    telnet = [f for f in out["findings"] if f["class"] == "telnet.cleartext"]
    assert len(telnet) == 1 and telnet[0]["sure"] == "proven" and telnet[0]["imported"] == ["Nessus, made on 2026-12-20"]
    bleed = [f for f in out["findings"] if f["class"] == "tls.hole"]
    assert len(bleed) == 1 and len(bleed[0]["imported"]) == 2 and "Also reported by Nessus" in page(out)


def test_one_update_is_one_finding_whatever_its_weight(tmp_path):
    known = bring(tmp_path, "trivy.json", "grype.json", target="web1")
    out = imports.join(result(ours("PKG-UPDATES", "package.update", "openssl")), tmp_path, known, NOW)
    assert len([f for f in out["findings"] if "openssl" in f["object"]]) == 1
    out = imports.join(result(), tmp_path, known, NOW)
    one = [f for f in out["findings"] if f["object"] == "openssl"]
    assert len(one) == 1 and one[0]["class"] == "package.serious" and len(one[0]["imported"]) == 2


def test_joining_twice_is_like_once_and_forgetting_takes_it_out(tmp_path):
    known = bring(tmp_path, "weekly.nessus")
    once = json.dumps(imports.join(result(ours("SVC-TELNET-CLEARTEXT", "telnet.cleartext", "tcp/23")), tmp_path, known, NOW))
    assert json.dumps(imports.join(json.loads(once), tmp_path, known, NOW)) == once
    imports.forget(tmp_path, imports.stored(tmp_path)[0]["name"])
    out = imports.join(json.loads(once), tmp_path, known, NOW)
    assert len(out["findings"]) == 1 and out["findings"][0]["imported"] == [] and out["imports"] == []
    with pytest.raises(UsvafError):
        imports.forget(tmp_path, "../targets")


def test_a_newer_result_replaces_the_older_one_and_not_the_other_way_round(tmp_path):
    known, text = settings(tmp_path, WEB), (SAMPLES / "weekly.nessus").read_text()
    newer = tmp_path / "newer.nessus"
    newer.write_text(text.replace("Dec 20", "Dec 24"))
    bring(tmp_path, "weekly.nessus", known=known)
    assert imports.bring(newer, tmp_path, known)["replaced"].startswith("2026-12-20") and len(imports.stored(tmp_path)) == 1
    with pytest.raises(UsvafError, match="newer result"):
        bring(tmp_path, "weekly.nessus", known=known)


def test_an_old_result_says_that_it_is_old(tmp_path):
    out = imports.join(result(), tmp_path, bring(tmp_path, "weekly.nessus"), NOW + dt.timedelta(days=60))
    assert out["imports"][0]["old"] and "64 days old" in page(out) and out["findings"][0]["imported"][0].endswith(", old")


def test_a_file_without_a_computer_needs_its_name(tmp_path):
    with pytest.raises(UsvafError, match="--for NAME"):
        bring(tmp_path, "code.sarif")
    with pytest.raises(UsvafError, match="2 computers"):
        bring(tmp_path, "weekly.nessus", target="web1")
    with pytest.raises(UsvafError, match="not in targets.yaml"):
        bring(tmp_path, "code.sarif", target="web2")
    out = imports.join(result(), tmp_path, bring(tmp_path, "code.sarif", target="web1"), NOW)
    assert [(f["object"], f["weight"]) for f in out["findings"]] == [("src/shop.py:7", "critical"), ("src/sum.py:3", "low")]


def test_an_imported_finding_can_be_accepted(tmp_path):
    known = bring(tmp_path, "weekly.nessus")
    key = imports.join(result(), tmp_path, known, NOW)["findings"][0]["key"]
    risk = {"key": key, "by": "mara", "reason": "is replaced in spring", "until": NOW + dt.timedelta(days=30)}
    out = imports.join(result(), tmp_path, settings(tmp_path, WEB, accepted=(risk,)), NOW)
    assert out["findings"][0]["accepted"]["by"] == "mara"


def test_text_of_a_file_is_only_text_on_the_page(tmp_path):
    path = tmp_path / "bad.sarif"
    path.write_text((SAMPLES / "code.sarif").read_text().replace("A password stands in the code", "<script>alert(1)</script>\\u202e\\u001b[31m").replace("src/shop.py", "<img src=x>").replace("Example Scan", "<b>x"))
    known = settings(tmp_path, WEB)
    imports.bring(path, tmp_path, known, "web1")
    text = page(imports.join(result(), tmp_path, known, NOW))
    assert "<script" not in text and "<img" not in text and "<b>x" not in text and "\u202e" not in text and "\x1b" not in text


def test_the_answer_of_the_reading_process_is_not_trusted(tmp_path):
    good = read("weekly.nessus")
    for spoil in ({"weight": "fine"}, {"weight": None}, {"same": [["a"]]}):
        odd = json.loads(json.dumps(good))
        odd["hosts"][0]["findings"][0] |= spoil
        with pytest.raises(UsvafError):
            imports._checked(odd, tmp_path / "x", NOW, "")
    odd = json.loads(json.dumps(good)) | {"tool": "../../x"}
    assert "/" not in imports._checked(odd, tmp_path / "x", NOW, "")["name"]
    with pytest.raises(UsvafError, match="future"):
        imports._checked(good | {"made": "2099-01-01T00:00:00Z"}, tmp_path / "x", NOW, "")


def test_a_link_and_an_empty_file_are_refused(tmp_path):
    (tmp_path / "link").symlink_to(SAMPLES / "trivy.json")
    (tmp_path / "empty").write_text("\n")
    os.mkfifo(tmp_path / "pipe")
    for name in ("link", "empty", "pipe", "missing"):
        with pytest.raises(UsvafError):
            imports.bring(tmp_path / name, tmp_path, settings(tmp_path, WEB))


def test_the_command(tmp_path, capsys):
    if os.geteuid() == 0:
        pytest.skip("the program refuses to run as root")
    home = str(tmp_path / "home")
    run = lambda *words: cli.main(["--home", home, *words])  # noqa: E731
    assert run("target", "add", "web1", "192.0.2.10", "--class", "linux") == 0
    assert run("import", str(SAMPLES / "weekly.nessus")) == 0
    out = capsys.readouterr().out
    assert "3 findings about 2 computers" in out and "192.0.2.77: it is not on our list" in out and "usvaf scan" in out
    folder = tmp_path / "home" / "results" / "r"
    folder.mkdir()
    (folder / "result.json").write_text(json.dumps(result()))
    assert run("report") == 0
    assert "Nessus" in capsys.readouterr().out and "Invented hole in a shop" in (folder / "report.html").read_text()
    assert run("import") == 0
    name = capsys.readouterr().out.split()[0]
    assert run("import", "--forget", name) == 0 and run("import", str(tmp_path)) == 2
    assert not list((tmp_path / "home" / "imports").glob("*.json"))


# ---- what a second look found


def sarif(**run) -> bytes:
    return json.dumps({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "Example Scan"}}, **run}]}).encode()


def test_a_tool_that_failed_or_did_not_look_says_so():
    ended = [{"executionSuccessful": False, "endTimeUtc": "2026-12-20T08:00:00Z"}]
    assert "failed" in formats.read(sarif(results=[], invocations=ended))["unread"][0]
    assert "did not come to look" in formats.read(sarif())["unread"][0]
    assert not formats.read(sarif(results=[]))["unread"]
    cut = (SAMPLES / "weekly.nessus").read_text().replace('<tag name="HOST_END">Sun Dec 20 10:05:00 2026</tag>', "")
    assert "1 of 2 computers" in formats.read(cut.encode())["unread"][0]
    mixed = (SAMPLES / "weekly.nessus").read_text().replace("Sun Dec 20 10:05:00 2026", "Tue Oct 20 10:05:00 2026")
    assert "2026-10-20" in formats.read(mixed.encode())["unread"][0]


def test_of_two_runs_in_a_file_the_older_one_gives_the_age():
    data = json.loads((SAMPLES / "code.sarif").read_text())
    old = json.loads(json.dumps(data["runs"][0]))
    old["invocations"][0]["endTimeUtc"] = "2025-01-02T00:00:00Z"
    assert formats.read(json.dumps(data | {"runs": [data["runs"][0], old]}).encode())["made"].startswith("2025-01-02")


def test_a_file_that_found_nothing_is_no_pass(tmp_path, capsys):
    path = tmp_path / "clean.sarif"
    path.write_bytes(sarif(results=[]))
    known = settings(tmp_path, WEB)
    imports.bring(path, tmp_path, known, "web1")
    out = imports.join(result(), tmp_path, known, NOW)
    assert not out["findings"] and out["counts"][PASS] == 3 and "That proves nothing" in page(out)
    assert any("proves nothing" in line for line in words(out))


def test_a_name_that_fits_with_another_address_is_not_ours(tmp_path):
    fits = imports.Matcher(settings(tmp_path, WEB))
    target, why = fits({"names": ["web1"], "addresses": ["192.0.2.99"]}, "")
    assert target == "" and "another address" in why
    assert fits({"names": ["web1"], "addresses": ["192.0.2.99", "192.0.2.10"]}, "")[0] == "web1"
    assert fits({"names": ["web1"], "addresses": []}, "")[0] == "web1"
    twins = imports.Matcher(settings(tmp_path, WEB, Target("web2", ("linux",), "192.0.2.10")))
    assert twins({"names": [], "addresses": ["192.0.2.10"]}, "") == ("", "it fits web1, web2")


def test_a_mild_opinion_does_not_hide_a_serious_one(tmp_path):
    known = settings(tmp_path, WEB)
    low = read("grype.json")
    for one in low["hosts"][0]["findings"]:
        one["weight"] = "low"
    worst = {one["same"][0][1]: one["weight"] for one in found(read("trivy.json")) if one["same"]}["openssl"]
    assert worst in ("critical", "high")
    for report in (low, read("trivy.json")):
        row = imports._checked(report, tmp_path / "x", NOW, "web1")
        (tmp_path / "imports").mkdir(exist_ok=True)
        (tmp_path / "imports" / f"{row['name']}.json").write_text(json.dumps(row))
    one = [f for f in imports.join(result(), tmp_path, known, NOW)["findings"] if f["object"] == "openssl"]
    assert len(one) == 1 and one[0]["weight"] == worst and len(one[0]["imported"]) == 2


def test_a_computer_that_nobody_approved_is_listed_and_never_judged(tmp_path):
    known = bring(tmp_path, "weekly.nessus", known=settings(tmp_path, WEB, Target("old1", ("linux",), "192.0.2.77")))
    out = imports.join(result(), tmp_path, known, NOW)
    assert {f["target"] for f in out["findings"]} == {"web1"} and "it was not part of this run" in page(out)


def test_a_file_from_the_future_does_not_stay_fresh_for_ever(tmp_path):
    path, known = tmp_path / "kube.json", settings(tmp_path, WEB)
    path.write_bytes((SAMPLES / "kube-bench.json").read_bytes())
    os.utime(path, (4_000_000_000, 4_000_000_000))
    assert imports.bring(path, tmp_path, known, "web1")["made"] <= imports.iso()


def test_a_damaged_import_is_named(tmp_path):
    (tmp_path / "imports").mkdir()
    for text in ("{", "[]", "{}", '{"name": "y", "made": "2026-12-25", "hosts": []}', '{"name": "x", "made": "soon", "hosts": []}'):
        (tmp_path / "imports" / "x.json").write_text(text)
        with pytest.raises(UsvafError, match="damaged"):
            imports.stored(tmp_path)


def nuclei_rows(number: int, **more) -> bytes:
    row = {"template-id": "x", "info": {"name": "n", "severity": "high"}, "host": "192.0.2.10", "ip": "192.0.2.10"} | more
    return b"\n".join(json.dumps(row | {"template-id": f"t{count}"}).encode() for count in range(number))


def test_a_flood_of_findings_is_refused_and_a_large_file_is_not(tmp_path):
    known = settings(tmp_path, WEB)
    (tmp_path / "flood").write_bytes(nuclei_rows(formats.MOST_FINDINGS + 1))
    with pytest.raises(UsvafError, match="smaller part"):
        imports.bring(tmp_path / "flood", tmp_path, known)
    (tmp_path / "large").write_bytes(nuclei_rows(5000))
    imports.bring(tmp_path / "large", tmp_path, known)
    assert len(page(imports.join(result(), tmp_path, known, NOW))) < 20_000_000


def test_a_page_with_very_many_findings_stays_small_and_says_so(tmp_path):
    known = settings(tmp_path, WEB)
    (tmp_path / "most").write_bytes(nuclei_rows(formats.MOST_FINDINGS))
    imports.bring(tmp_path / "most", tmp_path, known)
    text = page(imports.join(result(), tmp_path, known, NOW))
    assert len(text) < 5_000_000 and "And 49000 more" in text


def test_the_catalogue_of_tools_says_what_the_code_does():
    text = (Path(__file__).resolve().parent.parent / "docs" / "tools.md").read_text(encoding="utf-8")
    here, brought = text.split("## Only imported")
    for tool in load_yaml(Path(imports.__file__).parent.parent / "tools.yaml").values():
        assert f"[{tool['title'].partition(',')[0]}]" in here and tool.get("version", "") in here
    assert here.count("\n| [") == 4
    rows = [line for line in brought.splitlines() if line.startswith(("| [", "| Any"))]
    assert len(rows) == len(WHAT) and all(any(name.lower() in row.lower() for row in rows) for name, *_ in WHAT.values() if name != "Example Scan")


def test_a_file_that_wants_the_whole_memory_is_refused(tmp_path):
    path = tmp_path / "bomb.json"
    path.write_bytes(b"[" + b"[]," * 25_000_000 + b"[]]")
    with pytest.raises(UsvafError, match="nothing was taken over"):
        imports.bring(path, tmp_path, settings(tmp_path, WEB))


@pytest.mark.parametrize("rows", [
    {"ip": ":" * 200_000 + "g"}, {"info": {"severity": {"a": 1}, "name": ["\ud800"]}}, {"timestamp": [1]}, {"info": {"severity": "high", "name": "\ud800\u0000\x1b]0;x\x07"}}])
def test_odd_types_and_signs_bring_no_harm(rows, tmp_path):
    path, known = tmp_path / "odd.jsonl", settings(tmp_path, WEB)
    path.write_bytes(nuclei_rows(2, **rows))
    try:
        imports.bring(path, tmp_path, known)
    except UsvafError:
        return
    text = page(imports.join(result(), tmp_path, known, NOW))
    assert text.encode() and not {"\x1b", "\x00", "\x07"} & set(text)


def test_a_score_that_is_no_number_is_not_mild():
    rule = {"id": "R1", "defaultConfiguration": {"level": "error"}, "properties": {"security-severity": "nan"}}
    data = json.loads(sarif(results=[{"ruleId": "R1", "message": {"text": "x"}}]))
    data["runs"][0]["tool"]["driver"]["rules"] = [rule]
    assert found(formats.read(json.dumps(data).encode()))[0]["weight"] == "high"
