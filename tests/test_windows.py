"""Windows from the file that its administrator made. The script runs here on Linux with stand-ins for the commands of Windows: that shows what the
script does with an answer, not how a real Windows answers."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import time
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from usvaf import cases, engine
from usvaf.audit import AuditLog
from usvaf.config import Config, Target
from usvaf.judging import Bench, functions_of
from usvaf.manifest import load
from usvaf.reach import answer
from usvaf.signing import Signer
from usvaf.truth import NotProved

ROOT = Path(__file__).resolve().parent.parent
SCRIPT, STANDINS = ROOT / "scripts" / "windows-evidence.ps1", ROOT / "tests" / "windows" / "standins.ps1"
WINDOWS = load(ROOT / "checks" / "windows")
FUNCTIONS = functions_of(WINDOWS.source)
MOMENT = datetime(2026, 12, 25, tzinfo=timezone.utc)
PWSH = os.environ.get("USVAF_PWSH") or shutil.which("pwsh")
needs_powershell = pytest.mark.skipif(not PWSH, reason="PowerShell is not here (name it in USVAF_PWSH)")


# ---- the script and the manifest


def test_the_script_answers_exactly_the_questions_of_the_manifest():
    """The names in the script are the one list. The file of the script is read by them, word for word."""
    given = re.findall(r"^Answer '([a-z_]+)'", SCRIPT.read_text(), re.M)
    assert len(given) == len(set(given)) and given == [question.line for question in WINDOWS.questions.values()]
    assert set(WINDOWS.cases["healthy"]) == set(given)


def test_the_script_only_reads():
    """Orders that change, start, send or fetch something. The one file of secedit is the only thing that is removed."""
    code = re.sub(r"<#.*?#>", "", SCRIPT.read_text(), flags=re.S)
    code = "\n".join(line for line in code.split("\n") if not line.lstrip().startswith("#"))
    verbs = set(re.findall(r"\b([A-Z][a-z]+)-[A-Z][A-Za-z0-9]+", code))
    assert verbs <= {"Get", "Test", "Join", "ConvertTo", "Where", "ForEach", "Sort", "Write", "Out", "New", "Remove", "Set", "Read", "Rights", "Sid", "Program", "Is", "Own", "Services", "Tasks"}, verbs
    assert re.findall(r"\bSet-\w+", code) == ["Set-StrictMode"] and re.findall(r"Remove-\w+ .*", code) == ["Remove-Item -LiteralPath $file } }"]
    assert set(re.findall(r"New-\w+ (\S+)", code)) == {"System.Security.Principal.NTAccount", "System.DirectoryServices.DirectoryEntry", "System.Security.Principal.SecurityIdentifier"}
    assert set(re.findall(r"[\w]+\.exe", code)) == {"whoami.exe", "secedit.exe"}
    assert not re.search(r"(?i)invoke-|webrequest|webclient|import-module|install-|add-type|start-|iex|\.arguments|commandline|recovery|convertfrom|get-content", code)
    assert "GetValue('DefaultPassword')" not in code and "'DefaultPassword' -OnlyWhetherThere" in code


def collect(tmp_path: Path, what: str) -> tuple[dict, str]:
    """Runs the script with the stand-ins and gives back what it wrote and what it said."""
    shutil.copy(SCRIPT, tmp_path / "windows-evidence.ps1")
    folder = tmp_path / "Windows" / "System32"
    folder.mkdir(parents=True)
    (folder / "whoami.exe").write_text(f"#!/bin/sh\necho 'Mandatory Label S-1-16-{8192 if what == 'nobody' else 12288}'\n")
    lines = r"[Unicode]\r\nUnicode=yes\r\n[Privilege Rights]\r\nSeBackupPrivilege = *S-1-5-32-544,*S-1-5-32-551\r\nSeRemoteInteractiveLogonRight = *S-1-5-32-544,helpdesk\r\nSeTcbPrivilege = \r\n"
    (folder / "secedit.exe").write_text(f"#!{sys.executable}\nimport pathlib, sys\nplace = pathlib.Path(sys.argv[5])\nplace.write_text('{lines}', encoding='utf-16', newline='')\npathlib.Path(__file__).with_name('where').write_text(str(place))\n")
    for program in folder.iterdir():
        program.chmod(0o755)
    env = {"PATH": "/usr/bin:/bin", "HOME": str(tmp_path), "POWERSHELL_TELEMETRY_OPTOUT": "1", "POWERSHELL_UPDATECHECK": "Off", "TMPDIR": str(tmp_path)}
    done = subprocess.run([PWSH, "-NoProfile", "-NonInteractive", "-File", str(STANDINS), str(tmp_path / "windows-evidence.ps1"), what], capture_output=True, text=True, env=env, timeout=90)
    assert done.returncode == 0 and not done.stderr, done.stderr + done.stdout
    if (folder / "where").exists():
        assert not Path((folder / "where").read_text()).exists(), "the file of secedit was left behind"
    return json.loads((tmp_path / "usvaf-FS1.json").read_text()), done.stdout


def shape(rows: list[dict], before: str = "") -> set[str]:
    """The names of all fields, those inside fields too."""
    return {name for row in rows for field, value in row.items() for name in ({before + field} | (shape([value], f"{before}{field}.") if isinstance(value, dict) else set()))}


@needs_powershell
def test_what_the_script_writes_is_what_the_checks_read(tmp_path):
    wrote, said = collect(tmp_path, "healthy")
    assert "21 of 21 answers" in said and "MISSING" not in said and wrote["usvaf"] == 1 and wrote["of"] == "FS1"
    for name, text in WINDOWS.cases["healthy"].items():
        there = wrote["answers"][name]
        assert there["code"] == 0, there
        rows, known = json.loads(there["out"]), json.loads(text)
        odd = shape(rows) ^ shape(known)
        assert not {field for field in odd if not re.search(r"(^|\.)(failed|value|present|sddl)$", field)}, f"{name}: {odd}"
    answers = {name: {"state": "ok", "code": 0, "bodies": [row["out"]], "why": ""} for name, row in wrote["answers"].items()}
    result = Bench(WINDOWS, FUNCTIONS, cases.target_of(WINDOWS), answers).judge()
    bad = {name for name, check in result["checks"].items() if any(good is False for _, good, _, _ in check["opinions"])}
    assert bad == {"WIN-AUTO-LOGON", "WIN-UNQUOTED"}, bad       # the stand-in keeps a password in the registry, and two services have spaces and no quotation marks
    assert not {row[1].get("gap") for row in result["facts"] if row[0] == "share"} - {None}
    far = [row for row in json.loads(wrote["answers"]["programs"]["out"]) if row["path"].startswith("\\\\")]
    assert [row["file"] for row in far] == [{"failed": "it lies on another computer"}] and any("sddl" in why for _, _, _, why in result["checks"]["WIN-PROGRAM-WRITABLE"]["opinions"])


@needs_powershell
def test_the_script_never_writes_a_password_or_an_argument(tmp_path):
    wrote, said = collect(tmp_path, "healthy")
    for word in ("Winter-2026", "abc123", "--db", "-pw", "-token"):
        assert word not in json.dumps(wrote) + said
    services = {row["name"]: row["path"] for row in json.loads(wrote["answers"]["services"]["out"])}
    assert services["InvoiceSync"].endswith("sync.exe") and services["Odd"] is None


@needs_powershell
def test_a_dash_in_a_folder_hides_no_program(tmp_path):
    """The line is tried up to each space, as Windows does it. What stays unclear is named and is a question, never left out."""
    wrote, _ = collect(tmp_path, "healthy")
    services = {row["name"]: row for row in json.loads(wrote["answers"]["services"]["out"])}
    assert services["Dash"]["path"] == r"C:\Program Files\Acme - Sync\svc.exe" and services["Dash"]["quoted"] is False
    assert services["Dash2"]["path"] == r"C:\Tools\old - 2\run.exe"
    programs = {row["path"]: row for row in json.loads(wrote["answers"]["programs"]["out"])}
    assert {services["Dash"]["path"], services["Dash2"]["path"], "service Odd"} <= set(programs) and "failed" in programs["service Odd"]["file"]


def test_a_service_whose_program_nobody_knows_is_a_question():
    texts = dict(WINDOWS.cases["healthy"])
    rows = json.loads(texts["programs"])
    texts["programs"] = json.dumps([*rows, {"path": "service Odd", "file": {"failed": "it is not clear"}, "folder": {"failed": "it is not clear"}}])
    answers = cases.answers_of(WINDOWS, FUNCTIONS, texts)
    assert cases.verdict(WINDOWS, FUNCTIONS, "WIN-PROGRAM-WRITABLE", answers) == "not proved"


@needs_powershell
def test_without_administrator_rights_the_script_says_what_is_missing(tmp_path):
    wrote, said = collect(tmp_path, "nobody")
    missing = {name for name, row in wrote["answers"].items() if row["code"]}
    assert missing == {"shares", "share_rights", "folders", "smb", "guard", "winrm", "tasks", "programs", "user_rights", "bitlocker", "shadows"}
    assert all(f"MISSING  {name}: needs administrator rights" in said for name in missing)


@needs_powershell
def test_a_refusal_never_looks_like_an_empty_list(tmp_path):
    wrote, said = collect(tmp_path, "broken")
    for name in ("system", "accounts", "groups", "members", "services", "programs", "bitlocker", "shadows"):
        assert wrote["answers"][name] == {"out": "", "code": 1, "why": wrote["answers"][name]["why"]} and "refused" in wrote["answers"][name]["why"], name
        assert f"MISSING  {name}" in said


@needs_powershell
def test_the_file_goes_through_a_whole_run(tmp_path):
    """No check may say "fine" as long as no real Windows has answered, and the planted password is a fault to confirm."""
    collect(tmp_path, "healthy")
    target = Target("fs1", ("windows",), "", file=str(tmp_path / "usvaf-FS1.json"))
    run = engine.Run(Config(tmp_path, {"fs1": target}, (), {}, ()), AuditLog(tmp_path / "log", Signer(Ed25519PrivateKey.generate())), {"windows": WINDOWS})
    result = run.go([target])
    part = result["targets"][0]["parts"][0]
    assert part["state"] == "assessed" and [(f["check"], f["sure"]) for f in result["findings"]] == [("WIN-AUTO-LOGON", "to confirm"), *[("WIN-UNQUOTED", "to confirm")] * 2], part
    assert result["counts"]["pass"] == 0


def test_a_list_that_the_old_powershell_wrapped_is_a_list():
    assert FUNCTIONS["read_rows"]('{"value": [{"a": 1}], "Count": 1}') == [{"a": 1}]


# ---- NTFS rights


@pytest.mark.parametrize("sddl, open_", [
    ("O:BAD:(A;;FA;;;WD)", True), ("O:BAD:(A;;FA;;;BA)", False), ("O:BAD:(A;OICI;0x1301bf;;;AU)", True), ("O:BAD:(A;;FR;;;WD)", False), ("O:BAD:(A;;CCLCSWRPWPDTLOCRRC;;;BU)", True),
    ("O:BAD:(A;OICIIO;GA;;;WD)", False), ("O:BAD:(D;;FA;;;WD)(A;;FA;;;BU)", False), ("O:BAD:(D;;FA;;;BG)(A;;FA;;;BU)", True), ("O:BAD:NO_ACCESS_CONTROL", True),
    ("O:BAD:(A;;FA;;;S-1-5-21-7-8-9-513)", True), ("O:BAD:P(A;;WO;;;IU)S:(AU;SAFA;FA;;;WD)", True)])
def test_who_may_write(sddl, open_):
    assert bool(FUNCTIONS["_wide"](sddl, FUNCTIONS["WRITE"] | FUNCTIONS["TAKE"])) is open_


@pytest.mark.parametrize("sddl", ["", "O:BAG:BA", "O:BAD:(A;;QQ;;;WD)", "O:BAD:(XA;;FA;;;WD;(@User.a==1))", "O:BAD:(A;;FA;;;WD", "O:BAD:(A;;FA;;;BA)x(A;;FA;;;WD)"])
def test_a_list_of_rights_that_cannot_be_read_proves_nothing(sddl):
    with pytest.raises(NotProved):
        FUNCTIONS["entries"](sddl)


def test_a_long_hostile_list_is_answered_at_once():
    for text in ("D:" + "(" * 50_000, "D:" + "(A;;FA;;;BA)" * 5_000 + "(", "D:" + "(A;" * 20_000):
        began = time.monotonic()
        with pytest.raises(NotProved):
            FUNCTIONS["entries"](text)
        assert time.monotonic() - began < 1


# ---- who gets to the files


CORP = "dir:dc=corp,dc=example"
MEMBER = '{"group": "Users", "group_sid": "S-1-5-32-545"'
SHARED = '"share": "projects", "who": "Everyone", "sid": "S-1-1-0"'
CLOSED = {"share_rights": [(SHARED, '"share": "projects", "who": "CORP\\\\alpha", "sid": "S-1-5-21-700-800-900-3001"')]}

FOLDER = '"path": "D:\\\\Projects\\\\Alpha", "sddl": "O:BAG:SYD:PAI(A;OICI;0x1301bf;;;S-1-5-21-700-800-900-3001)'
WIDE = {"folders": [(FOLDER, FOLDER.replace("S-1-5-21-700-800-900-3001", "AU"))]}


def office(change: dict) -> dict:
    """Mara is in the group of project alpha, Jonas is not, and both are in the directory. Dana looks after the storage."""
    texts = WINDOWS.cases["healthy"]
    for question, pairs in change.items():
        for pair in pairs:
            texts = cases.changed(texts, {question: pair})
    got = Bench(WINDOWS, FUNCTIONS, cases.target_of(WINDOWS), cases.answers_of(WINDOWS, FUNCTIONS, texts)).judge()
    facts = defaultdict(list)
    for table, row in got["facts"]:
        facts[table].append(row)
    sid = "S-1-5-21-700-800-900-"
    facts["account"] += [{"at": "dc1", "realm": CORP, "name": n, "uid": u, "gid": 100, "sid": f"{sid}{u}", "person": True, "shell": True, "active": True} for n, u in (("mara", 2001), ("jonas", 2002), ("dana", 2003))]
    facts["group"] += [{"at": "dc1", "realm": CORP, "name": n, "gid": g, "sid": f"{sid}{g}"} for n, g in (("alpha", 3001), ("storage-admins", 3100), ("hr", 3200))]
    facts["member"] += [{"at": "dc1", "realm": CORP, "group": g, "who": w, "kind": "account"} for g, w in (("alpha", "mara"), ("storage-admins", "dana"))]
    facts["asked"] += [{"way": way, "about": "fs1", "state": "no" if why else "asked", "why": why or None} for way, why in got["ways"].items()]
    data = [{"id": "alpha", "places": ["fs1:/D:/Projects/alpha"], "may": ["group:alpha"]}]
    return answer(facts, {"data": data, "administrators": ["group:storage-admins", "account:fs-admin at fs1"]}, MOMENT)["data"][0]


def names(people: list[str]) -> set[str]:
    return {who.partition(" ")[0] for who in people}


def test_nobody_else_gets_in():
    said = office(CLOSED)
    assert said["people"] == [] and "jonas" not in names(said["possible"]), said


def test_a_share_for_everybody_leaves_only_the_folder_and_its_list_decides():
    assert office({})["people"] == [] and names(office(WIDE)["people"]) >= {"jonas"} and office({**WIDE, **CLOSED})["people"] == []
    unread = office({"folders": [(FOLDER, FOLDER.replace("(A;", "(XA;"))]})
    assert unread["people"] == [] and "jonas" in names(unread["possible"]) and any("Windows rights decide there" in q["question"] for q in unread["questions"]), unread


def test_a_local_administrator_gets_in_and_after_the_repair_no_longer():
    joined = {**CLOSED, "members": [(MEMBER, '{"group": "Administrators", "group_sid": "S-1-5-32-544", "who": "WinNT://CORP/jonas", "sid": "S-1-5-21-700-800-900-2002", "kind": "User"},\n' + MEMBER)]}
    assert names(office(joined)["people"]) == {"jonas"}
    assert office(CLOSED)["people"] == []


def test_a_backup_operator_reads_every_file():
    joined = {**CLOSED, "members": [(MEMBER, '{"group": "Backup Operators", "group_sid": "S-1-5-32-551", "who": "WinNT://CORP/jonas", "sid": "S-1-5-21-700-800-900-2002", "kind": "User"},\n' + MEMBER)]}
    assert names(office(joined)["people"]) == {"jonas"}


def test_a_right_that_was_given_to_one_account():
    assert names(office({**CLOSED, "user_rights": [('"SeTcbPrivilege", "who": []', '"SeTcbPrivilege", "who": ["S-1-5-21-700-800-900-2002"]')]})["people"]) == {"jonas"}


def test_a_local_account_with_the_name_of_a_colleague_is_somebody_else():
    """The share lets in CORP\\jonas. A switched-off local account of the same name must not hide that."""
    twin = {"accounts": [('"name": "fs-admin", "sid": "S-1-5-21-100-200-300-1001", "disabled": false', '"name": "jonas", "sid": "S-1-5-21-100-200-300-1001", "disabled": true')],
            "share_rights": [(SHARED, '"share": "projects", "who": "CORP\\\\jonas", "sid": "S-1-5-21-700-800-900-2002"')]}
    said = office({**twin, **WIDE})
    assert "jonas" in names(said["people"] + said["possible"]), said


def test_administrators_that_nobody_could_read_are_a_question():
    unread = {**CLOSED, "members": [('"who": "WinNT://CORP/storage-admins", "sid": "S-1-5-21-700-800-900-3100", "kind": "Group"', '"failed": "The network path was not found."')]}
    said = office(unread)
    assert "jonas" in names(said["possible"]) and any("administers fs1" in q["question"] or "Administrators" in q["question"] for q in said["questions"]), said


def test_whoever_may_open_a_desktop_on_the_server_is_a_question():
    said = office({**CLOSED, **WIDE, "user_rights": [('"S-1-5-32-544", "S-1-5-32-555"', '"S-1-5-32-544", "S-1-5-11"')]})
    assert said["people"] == [] and "jonas" in names(said["possible"]) and any("sign in" in q["question"] for q in said["questions"]), said


def test_somebody_who_may_use_remote_powershell_is_a_question():
    joined = MEMBER + ', "who": "WinNT://CORP/jonas", "sid": "S-1-5-21-700-800-900-2002", "kind": "User"},\n' + MEMBER
    said = office({**CLOSED, **WIDE, "members": [(MEMBER, joined.replace("Users", "Remote Management Users", 1).replace("S-1-5-32-545", "S-1-5-32-580", 1))]})
    assert said["people"] == [] and "jonas" in names(said["possible"]), said


def test_a_missing_list_does_not_hide_the_computer():
    answers = cases.answers_of(WINDOWS, FUNCTIONS, WINDOWS.cases["healthy"])
    for name in ("user_rights", "members", "groups"):
        answers[name] = {"state": "ended", "code": 1, "bodies": [""], "why": "needs administrator rights"}
    facts = Bench(WINDOWS, FUNCTIONS, cases.target_of(WINDOWS), answers).judge()["facts"]
    assert [row.get("serves_files") for table, row in facts if table == "host" and "gap" not in row] == [None]
    assert [row["gap"] for table, row in facts if table == "admin"], "nobody says that the administrators are unknown"


def test_shadow_copies_and_nfs_stay_questions():
    """Older states of the folder keep their old rights, and nobody asked the service for NFS whom it lets in."""
    said = office({**CLOSED, "shadows": [("[]", '[{"on": "2026-12-01", "over_smb": true}]')]})
    assert any("snapshots" in q["question"] for q in said["questions"]), said
    said = office({**CLOSED, "services": [('"name": "Spooler"', '"name": "NfsService"')]})
    assert any("mount" in q["question"] for q in said["questions"]), said
