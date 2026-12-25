"""Backup servers: whoever may restore reads the files of every machine in the backups, whatever the rights on the folders say."""

from __future__ import annotations

import pytest
from test_hypervisor import names, office
from test_storage import CHECKS, facts_of

from usvaf import cases
from usvaf.gateway import follow_link
from usvaf.judging import Bench, functions_of, next_page, read
from usvaf.manifest import load

KEEPERS = ("account:root@pam at pbs1", "account:mara@pbs at pbs1")
JONAS = '"path": "/datastore/main", "propagate": true, "roleid": "DatastoreAudit", "ugid": "jonas@corp"'
LOCKED = '{"filename": "drive-scsi0.img.fidx", "crypt-mode": "encrypt", "size": 68719476736}'
PLAIN = ("snapshots", (LOCKED, LOCKED.replace("encrypt", "none")))
SENDER = '"userid": "pve@pbs", "enable": true'


def pbs(*pairs: tuple, **more) -> dict:
    """The file server is guest 100, known to the backup server as files1. Its backups can be read only when PLAIN is among the changes."""
    change: dict = {}
    for question, pair in (("users", (SENDER, SENDER.replace("true", "false"))), *pairs):
        change.setdefault(question, []).append(pair)
    return office("proxmox_backup", server="files1", change=change, administrators=KEEPERS, **more)


def role(name: str, path: str = "/datastore/main") -> tuple:
    return "acl", (JONAS, JONAS.replace("DatastoreAudit", name).replace("/datastore/main", path))


def verdict(name: str, check: str, **change) -> str:
    adapter = load(CHECKS / name)
    functions, texts = functions_of(adapter.source), adapter.cases["healthy"]
    for question, pairs in change.items():
        for pair in pairs if isinstance(pairs, list) else [pairs]:
            texts = cases.changed(texts, {question: pair})
    said = Bench(adapter, functions, cases.target_of(adapter), cases.answers_of(adapter, functions, texts)).judge()["checks"][check]
    return " ".join(str(opinion) for opinion in said["opinions"]) + " ".join(said["gaps"])


# ---- Proxmox Backup Server


def test_pbs_nobody_else_gets_in():
    assert pbs(PLAIN)["people"] == []


@pytest.mark.parametrize("given, path, gets_in", [
    ("DatastoreReader", "/datastore/main", True), ("DatastoreAdmin", "/datastore", True), ("Admin", "/access", True), ("DatastoreReader", "/datastore/other", False),
    ("DatastorePowerUser", "/datastore/main", False), ("RemoteAudit", "/", False), ("DatastoreReader", "/datastore/main/office", False)])
def test_pbs_whoever_may_restore_reads_the_files(given, path, gets_in):
    said = pbs(PLAIN, role(given, path))
    assert names(said) == (["jonas"] if gets_in else []), said


def test_pbs_an_encrypted_backup_opens_for_nobody():
    assert pbs(role("DatastoreReader"))["people"] == []


def test_pbs_an_older_backup_that_is_readable_still_counts():
    """The key was set only lately: the first of the two backups, which is the newer one, is locked and the older one is not."""
    texts = load(CHECKS / "proxmox_backup").cases["healthy"]["snapshots"]["main"]
    older = '"backup-time": 1795564800' + texts.split('"backup-time": 1795564800')[1].split('"size"')[0]
    assert names(pbs(("snapshots", (older, older.replace("encrypt", "none"))), role("DatastoreReader"))) == ["jonas"]


def test_pbs_no_access_closes_the_way():
    more = '{"data": [{"path": "/datastore/main", "propagate": true, "roleid": "NoAccess", "ugid": "jonas@corp", "ugid_type": "user"}, '
    assert pbs(PLAIN, role("DatastoreReader"), ("acl", ('{"data": [', more)))["people"] == []


def test_pbs_an_account_that_is_switched_off_or_ended():
    for new in ('"userid": "jonas@corp", "enable": false', '"userid": "jonas@corp", "enable": true, "expire": 1700000000'):
        assert pbs(PLAIN, role("DatastoreReader"), ("users", ('"userid": "jonas@corp", "enable": true', new)))["people"] == []


def test_pbs_a_guest_without_a_name_is_a_question():
    said = pbs(PLAIN, role("DatastoreReader"), ("snapshots", ('"backup-time": 1798077600, "comment": "files1"', '"backup-time": 1798077600, "comment": ""')))
    assert said["people"] == [] and "jonas" in " ".join(said["possible"]), said


def test_pbs_a_list_that_was_cut_without_a_word_is_a_question():
    """The product answers with a shorter list when the account of the check has too few rights."""
    said = pbs(PLAIN, ("mine", ('"/datastore": {"Sys.Audit": true, "Datastore.Audit": true}, "/datastore/main": {"Sys.Audit": true, "Datastore.Audit": true}', '"/datastore": {"Sys.Audit": true}')))
    assert "DatastoreAudit" not in str(said["people"]) and said["possible"], said


def test_pbs_the_sender_reads_its_own_backups_and_no_others():
    facts, _ = facts_of("proxmox_backup", {"snapshots": [PLAIN[1]], "deeper": [('"owner": "pve@pbs!lab"', '"owner": "mara@pbs"')]})
    assert [row["system"] for row in facts["admin"] if row["who"] == "pve@pbs"] == ["pbs1, the part of pve@pbs"]
    assert [row["hosts"] for row in facts["runs"] if "the part of pve@pbs" in row["system"]] == [["files1"]]


def test_pbs_a_role_that_nobody_knows_is_not_silence():
    assert "Night" in verdict("proxmox_backup", "PBS-ADMIN-PASSWORD", acl=(JONAS, JONAS.replace("DatastoreAudit", "Night shift")))


# ---- Veeam Backup & Replication

BOSS = ("account:mara at vbr1",)
LOOKER = '"name": "CORP\\\\jonas", "type": "InternalUser", "roles": [{"id": "10000000-0000-0000-0000-000000000004", "name": "Veeam Backup Viewer"'


def veeam(*pairs: tuple, **more) -> dict:
    change: dict = {}
    for question, pair in pairs:
        change.setdefault(question, []).append(pair)
    return office("veeam", server="files1", change=change, administrators=BOSS, **more)


def as_role(name: str) -> tuple:
    return "users", (LOOKER, LOOKER.replace("Veeam Backup Viewer", name))


def test_veeam_nobody_else_gets_in():
    said = veeam()
    assert said["people"] == [], said


@pytest.mark.parametrize("name", ["Veeam Backup Administrator", "Veeam Restore Operator", "Restore Operator"])
def test_veeam_whoever_may_restore_reads_the_files(name):
    assert names(veeam(as_role(name))) == ["jonas"]


def test_veeam_a_group_of_the_directory():
    said = veeam(("users", (LOOKER, LOOKER.replace("jonas", "vm-admins").replace("InternalUser", "InternalGroup").replace("Backup Viewer", "Restore Operator"))))
    assert names(said) == ["dana"], said


def test_veeam_a_machine_that_is_not_in_the_backups_stays_closed():
    assert veeam(as_role("Veeam Restore Operator"), ("objects", ('"name": "files1"', '"name": "files7"')))["people"] == []


@pytest.mark.parametrize("name", ["Veeam Backup Operator", "Night shift"])
def test_veeam_a_role_of_which_nobody_knows_what_it_may_is_a_question(name):
    said = veeam(as_role(name))
    assert said["people"] == [] and said["possible"], said


def test_veeam_a_share_in_the_backups():
    """A folder that is backed up over NFS, and one over SMB, whose folder nobody can tell from its name."""
    row = ('"name": "files1", "type": "VM", "platformName": "VMware"', '"name": "%s", "type": "Share", "platformName": "UnstructuredData"')
    assert names(veeam(as_role("Veeam Restore Operator"), ("objects", (row[0], row[1] % "files1:/projects")))) == ["jonas"]
    said = veeam(as_role("Veeam Restore Operator"), ("objects", (row[0], row[1] % r"\\\\files1\\projects")))
    assert said["people"] == [] and said["possible"], said


def test_veeam_an_unknown_repository_is_not_called_locked():
    assert "not known here how" in verdict("veeam", "VBR-NO-LOCKED-COPY", repositories=('"type": "LinuxHardened"', '"type": "ExaGrid"'))


def test_veeam_the_newer_and_the_older_form_of_the_analyzers_list():
    assert "member of the production domain" in verdict("veeam", "VBR-SAME-DOMAIN", practices=[('{"data": [', '{"items": ['), ('"BackupServerInProductionDomain", "status": "OK"', '"BackupServerInProductionDomain", "status": "Violation"')])
    assert "practices" in verdict("veeam", "VBR-SAME-DOMAIN", practices=('"total": 8', '"total": 9'))


def test_a_list_is_followed_by_the_number_of_rows_that_were_seen():
    question = load(CHECKS / "veeam").questions["users"]
    first, last = ('{"data": [{"name": "a"}, {"name": "b"}], "pagination": {"total": 3}}', '{"data": [{"name": "c"}], "pagination": {"total": 3}}')
    mark = next_page(question, cases.ok(first))
    assert mark == "2" and follow_link(question, question.line, mark) == "/api/v1/security/users?skip=2"
    assert next_page(question, {**cases.ok(first), "bodies": [first, last]}) == ""
    assert read(question, {**cases.ok(first), "bodies": [first, last]}, {}) == ([{"name": "a"}, {"name": "b"}, {"name": "c"}], "")
    assert "not as long" in read(question, {**cases.ok(first), "bodies": [first, '{"data": [], "pagination": {"total": 3}}']}, {})[1]
