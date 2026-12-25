"""Backup servers: whoever may restore reads the files of every machine in the backups, whatever the rights on the folders say."""

from __future__ import annotations

import pytest
from test_hypervisor import names, office
from test_storage import CHECKS, facts_of

from usvaf import cases
from usvaf.judging import Bench, functions_of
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
