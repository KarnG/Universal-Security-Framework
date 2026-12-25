"""Weak points that a reviewer found in the answer "who can reach the data". Each test shows one that was open."""

from datetime import datetime, timezone

import pytest

from usvaf.reach import answer
from usvaf.reach.names import Computers
from usvaf.reach.tables import Tables
from test_aws import BUCKET, MACHINE, data, names

MOMENT = datetime(2026, 12, 25, tzinfo=timezone.utc)
CLOSED = [{"way": way, "about": "*", "state": "none"} for way in ("sudo_keys", "client_root")]


def ask(facts, place="files:/data", may=("account:mara",)):
    said = answer(facts, {"data": [{"id": "plans", "places": [place], "may": list(may)}]}, MOMENT)
    return {**said["data"][0], "loose": said["loose_ends"]}


def people(realm, *names):
    return [{"realm": realm, "name": name, "uid": number, "gid": 100, "person": True, "shell": True} for name, number in names]


# ---- one computer that was given as two targets


SERVER = {"host": "files", "names": ["files.example"], "addresses": ["10.0.0.11"], "at": "files", "reached": "10.0.0.11"}


def twice(first=None, second=None, **more):
    """A server as a Linux target, and once more as a controller of a scheduler, which has its own administrators."""
    return {
        "host": [{**SERVER, **(first or {})}, {"host": "batch-ctl", "names": [], "addresses": ["10.0.0.11"], "at": "batch-ctl", "reached": "10.0.0.11", **(second or {})}],
        "account": people("dir:corp", ("nils", 2003)) + people("host:files", ("mara", 2001)),
        "ssh_rule": [{"host": "files", "password": True, "key": True, "root": "no", "at": "files"}],
        "volume": [{"place": "files:/data", "at": "files"}],
        "rights": [{"place": "files:/data", "uid": 2001, "gid": 3001, "mode": 0o700, "at": "files"}],
        "admin": [{"system": "batch-ctl", "who": "nils", "kind": "account", "how": "a role", "at": "batch-ctl"}],
        "asked": CLOSED, **more}


def test_an_administrator_of_the_second_name_rules_the_first():
    said = ask(twice())
    assert said["people"] == ["nils"] and said["loose"]["targets that are one computer"] == ["files and batch-ctl"]


@pytest.mark.parametrize("first, second", [
    ({"reached": "203.0.113.5", "key": "ssh-ed25519 A"}, {"reached": "10.0.0.11", "key": "ssh-ed25519 A"}),       # by an address outside and one inside
    ({"same_as": ["batch-ctl"]}, {"addresses": ["10.0.9.9"], "reached": "10.0.9.9"}),                              # the owner says so
    ({}, {"addresses": ["10.0.0.11"], "reached": "10.0.0.11", "names": ["files.example"]})])
def test_one_computer_is_known_by_its_key_its_address_or_its_owner(first, second):
    assert ask(twice(first, second))["people"] == ["nils"]


@pytest.mark.parametrize("first, second", [
    ({}, {"addresses": ["10.0.0.12"], "reached": "10.0.0.12"}),
    ({"key": "ssh-ed25519 A"}, {"key": "ssh-ed25519 B"}),                                                          # one address with two ports behind it
    ({"zone": "plant-a"}, {"zone": "plant-b"}),                                                                    # two plants with the same addresses
    ({"addresses": ["10.0.0.11", "172.17.0.1"]}, {"addresses": ["10.0.0.12", "172.17.0.1"], "reached": "10.0.0.12"})])      # the address that containers have everywhere
def test_two_computers_stay_two(first, second):
    said = ask(twice(first, second))
    assert said["people"] == [] and said["possible"] == []


@pytest.mark.parametrize("second", [{"via": "jump-b"}, {"addresses": ["10.0.0.12"], "reached": "10.0.0.11"}])
def test_a_doubt_about_two_targets_is_a_question(second):
    said = ask(twice(None, second))
    assert said["people"] == [] and said["possible"] == ["nils"]
    assert any("one computer" in q["question"] and "same_as" in q["question"] for q in said["questions"]) and "targets that may be one computer" in said["loose"]


# ---- two private networks with equal addresses


def plants(**zones):
    """Two plants with a file server each, both at 10.0.0.11. A computer of the second plant mounts the folder of its own server."""
    rows = [("files", "a", "10.0.0.11"), ("files-b", "b", "10.0.0.11"), ("pc-b", "b", "10.0.0.20")]
    return {
        "host": [{"host": name, "names": [], "addresses": [address], "at": name, "reached": address, "own_accounts_only": True, "serves_files": name != "pc-b", "via": f"jump-{plant}",
                  **({"zone": zones[plant]} if zones else {})} for name, plant, address in rows],
        "account": people("host:pc-b", ("jonas", 2002)) + people("host:files", ("mara", 2001)),
        "ssh_rule": [{"host": "pc-b", "password": True, "key": True, "root": "no", "at": "pc-b"}],
        "volume": [{"place": f"{name}:/data", "export": "all", "at": name} for name in ("files", "files-b")],
        "export": [{"server": name, "export": "all", "order": 1, "clients": ["10.0.0.0/24"], "read": ["sys"], "write": [], "root": False, "at": name} for name in ("files", "files-b")],
        "rights": [{"place": f"{name}:/data", "uid": 0, "gid": 0, "mode": 0o755, "at": name} for name in ("files", "files-b")],
        "mount": [{"host": "pc-b", "at": "/data", "place": "10.0.0.11:/data", "how": "always"}],
        "asked": [*CLOSED, {"way": "nfs", "about": "*", "state": "asked"}]}


def test_equal_addresses_in_two_networks_are_a_question_and_no_proof():
    said = ask(plants())
    assert said["people"] == [] and "jonas" in "".join(said["possible"])
    assert any("zone" in q["question"] for q in said["questions"]) and "addresses that two machines have" in said["loose"]


def test_a_zone_tells_two_networks_apart():
    facts = plants(a="plant-a", b="plant-b")
    assert ask(facts, "files-b:/data")["people"] == ["jonas at pc-b"]
    assert ask(facts)["people"] == []


def test_a_cloud_of_another_network_does_not_rule_a_computer_with_the_same_address():
    facts = twice(None, {"host": "vm-7", "told": True, "at": "cloud", "via": "jump-b", "reached": None}, admin=[{"system": "cloud", "who": "nils", "kind": "account", "how": "a role", "at": "cloud"}],
                  runs=[{"system": "cloud", "kind": "hypervisor", "hosts": ["vm-7"], "at": "cloud"}])
    assert ask(facts)["people"] == [] and ask(facts)["possible"] == ["nils"]
    facts["host"][1] |= {"zone": "plant-b"}
    facts["host"][0] |= {"zone": "plant-a"}
    assert ask(facts)["possible"] == [] or "10.0.0.11" not in str(ask(facts)["ways"])


def test_a_mount_by_an_address_of_the_newer_kind_finds_its_server():
    hosts = [{"host": "files", "names": [], "addresses": ["2001:db8::5"], "at": "files"}]
    tables = Tables({"host": hosts, "mount": [{"host": "pc", "at": "/x", "place": "[2001:db8::5]:/x", "how": "always"}]})
    computers = Computers(tables)
    assert [computers.place(row["place"]) for row in tables.rows["mount"]] == ["files:/x"]


# ---- files in buckets


READS_ALL = '"Action": ["ec2:Describe*", "s3:Get*", "s3:List*", "iam:Get*", "iam:List*"], "Resource": "*"'
SMALL = '"Action": "ec2:Describe*", "Resource": "*"'
RULE = '{\\"Sid\\": \\"build\\", \\"Effect\\": \\"Allow\\", \\"Principal\\": {\\"AWS\\": \\"arn:aws:iam::111122223333:user/build\\"}, \\"Action\\": \\"s3:PutObject\\", \\"Resource\\": \\"arn:aws:s3:::example-site/*\\"}'


def bucket_rule(effect="Allow", who='{"AWS": "arn:aws:iam::111122223333:user/build"}', action="s3:GetObject", resource="arn:aws:s3:::example-site/*", more=""):
    text = f'{{"Effect": "{effect}", "Principal": {who}, "Action": "{action}", "Resource": "{resource}"{more}}}'
    return {"bucket_rules": [(RULE, text.replace('"', '\\"'))]}


def test_a_right_to_read_all_files_reaches_the_bucket_and_needs_no_question():
    said = data(BUCKET, reads=True)
    assert names(said) == ["mara"] and not any("belong" in q["question"] or "mount" in q["question"] for q in said["questions"])
    assert "Take the right to read the bucket example-site away from mara" in str(answer_repairs())


def answer_repairs():
    from test_aws import facts_of
    return answer(facts_of(reads=True), {"data": [{"id": "site", "places": [BUCKET], "may": ["account:dana at cloud1"]}]}, MOMENT)["repairs"]


def small(action, resource, more=""):
    return {"details": [(SMALL, f'"Action": "{action}", "Resource": "{resource}"{more}')]}


@pytest.mark.parametrize("change", [
    bucket_rule(), bucket_rule(action="s3:*"), bucket_rule(who='"*"', more=', "Condition": {"StringEquals": {"aws:PrincipalAccount": "111122223333"}}'),
    small("s3:GetObject", "arn:aws:s3:::example-site/*"), small("s3:GetObject", "arn:aws:s3:::example-*"), small("s3:*", "arn:aws:s3:::example-site/reports/*")])
def test_who_may_read_the_files_of_a_bucket(change):
    assert "build" in names(data(BUCKET, change))


@pytest.mark.parametrize("change", [
    small("s3:GetObject", "arn:aws:s3:::other-site/*"), small("s3:GetObject", "arn:aws:s3:::example-site"), small("s3:PutObject", "arn:aws:s3:::example-site/*"),
    {**small("s3:GetObject", "arn:aws:s3:::example-site/*"), **bucket_rule("Deny", '"*"')},
    {**small("s3:GetObject", "arn:aws:s3:::example-site/*"), **bucket_rule("Deny", '"*"', "s3:*", more=', "Condition": {"StringNotEquals": {"aws:PrincipalArn": "arn:aws:iam::111122223333:user/dana"}}')},
    bucket_rule(who='{"AWS": "arn:aws:iam::111122223333:root"}')])
def test_who_may_not(change):
    said = data(BUCKET, change)
    assert names(said) == [] and said["possible"] in ([], ["build at cloud1"]) and not any("build" in q["question"] for q in said["questions"])


def test_a_bucket_follows_its_folders():
    change = small("s3:GetObject", "arn:aws:s3:::example-site/reports/*")
    assert "build" in names(data(BUCKET + "/reports/2026", change)) and "build" not in names(data(BUCKET + "/pay", change))


@pytest.mark.parametrize("change, asked", [
    (small("s3:GetObject", "arn:aws:s3:::example-site/*", ', "Condition": {"IpAddress": {"aws:SourceIp": "192.0.2.0/24"}}'), "build may read it under conditions"),
    (bucket_rule(who='{"AWS": "arn:aws:iam::444455556666:root"}'), "the account 444455556666"),
    (bucket_rule(who='{"Service": "cloudfront.amazonaws.com"}'), "the service cloudfront.amazonaws.com"),
    ({**small("s3:GetObject", "arn:aws:s3:::example-site/*"), "bucket_lock": [('"SSEAlgorithm": "AES256"', '"SSEAlgorithm": "aws:kms", "KMSMasterKeyID": "arn:aws:kms:eu-central-1:111122223333:key/k1"')]}, "the key that locks the files")])
def test_the_right_question_about_a_bucket(change, asked):
    said = data(BUCKET, change)
    assert names(said) == [] and any(asked in q["question"] for q in said["questions"])


def test_a_folder_of_a_bucket_that_is_shut():
    change = {**small("s3:GetObject", "arn:aws:s3:::example-site/*"), **bucket_rule("Deny", '"*"', resource="arn:aws:s3:::example-site/pay/*")}
    assert names(data(BUCKET, change)) == ["build"] and names(data(BUCKET + "/notes", change)) == ["build"] and names(data(BUCKET + "/pay", change)) == []


def storage(name, place, change=None, may=()):
    from test_storage import facts_of
    facts, _ = facts_of(name, change)
    return ask({**facts, "account": [*facts["account"], *people("dir:corp", ("mara", 2001))]}, place, may)


def through_s3(said):
    """Without the administrators of the storage system, who reach everything."""
    return sorted(p for way in said["ways"] if "rights on the bucket" in way["steps"][-1]["text"] for p in way["people"])


def test_buckets_of_ontap_follow_their_rules():
    said = storage("ontap", "svm1:/s3/results")
    assert through_s3(said) == ["S3 user reader at svm1"] and any("groups of S3 users" in q["question"] for q in said["questions"])
    assert through_s3(storage("ontap", "svm1:/s3/results", {"buckets": [('"effect": "allow"', '"effect": "deny"')]})) == []
    assert through_s3(storage("ontap", "svm1:/s3/results", {"buckets": [('"GetObject"', '"PutObject"')]})) == []
    assert "mara" in through_s3(storage("ontap", "svm1:/s3/results", {"buckets": [('"principals": ["reader"]', '"principals": ["*"]')]}))
    assert through_s3(storage("ontap", "svm1:/s3/results", {"buckets": [('"conditions": []', '"conditions": [{"operator": "ip_address", "source_ips": ["10.20.0.0/16"]}]')]})) == []


def test_buckets_of_flashblade_ask_the_right_question():
    from test_storage import facts_of
    me = facts_of("flashblade")[0]["share"][0]["server"]
    said = storage("flashblade", f"{me}:/s3/results")
    assert through_s3(said) == [] and "object store users" in str(said["questions"])
    assert through_s3(storage("flashblade", f"{me}:/s3/results", {"buckets": [("bucket-and-objects-not-public", "public")]}))


def test_a_program_on_a_machine_uses_the_role_of_the_machine():
    role = {"details": [('"Action": ["logs:PutLogEvents"]', '"Action": ["s3:GetObject"]')]}
    assert names(data(BUCKET, role, MACHINE)) == ["jonas"] and names(data(BUCKET, None, MACHINE)) == []
