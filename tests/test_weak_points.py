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
    return ask({**facts, "asked": [*facts.get("asked", []), {"way": "smb", "about": "*", "state": "asked"}], "account": [*facts["account"], *people("dir:corp", ("mara", 2001))]}, place, may)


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


# ---- Windows access lists


CORP = "S-1-5-21-7-8-9-"
EVERY = {"who": "Everyone", "kind": "everyone", "allow": True}


def entry(sid, allow=True, read=True, **more):
    return {"allow": allow, "sid": sid, "read": read, "write": False, "enter": read, "inherited": False, **more}


def share(*entries, shares=(EVERY,), **more):
    """A Windows file server. The group outer holds the group inner, and nils is in that one."""
    return ask({
        "host": [{"host": "win", "names": [], "addresses": ["10.0.0.30"], "at": "win", "serves_files": True, "two_lists": True, "asks": ["dir:corp"]}],
        "account": [{**row, "sid": f"{CORP}{row['uid']}"} for row in people("dir:corp", ("mara", 2001), ("jonas", 2002), ("nils", 2003))],
        "group": [{"realm": "dir:corp", "name": name, "gid": number, "sid": f"{CORP}{number}"} for name, number in (("outer", 3001), ("inner", 3002))],
        "member": [{"realm": "dir:corp", "group": "outer", "who": "inner", "kind": "group"}, {"realm": "dir:corp", "group": "inner", "who": "nils", "kind": "account"}],
        "volume": [{"place": "win:/D:/Pay", "export": None, "snapshots_visible": False}],
        "share": [{"server": "win", "share": "pay", "place": "win:/D:/Pay", "may": "Full", **one} for one in shares],
        "access": [{"place": "win:/D:/Pay", "order": n, **one} for n, one in enumerate(entries, 1)],
        "asked": [*CLOSED, *({"way": way, "about": "win", "state": state} for way, state in (("smb", "asked"), ("nfs", "none")))], **more}, "win:/D:/Pay", ())


def test_the_list_of_the_folder_decides():
    assert share(entry(f"{CORP}2001"))["people"] == ["mara"]
    assert share(entry("S-1-5-11"))["people"] == share(entry("S-1-1-0"))["people"] == ["jonas", "mara", "nils"]


def test_closed_by_the_share():
    said = share(entry("S-1-1-0"), shares=[{"who": f"{CORP}2001", "kind": "either", "allow": True}])
    assert said["people"] == ["mara"] and said["possible"] == []


def test_closed_by_the_folder():
    said = share(entry("S-1-5-18"), entry("S-1-3-0"), entry(f"{CORP}2001", read=False, write=True))
    assert said["people"] == said["possible"] == [] and said["verdict"] == "none found" and not said["unread"]


def test_open_by_a_group_in_a_group_and_closed_by_the_repair():
    said = share(entry(f"{CORP}3001"))
    assert said["people"] == ["nils"] and "3001" in said["ways"][0]["repair"]


def test_an_entry_that_denies_stands_before_one_that_allows_and_not_after_it():
    assert share(entry(f"{CORP}3001", allow=False), entry("S-1-1-0"))["people"] == ["jonas", "mara"]
    assert share(entry("S-1-1-0"), entry(f"{CORP}3001", allow=False, inherited=True))["people"] == ["jonas", "mara", "nils"], "an own entry comes before one that was inherited"
    assert share(entry("S-1-5-32-546", allow=False), entry("S-1-1-0"))["people"] == ["jonas", "mara", "nils"], "guests are nobody from here"


def test_a_sid_that_nobody_knows_is_a_question():
    said = share(entry("S-1-5-21-1-1-1-4711"))
    assert said["people"] == [] and "mara" in said["possible"] and any("4711" in q["question"] for q in said["questions"])
    denied = share(entry("S-1-5-21-1-1-1-4711", allow=False), entry("S-1-1-0"))
    assert denied["people"] == [] and "mara" in denied["possible"]


def test_whoever_may_change_the_list_and_a_list_for_the_folder_alone_are_questions():
    said = share(entry(f"{CORP}2001", read=False, change=True))
    assert said["people"] == [] and said["possible"] == ["mara"] and "change" in said["questions"][0]["question"]
    alone = share(entry(f"{CORP}2001", files=False))
    assert alone["people"] == [] and alone["possible"] == ["mara"]


def test_a_group_of_administrators_of_the_server_is_followed():
    said = share(entry("S-1-5-32-544"), group=[{"realm": "host:win", "name": "Administratoren", "sid": "S-1-5-32-544"}], member=[{"realm": "host:win", "group": "Administratoren", "who": f"{CORP}2002", "kind": "either"}])
    assert said["people"] == ["jonas"]


def test_a_windows_list_of_ontap_is_followed():
    from test_storage import facts_of
    old = '{"effective_style": "unix", "security_style": "unix", "mode_bits": 2770, "text_mode_bits": "rwxrws---", "owner": "root", "group": "alpha", "user_id": "0", "group_id": "3001", "acls": []}'
    def said(user, access="access_allow"):
        new = '{"effective_style": "ntfs", "security_style": "ntfs", "owner": "BUILTIN\\\\Administrators", "group": "BUILTIN\\\\Administrators", "acls": [{"access": "%s", "access_control": "file_directory", "inherited": true, "rights": "read_and_execute", "user": "%s"}]}' % (access, user)
        facts, _ = facts_of("ontap", {"rights": [(old, new)]})
        return [(row.get("sid"), row.get("allow"), row.get("read"), row.get("gap")) for row in facts["access"]]
    assert said("CORP\\\\alpha") == [("CORP\\alpha", True, True, None)] and said("S-1-5-21-7-8-9-2001", "access_deny") == [("S-1-5-21-7-8-9-2001", False, True, None)]
    assert said("Everyone", "access_allowed_callback")[0][3]


# ---- lists that hold everybody


from test_network import JUNOS_SET, healthy, verdict  # noqa: E402

from usvaf.configs import lets_everybody  # noqa: E402

LIST = "set firewall family inet filter PROTECT term a from source-prefix-list ADMINS"


@pytest.mark.parametrize("held, said", [
    ("set policy-options prefix-list ADMINS 0.0.0.0/0", "fail"), ("set policy-options prefix-list ADMINS 10.99.0.0/24", "pass"), ("set policy-options prefix-list OTHERS 10.99.0.0/24", "not proved"),
    ("set policy-options prefix-list ADMINS 10.99.0.0/24\nset policy-options prefix-list ADMINS 0.0.0.0/1", "fail"),
    ('set policy-options prefix-list ADMINS apply-path "system radius-server <*>"', "not proved")])
def test_a_prefix_list_of_junos_is_opened(held, said):
    text = JUNOS_SET.replace("set firewall family inet filter PROTECT term a from source-address 10.99.0.0/24", f"{LIST}\n{held}")
    assert verdict("junos", "JUN-FROM-EVERYWHERE", text) == said


def fortios(objects, source='set srcaddr "partners"', check="FG-OPEN-INSIDE"):
    text = healthy("fortios")
    old = '        set srcaddr "all"\n        set dstaddr "vip-portal"'
    assert old in text
    text = text.replace(old, f'        {source}\n        set dstaddr "vip-portal"').replace('set service "portal"', 'set service "RDP"')
    return verdict("fortios", check, text.replace("config firewall policy\n", f"{objects}config firewall policy\n", 1))


def block(kind, name, *lines):
    return f"config firewall {kind}\n    edit \"{name}\"\n" + "".join(f"        {line}\n" for line in lines) + "    next\nend\n"


@pytest.mark.parametrize("objects, said", [
    (block("address", "partners", "set subnet 0.0.0.0 0.0.0.0"), "fail"), (block("address", "partners", "set uuid 1b2c3d4e-0000-51ee-0000-000000000000"), "fail"),
    (block("address", "partners", "set subnet 192.0.2.0 255.255.255.0"), "pass"), (block("address", "partners", "set type fqdn", 'set fqdn "vpn.partner.example"'), "pass"),
    (block("address", "partners", "set type iprange", "set start-ip 0.0.0.1", "set end-ip 255.255.255.254"), "fail"), (block("address", "partners", "set type iprange", "set start-ip 192.0.2.1", "set end-ip 192.0.2.9"), "pass"),
    (block("address", "world", "set subnet 128.0.0.0 128.0.0.0") + block("addrgrp", "partners", 'set member "world"'), "fail"), ("", "not proved")])
def test_an_address_object_of_fortios_is_opened(objects, said):
    assert fortios(objects) == said


def test_everybody_over_ipv6_and_everybody_but_a_few():
    assert fortios(block("address6", "six", "set ip6 ::/0"), 'set srcaddr6 "six"') == "fail"
    assert fortios(block("address6", "six", "set ip6 2001:db8::/32"), 'set srcaddr6 "six"') == "pass"
    assert fortios(block("address", "bad", "set subnet 192.0.2.0 255.255.255.0"), 'set srcaddr "bad"\n        set srcaddr-negate enable') == "fail"


@pytest.mark.parametrize("entries, open_", [
    (["permit tcp any any eq 179", "permit tcp 10.9.0.0/24 any eq 22"], False), (["permit tcp any any eq bgp", "permit tcp any any eq ssh"], True), (["permit tcp any any eq 179 22"], True), (["permit tcp any eq 179 any"], True),
    (["permit tcp any eq bgp any eq bgp", "permit ip 10.9.0.0 0.0.0.255 any"], False), (["permit udp any host 10.0.0.1 eq ntp", "permit tcp 10.9.0.0/24 any eq 22"], False), (["permit tcp any any eq 2022"], True), (["permit tcp any any range 1 179"], True),
    (["permit tcp any any eq 179 log", "permit tcp host 10.9.0.4 any"], False), (["permit tcp any any eq 179"], None)])
def test_bgp_for_everybody_is_no_sign_in_for_everybody(entries, open_):
    assert lets_everybody(entries) is open_


# ---- the storage below the machines


import test_hypervisor as hypervisor  # noqa: E402

FILES = {"roles": [('"System.View", "VirtualMachine.Interact.PowerOn", "VirtualMachine.Interact.Reset"]', '"System.View", "Datastore.FileManagement"]')]}


def rule(place, who="CORP\\\\everybody", role=501, down="true"):
    return {place: [("[]", '[{"entity": {"type": "x", "value": "x"}, "principal": "%s", "group": true, "roleId": %d, "propagate": %s}]' % (who, role, down))]}


def machine(change):
    return hypervisor.office("vcenter", change={**FILES, **change}, administrators=hypervisor.VC)


@pytest.mark.parametrize("place", ["on_datastore", "on_datacenter"])
def test_whoever_may_download_from_the_storage_reads_the_disks(place):
    said = machine(rule(place))
    assert hypervisor.names(said) == ["jonas"] and "storage" in str(said["ways"]), said


def test_the_same_right_on_a_folder_of_machines_opens_nothing():
    """The maker asks for this right on the datastore. On a folder of machines it reaches no file."""
    everybody = {"on_folder": [("CORP\\\\developers", "CORP\\\\everybody")], "in_folder": [('"vm": "vm-32", "name": "wiki"', '"vm": "vm-31", "name": "files1"')]}
    assert machine(everybody)["people"] == []


def test_storage_that_holds_other_machines_opens_nothing():
    assert machine({**rule("on_datastore"), "disks_on": [("datastore-11", "datastore-13")]})["people"] == []


def test_the_nearest_entry_on_the_storage_decides():
    assert machine({**rule("on_datacenter"), **rule("on_datastore", role=-5)})["people"] == []
    assert machine(rule("on_datacenter", down="false"))["people"] == []


def test_storage_in_no_folder_is_a_question():
    said = machine({"store_in_folder": [('"datastore": "datastore-11"', '"datastore": "datastore-99"')]})
    assert said["people"] == [] and any("datastore cluster" in q["question"] for q in said["questions"]), said["questions"]


def test_a_prefix_list_opens_the_files_of_amazon_efs():
    from test_aws import facts_of
    listed = {"security_groups": [('"UserIdGroupPairs": [{"GroupId": "sg-0web", "UserId": "111122223333"}], "IpRanges": [], "Ipv6Ranges": [], "PrefixListIds": []', '"UserIdGroupPairs": [], "IpRanges": [], "Ipv6Ranges": [], "PrefixListIds": [{"PrefixListId": "%s"}]')]}
    def rows(name):
        old, new = listed["security_groups"][0]
        return [row for row in facts_of({"security_groups": [(old, new % name)]}, False)["export"] if row["export"] == "mount"]
    assert rows("pl-0office")[0]["clients"] == ["10.30.0.0/16"] and not any("gap" in row for row in rows("pl-0office"))
    assert any("pl-0lost" in row.get("gap", "") for row in rows("pl-0lost"))
