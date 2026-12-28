"""AWS: the questions against the maker's own description, the reading of policies, and who gets to the account and to the files."""

from __future__ import annotations

import http.server
import json
import threading
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

import botocore.exceptions
import botocore.session
import pytest

from usvaf import cases
from usvaf.gateway import follow_link
from usvaf.judging import Bench, functions_of
from usvaf.manifest import load
from usvaf.reach import answer
from usvaf.reach.names import Computers
from usvaf.reach.tables import Tables
from usvaf.transports import NotReached, SignInFailed, Way
from usvaf.transports.aws import LINE, NEVER, Aws

FOLDER = Path(__file__).resolve().parent.parent / "checks" / "aws"
ADAPTER = load(FOLDER)
CODE = functions_of(ADAPTER.source)
MAKER = botocore.session.Session()
MOMENT = datetime(2026, 12, 25, tzinfo=timezone.utc)
EVERY = sorted(ADAPTER.questions.values(), key=lambda q: q.name)
SAMPLES = {"region": "eu-central-1", "in": "eu-central-1", "home": "eu-central-1", "account": "111122223333"}


def sample(question) -> str:
    out = question.texts[0]
    for name, text in zip(question.names, question.texts[1:]):
        out += SAMPLES.get(name, "a1") + text
    return out


# ---- the questions


@pytest.mark.parametrize("question", EVERY, ids=lambda q: q.name)
def test_every_question_exists_reads_only_and_ends_as_the_maker_says(question):
    service, region, operation, parameters = LINE.fullmatch(sample(question)).groups()
    model = MAKER.get_service_model(service).operation_model(operation)
    asked, given = set(json.loads(parameters)), model.input_shape
    assert not NEVER.search(operation) and bool(region) == bool(question.names and question.names[0] in ("region", "in", "home"))
    assert asked <= set(given.members if given else ()) and set(given.required_members if given else ()) <= asked
    pages = MAKER.get_paginator_model(service)._paginator_config.get(operation) if operation in _paged(service) else None
    if pages and isinstance(pages["output_token"], str) and pages["output_token"] in model.output_shape.members:
        assert isinstance(question.pages, dict), "the answer may have more pages"
        assert (question.pages["next"], question.pages["mark"]) == (pages["output_token"], pages["input_token"])
        assert question.reader != "json" or question.pages["rows"] == pages["result_key"]
    where = question.pages.get("rows") if isinstance(question.pages, dict) else question.where_rows
    assert not where or where in model.output_shape.members


def _paged(service: str) -> set[str]:
    try:
        return set(MAKER.get_paginator_model(service)._paginator_config)
    except botocore.exceptions.UnknownServiceError:
        return set()


def test_nothing_is_asked_whose_answer_holds_secrets():
    asked = {LINE.fullmatch(sample(q))[3] for q in EVERY}
    assert not asked & {"ListFunctions", "GetFunction", "GetFunctionConfiguration", "DescribeInstanceAttribute", "DescribeLaunchTemplateVersions", "GetSecretValue", "GetParameter", "GetParameters", "GetObject",
                        "GetPasswordData", "DescribeTaskDefinition", "GetFederationToken", "GetSessionToken"}


def test_the_smallest_policy_names_reading_rights_only():
    policy = json.loads(ADAPTER.account[ADAPTER.account.index("{"):])
    actions = policy["Statement"][0]["Action"]
    assert len(actions) == len(set(actions)) and not [a for a in actions if "*" in a or not a.partition(":")[2].startswith(("Get", "List", "Describe"))]
    other = {"GetBucketEncryption": "s3:GetEncryptionConfiguration", "GetPublicAccessBlock": "s3:GetBucketPublicAccessBlock", "ListBuckets": "s3:ListAllMyBuckets"}
    needed = {other.get(op, f"{'elasticfilesystem' if service == 'efs' else service}:{op}") for service, _, op, _ in (LINE.fullmatch(sample(q)).groups() for q in EVERY)}
    assert needed == set(actions) - {"s3:GetAccountPublicAccessBlock"}


def test_the_next_page_goes_to_the_same_region():
    question = ADAPTER.questions["cards"]
    assert json.loads(follow_link(question, sample(question), "more==").split(" ", 2)[2])["NextToken"] == "more=="
    assert follow_link(question, sample(question), "more==").startswith("ec2@eu-central-1 DescribeNetworkInterfaces ")


# ---- reading policies


def decided(action, resource, *statements, **known):
    rules = CODE["rules"](json.dumps({"Version": "2012-10-17", "Statement": list(statements)}), "p")
    return CODE["decide"](rules, action, resource, {**CODE["WITH_MFA"], **{k.replace("__", ":"): v for k, v in known.items()}}, "mara")


ALLOW, DENY = {"Effect": "Allow", "Action": "*", "Resource": "*"}, {"Effect": "Deny", "Action": "iam:*", "Resource": "*"}


@pytest.mark.parametrize("wanted, action, resource, statements", [
    (2, "iam:CreateUser", None, [ALLOW]),
    (0, "iam:CreateUser", None, []),
    (0, "iam:CreateUser", None, [ALLOW, DENY]),
    (2, "s3:GetObject", None, [ALLOW, DENY]),
    (0, "iam:CreateUser", None, [{"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"}]),
    (2, "ec2:RunInstances", None, [{"Effect": "Allow", "NotAction": ["iam:*"], "Resource": "*"}]),
    (2, "IAM:createuser", None, [{"Effect": "Allow", "Action": "iam:Create*", "Resource": "*"}]),
    (1, "iam:PassRole", None, [{"Effect": "Allow", "Action": "iam:PassRole", "Resource": "arn:aws:iam::111122223333:role/a"}]),
    (2, "iam:PassRole", "arn:aws:iam::111122223333:role/a", [{"Effect": "Allow", "Action": "iam:PassRole", "Resource": "arn:aws:iam::*:role/?"}]),
    (0, "iam:PassRole", "arn:aws:iam::111122223333:role/b", [{"Effect": "Allow", "Action": "iam:PassRole", "Resource": "arn:aws:iam::111122223333:role/a"}]),
    (0, "iam:PassRole", "arn:aws:iam::111122223333:role/a", [{"Effect": "Allow", "Action": "iam:PassRole", "NotResource": "arn:aws:iam::111122223333:role/a"}]),
    (2, "iam:PassRole", "arn:aws:iam::111122223333:role/b", [{"Effect": "Allow", "Action": "iam:PassRole", "NotResource": "arn:aws:iam::111122223333:role/a"}]),
    (2, "iam:CreateAccessKey", "arn:aws:iam::111122223333:user/mara", [{"Effect": "Allow", "Action": "iam:*AccessKey*", "Resource": "arn:aws:iam::*:user/${aws:username}"}]),
    (0, "iam:CreateAccessKey", "arn:aws:iam::111122223333:user/dana", [{"Effect": "Allow", "Action": "iam:*AccessKey*", "Resource": "arn:aws:iam::*:user/${aws:username}"}]),
    (1, "iam:CreateUser", None, [{**ALLOW, "Condition": {"IpAddress": {"aws:SourceIp": "192.0.2.0/24"}}}]),
    (1, "iam:CreateUser", None, [ALLOW, {**DENY, "Condition": {"NotIpAddress": {"aws:SourceIp": "192.0.2.0/24"}}}]),
    (2, "iam:CreateUser", None, [{**ALLOW, "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}}}]),
    (2, "iam:CreateUser", None, [ALLOW, {**DENY, "Condition": {"BoolIfExists": {"aws:MultiFactorAuthPresent": "false"}}}]),
])
def test_a_right_is_there_or_not_or_not_known(wanted, action, resource, statements):
    assert decided(action, resource, *statements) == wanted


def test_a_rule_that_asks_for_a_second_factor_is_seen_with_and_without_it():
    without = {"aws__multifactorauthpresent": None}
    strict, usual = ({**DENY, "Condition": {kind: {"aws:MultiFactorAuthPresent": "false"}}} for kind in ("BoolIfExists", "Bool"))
    assert decided("iam:CreateUser", None, ALLOW, strict, **without) == 0
    assert decided("iam:CreateUser", None, ALLOW, usual, **without) == 2, "a key carries no such value at all, so this well-known rule does not stop it"


# ---- who gets in


READS = ("s3:Get*", "s3:GetBucket*")      # in the example mara may read every file in S3. Tests about administrators take that away; tests/test_weak_points.py is about it


def facts_of(change=None, reads=False):
    texts = ADAPTER.cases["healthy"] if reads else cases.changed(ADAPTER.cases["healthy"], {"details": READS})
    for question, pairs in (change or {}).items():
        for old, new in pairs:
            texts = cases.changed(texts, {question: (old, new)})
    got = Bench(ADAPTER, CODE, cases.target_of(ADAPTER), cases.answers_of(ADAPTER, CODE, texts)).judge()
    out = defaultdict(list)
    for table, row in got["facts"]:
        out[table].append(row)
    assert not {"rows that could not be used", "unknown tables"} & set(Tables(out).loose)
    return out


def data(place, change=None, more=None, may=("account:dana at cloud1",), reads=False):
    facts = facts_of(change, reads)
    for table, rows in (more or {}).items():
        facts[table] += rows
    return answer(facts, {"data": [{"id": "site", "places": [place], "may": list(may)}], "administrators": ["account:dana at cloud1"]}, MOMENT)["data"][0]


BUCKET = "s3:/example-site"
RIGHT = '"Action": "ec2:Describe*"'


def names(said):
    return [who.partition(" ")[0] for who in said["people"]]


def test_nobody_but_the_administrator_gets_to_a_bucket():
    assert names(data(BUCKET)) == []


@pytest.mark.parametrize("action", ['"iam:AttachUserPolicy"', '["iam:PassRole", "ec2:RunInstances"]', '"iam:CreateAccessKey"', '"iam:AddUserToGroup"', '"*"'])
def test_a_small_right_that_leads_to_all(action):
    assert names(data(BUCKET, {"details": [(RIGHT, f'"Action": {action}')]})) == ["build"]


def test_the_way_is_closed_by_a_boundary_and_by_a_denial():
    boundary = '"PermissionsBoundary": {"PermissionsBoundaryType": "Policy", "PermissionsBoundaryArn": "arn:aws:iam::aws:policy/ReadOnlyAccess"}, "GroupList": [], "AttachedManagedPolicies": []}]'
    change = [(RIGHT, '"Action": "iam:AttachUserPolicy"')]
    assert names(data(BUCKET, {"details": [*change, ('"GroupList": [], "AttachedManagedPolicies": []}]', boundary)]})) == []
    assert names(data(BUCKET, {"details": [(RIGHT + ', "Resource": "*"}', '"Action": "iam:AttachUserPolicy", "Resource": "*"}, {"Effect": "Deny", "Action": "iam:*", "Resource": "*"}')]})) == []


def test_a_right_under_a_condition_is_a_question_and_not_silence():
    said = data(BUCKET, {"details": [(RIGHT + ', "Resource": "*"', '"Action": "iam:AttachUserPolicy", "Resource": "*", "Condition": {"StringEquals": {"aws:RequestedRegion": "eu-west-1"}}')]})
    assert names(said) == [] and "build" in " ".join(said["possible"])


def test_whoever_may_put_on_the_role_of_an_administrator():
    trust = '"Principal": {"AWS": "arn:aws:iam::111122223333:user/mara"}'
    change = [('"Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}]}, "InstanceProfileList": []', trust + ', "Action": "sts:AssumeRole"}]}, "InstanceProfileList": []')]
    assert names(data(BUCKET, {"details": change})) == ["mara"]
    root = [(change[0][0], change[0][1].replace("user/mara", "root"))]
    assert names(data(BUCKET, {"details": root})) == [], "the whole account is named, but nobody has the right to use the role"
    assert names(data(BUCKET, {"details": [*root, (RIGHT, '"Action": "sts:AssumeRole"')]})) == ["build"]


# ---- the role of an administrator, taken with sts:AssumeRole

INSTALLER = '"Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}]}, "InstanceProfileList": []'
OURS = '"Principal": {"AWS": "arn:aws:iam::111122223333:root"}, "Action": "sts:AssumeRole"'
ROOT = (INSTALLER, INSTALLER.replace('"Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"', OURS))
FACTOR = (INSTALLER, ROOT[1].replace(OURS, OURS + ', "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}}'))
ONE = "arn:aws:iam::111122223333:role/installer"


def take(resource='"*"', action='"sts:AssumeRole"', more=""):
    return RIGHT + ', "Resource": "*"}', f'"Action": {action}, "Resource": {resource}}}{more}'


def check(name, *pairs):
    texts = ADAPTER.cases["healthy"]
    for pair in pairs:
        texts = cases.changed(texts, {"details": pair})
    return cases.verdict(ADAPTER, CODE, name, cases.answers_of(ADAPTER, CODE, texts))


@pytest.mark.parametrize("what,pairs,want", [
    ("any role, and the role trusts the account", [ROOT, take()], "fail"),
    ("a pattern of roles", [ROOT, take('"arn:aws:iam::111122223333:role/inst*"')], "fail"),
    ("everything but IAM, like PowerUserAccess", [ROOT, (RIGHT, '"NotAction": ["iam:*", "organizations:*"]')], "fail"),
    ("this one role by its name", [ROOT, take(f'"{ONE}"')], "pass"),
    ("another role", [ROOT, take('"arn:aws:iam::111122223333:role/other"')], "pass"),
    ("any role, but the role trusts machines only", [take()], "pass"),
    ("the role trusts the account, and nobody has the right", [ROOT], "pass"),
    ("any role, and denied again", [ROOT, take(more=', {"Effect": "Deny", "Action": "sts:*", "Resource": "*"}')], "pass"),
    ("under a condition that nobody can follow", [(INSTALLER, ROOT[1].replace(OURS, OURS + ', "Condition": {"IpAddress": {"aws:SourceIp": "10.0.0.0/8"}}')), take()], "not proved"),
])
def test_the_role_of_an_administrator_for_anybody_is_a_hidden_administrator(what, pairs, want):
    assert check("AWS-ADMIN-HIDDEN", *pairs) == want, what


def test_a_role_that_leads_to_the_next_one():
    """build may put on any role, and `site` trusts the account. Only `site` may put on the role of the administrator."""
    text = ADAPTER.cases["healthy"]["details"]
    text = text if isinstance(text, str) else next(iter(text.values()))
    said = json.loads(text)
    site, boss = (next(r for r in said["RoleDetailList"] if r["RoleName"] == name) for name in ("site", "installer"))
    site["AssumeRolePolicyDocument"]["Statement"] = [{"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::111122223333:root"}, "Action": "sts:AssumeRole"}]
    boss["AssumeRolePolicyDocument"]["Statement"] = [{"Effect": "Allow", "Principal": {"AWS": site["Arn"]}, "Action": "sts:AssumeRole"}]
    build = next(u for u in said["UserDetailList"] if u["UserName"] == "build")
    build["UserPolicyList"][0]["PolicyDocument"]["Statement"] = [{"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": "*"}]
    old = ADAPTER.cases["healthy"]["details"]
    texts = {**ADAPTER.cases["healthy"], "details": json.dumps(said) if isinstance(old, str) else {next(iter(old)): json.dumps(said)}}
    got = Bench(ADAPTER, CODE, cases.target_of(ADAPTER), cases.answers_of(ADAPTER, CODE, texts)).judge("AWS-ADMIN-HIDDEN")["checks"]["AWS-ADMIN-HIDDEN"]
    assert [(one[0], one[2]) for one in got["opinions"] if one[1] is False] == [("user build", "sts:AssumeRole: puts on the role site, then sts:AssumeRole: puts on the role installer")]


def test_a_key_that_puts_on_the_role_without_a_second_factor_is_the_key_of_an_administrator():
    mara = lambda trust: [(INSTALLER, trust[1].replace("111122223333:root", "111122223333:user/mara"))]      # noqa: E731
    assert check("AWS-ADMIN-KEY", *mara(ROOT)) == "fail" and check("AWS-ADMIN-KEY", *mara(FACTOR)) == "pass"
    assert check("AWS-ADMIN-HIDDEN", *mara(ROOT)) == "pass"      # her name stands in the role, so somebody meant it


def test_a_denial_of_ones_own_stops_a_trust_by_name():
    trust = (INSTALLER, ROOT[1].replace("111122223333:root", "111122223333:user/build"))
    assert names(data(BUCKET, {"details": [trust]})) == ["build"]
    assert names(data(BUCKET, {"details": [trust, take(more=', {"Effect": "Deny", "Action": "sts:AssumeRole", "Resource": "*"}')]})) == []


def test_an_open_bucket_lets_everybody_in():
    open_ = {"bucket_policy": [('"IsPublic": false', '"IsPublic": true')], "bucket_block": [("true", "false")], "account_block": [("true", "false")]}
    assert {"mara", "build"} <= set(names(data(BUCKET, open_)))
    open_.pop("account_block")
    assert names(data(BUCKET, open_)) == []


MACHINE = {"host": [{"host": "web1", "names": [], "addresses": ["10.20.4.5"], "at": "web1", "own_accounts_only": True}],
           "account": [{"realm": "host:web1", "name": "jonas", "uid": 2002, "gid": 100, "person": True, "shell": True, "at": "web1"}],
           "ssh_rule": [{"host": "web1", "password": True, "key": True, "root": "no", "at": "web1"}],
           "becomes": [{"host": "web1", "who": "jonas", "kind": "account", "as": "root", "password": True, "full": True, "rule": "jonas: (ALL) ALL", "at": "web1"}],
           "mount": [{"host": "web1", "at": "/projects", "place": "fs-0a1b2c3d:/", "how": "always"}],
           "rights": [{"place": "fs-0a1b2c3d:/", "uid": 0, "gid": 0, "mode": 0o700, "at": "web1"}],
           "asked": [{"way": "sudo_keys", "about": "web1", "state": "asked", "at": "web1"}]}


def test_root_on_a_machine_with_the_role_of_an_administrator_rules_the_account():
    role = {"details": [('"PolicyName": "logs", "PolicyDocument": {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": ["logs:PutLogEvents"]', '"PolicyName": "logs", "PolicyDocument": {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": ["*"]')]}
    assert names(data(BUCKET, role, MACHINE)) == ["jonas"]
    assert names(data(BUCKET, None, MACHINE)) == []
    onward = {"details": [ROOT, ('"Action": ["logs:PutLogEvents"]', '"Action": ["sts:AssumeRole"]')]}
    assert names(data(BUCKET, onward, MACHINE)) == ["jonas"], "the role of the machine puts on the one of the administrator"


def test_a_file_system_believes_root_of_its_clients_unless_its_policy_says_no():
    trusts = {"efs_policy": [('\\"elasticfilesystem:ClientWrite\\"', '\\"elasticfilesystem:ClientWrite\\", \\"elasticfilesystem:ClientRootAccess\\"')]}
    assert names(data("fs-0a1b2c3d:/", trusts, MACHINE)) == ["jonas"]
    shut = {**trusts, "security_groups": [('{"GroupId": "sg-0web", "UserId": "111122223333"}', '{"GroupId": "sg-0db", "UserId": "111122223333"}')]}
    assert names(data("fs-0a1b2c3d:/", shut, MACHINE)) == []


def test_an_administrator_of_the_account_holds_the_machine_that_was_read_by_itself():
    said = data("web1:/home/jonas", None, {**MACHINE, "rights": [{"place": "web1:/home/jonas", "uid": 2002, "gid": 100, "mode": 0o700, "at": "web1"}]}, may=("account:jonas",))
    assert "build" not in names(said)
    many = data("web1:/home/jonas", {"details": [(RIGHT, '"Action": "*"')]}, {**MACHINE, "rights": [{"place": "web1:/home/jonas", "uid": 2002, "gid": 100, "mode": 0o700, "at": "web1"}]}, may=("account:jonas",))
    assert "build" in names(many)


def test_two_machines_with_one_address_are_not_joined():
    here = {"host": "web1", "names": [], "addresses": ["10.20.4.5"]}
    above = [{"host": name, "names": [f"{name}.example"], "addresses": ["10.20.4.5"], "told": True} for name in ("i-1", "i-2")]
    one, two = Tables({"host": [above[0], here]}), Tables({"host": [*above, here]})
    assert Computers(one).find("i-1.example") == "web1" and list(Computers(one).order) == ["web1"]
    assert Computers(two).find("i-1") == "i-1" and "addresses that two machines have" in two.loose


# ---- one region that says no


REFUSED = {"state": "refused", "code": 403, "bodies": [], "why": "the account may not read this (AccessDenied)"}


def with_refused(region, texts=None):
    answers = cases.answers_of(ADAPTER, CODE, texts or ADAPTER.cases["healthy"])
    for name, lines in answers.items():
        if isinstance(lines, dict) and "state" not in lines:
            answers[name] = {line: REFUSED if f"@{region} " in line else raw for line, raw in lines.items()}
    return Bench(ADAPTER, CODE, cases.target_of(ADAPTER), answers).judge()


def test_a_region_that_refuses_hides_nothing_of_the_others():
    got = with_refused("eu-west-1")
    exports = [row for table, row in got["facts"] if table == "export" and row.get("server") == "fs-0a1b2c3d"]
    assert exports and "gap" not in exports[0]
    trail = got["checks"]["AWS-TRAIL"]["opinions"]
    assert trail[0][1] is True, "a trail for all regions was seen"
    assert got["checks"]["AWS-DISK-PLAIN"]["gaps"], "and yet nothing passes for the region that was not read"
    assert [o[1] for o in got["checks"]["AWS-GUARD"]["opinions"]] == [True] or got["checks"]["AWS-GUARD"]["gaps"]


def test_a_missing_trail_is_only_certain_when_every_region_was_read():
    texts = cases.changed(ADAPTER.cases["healthy"], {"trails": ('"IsMultiRegionTrail": true', '"IsMultiRegionTrail": false')})
    assert with_refused("eu-west-1", texts)["checks"]["AWS-TRAIL"]["opinions"] == []


# ---- the transport


@pytest.fixture
def cloud():
    """Answers as AWS does over HTTP, and keeps what was signed."""
    seen, says = [], {}

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"])).decode()
            seen.append((self.headers["Authorization"], body))
            status, text = says["answer"]
            self.send_response(status)
            self.send_header("Content-Length", str(len(text)))
            self.end_headers()
            self.wfile.write(text.encode())

        def log_message(self, *_):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    way = Way("iam.example", "127.0.0.1", 443, ADAPTER, {"kind": "aws", "access_key": "AKIAEXAMPLE", "secret_key": "practice-only"}, seconds=5, options={"_practice": f"http://127.0.0.1:{server.server_port}"})
    link = Aws(way)
    yield link, says, seen
    link.close()
    server.shutdown()
    server.server_close()


def refusal(code):
    return 403, f"<Response><Errors><Error><Code>{code}</Code><Message>practice</Message></Error></Errors><RequestID>1</RequestID></Response>"


def test_the_region_of_the_line_is_the_region_that_is_asked(cloud):
    link, says, seen = cloud
    says["answer"] = 200, '<DescribeRegionsResponse xmlns="http://ec2.amazonaws.com/doc/2016-11-15/"><regionInfo><item><regionName>eu-west-1</regionName></item></regionInfo></DescribeRegionsResponse>'
    question = ADAPTER.questions["regions"]
    assert json.loads(link.ask(question, "ec2@eu-west-1 DescribeRegions {}")["bodies"][0]) == {"Regions": [{"RegionName": "eu-west-1"}]}
    assert "/eu-west-1/ec2/aws4_request" in seen[-1][0] and "practice-only" not in "".join(seen[-1])


def test_a_refusal_is_no_failure_and_a_bad_key_ends_everything(cloud):
    link, says, _ = cloud
    question = ADAPTER.questions["regions"]
    says["answer"] = refusal("UnauthorizedOperation")
    assert link.ask(question, "ec2@eu-west-1 DescribeRegions {}")["state"] == "refused"
    says["answer"] = refusal("InvalidClientTokenId")
    with pytest.raises(SignInFailed):
        link.ask(question, "ec2@eu-west-1 DescribeRegions {}")


@pytest.mark.parametrize("line", ["iam CreateUser {}", "secretsmanager GetSecretValue {}", "ssm GetParameter {}", "ec2 GetPasswordData {}", "ec2@eu/../x DescribeRegions {}", "s3 GetObject {}"])
def test_what_writes_or_shows_secrets_is_never_sent(cloud, line):
    link, _, seen = cloud
    assert link.ask(ADAPTER.questions["regions"], line)["state"] == "failed" and not seen


def test_an_answer_that_is_no_answer_does_not_end_the_run(cloud):
    link, says, _ = cloud
    says["answer"] = 400, "<!doctype html><p>something else"
    assert link.ask(ADAPTER.questions["regions"], "ec2@eu-west-1 DescribeRegions {}")["state"] == "failed"


def test_a_service_that_a_region_does_not_have(monkeypatch):
    import botocore.client
    from botocore.exceptions import EndpointConnectionError

    def nobody(self, name, kwargs):
        raise EndpointConnectionError(endpoint_url="https://nobody.example")

    monkeypatch.setattr(botocore.client.BaseClient, "_make_api_call", nobody)
    link = Aws(Way("iam.example", "127.0.0.1", 443, ADAPTER, {"kind": "aws", "access_key": "AKIAEXAMPLE", "secret_key": "practice-only"}))
    question = ADAPTER.questions["fsx"]
    with pytest.raises(NotReached):
        link.ask(question, "fsx@eu-central-1 DescribeFileSystems {}")      # the first question of all: there is no way out of here
    link._reached = True
    without = next(r for r in MAKER.get_available_regions("ec2") if r not in MAKER.get_available_regions("fsx"))
    assert link.ask(question, f"fsx@{without} DescribeFileSystems {{}}")["state"] == "absent"
    assert link.ask(question, "fsx@eu-central-1 DescribeFileSystems {}")["state"] == "failed", "it is offered there, so silence is no proof"
