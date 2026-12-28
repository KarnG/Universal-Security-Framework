"""Judges and facts for one AWS account: who administers it, who may become an administrator, and what it shows to strangers.

Policies are read as AWS reads them: a denial wins, then somebody has to allow it, and a boundary has to allow it too. What a condition
depends on is mostly not known here. Such a right is `PERHAPS`: neither open nor fine. Rules of the organization above the account (service
control policies) can only take rights away. They cannot be read from inside the account, so they are never used as an excuse.
"""

from __future__ import annotations

import datetime as dt
import ipaddress
import json
import re
from functools import lru_cache
from typing import NamedTuple

from usvaf.readers import Odd
from usvaf.shared import is_wide, some
from usvaf.truth import Judged, NotProved

NO, PERHAPS, YES = 0, 1, 2
KINDS = {"UserDetailList": "user", "GroupDetailList": "group", "RoleDetailList": "role", "Policies": "policy"}
ADMINISTRATOR = "arn:aws:iam::aws:policy/AdministratorAccess"
WORLD = {"0.0.0.0/0", "::/0"}


# ---- readers


def read_details(raw: str) -> list[dict]:
    """Users, groups, roles and policies come in one answer with four lists. Policies become text, so that a missing one shows itself."""
    found = _json(raw)
    out = []
    for name, kind in KINDS.items():
        if not isinstance(found.get(name), list):
            raise Odd(f"no {name}")
        for one in found[name]:
            one = {**one, "kind": kind, "name": one.get(f"{kind.capitalize()}Name")}
            for key in ("UserPolicyList", "GroupPolicyList", "RolePolicyList"):
                if key in one:
                    one[key] = [{**p, "PolicyDocument": _text(p.get("PolicyDocument"))} for p in one[key]]
            if "AssumeRolePolicyDocument" in one:
                one["AssumeRolePolicyDocument"] = _text(one["AssumeRolePolicyDocument"])
            if kind == "policy":
                one["document"] = next((_text(v.get("Document")) for v in one.get("PolicyVersionList") or () if v.get("IsDefaultVersion") is True), None)
            out.append(one)
    return out


def read_instances(raw: str) -> list[dict]:
    found = _json(raw)
    if not isinstance(found.get("Reservations"), list):
        raise Odd("no Reservations")
    return [one for group in found["Reservations"] for one in group["Instances"]]


def read_block(raw: str) -> list[dict]:
    """The four switches that keep the public out of buckets."""
    found = _json(raw).get("PublicAccessBlockConfiguration")
    if not isinstance(found, dict):
        raise Odd("no PublicAccessBlockConfiguration")
    return [found]


def read_functions(raw: str) -> list[dict]:
    """The names of functions, from the logs they write. The list of the functions itself would show their environment variables."""
    found = _json(raw).get("logGroups")
    if not isinstance(found, list):
        raise Odd("no logGroups")
    names = [str(one["logGroupName"]).removeprefix("/aws/lambda/") for one in found]
    return [{"function": name} for name in names if re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_-]{0,63}", name)]


def _json(raw: str) -> dict:
    try:
        found = json.loads(raw)
    except (ValueError, RecursionError):
        raise Odd("no JSON") from None
    if not isinstance(found, dict):
        raise Odd("no object")
    return found


def _text(document: object) -> str | None:
    return None if document is None else document if isinstance(document, str) else json.dumps(document)


# ---- policies


class Rule(NamedTuple):
    allow: bool
    actions: tuple[str, ...]
    but_actions: bool               # NotAction: everything except these
    resources: tuple[str, ...]
    but_resources: bool
    who: tuple[tuple[str, str], ...]    # kind and name, for the policies that hang on a thing: ("AWS", "*")
    but_who: bool
    conditions: tuple[tuple[str, str, tuple[str, ...]], ...]    # operator, key in small letters, values
    where: str                      # the name of the policy


KNOWN_PARTS = {"Sid", "Effect", "Action", "NotAction", "Resource", "NotResource", "Principal", "NotPrincipal", "Condition"}


def _list(value: object) -> tuple[str, ...]:
    return tuple(str(v).lower() if isinstance(v, bool) else str(v) for v in (value if isinstance(value, list) else [value]))


@lru_cache(maxsize=20_000)
def rules(document: str, where: str = "") -> tuple[Rule, ...]:
    """The rules of one policy. One that cannot be understood completely proves nothing."""
    try:
        statements = json.loads(document)["Statement"]
        out = []
        for one in statements if isinstance(statements, list) else [statements]:
            if set(one) - KNOWN_PARTS or one["Effect"] not in ("Allow", "Deny") or ("Action" in one) == ("NotAction" in one):
                raise ValueError
            who = one.get("Principal", one.get("NotPrincipal", {}))
            who = {"AWS": "*"} if who == "*" else who
            out.append(Rule(one["Effect"] == "Allow", tuple(a.lower() for a in _list(one.get("Action", one.get("NotAction")))), "NotAction" in one,
                            _list(one.get("Resource", one.get("NotResource", "*"))), "NotResource" in one, tuple((kind, name) for kind, names in who.items() for name in _list(names)), "NotPrincipal" in one,
                            tuple((op, key.lower(), _list(values)) for op, keys in one.get("Condition", {}).items() for key, values in keys.items()), where))
        return tuple(out)
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        raise NotProved(f"the policy {where or 'of this thing'} could not be understood") from None


@lru_cache(maxsize=50_000)
def _pattern(pattern: str) -> re.Pattern:
    return re.compile("".join(".*" if c == "*" else "." if c == "?" else re.escape(c) for c in pattern), re.S)


def like(pattern: str, text: str) -> bool:
    return bool(_pattern(pattern).fullmatch(text))


def _acts(rule: Rule, action: str) -> bool:
    return any(like(pattern, action) for pattern in rule.actions) != rule.but_actions


def _fits(rule: Rule, resource: str | None, user: str) -> int:
    """Does the rule speak of this thing? Without a thing: of anything of its kind, which only a plain * answers for certain."""
    found = NO
    for pattern in rule.resources:
        pattern = pattern.replace("${aws:username}", user) if user else pattern
        if pattern == "*":
            found = YES
        elif resource is None or "${" in pattern:
            found = max(found, PERHAPS)
        elif like(pattern, resource):
            found = YES
    return found if not rule.but_resources else PERHAPS if resource is None or found == PERHAPS else YES - found


def _holds(rule: Rule, known: dict[str, str | None]) -> int:
    """Do the conditions hold? `known` is what is known about the request; None stands for a value that such a request does not carry."""
    out = YES
    for operator, key, values in rule.conditions:
        if key not in known:
            out = min(out, PERHAPS)
            continue
        value, bare = known[key], operator.rpartition(":")[2]
        plain, optional = bare.removesuffix("IfExists"), bare.endswith("IfExists")
        if plain == "Null":
            good = (value is None) == (values[0] == "true")
        elif value is None:
            good = optional or "Not" in plain
        elif plain in ("Bool", "StringEquals", "StringLike", "ArnEquals", "ArnLike", "StringEqualsIgnoreCase", "StringNotEquals", "StringNotLike", "ArnNotEquals", "ArnNotLike"):
            match = any(like(v, value) if "Like" in plain or "Arn" in plain else v.lower() == value.lower() if plain in ("Bool", "StringEqualsIgnoreCase") else v == value for v in values)
            good = match != ("Not" in plain)
        else:
            out = min(out, PERHAPS)
            continue
        if not good:
            return NO
    return out


def decide(all_rules: tuple[Rule, ...], action: str, resource: str | None, known: dict, user: str = "") -> int:
    """A denial wins. One that may apply leaves nothing certain."""
    allowed = denied = NO
    for rule in all_rules:
        if _acts(rule, action.lower()) and (fits := _fits(rule, resource, user)):
            sure = min(fits, _holds(rule, known))
            allowed, denied = (max(allowed, sure), denied) if rule.allow else (allowed, max(denied, sure))
    return NO if denied == YES else min(allowed, PERHAPS) if denied else allowed


# ---- who has which rights


class Identity(NamedTuple):
    kind: str
    name: str
    arn: str
    rules: tuple[Rule, ...]
    boundary: tuple[Rule, ...] | None
    boundary_arn: str | None
    groups: tuple[str, ...]
    own_policies: tuple[str, ...]       # customer policies that hang on this identity, by ARN
    names: tuple[str, ...]


WITH_MFA, WITHOUT_MFA = {"aws:multifactorauthpresent": "true"}, {"aws:multifactorauthpresent": None}


def may(who: Identity, action: str, resource: str | None = None, **known: str | None) -> int:
    """`known` names a condition key with __ for the colon. A person is taken to sign in with a second factor when a rule asks for one."""
    facts = {**WITH_MFA, "aws:username": who.name if who.kind == "user" else None, **{key.replace("__", ":"): value for key, value in known.items()}}
    user = who.name if who.kind == "user" else ""
    out = decide(who.rules, action, resource, facts, user)
    return out if who.boundary is None or not out else min(out, decide(who.boundary, action, resource, facts, user))


@lru_cache(maxsize=2)
def _policies(see) -> dict[str, tuple[str, str]]:
    return {row["Arn"]: (row["Arn"].rpartition("/")[2], row["document"]) for row in see.all("details", kind="policy")}


def _document(see, arn: str) -> tuple[Rule, ...]:
    if arn not in _policies(see):
        raise NotProved(f"the policy {arn.rpartition('/')[2]} was not in the answer")
    name, document = _policies(see)[arn]
    return rules(document, name)


@lru_cache(maxsize=2)
def _groups(see) -> dict[str, tuple[tuple[Rule, ...], tuple[str, ...], str]]:
    return {row["name"]: (*_carried(row, "GroupPolicyList", see), row["Arn"]) for row in see.all("details", kind="group")}


def _carried(row, own: str, see) -> tuple[tuple[Rule, ...], tuple[str, ...]]:
    """What hangs directly on a user, a group or a role."""
    out: list[Rule] = []
    for policy in row[own]:
        out += rules(policy["PolicyDocument"], policy["PolicyName"])
    arns = [policy["PolicyArn"] for policy in row["AttachedManagedPolicies"]]
    for arn in arns:
        out += _document(see, arn)
    return tuple(out), tuple(arn for arn in arns if ":iam::aws:" not in arn)


@lru_cache(maxsize=2)
def _identities(see) -> dict[str, Identity]:
    """Every user and every role by ARN, with all rules that apply to it."""
    out = {}
    for kind, own in (("user", "UserPolicyList"), ("role", "RolePolicyList")):
        for row in see.all("details", kind=kind):
            found, policies = _carried(row, own, see)
            groups = tuple(row["GroupList"]) if kind == "user" else ()
            for group in groups:
                if group not in _groups(see):
                    raise NotProved(f"the group {group} was not in the answer")
                found, policies = found + _groups(see)[group][0], policies + _groups(see)[group][1]
            limit = row.maybe("PermissionsBoundary")
            limit = limit["PermissionsBoundaryArn"] if limit is not None else None
            out[row["Arn"]] = Identity(kind, row["name"], row["Arn"], found, _document(see, limit) if limit else None, limit, groups, policies, tuple(dict.fromkeys(rule.where for rule in found if rule.allow)))
    return out


SAMPLE = ("iam:AttachUserPolicy", "iam:CreateUser", "iam:PassRole", "ec2:RunInstances", "s3:GetObject", "kms:Decrypt", "sts:AssumeRole")


def everything(who: Identity) -> int:
    """All rights on all things, with one action out of every part that matters."""
    return min(may(who, action) for action in SAMPLE)


# How a service starts a program with a role that somebody hands to it.
STARTS = {"ec2.amazonaws.com": ("ec2:RunInstances",), "lambda.amazonaws.com": ("lambda:CreateFunction", "lambda:InvokeFunction"), "ecs-tasks.amazonaws.com": ("ecs:RegisterTaskDefinition", "ecs:RunTask"),
          "cloudformation.amazonaws.com": ("cloudformation:CreateStack",), "glue.amazonaws.com": ("glue:CreateJob", "glue:StartJobRun"), "codebuild.amazonaws.com": ("codebuild:CreateProject", "codebuild:StartBuild"),
          "sagemaker.amazonaws.com": ("sagemaker:CreateTrainingJob",)}


class Step(NamedTuple):
    sure: int
    text: str
    kind: str = ""      # whose place can be taken: role, user. Empty: the identity itself becomes an administrator
    name: str = ""


def _own_steps(who: Identity, see) -> list[Step]:
    """Rights that let somebody give all other rights to the own identity."""
    limit, word = {"iam__permissionsboundary": who.boundary_arn}, who.kind.capitalize()
    out = [(may(who, f"iam:Attach{word}Policy", who.arn, iam__policyarn=ADMINISTRATOR, **limit), f"iam:Attach{word}Policy on itself"), (may(who, f"iam:Put{word}Policy", who.arn, **limit), f"iam:Put{word}Policy on itself")]
    for group in who.groups:
        arn = _groups(see)[group][2]
        out += [(may(who, "iam:AttachGroupPolicy", arn, iam__policyarn=ADMINISTRATOR), f"iam:AttachGroupPolicy on its group {group}"), (may(who, "iam:PutGroupPolicy", arn), f"iam:PutGroupPolicy on its group {group}")]
    out += [(may(who, "iam:CreatePolicyVersion", arn), f"iam:CreatePolicyVersion on its policy {arn.rpartition('/')[2]}") for arn in who.own_policies]
    return [Step(min(sure, PERHAPS) if who.boundary is not None else sure, text) for sure, text in out if sure]


def _needs_factor(who: Identity) -> bool:
    """Do its own rules stop it when it signs in without a second factor?"""
    return not all(decide(who.rules, action, None, WITHOUT_MFA) for action in SAMPLE)


def _role_rows(see) -> list:
    return [row for row in see.all("details", kind="role") if not row["Path"].startswith("/aws-service-role/")]


@lru_cache(maxsize=2)
def _strong(see) -> dict[str, tuple[int, str]]:
    """Identities that are administrators by their own rights, by ARN: how sure, and through what. Roles handed to services are not followed yet."""
    out = {}
    for arn, who in _identities(see).items():
        if sure := everything(who):
            out[arn] = sure, f"all rights ({', '.join(who.names[:3])})"
        if sure != YES and (own := _own_steps(who, see)):
            best = max(own, key=lambda step: step.sure)
            if best.sure > sure:
                out[arn] = best.sure, f"may give itself all rights: {best.text}"
    return out


def _wants(who: Identity, *actions: str) -> bool:
    """A quick look before many things are compared one by one."""
    return any(rule.allow and _acts(rule, action.lower()) for action in actions for rule in who.rules)


def _steps(who: Identity, see) -> list[Step]:
    """The known ways from a small right to a large one, for somebody who is no administrator yet."""
    identities, strong, out = _identities(see), _strong(see), []
    if _wants(who, "iam:PassRole"):
        for row in _role_rows(see):
            if row["Arn"] not in strong:
                continue
            for service in sorted({name for rule in rules(row["AssumeRolePolicyDocument"]) if rule.allow for kind, name in rule.who if kind == "Service"} & set(STARTS)):
                hands = may(who, "iam:PassRole", row["Arn"], iam__passedtoservice=service)
                sure = min([strong[row["Arn"]][0], hands, *(may(who, action) for action in STARTS[service])]) if hands else NO
                if sure:
                    out.append(Step(sure, f"iam:PassRole and {' and '.join(STARTS[service])}: starts a program with the role {row['name']}"))
    if _wants(who, "lambda:UpdateFunctionCode") and may(who, "lambda:UpdateFunctionCode"):
        for row in _role_rows(see):
            if row["Arn"] in strong and ("Service", "lambda.amazonaws.com") in {name for rule in rules(row["AssumeRolePolicyDocument"]) if rule.allow for name in rule.who}:
                out.append(Step(PERHAPS, f"lambda:UpdateFunctionCode: changes a function that may run with the role {row['name']}"))
    for arn in strong:
        other = identities[arn]
        if arn == who.arn:
            continue
        if other.kind == "role" and (sure := may(who, "iam:UpdateAssumeRolePolicy", arn)):
            out.append(Step(sure, "iam:UpdateAssumeRolePolicy", "role", other.name))
        if other.kind == "user":
            if sure := may(who, "iam:CreateAccessKey", arn):        # a key asks for no second factor, unless the rules of its owner do
                out.append(Step(min(sure, strong[arn][0], PERHAPS if _needs_factor(other) else YES), f"iam:CreateAccessKey: makes a key of its own for the administrator {other.name}"))
            for action in ("iam:UpdateLoginProfile", "iam:CreateLoginProfile"):
                if sure := may(who, action, arn):
                    out.append(Step(sure, action, "user", other.name))
    if who.kind == "user" and _wants(who, "iam:AddUserToGroup"):
        for name, (found, _, arn) in _groups(see).items():
            gives = everything(Identity("user", "", "", found, None, None, (), (), ()))
            if name not in who.groups and gives and (sure := may(who, "iam:AddUserToGroup", arn)):
                out.append(Step(min(sure, gives, YES if who.boundary is None else PERHAPS), f"iam:AddUserToGroup: joins the group {name}, which has all rights"))
    return out


EVERYTHING_ALLOWED = Rule(True, ("*",), False, ("*",), False, (), False, (), "")


def _puts_on(who: Identity, row, **known: str | None) -> tuple[int, bool]:
    """May this identity take on this role with sts:AssumeRole? And does one side name the other, so that somebody meant it?
    A trust in the identity itself is enough. A trust in the whole account leaves it to the rights of the identity."""
    arn, own = row["Arn"], _account(who.arn)
    refusals = tuple(rule for rule in (*who.rules, *(who.boundary or ())) if not rule.allow)
    allowed, unrefused = may(who, "sts:AssumeRole", arn, **known), may(who._replace(rules=(EVERYTHING_ALLOWED, *refusals), boundary=None), "sts:AssumeRole", arn, **known)
    by_name = any(rule.allow and not rule.but_resources and _acts(rule, "sts:assumerole") and arn in rule.resources for rule in who.rules)
    sure, named = NO, False
    for trust in _trusts(row, **known):
        if trust.kind != "AWS" or not _acts(trust.rule, "sts:assumerole"):
            continue
        itself = trust.name == who.arn or who.kind == "role" and trust.name.startswith(f"{who.arn.partition(':iam::')[0]}:sts::{own}:assumed-role/{who.name}/")
        whole = trust.name == own or trust.name.endswith(f":iam::{own}:root")
        got = min(trust.sure, unrefused if itself or trust.name == "*" else allowed if whole else NO)
        if itself and who.boundary is not None and not allowed:
            got = min(got, PERHAPS)
        sure, named = max(sure, got), named or bool(got) and (itself or by_name)
    return sure, named


@lru_cache(maxsize=2)
def _ways(see) -> dict[str, list[Step]]:
    return {arn: _steps(who, see) for arn, who in _identities(see).items() if _strong(see).get(arn, (NO, ""))[0] != YES}


class Taken(NamedTuple):
    sure: int
    named: bool     # every step of the way was written down with the name of the role or of the identity
    text: str


@lru_cache(maxsize=4)
def takers(see, factor: bool = True) -> dict[str, Taken]:
    """Who gets into the role of an administrator with sts:AssumeRole, also through other roles, by ARN. `factor`: signed in with a second one."""
    known = {} if factor else {"aws__multifactorauthpresent": None}
    best = {arn: sure for arn, (sure, _) in _strong(see).items()}
    for arn, steps in _ways(see).items():
        best[arn] = max([best.get(arn, NO), *(step.sure for step in steps)])
    rows, out = {row["Arn"]: row for row in _role_rows(see)}, {}
    todo = [(arn, Taken(sure, True, "")) for arn, sure in best.items() if sure and arn in rows]
    while todo:
        arn, onward = todo.pop(0)
        for who in _identities(see).values():
            if who.arn == arn or who.arn not in rows and who.kind == "role":
                continue
            sure, named = _puts_on(who, rows[arn], **known)
            found = Taken(min(sure, onward.sure), named and onward.named, f"sts:AssumeRole: puts on the role {rows[arn]['name']}{', then ' + onward.text if onward.text else ''}")
            if found.sure and (who.arn not in out or found[:2] > out[who.arn][:2]):
                out[who.arn] = found
                if who.kind == "role" and best.get(who.arn, NO) < found.sure:
                    todo.append((who.arn, found))
    return out


def _onward(names: list[str], see) -> list[str]:
    """These roles and those that they may put on for certain, one after the other."""
    who, out = {one.name: one for one in _identities(see).values() if one.kind == "role"}, list(names)
    for name in out:
        out += [row["name"] for row in _role_rows(see) if row["name"] not in out and name in who and _puts_on(who[name], row)[0] == YES]
    return out


# ---- who may read the files in a bucket


GET = "s3:getobject"


def _key_starts(bucket: str, all_rules: list[Rule]) -> tuple[list[str], bool]:
    """The folders inside a bucket that some rule names, and whether a rule names single files or patterns that cannot be followed."""
    found, odd = {""}, False
    for rule in all_rules:
        for pattern in rule.resources if _acts(rule, GET) else ():
            thing = pattern.split(":", 5)[-1] if pattern.startswith("arn:") else pattern
            name, slash, inside = thing.partition("/")
            if pattern == "*" or not like(name, bucket) and not like(thing, f"{bucket}/"):
                continue
            if name == bucket and slash and re.fullmatch(r"([^*?$]+/)?\*", inside):
                found.add(inside[:-1])
            elif name == bucket and not slash and "*" not in name:
                continue            # the bucket itself and none of its files
            elif not like(thing, f"{bucket}/\0"):
                odd = True
    return sorted(found), odd


def _named_by(rule: Rule, who: Identity, own: str) -> int:
    """Does a rule on the bucket speak of this identity? The account as a whole is not enough for a right, but it is for a denial."""
    names = {name for kind, name in rule.who if kind == "AWS"}
    whole = {own, f"arn:aws:iam::{own}:root"}
    hit = YES if names & {"*", who.arn} or who.kind == "role" and any(name.startswith(f"arn:aws:sts::{own}:assumed-role/{who.name}/") for name in names) else PERHAPS if names & whole else NO
    return hit if not rule.but_who else NO if hit == YES or hit == PERHAPS and not rule.allow else YES


def _reads(who: Identity, bucket: str, start: str, hung: tuple[Rule, ...], own: str) -> int:
    """May this identity read files below this start of the bucket? Its own rules or those of the bucket allow it, and no denial of either stops it."""
    thing, person = f"arn:aws:s3:::{bucket}/{start}\0", who.name if who.kind == "user" else ""
    known = {**WITH_MFA, "aws:username": person or None, "aws:principalarn": who.arn, "aws:principalaccount": own, "aws:securetransport": "true"}
    named = [(rule, _named_by(rule, who, own)) for rule in hung]
    denied = tuple(rule for rule in (*who.rules, *(who.boundary or ())) if not rule.allow) + tuple(rule for rule, hit in named if not rule.allow and hit)
    by_itself = decide(tuple(rule for rule in who.rules if rule.allow) + denied, GET, thing, known, person)
    if who.boundary is not None and by_itself:
        by_itself = min(by_itself, decide(who.boundary, GET, thing, known, person))
    by_bucket = decide(tuple(rule for rule, hit in named if rule.allow and hit == YES) + denied, GET, thing, known, person)
    return max(by_itself, min(by_bucket, PERHAPS) if who.boundary is not None and who.kind == "role" else by_bucket)


def _opens_lock(who: Identity, bucket, see) -> int:
    """Files under a key of the owner's own also need the right to use this key. The key's own rules may give it as well."""
    for one in see.part("bucket_lock", bucket["Name"], **{"asked_for.Name": bucket["Name"]}):
        for rule in one["ServerSideEncryptionConfiguration.Rules"]:
            how = rule.maybe("ApplyServerSideEncryptionByDefault")
            key = how.maybe("KMSMasterKeyID") if how is not None else None
            if key and not key.endswith("alias/aws/s3"):
                return max(PERHAPS, may(who, "kms:Decrypt", key if key.startswith("arn:") else None))
    return YES


def readers(row, see) -> list[dict]:
    """One row for each identity that may read files of a bucket, and one for each stranger whom its rules let in."""
    bucket, own = row["Name"], see.one("who")["Account"]
    policy = see.part("bucket_rules", bucket, **{"asked_for.Name": bucket})
    hung = rules(policy[0]["Policy"], f"of the bucket {bucket}") if policy else ()
    out = []
    for who in _identities(see).values():
        if not (_wants(who, GET) or any(rule.allow and _acts(rule, GET) for rule in hung)):
            continue
        starts, odd = _key_starts(bucket, [*who.rules, *(who.boundary or ()), *hung])
        lock, said = _opens_lock(who, row, see), {}
        here = {"bucket": bucket, "kind": who.kind, "name": who.name, "denied": False, "why": "under conditions that were not followed" if lock == YES else "if it may use the key that locks the files"}
        for start in starts:
            sure, above = min(_reads(who, bucket, start, hung, own), lock), max(((len(s), level) for s, level in said.items() if start.startswith(s)), default=(0, NO))[1]
            said[start] = sure
            if sure < above:        # a folder inside that is shut
                out.append({**here, "start": start, "sure": YES, "denied": True})
            if sure and sure != above:
                out.append({**here, "start": start, "sure": sure})
        best = max(said.values())
        if odd and best == NO:
            out.append({**here, "start": "", "sure": PERHAPS, "why": "for single files, which were not followed"})
    return out + _strange_readers(row, hung, own, see)


def _strange_readers(row, hung: tuple[Rule, ...], own: str, see) -> list[dict]:
    """Whom else the bucket lets in: other accounts, services, a sign-in system. The switch RestrictPublicBuckets matters for an open policy only, and that is judged elsewhere."""
    found = set()
    for rule in hung:
        if not rule.allow or not _acts(rule, GET):
            continue
        for kind, name in rule.who:
            account = _account(name) if kind == "AWS" else ""
            if kind == "AWS" and account == own or name == "*" and _restricted(row, see):
                continue
            if name == "*" and not rule.conditions:
                continue            # open to the world, see `open`
            found.add("everybody under conditions that were not followed" if name == "*" else f"the account {account}" if account else f"the service {name}" if kind == "Service" else name.rpartition("/")[2])
    for one in see.part("bucket_acl", row["Name"], **{"asked_for.Name": row["Name"]}):
        for grant in one["Grants"]:
            if grant["Grantee"].maybe("URI") is None and grant["Grantee"].maybe("ID") != one["Owner.ID"]:
                found.add("another account in its access list")
    return [{"bucket": row["Name"], "start": "", "kind": "stranger", "name": name, "sure": PERHAPS, "denied": False, "why": "and nobody has read who that is"} for name in sorted(found)]


def _restricted(row, see) -> bool:
    return _switch(row, see, "RestrictPublicBuckets")


# ---- tables


def powers(row, see) -> dict | None:
    """One row for each user and each role: administrator or not, how sure, and by what."""
    if row["kind"] not in ("user", "role") or row["kind"] == "role" and row["Path"].startswith("/aws-service-role/"):
        return None
    who, strong = _identities(see)[row["Arn"]], _strong(see)
    sure, how = strong.get(row["Arn"], (NO, ""))
    openly = bool(sure) and how.startswith("all rights")
    more = [] if sure == YES else _ways(see)[row["Arn"]]
    for step in more:
        if not step.kind and step.sure > sure:
            sure, how, openly = step.sure, f"may become administrator: {step.text}", False
    taken, bare = (takers(see, factor).get(row["Arn"]) if sure != YES else None for factor in (True, False))
    needs_factor = sure == YES and openly and _needs_factor(who)
    return {"kind": row["kind"], "name": row["name"], "arn": row["Arn"], "sure": sure, "how": how, "openly": openly, "needs_factor": needs_factor, "changes": [step._asdict() for step in more if step.kind],
            "takes": [taken._asdict()] if taken else [], "takes_without_factor": [bare._asdict()] if bare else [],
            "commands": max(may(who, action) for action in ("ssm:SendCommand", "ssm:StartSession")) if sure != YES else NO}


class Trust(NamedTuple):
    sure: int
    kind: str       # AWS, Federated, Service, CanonicalUser
    name: str
    rule: Rule


def _trusts(row, **known: str | None) -> list[Trust]:
    """Whom a role lets in, one entry for each name and each rule."""
    out, denied = [], False
    facts = {**WITH_MFA, **{key.replace("__", ":"): value for key, value in known.items()}}
    for rule in rules(row["AssumeRolePolicyDocument"], f"of the role {row['name']}"):
        if not any(_acts(rule, action) for action in ("sts:assumerole", "sts:assumerolewithsaml", "sts:assumerolewithwebidentity")):
            continue
        if not rule.allow:
            denied = True
            continue
        if rule.but_who:
            out.append(Trust(_holds(rule, facts), "AWS", "*", rule))
        out += [Trust(_holds(rule, facts), kind, name, rule) for kind, name in ([] if rule.but_who else rule.who)]
    return [t._replace(sure=min(t.sure, PERHAPS)) for t in out] if denied else out


def trusts(row, see) -> list[dict]:
    """One row for each name that a role trusts."""
    if row["kind"] != "role" or row["Path"].startswith("/aws-service-role/"):
        return []
    own = see.one("who")["Account"]
    out = []
    for trust in _trusts(row):
        account = _account(trust.name) if trust.kind == "AWS" else ""
        kind = ("anybody" if trust.name == "*" else "own" if account == own else "removed" if not account else "foreign") if trust.kind == "AWS" else {"Federated": "sign-in system", "Service": "service"}.get(trust.kind, "unknown")
        out.append({"role": row["name"], "arn": row["Arn"], "kind": kind, "who": trust.name, "sure": trust.sure, "keys": [key for _, key, _ in trust.rule.conditions],
                    "limits": [[operator, key, *values] for operator, key, values in trust.rule.conditions]})
    return out


def _account(name: str) -> str:
    """The twelve digits in an ARN, or alone. Empty: an identity that was deleted, of which AWS keeps the number."""
    found = re.fullmatch(r"(\d{12})|arn:[a-z-]+:(?:iam|sts)::(\d{12}):.+", name)
    return (found[1] or found[2]) if found else ""


def public_grants(row, see) -> list[dict]:
    """What a bucket's own list (ACL) gives to everybody."""
    return [{"bucket": row["asked_for.Name"], "may": grant["Permission"]} for grant in row["Grants"] if (grant["Grantee"].maybe("URI") or "").endswith(("/global/AllUsers", "/global/AuthenticatedUsers"))]


def trail_state(row, see) -> list[dict]:
    """One row about the whole account: is there a trail that writes down changes in every region?"""
    seen = []
    for trail in see.some("trails"):
        state = {one["IsLogging"] for one in see.some("trail_status") if one["asked_for.TrailARN"] == trail["TrailARN"]}
        events = [one for one in see.some("trail_events") if one["asked_for.TrailARN"] == trail["TrailARN"]]
        if trail["IsMultiRegionTrail"] and state == {True} and events and _management(events[0]):
            return [{"good": True, "seen": trail["Name"]}]
        seen.append(f"{trail['Name']}: " + ("stopped" if state == {False} else "only one region" if not trail["IsMultiRegionTrail"] else "not all changes"))
    for name in ("trails", "trail_status", "trail_events"):
        see.all(name)       # no good one was seen: that only counts when every region was read
    return [{"good": False, "seen": some(seen) or "no trail"}]


def _management(events) -> bool:
    """Are changes to the account itself written down?"""
    plain = events.maybe("EventSelectors") or []
    if plain:
        return any(one["IncludeManagementEvents"] and one["ReadWriteType"] in ("All", "WriteOnly") for one in plain)
    for one in events["AdvancedEventSelectors"]:
        fields = {f["Field"]: f for f in one["FieldSelectors"]}
        if fields["eventCategory"].maybe("Equals") == ["Management"] and set(fields) <= {"eventCategory", "eventSource"}:
            return True
    return False


def guarded(row, see) -> dict:
    """One row for each region: is GuardDuty on?"""
    region = row["RegionName"]
    see.part("detectors", region)
    return {"region": region, "on": "ENABLED" in [one["Status"] for one in see.part("detector_state", region, **{"asked_for.asked_for.RegionName": region})]}


def key_ages(row, see) -> dict | None:
    """One row for each access key that works, with its age and the days since it was used."""
    if row["Status"] != "Active":
        return None
    used = see.part("key_used", row["AccessKeyId"], **{"asked_for.AccessKeyId": row["AccessKeyId"]})[0]["AccessKeyLastUsed"].maybe("LastUsedDate")
    made = _days(row["CreateDate"], see)
    return {"user": row["UserName"], "key": row["AccessKeyId"], "age": made, "idle": _days(used, see) if used else made}


def _days(text: str, see) -> int:
    try:
        return (dt.date.fromisoformat(see.one("target")["today"]) - dt.datetime.fromisoformat(text).date()).days
    except ValueError:
        raise NotProved("a date could not be read") from None


def reach_of_group(row, see) -> list[dict]:
    """One row for each rule of a security group and each port that matters, when the rule lets the whole world in."""
    out, region = [], _region(row)
    for rule in row["IpPermissions"]:
        wide = [one["CidrIp"] for one in rule["IpRanges"] if one["CidrIp"] != "0.0.0.0/0" and is_wide(one["CidrIp"]) or one["CidrIp"] in WORLD] + [one["CidrIpv6"] for one in rule["Ipv6Ranges"] if is_wide(one["CidrIpv6"])]
        ports = _ports(rule)[1]
        listed, why = _listed(rule, region, see) if ports else ([], "")
        wide += [net for net in listed if is_wide(net) or net in WORLD]
        out.append({"region": region, "group": row["GroupId"], "name": row["GroupName"], "from": wide, "ports": sorted(ports.values()) if wide or why else [], "unread": why})
    return out


def _listed(rule, region: str, see) -> tuple[list[str], str]:
    """The networks behind the prefix lists that a rule names, and why these may not be all. A list that nobody could read may hold the whole internet."""
    out, why = [], ""
    for name in [one["PrefixListId"] for one in rule["PrefixListIds"]]:
        try:
            known = any(one["PrefixListId"] == name for one in _regional(see, "prefix_lists", region))
            out += [one["Cidr"] for one in see.part("prefix_entries", name, **{"asked_for.PrefixListId": name})] if known else []
        except NotProved:
            known = False
        why = why if known else f"the prefix list {name} was not read"
    return out, why


def _in_the_open(card) -> list[str]:
    """Every address of a network card that the internet can reach. A card may hold more than one, each behind a private address of its own."""
    behind = [card.maybe("Association.PublicIp"), *(one.maybe("Association.PublicIp") for one in card["PrivateIpAddresses"]), *(one["Ipv6Address"] for one in card.maybe("Ipv6Addresses") or ())]
    return list(dict.fromkeys(address for address in behind if address))


SENSITIVE = {22: "SSH", 23: "Telnet", 111: "NFS", 135: "Windows administration", 139: "SMB", 389: "LDAP", 445: "SMB", 873: "rsync", 1433: "SQL Server", 1521: "Oracle", 2049: "NFS", 2375: "Docker", 2379: "etcd", 3306: "MySQL",
             3389: "Remote Desktop", 5432: "PostgreSQL", 5900: "VNC", 5985: "Windows administration", 5986: "Windows administration", 6379: "Redis", 6443: "Kubernetes", 9200: "Elasticsearch", 10250: "Kubernetes node", 11211: "memcached", 27017: "MongoDB"}


def _ports(rule) -> tuple[bool, dict[int, str]]:
    """Which of the ports that matter a rule opens. The first value: all protocols."""
    protocol = rule["IpProtocol"]
    if protocol == "-1":
        return True, SENSITIVE
    if protocol not in ("tcp", "6"):
        return False, {}
    return False, {port: name for port, name in SENSITIVE.items() if rule["FromPort"] <= port <= rule["ToPort"]}


# ---- facts


def _here(see) -> str:
    return see.one("target")["name"]


def _realm(see) -> str:
    return f"host:{_here(see)}"


def _region(row) -> str:
    return row["asked_for.RegionName"]


def _regional(see, name: str, region: str) -> list:
    """A list of one region. Whether another region refused does not matter for it."""
    return see.part(name, region, **{"asked_for.RegionName": region})


def _active_keys(see, user: str) -> list:
    return [one for one in see.part("keys", user, UserName=user) if one["Status"] == "Active"]


def _host_of(instance) -> str:
    return instance["InstanceId"]


def fact_host(row, see) -> dict:
    """The account itself is a system that holds others."""
    return {"host": _here(see), "names": [row["Account"]], "addresses": [], "own_accounts_only": True}


def fact_host_instance(row, see) -> dict | None:
    if row["State.Name"] == "terminated":
        return None
    names = [row.maybe("PrivateDnsName"), row.maybe("PublicDnsName")]
    addresses = [private["PrivateIpAddress"] for card in row["NetworkInterfaces"] for private in card["PrivateIpAddresses"]]
    return {"host": _host_of(row), "names": [name for name in names if name], "addresses": [*addresses, *([row["PublicIpAddress"]] if row.maybe("PublicIpAddress") else [])], "told": True}


def fact_host_efs(row, see) -> dict:
    name = row["FileSystemId"]
    return {"host": name, "names": [f"{name}.efs.{_region(row)}.amazonaws.com"], "addresses": [one["IpAddress"] for one in see.part("mount_points", name, FileSystemId=name)], "serves_files": True}


def fact_host_svm(row, see) -> dict:
    ends = [row.maybe(f"Endpoints.{name}") for name in ("Nfs", "Smb", "Management", "Iscsi")]
    ends = [end for end in ends if end is not None]
    return {"host": row["Name"], "names": sorted({end["DNSName"] for end in ends if end.maybe("DNSName")}), "addresses": sorted({a for end in ends for a in end.maybe("IpAddresses") or ()}), "serves_files": True}


def _other_fsx(row) -> bool:
    """FSx for ONTAP is told by its storage VMs. The other three kinds are one server each."""
    return row["FileSystemType"] in ("WINDOWS", "LUSTRE", "OPENZFS")


def fact_host_fsx(row, see) -> dict | None:
    if not _other_fsx(row):
        return None
    cards = [card for card in _regional(see, "cards", _region(row)) if card["NetworkInterfaceId"] in row["NetworkInterfaceIds"]]
    return {"host": row["FileSystemId"], "names": [row["DNSName"]], "addresses": [private["PrivateIpAddress"] for card in cards for private in card["PrivateIpAddresses"]], "serves_files": True}


def fact_account(row, see) -> dict:
    """A person or a program. Active: a password, or a key that works."""
    name = row["UserName"]
    return {"realm": _realm(see), "name": name, "active": bool(_active_keys(see, name)) or bool(see.part("passwords", name, **{"asked_for.UserName": name}))}


def fact_group(row, see) -> dict | None:
    """Groups, and roles: whoever may put on a role is in it."""
    if row["kind"] == "group":
        return {"realm": _realm(see), "name": row["name"]}
    return {"realm": _realm(see), "name": f"role/{row['name']}"} if row["kind"] == "role" and not row["Path"].startswith("/aws-service-role/") else None


def fact_member(row, see) -> list[dict]:
    return [{"realm": _realm(see), "group": group, "who": row["name"], "kind": "account"} for group in row["GroupList"]] if row["kind"] == "user" else []


def fact_member_role(row, see) -> list[dict]:
    """Who may put on a role: named in its trust, or the whole account is named and the own rights allow it."""
    here = {"realm": _realm(see), "group": f"role/{row['role']}"}
    if row["kind"] in ("service", "removed"):
        return []       # `runs` follows the computers that carry a role
    if row["kind"] != "own":
        text = {"anybody": "everybody with an AWS account may ask for this role", "foreign": f"the account {_account(row['who'])} decides who gets it", "sign-in system": f"{row['who'].rpartition('/')[2]} decides who gets it"}
        return [{**here, "gap": text.get(row["kind"], "it trusts something unknown")}]
    out, perhaps = [], []
    role = see.one("details", kind="role", Arn=row["arn"])
    for arn, who in _identities(see).items():
        if arn != row["arn"] and (sure := _puts_on(who, role)[0]):
            entry = {**here, "who": who.name if who.kind == "user" else f"role/{who.name}", "kind": "account" if who.kind == "user" else "group"}
            (out if sure == YES else perhaps).append(entry)
    if perhaps:
        out.append({**here, "gap": f"{some([one['who'] for one in perhaps])} may put it on under conditions that were not followed"})
    return out


def _as_named(row) -> tuple[str, str]:
    return (row["name"], "account") if row["kind"] == "user" else (f"role/{row['name']}", "group")


def fact_admin(row, see) -> dict | None:
    if row["sure"] == NO:
        return None
    who, kind = _as_named(row)
    if row["sure"] == PERHAPS:
        return {"system": _here(see), "gap": f"{who}: {row['how']}, under conditions that were not followed"}
    return {"system": _here(see), "who": who, "kind": kind, "how": row["how"], "second_factor": row["needs_factor"] or row["kind"] == "user" and _asks_twice(row["name"], see)}


def _asks_twice(user: str, see) -> bool:
    """AWS asks for the second factor at the console when there is one. An access key never needs one by itself."""
    return not _active_keys(see, user) and bool(see.part("factors", user, UserName=user))


def fact_may_change(row, see) -> list[dict]:
    """Somebody who can put himself, or a key of his own, into the place of an administrator."""
    who, kind = _as_named(row)
    out = []
    for step in row["changes"]:
        here = {"realm": _realm(see), "who": who, "kind": kind, "how": step["text"], "what": "password" if step["kind"] == "user" else "group", "name": f"role/{step['name']}" if step["kind"] == "role" else step["name"]}
        out.append(here if step["sure"] == YES else {**here, "gap": f"{who} has {step['text']} on {step['name']} under conditions that were not followed"})
    return out


def fact_runs(row, see) -> dict | None:
    """Whoever holds the account holds its virtual machines."""
    return None if row["State.Name"] == "terminated" else {"system": _here(see), "kind": "hypervisor", "hosts": [_host_of(row)]}


def fact_runs_efs(row, see) -> dict:
    return {"system": _here(see), "kind": "storage", "hosts": [row["FileSystemId"]]}


def fact_runs_svm(row, see) -> dict:
    return {"system": _here(see), "kind": "storage", "hosts": [row["Name"]]}


def fact_runs_fsx(row, see) -> dict | None:
    return {"system": _here(see), "kind": "storage", "hosts": [row["FileSystemId"]]} if _other_fsx(row) else None


def fact_runs_bucket(row, see) -> dict:
    return {"system": _here(see), "kind": "storage", "places": [f"s3:/{row['Name']}"]}


def fact_host_s3(row, see) -> dict:
    """All buckets of the world have one name space, so they lie on one server for `reach`."""
    return {"host": "s3", "names": [], "addresses": [], "serves_files": True}


def fact_volume_bucket(row, see) -> dict:
    return {"place": f"s3:/{row['Name']}", "export": None, "snapshots_visible": False, "list_decides": True}


def fact_share_bucket(row, see) -> dict:
    """Who may read files of a bucket, by the own rights and by the rules of the bucket."""
    here = {"server": "s3", "share": row["bucket"], "place": f"s3:/{row['bucket']}/{row['start']}", "over": "S3", "allow": not row["denied"], "may": "read", "realm": _realm(see)}
    if row["kind"] == "stranger":
        return {**here, "gap": f"its rules let in {row['name']}, {row['why']}"}
    who, kind = _as_named(row)
    return {**here, "who": who, "kind": kind, **({} if row["sure"] == YES else {"gap": f"{who} may read it {row['why']}"})}


def fact_runs_bucket_role(row, see) -> dict | None:
    """Every program on a machine gets the key of the machine's role from the metadata service, and with it the buckets of the role."""
    profile = row.maybe("IamInstanceProfile.Arn")
    if not profile or row["State.Name"] == "terminated" or row["MetadataOptions.HttpEndpoint"] == "disabled":
        return None
    roles = [one["name"] for one in see.all("details", kind="role") if any(p["Arn"] == profile for p in one["InstanceProfileList"])]
    roles = _onward(roles, see)
    places = [f"s3:/{one['bucket']}/{one['start']}" for one in see.all("readers", kind="role", sure=YES, denied=False) if one["name"] in roles]
    return {"system": _host_of(row), "kind": "storage", "places": sorted(set(places)), "by_anybody_there": True} if places else None


def fact_runs_back(row, see) -> dict | None:
    """A machine that carries the role of an administrator rules the account: its root can take the role's key at any time."""
    profile = row.maybe("IamInstanceProfile.Arn")
    if not profile or row["State.Name"] == "terminated":
        return None
    roles = [one["name"] for one in see.all("details", kind="role") if any(p["Arn"] == profile for p in one["InstanceProfileList"])]
    sure = max((step for one in see.all("powers", kind="role") if one["name"] in roles for step in (one["sure"], *(way["sure"] for way in one["takes"]))), default=NO)
    here = {"system": _host_of(row), "kind": "configuration", "hosts": [_here(see)]}
    return None if not sure else here if sure == YES else {**here, "gap": f"its role {some(roles)} may rule the account {_here(see)}"}


def fact_admin_instance(row, see) -> dict | None:
    """Commands through the Systems Manager run as root. Whether its agent answers there was not asked."""
    if row["State.Name"] == "terminated" or not row.maybe("IamInstanceProfile.Arn"):
        return None
    names = [_as_named(one)[0] for one in see.all("powers") if one["commands"]]
    return {"system": _host_of(row), "gap": f"{some(names)} of the account {_here(see)} may run commands as root through AWS Systems Manager"} if names else None


def fact_volume(row, see) -> dict:
    return {"place": f"{row['FileSystemId']}:/", "export": "mount", "encrypted": row["Encrypted"], "snapshots_visible": False}


def fact_volume_ontap(row, see) -> dict | None:
    """Which clients and shares it has is a question to ONTAP itself."""
    path = row.maybe("OntapConfiguration.JunctionPath")
    if not path:
        return None
    svm = see.one("svms", StorageVirtualMachineId=row["OntapConfiguration.StorageVirtualMachineId"])["Name"]
    return {"place": f"{svm}:{path}", "known_as": f"{svm}:{row['Name']}"}


def fact_volume_zfs(row, see) -> dict | None:
    if row["VolumeType"] != "OPENZFS":
        return None
    place = f"{row['FileSystemId']}:/{row['OpenZFSConfiguration.VolumePath'].strip('/')}"
    return {"place": place, "export": row["VolumeId"], "snapshots_visible": any("crossmnt" in one["Options"] for one in _zfs_clients(row))}


def _zfs_clients(row) -> list:
    return [one for export in row["OpenZFSConfiguration.NfsExports"] for one in export["ClientConfigurations"]]


def fact_export_zfs(row, see) -> list[dict]:
    """Its lists of clients follow exports(5): the nearest entry counts, a single address before a network, and * at the end."""
    if row["VolumeType"] != "OPENZFS":
        return []
    out = []
    for order, one in enumerate(sorted(_zfs_clients(row), key=lambda one: -_nearness(one["Clients"])), 1):
        kinds = [option.removeprefix("sec=").split(":") for option in one["Options"] if option.startswith("sec=")]
        sec = kinds[0] if kinds else ["sys"]
        out.append({"server": row["FileSystemId"], "export": row["VolumeId"], "order": order, "clients": [one["Clients"]], "read": sec, "write": sec if "rw" in one["Options"] else ["never"], "root": "no_root_squash" in one["Options"]})
    return out


def _nearness(client: str) -> int:
    if client == "*":
        return -1
    try:
        return ipaddress.ip_network(client, strict=False).prefixlen
    except ValueError:
        raise NotProved("a client is neither an address nor a network") from None


def fact_share(row, see) -> dict | None:
    """AWS knows nothing of the shares inside. A question that stays open is better than silence."""
    return {"server": row["FileSystemId"], "gap": "AWS does not show the shares of a Windows file server"} if row["FileSystemType"] == "WINDOWS" else None


def _strangers(row, see) -> dict[str, int]:
    """What a computer without an AWS identity may do with an EFS file system. Without a policy: everything."""
    found = see.part("efs_policy", row["FileSystemId"], FileSystemId=row["FileSystemId"])
    if not found:
        return {"read": YES, "write": YES, "root": YES}
    here = rules(found[0]["Policy"], f"of {row['FileSystemId']}")
    open_ = tuple(rule for rule in here if (("AWS", "*") in rule.who) != rule.but_who)
    known = {"aws:securetransport": "true", "elasticfilesystem:accessedviamounttarget": "true"}
    return {name: decide(open_, f"elasticfilesystem:{action}", row["FileSystemArn"], known) for name, action in (("read", "ClientMount"), ("write", "ClientWrite"), ("root", "ClientRootAccess"))}


def _clients(group_ids: list[str], region: str, see) -> tuple[list[str], str]:
    """Addresses that security groups let in at the NFS port, and why these may not be all."""
    out, why = [], ""
    for group in _regional(see, "security_groups", region):
        if group["GroupId"] not in group_ids:
            continue
        for rule in group["IpPermissions"]:
            if 2049 not in _ports(rule)[1]:
                continue
            out += [one["CidrIp"] for one in rule["IpRanges"]] + [one["CidrIpv6"] for one in rule["Ipv6Ranges"]]
            listed, unread = _listed(rule, region, see)
            out, why = out + listed, unread or why
            for pair in rule["UserIdGroupPairs"]:
                cards = [card for card in _regional(see, "cards", region) if any(one["GroupId"] == pair["GroupId"] for one in card["Groups"])]
                out += [private["PrivateIpAddress"] for card in cards for private in card["PrivateIpAddresses"]]
                if pair["UserId"] != see.one("who")["Account"]:
                    why = "a rule names a group of another account"
    return list(dict.fromkeys(out)), why


def fact_export(row, see) -> list[dict]:
    """EFS believes the number that a client computer says. Who gets to it is decided by the security groups of its mount points."""
    here = {"server": row["FileSystemId"], "export": "mount", "order": 1}
    points = [one["NetworkInterfaceId"] for one in see.part("mount_points", row["FileSystemId"], FileSystemId=row["FileSystemId"])]
    can = _strangers(row, see)
    if can["read"] != YES:
        return [{**here, "gap": "its policy asks for an AWS identity or sets conditions, and these were not followed"}]
    cards = [card for card in _regional(see, "cards", _region(row)) if card["NetworkInterfaceId"] in points]
    if len(cards) != len(points):
        raise NotProved("the network card of a mount point was not in the answer")
    groups = [group["GroupId"] for card in cards for group in card["Groups"]]
    clients, why = _clients(groups, _region(row), see)
    out = [{**here, "clients": clients, "read": ["sys"] if clients else ["never"], "write": ["sys"] if clients and can["write"] else ["never"], "root": bool(clients and can["root"])}]
    return [*out, {**here, "gap": why}] if why else out


def fact_copy(row, see) -> dict | None:
    if row["ResourceType"] != "EFS":
        return None
    vault = (row.maybe("LastBackupVaultArn") or "").rpartition(":")[2] or "a vault"
    return {"place": f"{row['ResourceArn'].rpartition('/')[2]}:/", "kind": "backup", "to": vault, "gap": f"a backup lies in {vault}. Who may restore it, besides the administrators of the account, was not followed"}


def fact_open(row, see) -> dict | None:
    """A bucket that answers the whole world."""
    open_ = _public(row, see)
    return {"host": "s3", "port": 443, "service": f"the bucket {row['Name']}", "gives": "files", "seen": open_, "places": [f"s3:/{row['Name']}"]} if open_ else None


def fact_asked(row, see) -> list[dict]:
    """Which kinds of ways were looked at, for the account and for the servers inside it. Machines are asked by themselves."""
    def state(way: str, about: str, *names: str) -> dict:
        try:
            for name in names:
                see.all(name)
        except NotProved as error:
            return {"way": way, "about": about, "state": "no", "why": str(error)}
        return {"way": way, "about": about, "state": "asked" if names else "none"}

    here = _here(see)
    buckets = [state("smb", "s3", "readers"), state("storage_admin", "s3", "powers"), *(state(way, "s3") for way in ("nfs", "snapshot", "sudo_keys", "client_root", "job"))] if see.some("buckets") else []
    if buckets and not see.some("readers"):
        buckets[0]["state"] = "none" if buckets[0]["state"] == "asked" else "no"
    out = [*buckets, state("storage_admin", here, "powers"), state("hypervisor", here, "powers", "instances"), state("account_change", here, "powers"), state("backup", here, "powers", "protected")]
    out += [state(way, here) for way in ("nfs", "smb", "snapshot", "sudo_keys", "client_root", "job", "management_controller")]
    for one in see.some("efs"):
        name = one["FileSystemId"]
        try:
            fact_export(one, see)
            out.append({"way": "nfs", "about": name, "state": "asked"})
        except NotProved as error:
            out.append({"way": "nfs", "about": name, "state": "no", "why": str(error)})
        out += [state("storage_admin", name, "powers"), state("backup", name, "protected"), *(state(way, name) for way in ("smb", "snapshot", "sudo_keys", "job"))]
    return out


# ---- checks: people and administrators


def aws_root_key(row, see) -> Judged:
    return Judged(row["AccountAccessKeysPresent"] == 0, "no key" if row["AccountAccessKeysPresent"] == 0 else "the root user has an access key")


def aws_root_factor(row, see) -> Judged:
    password = row.maybe("AccountPasswordPresent")
    if row["AccountMFAEnabled"] == 1:
        return Judged(True, "a second factor is asked for")
    if password == 0:
        return Judged(True, "the root user has no password")
    return Judged(False, "a password alone opens the root user")


def aws_person_factor(row, see) -> Judged:
    name = row["asked_for.UserName"]
    found = see.part("factors", name, UserName=name)
    return Judged(bool(found), "has a second factor" if found else "a password alone is enough")


def aws_key_old(row, see) -> Judged:
    good = row["age"] <= 365 and row["idle"] <= 90
    return Judged(good, f"{row['age']} days old, last used {row['idle']} days ago")


def aws_person_unused(row, see) -> Judged | None:
    """Only people with a password. Keys have a check of their own."""
    name = row["UserName"]
    made = [one["LoginProfile.CreateDate"] for one in see.part("passwords", name, **{"asked_for.UserName": name})]
    if not made:
        return None
    used = row.maybe("PasswordLastUsed")
    days = min(_days(when, see) for when in (used, made[0]) if when)
    return Judged(days <= 90, f"signed in {days} days ago" if used else f"never signed in, password set {days} days ago")


def aws_admin_key(row, see) -> Judged | None:
    if row["kind"] != "user" or row["sure"] == NO and not row["takes"]:
        return None
    keys = _active_keys(see, row["name"])
    if keys and row["sure"] != YES and (way := next(iter(row["takes_without_factor"]), None)):
        if way["sure"] == YES:
            return Judged(False, f"{len(keys)} access key{'s' * (len(keys) > 1)}, {way['text']}, and nobody asks for a second factor")
        raise NotProved(f"{row['name']}: {way['text']}, under conditions that were not followed")
    if not keys or row["needs_factor"] or row["sure"] == NO:
        return Judged(True, "no key that works by itself")
    if row["sure"] == PERHAPS:
        raise NotProved(f"{row['name']}: {row['how']}, under conditions that were not followed")
    return Judged(False, f"{len(keys)} access key{'s' * (len(keys) > 1)}, {row['how']}")


def aws_admin_hidden(row, see) -> Judged:
    """Somebody who is no administrator by name and can become one."""
    ways = [row["how"]] if row["sure"] == YES and not row["openly"] else []
    ways += [f"{step['text']} on the {step['kind']} {step['name']}" for step in row["changes"] if step["sure"] == YES]
    taken = row["takes"][0] if row["takes"] else None
    if taken and not taken["named"] and taken["sure"] == YES:
        ways.append(taken["text"])
    if ways:
        return Judged(False, some(ways))
    if taken and not taken["named"]:
        raise NotProved(f"{taken['text']}, under conditions that were not followed")
    if row["sure"] == PERHAPS or row["changes"]:
        raise NotProved("there is a way to all rights, under conditions that were not followed: " + (row["how"] or row["changes"][0]["text"]))
    return Judged(True, "administrator by name" if row["openly"] else f"{taken['text']}, and its rules name it" if taken else "no known way to all rights")


# ---- checks: trust


OUR_OWN = ("aws:principalorgid", "aws:principalorgpaths", "aws:principalaccount", "aws:sourceaccount", "aws:principalarn", "aws:sourcearn", "aws:sourceorgid")


def _names_ours(limit: list[str]) -> bool:
    """A condition that really names somebody. `arn:aws:iam::*:role/deploy` fits a role that anybody makes in an account of their own, and
    `ForAllValues` also fits when the request does not carry the value at all."""
    operator, key, *values = limit
    how, _, bare = operator.rpartition(":")
    if how == "ForAllValues" or bare not in ("StringEquals", "StringEqualsIgnoreCase", "ArnEquals", "ArnLike", "StringLike"):
        return False
    whose = [value.split(":")[4] if value.count(":") > 4 else value.split("/")[0] if key.endswith("paths") else value for value in values]      # the account of an ARN, the organization of a path
    return bool(whose) and not any("*" in one or "?" in one for one in whose)


def aws_trust_anybody(row, see) -> Judged | None:
    if row["kind"] not in ("anybody", "own", "foreign"):
        return None
    if row["kind"] != "anybody":
        return Judged(True, "named accounts")
    if not row["keys"]:
        return Judged(False, "every AWS account may use it")
    if any(limit[1] in OUR_OWN and _names_ours(limit) for limit in row["limits"]):
        return Judged(True, f"limited by {row['keys'][0]}")
    raise NotProved(f"everybody, limited only by {some(row['keys'])}")


def aws_trust_foreign(row, see) -> Judged | None:
    if row["kind"] not in ("foreign", "own"):
        return None
    if row["kind"] == "own":
        return Judged(True, "this account")
    limits = [limit[1] for limit in row["limits"] if limit[1] in ("sts:externalid", *OUR_OWN) and _names_ours(limit) or limit[0] == "Bool" and limit[1:] == ["aws:multifactorauthpresent", "true"]]
    return Judged(bool(limits), f"{_account(row['who'])}, limited by {some(limits)}" if limits else f"the account {_account(row['who'])}, without a condition that names anybody")


SIGN_IN_OF_ALL = ("token.actions.githubusercontent.com", "gitlab.com", "app.terraform.io", "agent.buildkite.com", "oidc.circleci.com", "accounts.google.com", "cognito-identity.amazonaws.com")


def aws_trust_token(row, see) -> Judged | None:
    """A sign-in system that serves the whole world has to be told which project may come."""
    if row["kind"] != "sign-in system" or ":saml-provider/" in row["who"]:
        return None
    issuer = row["who"].partition(":oidc-provider/")[2] or row["who"]
    subjects = [limit for limit in row["limits"] if limit[1].startswith(issuer.lower() + ":") and limit[1].rpartition(":")[2] not in ("aud", "iss")]
    if not subjects:
        if issuer in SIGN_IN_OF_ALL or issuer.startswith("oidc.circleci.com"):
            return Judged(False, f"everybody at {issuer} may use it")
        raise NotProved(f"{issuer} signs tokens for somebody, and no condition says for whom")
    named = []
    for operator, key, *values in subjects:
        bare = operator.rpartition(":")[2]
        if bare == "Null" or "Not" in bare:
            continue        # this does not say who may come
        wide = [v for v in values if v.startswith("*") or re.fullmatch(r"repo:[^/]*\*.*|[^:]*:?\*", v)]      # `repo:acme*` also fits the project acme-evil/x
        if operator.startswith("ForAllValues") or bare.endswith("IfExists") or wide and "Like" in bare:
            return Judged(False, f"{key} may be {some(wide or values)}" if wide else f"{operator} lets a token without {key} in")
        named.append(some(values))
    if not named:
        raise NotProved(f"no condition says who may come from {issuer}")
    return Judged(True, f"only {named[0]}")


# ---- checks: open to the world


def _switch(row, see, name: str) -> bool:
    """A switch of the account counts for every bucket. Without a setting it is off."""
    own = see.part("bucket_block", row["Name"], **{"asked_for.Name": row["Name"]})
    return any(one[name] for one in [*see.all("account_block"), *own])


def _public(row, see) -> str:
    """How a bucket lets strangers in, or an empty text."""
    policy = see.part("bucket_policy", row["Name"], **{"asked_for.Name": row["Name"]})
    if policy and policy[0]["PolicyStatus.IsPublic"] and not _switch(row, see, "RestrictPublicBuckets"):
        return "its policy lets everybody in"
    grants = see.part("public_grants", row["Name"], bucket=row["Name"])
    if grants and not _switch(row, see, "IgnorePublicAcls"):
        return f"its access list gives everybody {some([one['may'] for one in grants])}"
    return ""


def aws_bucket_public(row, see) -> Judged:
    open_ = _public(row, see)
    return Judged(not open_, open_ or "strangers are kept out")


def aws_snapshot_public(row, see) -> Judged:
    state = [one["State"] for one in _regional(see, "snapshot_block", _region(row))]
    return Judged(state == ["block-all-sharing"], "shared with everybody, but the region blocks that" if state == ["block-all-sharing"] else "everybody may copy this disk")


def aws_image_public(row, see) -> Judged:
    return Judged(not row["Public"], "everybody may start this image" if row["Public"] else "not public")


def _restore(attributes) -> list[str]:
    return [value for one in attributes if one["AttributeName"] == "restore" for value in one["AttributeValues"]]


def aws_db_snapshot_public(row, see) -> Judged:
    open_ = "all" in _restore(row["DBSnapshotAttributes"])
    return Judged(not open_, "everybody may restore this database" if open_ else "not public")


def aws_db_cluster_snapshot_public(row, see) -> Judged:
    open_ = "all" in _restore(row["DBClusterSnapshotAttributes"])
    return Judged(not open_, "everybody may restore this database" if open_ else "not public")


def aws_port_open(row, see) -> Judged:
    if not row["ports"]:
        return Judged(True, "no port that matters is open to the world")
    cards = [card for card in _regional(see, "cards", row["region"]) if any(one["GroupId"] == row["group"] for one in card["Groups"])]
    public = [address for card in cards for address in _in_the_open(card)]
    if public and not row["from"]:
        raise NotProved(row["unread"])
    what = f"{some(sorted(set(row['ports'])))} from {some(row['from']) or 'a list that was not read'}"
    return Judged(not public, f"{what} at {some(public)}" if public else f"{what}, but nothing with a public address uses it")


def aws_db_public(row, see) -> Judged:
    if not row["PubliclyAccessible"]:
        return Judged(True, "no public address")
    port, groups = row["Endpoint.Port"], [one["VpcSecurityGroupId"] for one in row["VpcSecurityGroups"]]
    unread = ""
    for group in _regional(see, "security_groups", _region(row)):
        for rule in group["IpPermissions"] if group["GroupId"] in groups else ():
            if rule["IpProtocol"] == "-1" or rule["IpProtocol"] == "tcp" and rule["FromPort"] <= port <= rule["ToPort"]:
                if any(is_wide(one["CidrIp"]) for one in rule["IpRanges"]) or any(is_wide(one["CidrIpv6"]) for one in rule["Ipv6Ranges"]):
                    return Judged(False, f"port {port} is open to the internet")
                listed, why = _listed(rule, _region(row), see)
                if any(is_wide(net) for net in listed):
                    return Judged(False, f"port {port} is open to the internet")
                unread = unread or why
    if unread:
        raise NotProved(unread)
    return Judged(True, "a public address, open to named networks only")


def aws_kms_everybody(row, see) -> Judged:
    """A condition that names an account is a limit. AWS writes its own keys that way."""
    perhaps = ""
    for rule in rules(row["Policy"], "of the key"):
        if not rule.allow or (("AWS", "*") in rule.who) == rule.but_who or not any(_acts(rule, f"kms:{action}") for action in ("decrypt", "creategrant", "putkeypolicy", "generatedatakey")):
            continue
        if not rule.conditions:
            return Judged(False, "every AWS account may use it")
        if not any(key in ("kms:calleraccount", *OUR_OWN) and _names_ours([op, key, *values]) for op, key, values in rule.conditions):
            perhaps = some([key for _, key, _ in rule.conditions])
    if perhaps:
        raise NotProved(f"everybody, limited only by {perhaps}")
    return Judged(True, "named accounts only")


def aws_function_url(row, see) -> Judged:
    return Judged(row["AuthType"] == "AWS_IAM", "asks for an AWS identity" if row["AuthType"] == "AWS_IAM" else f"{row['FunctionUrl']} asks for no login")


def aws_eks_public(row, see) -> Judged:
    network = row["resourcesVpcConfig"]
    if not network["endpointPublicAccess"]:
        return Judged(True, "private")
    wide = [net for net in network["publicAccessCidrs"] if is_wide(net)]
    return Judged(not wide, f"its API answers {some(wide)}" if wide else "named networks only")


def aws_efs_root(row, see) -> Judged:
    can = _strangers(row, see)
    if can["root"] == YES or can["read"] == YES and can["root"]:
        return Judged(False, "root on every computer that gets to it is root on the files")
    if can["root"]:
        raise NotProved("its policy has conditions that were not followed")
    return Judged(True, "root of a computer is not trusted")


# ---- checks: machines, logs, encryption, backups


def aws_instance_metadata(row, see) -> Judged | None:
    if row["State.Name"] == "terminated":
        return None
    profile = row.maybe("IamInstanceProfile.Arn")
    if row["MetadataOptions.HttpEndpoint"] == "disabled" or row["MetadataOptions.HttpTokens"] == "required":
        return Judged(True, "a session is needed")
    return Judged(not profile, "version 1 answers and hands out the keys of its role" if profile else "version 1 answers, but there is no role to steal")


def aws_trail(row, see) -> Judged:
    return Judged(row["good"], row["seen"])


def aws_guard(row, see) -> Judged:
    return Judged(row["on"], "on" if row["on"] else "off")


def aws_disk_plain(row, see) -> Judged:
    return Judged(row["EbsEncryptionByDefault"], "on" if row["EbsEncryptionByDefault"] else "new disks are not encrypted")


def aws_db_plain(row, see) -> Judged:
    return Judged(row["StorageEncrypted"], "encrypted" if row["StorageEncrypted"] else "not encrypted")


def aws_efs_plain(row, see) -> Judged:
    return Judged(row["Encrypted"], "encrypted" if row["Encrypted"] else "not encrypted")


def aws_vault_lock(row, see) -> Judged | None:
    if not row["NumberOfRecoveryPoints"]:
        return None
    locked = row.maybe("Locked") is True or row["VaultType"] == "LOGICALLY_AIR_GAPPED_BACKUP_VAULT"
    return Judged(locked, "locked" if locked else f"{row['NumberOfRecoveryPoints']} backups that an administrator of this account can delete")
