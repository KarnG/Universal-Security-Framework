"""The directory: sudo rules beside their options for all, and a lock after wrong passwords that nobody has seen."""

from __future__ import annotations

from pathlib import Path

import pytest

from usvaf import cases
from usvaf.judging import Bench, functions_of
from usvaf.manifest import load
from usvaf.truth import FAIL, NOT_PROVED, PASS, REAL, Opinion, decide

ADAPTER = load(Path(__file__).resolve().parent.parent / "checks" / "ldap")
FUNCTIONS, HEALTHY, BASE = functions_of(ADAPTER.source), ADAPTER.cases["healthy"], "dc=corp,dc=example"


def said(check: str, **texts) -> str:
    texts = {name: {BASE: text} if name in ("sudoers", "policies") else text for name, text in texts.items()}
    found = Bench(ADAPTER, FUNCTIONS, cases.target_of(ADAPTER), cases.answers_of(ADAPTER, FUNCTIONS, {**HEALTHY, **texts})).judge(check)["checks"][check]
    return decide([Opinion(*one) for one in found["opinions"]], found["gaps"], grade=REAL, empty=ADAPTER.checks[check].get("empty", ""), shown=found["shown"]).verdict


def role(name: str, **more) -> str:
    values = {"sudoUser": "%admins", "sudoHost": "ALL", "sudoCommand": "ALL"} | more
    return "\n".join([f"dn: cn={name},ou=sudo,{BASE}", f"cn: {name}", *(f"{key}: {one}" for key, value in values.items() for one in ([value] if isinstance(value, str) else value))]) + "\n"


def defaults(*options: str) -> str:
    return "\n" + role("defaults", sudoUser=[], sudoHost=[], sudoCommand=[], sudoOption=list(options))


@pytest.mark.parametrize("rules, want", [
    (role("a"), PASS), (role("a") + defaults("!authenticate"), FAIL), (role("a", sudoOption="authenticate") + defaults("!authenticate"), PASS), (role("a", sudoOption="!authenticate") + defaults("authenticate"), FAIL),
    (role("a", sudoCommand="/usr/bin/uptime") + defaults("!authenticate"), PASS), (role("a", sudoCommand="/usr/bin/vim") + defaults("!authenticate"), FAIL), (role("a", sudoCommand="/opt/practice/tool") + defaults("! authenticate"), NOT_PROVED),
    (role("a") + defaults("exempt_group=admins"), FAIL), (role("a") + defaults("exempt_group = staff"), NOT_PROVED), (role("a") + defaults("!lecture"), PASS)])
def test_passwords_in_rules_and_defaults(rules, want):
    assert said("LDAP-SUDO-NO-PASSWORD", sudoers=rules) == want


@pytest.mark.parametrize("command, want", [
    ("/bin/bash", FAIL), ("/usr/bin/python3", FAIL), ("/usr/bin/*", FAIL), ("/bin/cat", FAIL), ("sha256:AbC= /bin/sh", FAIL), (["ALL", "!/bin/sh"], FAIL), (["ALL", "!ALL"], PASS), ("/opt/practice/tool", NOT_PROVED), ("/usr/bin/systemctl restart nginx", PASS), ([], PASS)])
def test_what_everybody_may_run(command, want):
    assert said("LDAP-SUDO-EVERYBODY", sudoers=role("a", sudoUser="ALL", sudoCommand=command)) == want
    assert said("LDAP-SUDO-EVERYBODY", sudoers=role("a", sudoCommand=command)) == PASS
    if "ALL" not in command:
        assert said("LDAP-SUDO-WAY-OUT", sudoers=role("a", sudoCommand=command)) == want


def test_a_directory_without_a_lock():
    """The controls are those of slapd 2.6.10, once with ppolicy and once without."""
    without = HEALTHY["server"].replace("supportedControl: 1.3.6.1.4.1.42.2.27.8.5.1\n", "")
    assert said("LDAP-LOCKOUT", policies="") == NOT_PROVED              # the server knows policies and shows none
    assert said("LDAP-LOCKOUT", policies="", server=without) == FAIL
    assert said("LDAP-LOCKOUT", server=without) == FAIL                 # an entry that no program reads locks nobody
    assert said("LDAP-LOCKOUT", policies="", server=without.replace("OpenLDAProotDSE", "extensibleObject")) == NOT_PROVED
    assert said("LDAP-LOCKOUT", policies="", server="dn: \nobjectClass: OpenLDAProotDSE\n") == NOT_PROVED      # the list of controls was hidden
    assert said("LDAP-LOCKOUT") == PASS
