"""How a Linux server says who can sign in at all: a password that is locked, keys, and everything that asks somebody else."""

import pytest

from usvaf import cases, engine
from usvaf.judging import Bench, functions_of

LINUX = engine.adapters()["linux"]
FUNCTIONS = functions_of(LINUX.source)
DENIED = {"state": "failed", "code": 1, "bodies": [""], "why": "refused"}


def facts(table, without=(), **texts):
    healthy = LINUX.cases["healthy"]
    answers = cases.answers_of(LINUX, FUNCTIONS, {**healthy, **{name: text(healthy[name]) if callable(text) else text for name, text in texts.items()}})
    for name in without:
        answers[name] = {line: DENIED for line in answers[name]} if isinstance(answers[name], dict) else DENIED
    return [row for name, row in Bench(LINUX, FUNCTIONS, cases.target_of(LINUX), answers).judge()["facts"] if name == table]


def password(who="mara", **more):
    return next(row["password"] for row in facts("account", **more) if row["name"] == who)


def test_a_locked_password_opens_nothing_and_any_other_does():
    assert password("mara") == "no" and password("jonas") == "yes"
    assert password("mara", passwords=lambda text: text.replace("mara L", "mara NP")) == "yes"          # no password at all lets everybody in


def test_red_hat_is_asked_for_one_account_after_the_other():
    assert password("mara", without=["passwords"]) == "no" and password("jonas", without=["passwords"]) == "yes"


@pytest.mark.parametrize("more", [
    {"without": ["passwords", "password"]}, {"without": ["pam"]}, {"without": ["company"], "pam": lambda text: text + "auth sufficient pam_sss.so\n"},
    {"pam": ""}, {"pam": lambda text: text + "auth sufficient pam_krb5.so\n"}, {"pam": lambda text: text + "auth sufficient pam_nobody_knows_it.so\n"},
    {"pam": lambda text: text + "auth sufficient pam_sss.so forward_pass\n", "company": "/etc/sssd/sssd.conf\n"},
    {"passwords": lambda text: text.replace("mara L", "mara X")}, {"passwords": lambda text: text + "mara P 2026-12-25 0 99999 7 -1\n"},
], ids=["no list", "no PAM", "sssd or not", "PAM says nothing", "Kerberos", "strange module", "sssd", "odd word", "twice"])
def test_what_was_not_read_or_asks_somebody_else_is_never_no(more):
    assert password("mara", **more) == "unknown"


def test_sssd_without_its_settings_knows_nobody():
    assert password("mara", pam=lambda text: text + "auth sufficient pam_sss.so forward_pass\n") == "no"


@pytest.mark.parametrize("old,new,word", [
    ("trustedusercakeys none", "trustedusercakeys /etc/ssh/ca.pub", "a certificate"), ("authorizedkeyscommand none", "authorizedkeyscommand /usr/bin/keys", "a command"),
    (".ssh/authorized_keys", "/etc/keys/%u .ssh/authorized_keys", "another place"), ("", "", None)])
def test_other_ways_to_sign_in_are_named(old, new, word):
    said = {row.get("elsewhere") for row in facts("ssh_rule", sshd=lambda text: text.replace(old, new, 1) if old else text)}
    assert said == {None} if word is None else all(word in one for one in said)


@pytest.mark.parametrize("more,word", [({"company": "/etc/krb5.keytab\n"}, "a Kerberos ticket"), ({"without": ["company"]}, "a Kerberos ticket"), ({}, None)])
def test_kerberos_counts_when_the_server_has_a_key_or_nobody_could_look(more, word):
    allowed = lambda text: "gssapiauthentication yes\n" + "".join(line + "\n" for line in text.splitlines() if "gssapiauthentication" not in line)  # noqa: E731
    assert {row.get("elsewhere") for row in facts("ssh_rule", sshd=allowed, **more)} == {word}
