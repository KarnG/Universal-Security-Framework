"""Linux: what looks harmless and is not, and its honest twin beside it. The sudo rules went through the real cvtsudoers 1.9.15."""

from __future__ import annotations

import json
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

import pytest

from usvaf import cases
from usvaf.judging import Bench, functions_of
from usvaf.manifest import load
from usvaf.reach import answer
from usvaf.truth import FAIL, NOT_PROVED, PASS, REAL, Opinion, decide

ADAPTER = load(Path(__file__).resolve().parent.parent / "checks" / "linux")
FUNCTIONS, HEALTHY = functions_of(ADAPTER.source), ADAPTER.cases["healthy"]


def bench(target: dict | None = None, **texts) -> Bench:
    return Bench(ADAPTER, FUNCTIONS, {**cases.target_of(ADAPTER), **(target or {})}, cases.answers_of(ADAPTER, FUNCTIONS, {**HEALTHY, **texts}))


def verdict(check: str, **texts):
    found = bench(**texts).judge(check)["checks"][check]
    return decide([Opinion(*one) for one in found["opinions"]], found["gaps"], grade=REAL, empty=ADAPTER.checks[check].get("empty", ""), shown=found["shown"])


def said(check: str, **texts) -> str:
    return verdict(check, **texts).verdict


def facts(name: str, **texts) -> list[dict]:
    return [row for table, row in bench(**texts).judge()["facts"] if table == name]


# ---- sudo


def rule(command: str, who='{"username": "mara"}', run_as='[{"username": "root"}]', options='[{"authenticate": false}]', defaults='[{"Options": [{"env_reset": true}]}]') -> str:
    commands = command if command.startswith("[") else json.dumps([{"command": command}])
    return (f'{{"Defaults": {defaults}, "User_Specs": [{{"User_List": [{who}], "Host_List": [{{"hostname": "ALL"}}], '
            f'"Cmnd_Specs": [{{"runasusers": {run_as}, "Options": {options}, "Commands": {commands}}}]}}]}}')


AS_ROOT = ["/usr/bin/python3", "/usr/bin/python3.12", "/usr/bin/perl", "/usr/bin/vim.tiny", "/usr/bin/vim /etc/motd", "/usr/bin/less /var/log/syslog", "/usr/bin/systemctl", "/usr/bin/apt-get", "/usr/bin/apt-get install *", "/usr/bin/docker",
           "/usr/bin/docker run *", "/usr/bin/tar", "/usr/bin/tar -cf /backup/*.tar /srv", "/usr/bin/cp", "/usr/bin/tee /srv/*", "/usr/bin/find", "/usr/bin/chmod", "/usr/bin/chown mara /srv/*", "/usr/bin/mount", "/usr/sbin/visudo", "/usr/bin/*", "/usr/bin/",
           "/usr/bin/py*", "/*/python3", "/usr/bin/passwd", "/usr/bin/passwd *", "/usr/bin/passwd [A-Za-z]*", "/usr/bin/su -", "/usr/bin/su - root", "/bin/bash", '/bin/bash ""', "sudoedit", "sudoedit /etc/*", "sudoedit /etc/sudoers.d/local", "/opt/python/bin/python3"]
NOBODY_KNOWS = ["/opt/practice/tool", "/home/mara/uptime", "/usr/local/bin/uptime", "/opt/tools/", "/opt/tools/*", "/usr/bin/su - oracle", "/bin/bash /opt/practice/job.sh", "/usr/bin/tar -cf /backup/a.tar /srv", "/usr/bin/systemctl status nginx", "/usr/bin/systemctl restart *",
                "/usr/bin/docker restart web", "sudoedit /srv/www/*", "^/usr/bin/.*$", "/usr/bin/python3 ^-c.*$", "/usr/bin/tail -f /var/log/../../etc/shadow", "/usr/sbin/dmidecode --dump-bin /etc/practice"]
FINE = ["/usr/bin/uptime", '/usr/bin/uptime ""', "/usr/bin/systemctl restart nginx", "/usr/bin/systemctl reload nginx postgresql@14-main.service", "/usr/bin/tail -f /var/log/syslog", "/usr/bin/apt-get update", "/usr/sbin/reboot", "sudoedit /etc/motd",
        "/usr/sbin/dmidecode -t memory", "/usr/bin/journalctl --no-pager -u nginx", "/usr/local/sbin/usvaf-read"]


@pytest.mark.parametrize("command", AS_ROOT)
def test_a_program_that_makes_root(command):
    assert said("LNX-SUDO-NO-PASSWORD", sudoers=rule(command)) == FAIL
    assert said("LNX-SUDO-WAY-OUT", sudoers=rule(command, options="[]")) == FAIL
    assert said("LNX-SUDO-EVERYBODY", sudoers=rule(command, '{"username": "ALL"}', options="[]")) == FAIL
    assert [row["full"] for row in facts("becomes", sudoers=rule(command))] == [True]


@pytest.mark.parametrize("command", NOBODY_KNOWS)
def test_a_command_that_nobody_knows_is_a_question(command):
    got = verdict("LNX-SUDO-WAY-OUT", sudoers=rule(command))
    assert got.verdict == NOT_PROVED and got.open[0].endswith(("?", "is root"))
    assert said("LNX-SUDO-NO-PASSWORD", sudoers=rule(command)) == NOT_PROVED
    assert [(row["full"], "?" in row["perhaps"]) for row in facts("becomes", sudoers=rule(command))] == [(False, True)]


@pytest.mark.parametrize("command", FINE)
def test_a_command_that_does_one_thing(command):
    assert {said(check, sudoers=rule(command)) for check in ("LNX-SUDO-NO-PASSWORD", "LNX-SUDO-WAY-OUT")} == {PASS}
    assert not facts("becomes", sudoers=rule(command))


def test_a_program_that_shows_every_file():
    assert said("LNX-SUDO-WAY-OUT", sudoers=rule("/usr/bin/cat /var/log/*")) == FAIL
    assert "reads every file" not in verdict("LNX-SUDO-WAY-OUT", sudoers=rule("/usr/bin/cat /var/log/syslog")).open


def test_a_library_of_the_caller_makes_every_program_a_way():
    """Tried with sudo 1.9.15: `sudo LD_PRELOAD=... uptime` runs the library as root."""
    assert said("LNX-SUDO-WAY-OUT", sudoers=rule("/usr/bin/uptime", options='[{"setenv": true}]')) == FAIL
    kept = '[{"Options": [{"operation": "list_add", "env_keep": ["%s"]}]}]'
    assert said("LNX-SUDO-WAY-OUT", sudoers=rule("/usr/bin/uptime", defaults=kept % "LD_PRELOAD")) == FAIL
    assert said("LNX-SUDO-WAY-OUT", sudoers=rule("/usr/bin/uptime", defaults=kept % "LANG")) == PASS


@pytest.mark.parametrize(("bound", "option", "want"), [
    ('{"username": "mara"}', '{"operation": "list_add", "env_keep": ["LD_PRELOAD"]}', FAIL), ('{"command": "/usr/bin/uptime"}', '{"setenv": true}', FAIL), ('{"command": "/usr/bin/"}', '{"setenv": true}', FAIL), ('{"hostname": "ALL"}', '{"setenv": true}', FAIL),
    ('{"username": "jonas"}', '{"setenv": true}', PASS), ('{"command": "/usr/bin/id"}', '{"setenv": true}', PASS), ('{"username": "mara"}', '{"operation": "list_remove", "env_keep": ["LD_PRELOAD"]}', PASS), ('{"username": "mara"}', '{"setenv": false}', PASS),
    ('{"username": "jonas", "negated": true}', '{"setenv": true}', NOT_PROVED)])
def test_a_library_that_only_some_may_bring(bound, option, want):
    lines = f'[{{"Options": [{{"env_reset": true}}]}}, {{"Binding": [{bound}], "Options": [{option}]}}]'
    assert said("LNX-SUDO-WAY-OUT", sudoers=rule("/usr/bin/uptime", defaults=lines)) == want
    assert said("LNX-SUDO-NO-PASSWORD", sudoers=rule("/usr/bin/uptime", defaults=lines)) == want


def test_what_an_exclusion_is_worth():
    """`!` takes a name away and no program: whoever runs everything makes a copy. Only a later `!ALL`, or the same command again, takes it all."""
    without = '[{"command": "%s"}, {"command": "%s", "negated": true}]'
    assert said("LNX-SUDO-NO-PASSWORD", sudoers=rule(without % ("ALL", "/usr/bin/su"))) == FAIL
    assert said("LNX-SUDO-NO-PASSWORD", sudoers=rule(without % ("ALL", "ALL"))) == PASS
    assert said("LNX-SUDO-WAY-OUT", sudoers=rule(without % ("/usr/bin/passwd [A-Za-z]*", "/usr/bin/passwd *root*"))) == NOT_PROVED


@pytest.mark.parametrize("run_as, want", [('[{"username": "ALL"}]', FAIL), ('[{"userid": 0}]', FAIL), ('[{"username": "ALL"}, {"username": "root", "negated": true}]', PASS), ('[{"username": "oracle"}]', PASS),
                                          ('[{"username": ""}]', PASS), ('[{"usergroup": "wheel"}]', NOT_PROVED)])
def test_whom_a_rule_leads_to(run_as, want):
    assert said("LNX-SUDO-NO-PASSWORD", sudoers=rule("ALL", run_as=run_as)) == want


def line(bound: str = "", option: str = '"authenticate": false') -> str:
    return '[{%s"Options": [{%s}]}]' % (f'"Binding": [{bound}], ' if bound else "", option)


@pytest.mark.parametrize("defaults, want", [
    (line(), FAIL), (line('{"username": "root"}'), FAIL), (line('{"username": "mara"}'), FAIL), (line('{"username": "jonas"}'), PASS), (line('{"hostname": "practice"}'), FAIL), (line('{"hostname": "other"}'), PASS),
    (line('{"command": "ALL"}'), FAIL), (line('{"command": "/usr/bin/vim"}'), FAIL), (line('{"command": "/usr/bin/uptime"}'), PASS), (line('{"usergroup": "project-a"}'), FAIL), (line('{"usergroup": "admins"}'), PASS),
    (line('{"usergroup": "admins"}, {"username": "mara", "negated": true}'), PASS), (line('{"netgroup": "ops"}'), NOT_PROVED), (line(option='"exempt_group": "project-a"'), FAIL), (line(option='"exempt_group": "admins"'), PASS),
    (line()[:-1] + ", " + line('{"username": "mara"}', '"authenticate": true')[1:], PASS)])
def test_passwords_switched_off_by_defaults(defaults, want):
    assert said("LNX-SUDO-NO-PASSWORD", sudoers=rule("ALL", options="[]", defaults=defaults)) == want


def test_exempt_group_beats_a_rule_that_asks():
    assert said("LNX-SUDO-NO-PASSWORD", sudoers=rule("ALL", options='[{"authenticate": true}]', defaults=line(option='"exempt_group": "project-a"'))) == FAIL
    assert [row["password"] for row in facts("becomes", sudoers=rule("ALL", options="[]", defaults=line('{"username": "root"}')))] == [False]


def test_the_rule_of_suse_for_everybody_wants_the_password_of_root():
    everybody = dict(who='{"username": "ALL"}', run_as='[{"username": "ALL"}]')
    assert said("LNX-SUDO-EVERYBODY", sudoers=rule("ALL", options="[]", **everybody)) == FAIL
    assert said("LNX-SUDO-EVERYBODY", sudoers=rule("ALL", options="[]", defaults=line(option='"targetpw": true'), **everybody)) == PASS
    assert said("LNX-SUDO-EVERYBODY", sudoers=rule("ALL", defaults=line(option='"targetpw": true'), **everybody)) == FAIL


# ---- who reaches the data


def reached(**texts) -> dict:
    """Who gets to a folder that belongs to a group in which nobody is. Mara and Jonas sign in with a key."""
    got, tables = bench(**{"exports": None, "groups": HEALTHY["groups"].replace("project-a:x:3001:mara", "project-a:x:3001:"), "lists": {**HEALTHY["lists"], "/srv/projects/alpha": "user::rwx\ngroup::rwx\nother::---\n"}, **texts}).judge(), defaultdict(list)
    for table, row in got["facts"]:
        tables[table].append(row)
    tables["asked"] = [{"way": way, "about": "practice", "state": "no" if why else "asked", "why": why or None} for way, why in got["ways"].items()]
    return answer(tables, {"data": [{"id": "alpha", "places": ["practice:/srv/projects/alpha"], "may": ["account:jonas"]}]}, datetime(2026, 12, 25, tzinfo=timezone.utc))["data"][0]


def test_a_right_on_a_language_reaches_the_data():
    closed = reached()
    assert (closed["people"], closed["verdict"]) == ([], "none found"), closed
    assert reached(sudoers=rule("/usr/bin/python3"))["people"] == ["mara at practice"]
    perhaps = reached(sudoers=rule("/opt/practice/tool"))
    assert (perhaps["people"], perhaps["possible"]) == ([], ["mara at practice"]) and "/opt/practice/tool" in str(perhaps)


# ---- sshd: rules for some people or some addresses


def block(*lines_: str, **more) -> dict:
    """The healthy sshd_config with a Match block at its end."""
    return {"matches": HEALTHY["matches"] + "".join(f"/etc/ssh/sshd_config:{one}\n" for one in lines_), **more}


def answers(name: str, old: str, new: str) -> dict:
    return {"sshd_user": {**HEALTHY["sshd_user"], name: HEALTHY["sshd_user"][name].replace(old, new)}}


SSH = ("LNX-SSH-PASSWORD", "LNX-SSH-EMPTY-PASSWORD", "LNX-SSH-ROOT-PASSWORD", "LNX-SSH-MATCH")


@pytest.mark.parametrize("head", ["Match User mara", "Match User *", "Match=User mara", '"Match" Group project-a', "Match User mara Group project-a", "match all"])
def test_a_password_allowed_to_some_people(head):
    texts = block(head, "PasswordAuthentication yes", **answers("mara", "passwordauthentication no", "passwordauthentication yes"))
    got = verdict("LNX-SSH-PASSWORD", **texts)
    assert got.verdict == FAIL and "mara" in got.bad[0].seen and "jonas" not in got.bad[0].seen
    assert {row["allow_users"][0]: row["password"] for row in facts("ssh_rule", **texts)} == {"root": False, "mara": True, "jonas": False}
    assert [said(check, **texts) for check in SSH[1:]] == [PASS] * 3


def test_no_password_at_all_for_some_people():
    texts = block("Match User mara", "PermitEmptyPasswords yes", **answers("mara", "permitemptypasswords no", "permitemptypasswords yes"))
    assert said("LNX-SSH-EMPTY-PASSWORD", **texts) == FAIL


def test_root_by_a_block():
    root = HEALTHY["sshd_user"]["root"].replace("without-password", "yes").replace("passwordauthentication no", "passwordauthentication yes")
    texts = block("Match User root", "PermitRootLogin yes", "PasswordAuthentication yes", sshd_user={**HEALTHY["sshd_user"], "root": root})
    assert said("LNX-SSH-ROOT-PASSWORD", **texts) == FAIL


def test_a_block_for_people_that_changes_nothing_here():
    assert [said(check, **block("Match User backup", "PasswordAuthentication yes")) for check in SSH] == [PASS] * 4
    assert [said(check, **block("Match Group sftponly", "ChrootDirectory %h", "ForceCommand internal-sftp", "AllowTcpForwarding no", "X11Forwarding no")) for check in SSH] == [PASS] * 4


def test_accounts_of_a_directory_were_not_asked_for():
    texts = block("Match Group staff", "AuthenticationMethods any", lookup="passwd: files sss\ngroup: files sss\n")
    assert said("LNX-SSH-PASSWORD", **texts) == NOT_PROVED
    assert said("LNX-SSH-PASSWORD", **{**texts, "matches": block("Match Group staff", "PasswordAuthentication no")["matches"]}) == PASS


@pytest.mark.parametrize("setting, match, password", [
    ("PasswordAuthentication no", PASS, PASS), ("MaxAuthTries 3", PASS, PASS), ("PermitRootLogin no", PASS, PASS), ("AuthenticationMethods publickey,password", NOT_PROVED, NOT_PROVED), ("AuthenticationMethods any", FAIL, NOT_PROVED),
    ("KbdInteractiveAuthentication yes", FAIL, NOT_PROVED), ("PermitEmptyPasswords yes", FAIL, PASS), ("PermitRootLogin yes", FAIL, PASS), ("AuthorizedKeysFile /srv/keys/%u", NOT_PROVED, PASS), ("AllowTcpForwarding yes", NOT_PROVED, PASS)])
def test_a_block_for_addresses(setting, match, password):
    texts = block("Match Address 203.0.113.0/24", setting)
    assert (said("LNX-SSH-MATCH", **texts), said("LNX-SSH-PASSWORD", **texts)) == (match, password)


def test_only_a_block_about_people_leaves_the_sign_in_open():
    assert "gap" in facts("ssh_rule", **block("Match Address 203.0.113.0/24", "PasswordAuthentication no"))[0]
    assert ["gap" in row for row in facts("ssh_rule", **block("Match Address 203.0.113.0/24", "X11Forwarding no"))] == [False]


def test_files_that_sshd_includes():
    drop = "/etc/ssh/sshd_config.d/50-local.conf:Match Address 192.0.2.0/24\n/etc/ssh/sshd_config.d/50-local.conf:PermitEmptyPasswords yes\n"
    assert said("LNX-SSH-MATCH", matches=HEALTHY["matches"] + drop) == FAIL
    assert said("LNX-SSH-MATCH", matches=HEALTHY["matches"] + drop.replace("sshd_config.d", "old")) == PASS          # nobody includes that one
    assert said("LNX-SSH-MATCH", **block("Include /etc/crypto-policies/back-ends/opensshserver.config")) == PASS
    assert {said(check, **block("Include /srv/ssh/*.conf")) for check in SSH} == {NOT_PROVED}
    assert said("LNX-SSH-MATCH", matches=drop) == NOT_PROVED            # where is the main file?


def test_keys_that_lie_elsewhere_for_some_people():
    assert all("gap" in row for row in facts("key_login", **block("Match User mara", "AuthorizedKeysFile /srv/keys/%u")))


# ---- exports. The lines are those of `exportfs -s`, nfs-utils 2.6.4


COMMON = "/srv/projects  %s(sync,wdelay,hide,no_subtree_check,%s)\n"


@pytest.mark.parametrize("options, want", [
    ("anonuid=0,anongid=0,sec=krb5:krb5i,rw,root_squash,no_all_squash", FAIL), ("fsid=9,anonuid=0,sec=krb5p,rw,no_root_squash,no_all_squash,sec=sys,ro,no_root_squash,all_squash", FAIL), ("anonuid=0,sec=sys,ro,root_squash,all_squash", FAIL),
    ("sec=krb5p,rw,root_squash,no_all_squash,sec=sys,rw,no_root_squash,no_all_squash", FAIL), ("sec=sys,rw,no_root_squash,all_squash", PASS), ("anonuid=2001,sec=sys,rw,root_squash,all_squash", PASS),
    ("anongid=0,sec=sys,rw,root_squash,no_all_squash", NOT_PROVED), ("sec=sys,rw", NOT_PROVED)])
def test_who_is_root_on_an_export(options, want):
    assert said("LNX-EXPORT-ROOT", exports=COMMON % ("10.77.0.0/24", options)) == want


@pytest.mark.parametrize("client, want", [("*", FAIL), ("*.*", FAIL), ("0.0.0.0/1", FAIL), ("10.0.0.0/8", PASS), ("*.lab.example", PASS), ("@builders", PASS)])
def test_everybody_by_the_weakest_kind_of_proof(client, want):
    both = "sec=krb5p,rw,root_squash,no_all_squash,sec=sys,rw,root_squash,no_all_squash"
    assert said("LNX-EXPORT-EVERYBODY", exports=COMMON % (client, both)) == want
    assert said("LNX-EXPORT-EVERYBODY", exports=COMMON % (client, both.replace("sec=sys", "sec=krb5"))) == PASS


def test_the_facts_of_an_export_with_several_kinds():
    row, = facts("export", exports=COMMON % ("*", "sec=krb5p,rw,root_squash,no_all_squash,sec=sys,ro,no_root_squash,no_all_squash"))
    assert (row["read"], row["write"], row["root"]) == (["krb5p", "sys"], ["krb5p"], True)
    row, = facts("export", exports=COMMON % ("10.77.0.0/24", "anonuid=0,sec=sys,rw,root_squash,no_all_squash"))
    assert row["root"] is True
    row, gap = facts("export", exports=COMMON % ("*", "anonuid=0,sec=krb5p,rw,root_squash,no_all_squash,sec=sys,ro,root_squash,all_squash"))
    assert row["read"] == ["krb5p"] and "anonuid=0" in gap["gap"]


def test_an_export_that_makes_everybody_root_is_never_no_way():
    assert reached(exports=COMMON % ("10.77.0.0/24", "anonuid=0,sec=sys,rw,root_squash,all_squash"))["verdict"] != "none found"


# ---- files


@pytest.mark.parametrize("line_, want", [("d 777 /etc/cron.d", FAIL), ("d 1777 /etc/profile.d", FAIL), ("d 1777 /usr/local/bin", FAIL), ("d 777 /opt/practice", FAIL), ("d 1777 /opt/practice/tmp", PASS), ("f 666 /opt/practice/run", FAIL)])
def test_a_folder_that_everybody_may_fill(line_, want):
    assert said("LNX-WRITABLE", writable=line_ + "\n") == want
    assert "-type d" in ADAPTER.questions["writable"].line


@pytest.mark.parametrize("old, new, want", [
    ("1 0 42 1100", "1 0 3001 1100", FAIL), ("1 0 42 1100", "1 0 100 1100", NOT_PROVED), ("1 0 42 1100", "1 0 0 1100", PASS), ("-rw-r----- 1 0 42 1100", "---------- 1 0 0 1100", PASS), ("-rw-r----- 1 0 42 1100", "-rw-r-----+ 1 0 42 1100", NOT_PROVED), ("-rw-r----- 1 0 42 1100", "-rw-r-----. 1 0 42 1100", PASS)])
def test_who_reads_the_password_hashes(old, new, want):
    assert said("LNX-SHADOW", secrets=HEALTHY["secrets"].replace(old, new)) == want


def test_a_person_in_the_group_shadow():
    assert said("LNX-SHADOW", groups=HEALTHY["groups"].replace("shadow:x:42:", "shadow:x:42:mara")) == FAIL
