"""Saved configurations of switches, routers and firewalls: no secret leaves the reader, a part is never taken for the whole, and who administers them.

The texts have the form of public test data (Batfish, netutils, ciscoconfparse2, iron-skillet), with invented names and values."""

from __future__ import annotations

import json
import re
import time
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

import pytest

from usvaf import cases
from usvaf.configs import Mask, indented, lets_everybody, prepared
from usvaf.judging import Bench, functions_of
from usvaf.manifest import load
from usvaf.reach import answer
from usvaf.reach.tables import Tables
from usvaf.readers import Odd

CHECKS = Path(__file__).resolve().parent.parent / "checks"
ALL = ["cisco_ios", "cisco_nxos", "arista_eos", "junos", "fortios", "panos"]
MOMENT = datetime(2026, 12, 25, tzinfo=timezone.utc)
LOADED = {name: load(CHECKS / name) for name in ALL}
FUNCTIONS = {name: functions_of(adapter.source) for name, adapter in LOADED.items()}


def healthy(name: str) -> str:
    return LOADED[name].cases["healthy"]["config"]


def judged(name: str, text: str) -> dict:
    return Bench(LOADED[name], FUNCTIONS[name], cases.target_of(LOADED[name]), {"config": cases.ok(text)}).judge()


def verdict(name: str, check: str, text: str) -> str:
    return cases.verdict(LOADED[name], FUNCTIONS[name], check, {"config": cases.ok(text)})


def facts(name: str, text: str | None = None) -> dict[str, list[dict]]:
    out = defaultdict(list)
    for table, row in judged(name, text or healthy(name))["facts"]:
        out[table].append(row)
    return out


# ---- secrets

LINES = """snmp-server community SeCrEt1 RO 10
snmp-server host 10.0.0.5 version 2c SeCrEt2
snmp-server host 10.0.0.5 traps SeCrEt2
snmp-server user mon G v3 auth sha SeCrEt3 priv aes 128 SeCrEt4
username x privilege 15 password 0 SeCrEt5
username y password SeCrEt5
username z secret 9 $9$SeCrEt6$SeCrEt7
enable password SeCrEt8
enable secret 5 $1$SeCrEt9$SeCrEt10
tacacs-server key 7 SeCrEt11
tacacs-server host 10.0.0.1 key SeCrEt11
radius-server host 10.0.0.1 auth-port 1812 acct-port 1813 key 7 SeCrEt12
crypto isakmp key SeCrEt13 address 192.0.2.1
crypto isakmp key 6 SeCrEt13 address 192.0.2.1
ip ftp password 7 SeCrEt14
neighbor 192.0.2.7 password 7 SeCrEt15
ip ospf message-digest-key 1 md5 7 SeCrEt16
ip ospf authentication-key SeCrEt16
standby 1 authentication text SeCrEt17
standby 1 authentication md5 key-string SeCrEt17
key-string 7 SeCrEt18
ntp authentication-key 1 md5 SeCrEt19 7
ppp chap password 0 SeCrEt20
wpa-psk ascii 0 SeCrEt21
security wpa psk set-key ascii 0 SeCrEt21
pre-shared-key local SeCrEt22
pre-shared-key address 0.0.0.0 0.0.0.0 key SeCrEt22
archive path ftp://user:SeCrEt23@10.0.0.9/x
vtp password SeCrEt24 hidden
set psksecret ENC SeCrEt25
set auth-pwd ENC SeCrEt26
community SeCrEt27
encrypted-password $6$SeCrEt28$SeCrEt29
authentication-key 1 type md5 value $9$SeCrEt30""".split("\n")


@pytest.mark.parametrize("line", LINES)
def test_a_line_with_a_secret_becomes_a_mark(line):
    said = Mask().line(line)
    assert "SeCrEt" not in said and "hidden:" in said or "//hidden@" in said, said


def test_the_mark_keeps_what_a_judge_needs():
    mask = Mask()
    assert mask.line("username a password 7 0822455D0A16") == "username a password 7 hidden:1"
    assert mask.line("username b password 7 0822455D0A16") == "username b password 7 hidden:1", "the same secret has the same number"
    assert mask.line("username c secret 5 $1$a$b") == "username c secret 5 hidden:2:$1$"
    assert mask.line("snmp-server community public RO") == "snmp-server community public RO", "a word that everybody knows is no secret"


PLANTS = {
    "cisco_ios": ("hostname sw-floor2\n", "hostname sw-floor2\n" + "\n".join(LINES[:24]) + "\nline 2\n password SeCrEt31\ninterface GigabitEthernet9/9\n description SeCrEt32 door code\n ip ospf authentication-key SeCrEt33\n"),
    "cisco_nxos": ("hostname dc-leaf1\n", "hostname dc-leaf1\n" + "\n".join(LINES[:20]) + "\n"),
    "arista_eos": ("hostname leaf1\n", "hostname leaf1\n" + "\n".join(LINES[:20]) + "\n"),
    "junos": ("    host-name edge1;\n", '    host-name edge1;\n    radius-server {\n        10.0.0.1 secret "SeCrEt1";\n    }\n    ntp {\n        authentication-key 1 type md5 value "$9$SeCrEt2";\n    }\n    announcement "SeCrEt3";\n'),
    "fortios": ('    set alias "FortiGate-60F"\n', '    set alias "SeCrEt1"\n    set gui-password ENC SeCrEt2\n    set private-data "SeCrEt3\nSeCrEt4"\n'),
    "panos": ("<hostname>fw-edge</hostname>", "<hostname>fw-edge</hostname><snmp-x><authpwd>SeCrEt1</authpwd></snmp-x><login-banner>SeCrEt2</login-banner>"),
}


@pytest.mark.parametrize("name", ALL)
def test_no_secret_reaches_a_row_a_finding_or_a_fact(name):
    """Everything that is secret in the healthy example, and more, on a healthy and on a bad device."""
    text = healthy(name)
    assert re.search("(?i)planted", text)
    texts = [text, text.replace(*PLANTS[name])]
    for check in LOADED[name].checks.values():
        for change in [check["broken_by"], *(other["change"] for other in check.get("also", ()))]:
            texts.append(cases.changed(LOADED[name].cases["healthy"], change)["config"])
    assert texts[1] != text
    for one in texts:
        said = json.dumps(judged(name, one))
        try:
            said += json.dumps(FUNCTIONS[name]["read_config"](one))
        except Odd as error:
            said += str(error)
        assert not re.search("(?i)planted|SeCrEt|0822455D|Qerty", said), re.search("(?i).{60}(planted|SeCrEt).{20}", said)


# ---- a part is not the whole


@pytest.mark.parametrize("name", ALL)
def test_a_file_that_was_cut_off_proves_nothing_good(name):
    """Cut at every twentieth line. NX-OS writes no end of its own, so there the cut has to be in front of `line vty`.
    What FortiOS writes last is not judged, but it has to be there."""
    lines = healthy(name).split("\n")
    until = lines.index("line vty") if name == "cisco_nxos" else lines.index("config router multicast") if name == "fortios" else len(lines) - 3
    for at in [*range(1, until, 20), until]:
        got = judged(name, "\n".join(lines[:at]))
        for check, item in got["checks"].items():
            assert item["gaps"] and not item["opinions"], f"{check} has an opinion about the first {at} lines"
        assert all("gap" in row for _, row in got["facts"])


@pytest.mark.parametrize("name", ALL)
@pytest.mark.parametrize("what", ["deep", "long", "zero", "random", "pager", "html", "quote", "other"])
def test_hostile_text_ends_soon_and_proves_nothing(name, what):
    text = {"deep": "\n".join(" " * n + "a b {" for n in range(3000)) + "\n" + "config a\n" * 3000 + "<a>" * 3000, "long": healthy(name).replace("\n", " ", 40) + "x" * 5_000_000, "zero": healthy(name) + "\x00",
            "random": bytes(range(256)).decode("latin-1") * 2000, "pager": healthy(name).replace("\n", "\n --More-- \n", 1), "html": cases.LOGIN_PAGE, "quote": 'set a "' + "b\n" * 20000, "other": healthy(ALL[ALL.index(name) - 1])}[what]
    start = time.monotonic()
    got = judged(name, text)
    assert time.monotonic() - start < 20
    if name == "cisco_nxos" and what == "other":
        return      # looks alike, and has a test of its own
    for check, item in got["checks"].items():
        assert item["gaps"], f"{check}: {item}"


def test_ios_is_not_taken_for_nxos_and_the_other_way_round():
    assert all(item["gaps"] for item in judged("cisco_nxos", healthy("cisco_ios"))["checks"].values())
    assert all(item["gaps"] for item in judged("cisco_ios", healthy("cisco_nxos"))["checks"].values())


def test_entities_do_not_grow():
    bomb = '<!DOCTYPE a [<!ENTITY b "' + "x" * 1000 + '"><!ENTITY c "' + "&b;" * 1000 + '">]>' + healthy("panos").replace("fw-edge", "&c;")
    assert all("declares" in item["gaps"][0] for item in judged("panos", bomb)["checks"].values())


def test_a_large_configuration_is_read_in_time():
    port = "interface GigabitEthernet{}/0/{}\n switchport access vlan 10\n switchport mode access\n spanning-tree portfast\n!\n"
    text = healthy("cisco_ios").replace("interface Vlan1\n", "".join(port.format(a, b) for a in range(2, 200) for b in range(1, 100)) + "interface Vlan1\n")
    start = time.monotonic()
    got = judged("cisco_ios", text)
    assert time.monotonic() - start < 30 and got["checks"]["IOS-PORT-LOGIN"]["opinions"][0][1] is False


# ---- reading


def test_what_stands_in_a_banner_is_no_command():
    for banner in ("banner motd ^C\nip http server\n^C", "banner login #\nip http server\n#", "banner exec # ip http server #", "banner motd \x03\nip http server\n\x03"):
        assert [line.text for line in indented(prepared(banner + "\nhostname a"))] == ["hostname a"], banner
    assert [line.text for line in indented(prepared("banner login\nip http server\nEOF\nhostname a"))] == ["hostname a"]


@pytest.mark.parametrize("entries, open_", [
    (["10 permit 10.0.0.0 0.255.255.255"], False), (["permit any"], True), (["permit ip any any"], True), (["10 deny 10.0.0.5", "20 permit any log"], True), (["permit 10.1.1.1", "deny any", "permit any"], False),
    (["permit tcp 10.0.0.0/8 any eq 22"], False), (["permit tcp any any eq 22"], True), (["deny tcp any any eq 23", "permit ip any any"], True), (["permit 0.0.0.0 127.255.255.255"], True), (["permit host 10.0.0.1"], False),
    (["permit object-group ADMINS any"], None), (["permit ipv6 any any"], True), (["permit ipv6 2001:db8::/32 any"], False), (["deny ip any any"], None), ([], None), (["evaluate X"], None), (["remark permit any", "permit 10.0.0.1"], False),
    (["permit tcp addrgroup A any", "permit tcp any any"], True)])
def test_whom_a_list_lets_in(entries, open_):
    assert lets_everybody(entries) is open_


JUNOS_SET = """set version 21.4R3.15
set groups HARD system services ssh root-login deny
set groups LOOP interfaces <lo*> unit 0 family inet filter input PROTECT
set apply-groups [ HARD LOOP ]
set system host-name edge2
set system root-authentication encrypted-password "$6$plantedsalt$abcdefgh"
set system services ssh
set system services telnet
deactivate system services telnet
set system syslog host 10.99.1.9 any notice
set interfaces ge-0/0/0 unit 0 family inet address 192.0.2.11/24
set interfaces lo0 unit 0 family inet address 10.255.0.2/32
set snmp community Wd7kPlanted authorization read-only
set firewall family inet filter PROTECT term a from source-address 10.99.0.0/24
set firewall family inet filter PROTECT term a then accept
"""


def test_junos_set_lines_groups_and_deactivate():
    got = {check: verdict("junos", check, JUNOS_SET) for check in LOADED["junos"].checks}
    assert got["JUN-CLEAR-TEXT"] == got["JUN-ROOT-LOGIN"] == got["JUN-FROM-EVERYWHERE"] == got["JUN-NO-LOG"] == "pass", got
    assert got["JUN-SNMP-OPEN"] == got["JUN-NO-TIME"] == got["JUN-OWN-ACCOUNTS"] == "fail" and got["JUN-SSH-WEAK"] == "not proved", got
    without = JUNOS_SET.replace("deactivate system services telnet\n", "").replace("set apply-groups [ HARD LOOP ]", "set apply-groups HARD")
    assert verdict("junos", "JUN-CLEAR-TEXT", without) == verdict("junos", "JUN-FROM-EVERYWHERE", without) == "fail"
    assert verdict("junos", "JUN-CLEAR-TEXT", JUNOS_SET.replace("HARD LOOP ]", "HARD LOST ]")) == "not proved", "a group that is not there may switch on anything"


def test_fortios_with_vdoms():
    """`config global` and one block for each VDOM, which ends without its own `next`."""
    head, _, rest = healthy("fortios").partition("config system global\n")
    system, _, inner = rest.partition("config log syslogd setting\n")
    text = f"{head}config vdom\nedit root\nnext\nedit guests\nnext\nend\nconfig global\nconfig system global\n{system}end\nconfig vdom\nedit root\nconfig log syslogd setting\n{inner}end\n"
    got = {check: verdict("fortios", check, text) for check in LOADED["fortios"].checks}
    assert set(got.values()) == {"pass"}, got
    bad = text.replace('set service "portal"', 'set service "RDP"')
    said = judged("fortios", bad)["checks"]["FG-OPEN-INSIDE"]["opinions"]
    assert [one[0] for one in said if one[1] is False] == ["policy root/2"]


def _forti(*blocks: str, start: str = "wan1", service: str = '"RDP"') -> str:
    """The healthy firewall, with a rule from `start` for everybody to RDP inside, and these blocks more."""
    text = healthy("fortios").replace('set srcintf "wan1"', f'set srcintf "{start}"').replace('set service "portal"', f"set service {service}")
    return text.replace("config system admin\n", "".join(blocks) + "config system admin\n", 1)


ZONE = 'config system zone\n    edit "untrust"\n        set interface {}\n    next\nend\n'
SDWAN = 'config system sdwan\n    config zone\n        edit "virtual-wan-link"\n        next\n        edit "far"\n        next\n    end\n    config members\n        edit 1\n            set interface "{}"\n            set zone "far"\n        next\n    end\nend\n'
PORT = 'config system interface\n    edit "{}"\n        {}\n    next\nend\n'


@pytest.mark.parametrize("what,text,want", [
    ("a zone that holds the interface to the internet", _forti(ZONE.format('"internal" "wan1"'), start="untrust"), "fail"),
    ("the same zone and a harmless service", _forti(ZONE.format('"internal" "wan1"'), start="untrust", service='"portal"'), "pass"),
    ("a zone of inner interfaces", _forti(ZONE.format('"internal"'), start="untrust"), "pass"),
    ("an SD-WAN zone with a way to the internet", _forti(SDWAN.format("wan1"), start="far"), "fail"),
    ("an SD-WAN member without a role", _forti(SDWAN.format("internal"), start="far"), "fail"),
    ("an SD-WAN zone of tunnels to other sites", _forti(PORT.format("site2", "set type tunnel"), SDWAN.format("site2"), start="far"), "pass"),
    ("a switch made of ports", _forti(PORT.format("sw", 'set type switch'), 'config system switch-interface\n    edit "sw"\n        set member "wan1"\n    next\nend\n', start="sw"), "fail"),
    ("a zone that is not in the file", _forti(start="untrust"), "not proved"),
    ("a zone with an interface that is not in the file", _forti(ZONE.format('"port9"'), start="untrust"), "not proved"),
    ("another network on the outer cable", _forti(PORT.format("v7", 'set interface "wan1"\n        set vlanid 7'), start="v7"), "not proved"),
    ("the same, and the owner says what it is", _forti(PORT.format("v7", 'set interface "wan1"\n        set vlanid 7\n        set role lan'), start="v7"), "pass"),
    ("a public address without a role", _forti(PORT.format("port5", "set ip 8.8.4.1 255.255.255.0"), start="port5"), "not proved"),
])
def test_fortios_takes_a_zone_for_what_is_in_it(what, text, want):
    assert verdict("fortios", "FG-OPEN-INSIDE", text) == want, what


@pytest.mark.parametrize("zone,want", [("internet", "fail"), ("office", "pass"), ("cable", "not proved"), ("nowhere", "not proved")])
def test_panos_does_not_take_a_zone_that_it_can_not_place_for_an_inner_one(zone, want):
    text = healthy("panos").replace("<from><member>internet</member></from>", f"<from><member>{zone}</member></from>")
    head, at, tail = text.partition('<entry name="portal in">')
    tail = tail.replace("</application>", "<member>ms-rdp</member></application>", 1)
    cable = '<entry name="cable"><network><virtual-wire><member>ethernet1/7</member></virtual-wire></network></entry>'
    assert verdict("panos", "PAN-OPEN-INSIDE", (head + at + tail).replace("<zone>", f"<zone>{cable}", 1)) == want


@pytest.mark.parametrize("line,name,form", [
    ("tacacs-server key 7 0822", "tacacs-server", "7"), ("radius-server host 10.0.0.1 auth-port 1812 acct-port 1813 key 7 0822", "radius-server host 10.0.0.1", "7"), ("tacacs-server host 10.0.0.2 single-connection key word", "tacacs-server host 10.0.0.2", "0"),
    ("tacacs server ISE\n address ipv4 10.0.0.2\n key 7 0822", "tacacs server ISE", "7"), ("radius server R\n key 6 Abc", "radius server R", "6"),
    ("aaa group server radius G\n server-private 10.0.0.3 auth-port 1812 key 7 0822", "aaa group server radius G 10.0.0.3", "7"), ("aaa server radius dynamic-author\n client 10.0.0.4 server-key 7 0822", "aaa server radius dynamic-author 10.0.0.4", "7"),
])
def test_keys_of_sign_in_servers_are_found_wherever_they_stand(line, name, form):
    from usvaf.configs import indented, server_keys

    assert server_keys(indented(line.split("\n"))) == [{"kind": "key", "name": name, "form": form}]


def test_a_server_without_a_key_has_none():
    from usvaf.configs import indented, server_keys

    assert server_keys(indented(["tacacs server T", " address ipv4 10.0.0.2", " timeout 5", "aaa group server radius G", " server name R", "tacacs-server timeout 5"])) == []


def test_two_vdoms_may_use_one_name_for_a_zone():
    text = _forti(ZONE.format('"wan1"'), 'config vdom\n    edit "guests"\n        config system zone\n            edit "untrust"\n                set interface "internal"\n            next\n        end\n    next\nend\n', start="untrust")
    assert verdict("fortios", "FG-OPEN-INSIDE", text) == "fail"


def test_an_nxos_file_that_ends_with_the_lines_may_have_been_longer():
    text = healthy("cisco_nxos")
    text = text[:text.index("  access-class MANAGE in\n")]
    assert verdict("cisco_nxos", "NX-FROM-EVERYWHERE", text) == "not proved"


# ---- who administers it


@pytest.mark.parametrize("name", ALL)
def test_the_device_and_its_administrators_are_facts(name):
    got = facts(name)
    assert not Tables(got).loose
    assert got["host"][0]["names"] and got["host"][0]["addresses"] and re.search(r"\d+\.\d+", got["host"][0]["release"]) and got["host"][0]["serves_files"] is False
    assert any(row.get("second_factor") is not None for row in got["admin"])


def _people(name: str, change=lambda text: text, data: str = "practice") -> set[str]:
    """Is somebody who is only known by an account on the network device counted as a way to the files of a storage system?"""
    got = facts(name, change(healthy(name)))
    got["host"].append({"at": "store1", "host": "store1", "names": [], "addresses": ["10.20.0.5"], "serves_files": True})
    got["volume"].append({"at": "store1", "place": "store1:/projects", "export": "projects"})
    got["export"].append({"at": "store1", "server": "store1", "export": "projects", "order": 1, "clients": ["10.20.4.0/24"], "read": ["sys"], "write": ["sys"], "root": False})
    got["asked"].append({"way": "nfs", "about": "store1", "state": "asked"})
    said = answer(got, {"data": [{"id": "alpha", "places": ["store1:/projects/alpha"], "may": []}], "administrators": []}, MOMENT)["data"][0]
    return {str(one) for one in said["people"]}


@pytest.mark.parametrize("name", ALL)
def test_an_administrator_of_a_switch_is_no_reader_of_files(name):
    assert _people(name) == set()


CHANGED = {
    "cisco_ios": (("username rescue privilege 15 ", "username rescue privilege 1 "), "rescue"), "cisco_nxos": (("role network-admin\n", "role network-operator\n"), "admin"),
    "arista_eos": (("username admin privilege 15 role network-admin", "username admin privilege 1 role network-operator"), "admin"), "junos": (("            class super-user;", "            class read-only;"), "rescue"),
    "fortios": (('set accprofile "super_admin"', 'set accprofile "super_admin_readonly"'), "admin"), "panos": (("<superuser>yes</superuser>", "<superreader>yes</superreader>"), "rescue"),
}


@pytest.mark.parametrize("name", ALL)
def test_somebody_administers_it_until_the_right_is_taken_away(name):
    (old, new), who = CHANGED[name]
    assert who in [row.get("who") for row in facts(name)["admin"]]
    assert old in healthy(name) and who not in [row.get("who") for row in facts(name, healthy(name).replace(old, new))["admin"]]


def test_a_role_that_nobody_knows_is_a_question():
    text = healthy("cisco_nxos").replace("role network-operator\n", "role netwatch\n")
    assert any("rights" in row.get("gap", "") for row in facts("cisco_nxos", text)["admin"])
