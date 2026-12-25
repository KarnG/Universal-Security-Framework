"""The reader for home directories: what it finds, what it leaves alone, and what a hostile home does to it. All data is invented."""

import base64
import gzip
import io
import json
import os
import re
import signal
import socket
import subprocess
import sys
import time
import zipfile
from pathlib import Path

import pytest

from usvaf.leaks import look

LOOK = Path(look.__file__)
SCAN = look.Scan()
VALUE = "Kite!Harbor42"  # stands for every invented password below, so that one search shows whether it left


def rows(name, data):
    found, _ = look.judge_bytes(SCAN, "anna/" + name, data if isinstance(data, bytes) else data.encode())
    return found


def sure(name, data):
    return {row["kind"] for row in rows(name, data) if row["sure"] != "look"}


FOUND = [
    ("notes.txt", "server birch07\nuser: anna\npassword: %s\n" % VALUE, "password"),
    ("notes.txt", "Zugang birch07\nBenutzer: anna\nKennwort: %s\n" % VALUE, "password"),
    ("memo.txt", "birch07 のログイン\nユーザー：anna\nパスワード：%s\n" % VALUE, "password"),
    ("notes.md", "log in as anna, the password for the lab router is now %s until May" % VALUE, "password"),
    ("notes.md", "You can log in with tester and %s until Friday." % VALUE, "password"),
    ("deploy.sh", "sshpass -p '%s' ssh root@birch07 uptime\n" % VALUE, "password"),
    ("run.sh", "mysql -h birch07 -u app -p%s orders < x.sql\n" % VALUE, "password"),
    (".bash_history", "ls\nsudo -i\n%s\nsudo -i\nuptime\n" % VALUE, "password"),
    (".netrc", "machine birch07 login anna password %s\n" % VALUE, "password"),
    (".pgpass", "birch07:5432:orders:app:%s\n" % VALUE, "password"),
    ("app/.env", "DB_USER=app\nDB_PASSWORD=%s\n" % VALUE, "password"),
    ("settings.py", "DB = {'USER': 'app', 'PASSWORD': '%s'}\n" % VALUE, "password"),
    (".git-credentials", "https://anna:%s@git.birch.invalid\n" % VALUE, "password"),
    ("k8s.yaml", "kind: Secret\ndata:\n  db-password: %s\n" % base64.b64encode(VALUE.encode()).decode(), "password"),
    ("chat.txt", "[03.12.26, 09:10:33] Iris R: what is the login for birch07 again\n[03.12.26, 09:12:51] Nadia T: %s\n" % VALUE, "password"),
    ("accounts.csv", "Host,User,Password\nbirch07,anna,%s\nbirch08,root,Red!Maple77\nbirch09,app,Blue#Cedar55\n" % VALUE, "password list"),
    ("dump.sql", "COPY public.users (id, username, password) FROM stdin;\n1\tanna\t6fc95650772f61d1820ecb4b568c5397\n2\tben\taaa02befc3bbb36647a2d33745076540\n\\.\n", "password hash"),
    ("aws.txt", "aws_access_key_id = AKIAQ7Z2MX5TB4NWRC6J\n", "token"),
    ("krb5cc_1000", b"\x05\x04\x00\x0c\x00\x01\x00\x08" + b"\0" * 60, "Kerberos key file"),
    ("raises.csv", "Employee,Current CTC,New CTC\nAnna Birkholm,54000,58000\nBen Ashdown,61000,64000\nCarla Mendrisio,47000,51000\nDavid Orlowek,70000,72000\nEva Lindmark,52000,55000\n", "pay list"),
    ("raise.txt", "Dear Ms Birkholm,\nwe are pleased to inform you that your salary will rise to EUR 58,000 per annum with effect from 1 April.\nStrictly confidential.\n", "pay data of one person"),
    ("letter.eml", "From: a@birch.invalid\nTo: b@birch.invalid\nSubject: budget\n\nI would like to move Tessa from 33k to 36k in April.\n", "pay data of one person"),
    ("round.md", "| Name | Outcome | Remark |\n|---|---|---|\n| Anna Birkholm | exceeds | - |\n| Ben Ashdown | below | - |\n| Eva Lindmark | meets | - |\n", "appraisal list"),
    ("review.txt", "Performance appraisal 2026\nEmployee: Anna Birkholm\nOverall rating: 2\nStrengths: careful\nAreas for improvement: misses deadlines\nPromotion: no\n", "appraisal of one person"),
    ("bank.txt", "my new bank account, please use it for the salary: DE89 3704 0044 0532 0130 00\n", "bank or identity numbers"),
]
QUIET = [
    ("policy.txt", "A password must have twelve characters. Change your password every year. Never write a password down.\n"),
    ("reset.txt", "Forgot your password? Open the portal, choose Reset password and follow the steps.\n"),
    ("form.txt", "Performance appraisal\nEmployee: ____________\nOverall rating: ____\nStrengths:\nAreas for improvement:\n"),
    ("login.py", "password = os.environ['DB_PASSWORD']\nif not password:\n    password = getpass.getpass('Password: ')\n"),
    ("run.sh", 'PASSWORD=${1:?usage: $0 password}\nDB_PASSWORD="$(vault read -field=pw kv/db)"\n'),
    ("app/.env.example", "DB_USER=app\nDB_PASSWORD=changeme\n"),
    ("app.log", "2026-10-17 05:36:34 DEBUG password=******** user=anna\n2026-10-17 05:36:35 INFO password changed for user ben\n"),
    ("poetry.lock", '[[package]]\nname = "secret-store"\nversion = "1.2.3"\nhash = "sha256:7c437bbd6b0d2f3a9e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5"\n'),
    ("suppliers.csv", "Supplier,Quality,Delivery,Overall rating\nBirch Ltd,4,5,5\nCedar GmbH,3,4,4\nMaple Inc,5,5,5\nOakline Ltd,2,3,3\n"),
    ("budget.csv", "Department,Salary cost total,Headcount\nCC552 Quality,3200000,56\nCC507 Finance,2953000,23\nCC101 Sales,1953000,19\nCC102 Lab,953000,9\n"),
    ("terms.tsv", "password = Passwort / mot de passe / contraseña\nsalary = Gehalt / salaire\n"),
    ("vault.txt", "The login for birch07 is in the password safe, ask Iris for access.\n"),
]


@pytest.mark.parametrize("name, data, kind", FOUND, ids=[f"{n}-{k}" for n, _, k in FOUND])
def test_what_it_finds(name, data, kind):
    assert kind in sure(name, data)


@pytest.mark.parametrize("name, data", QUIET, ids=[n for n, _ in QUIET])
def test_what_it_leaves_alone(name, data):
    assert not sure(name, data)


def test_no_value_leaves():
    for name, data, _ in FOUND:
        for row in rows(name, data):
            row.pop("_same")
            assert VALUE not in json.dumps(row)


def test_the_same_secret_is_known_again_but_only_in_one_run():
    one, two = rows("a.txt", FOUND[0][1])[0]["_same"], rows("b/c.txt", FOUND[0][1])[0]["_same"]
    assert one == two and look.judge_bytes(look.Scan(), "anna/a.txt", FOUND[0][1].encode())[0][0]["_same"] != one


def test_no_pattern_can_be_made_slow():
    """Everything a stranger writes into a file goes through these patterns."""
    patterns = {name: value for name, value in vars(look).items() if isinstance(value, re.Pattern)}
    for group in (look.FORMATS, look.COMMANDS, look.SHAPES, look.DISGUISED, look.NATIONAL):
        patterns.update({f"{part}": part for entry in group for part in entry if isinstance(part, re.Pattern)})
    patterns.update({"words " + name: value for name, value in SCAN.words.items()})
    short = {"HOLDER", "WEAK", "ALGORITHM", "REFERENCE", "PHRASE", "CODE_WORD", "IDENTIFIER", "CRYPT", "HEX", "NOT_PAIR", "NO_VALUE", "AFTER", "PROSE", "PLAIN", "SHORT_OWNER", "HEAD_NO", "TAIL_NO", "MARK", "NAME", "THINGS", "FIRM", "SPOKEN_TO",
             "HISTORY", "PACKAGE", "EXAMPLE", "EXAMPLE_CODE", "LOCKFILE", "WORDS_FILE", "NAME_PARTS", "NAME_SECRET", "ADMIN", "JOINED", "SPEAKER", "ABOUT"}  # these only ever see a value, one line or a name
    nasty = [word for word in ("a", "a ", "A a", "aA1!", "password ", "Name Name ", "1.", "1,", "- ", "=", "a.b", "a-", "a_", "\t", "a:b:", "x@y.", "/a", "Ab, ", "1 000 ", "'a' ", '"a",', "(", "é ", "名 ", "-u a -p ")]
    slow = []
    for name, pattern in patterns.items():
        for text in nasty:
            text = text * ((400 if name in short else 20000) // len(text))
            began = time.monotonic()
            for _ in pattern.finditer(text + "\n!"):
                if time.monotonic() - began > 1:
                    break
            if time.monotonic() - began > 1:
                slow.append(f"{name[:80]!r} on {text[:9]!r}")
    assert not slow, "\n".join(slow)


# ---- as a program -------------------------------------------------------------------------------------------------------
@pytest.fixture
def area(tmp_path):
    top = tmp_path / "homes"
    (top / "anna").mkdir(parents=True)
    os.chmod(top / "anna", 0o755)
    (tmp_path / "set.json").write_text(json.dumps({"areas": [str(top)], "files_second": 5000, "own_files": True}))
    os.chmod(tmp_path / "set.json", 0o600)
    return top


def start(area, *more, **given):
    return subprocess.Popen([sys.executable, "-B", str(LOOK), str(area), "--settings", str(area.parent / "set.json"), *more], stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd="/", **given)


def run(area, *more):
    process = start(area, *more)
    out, err = process.communicate(timeout=120)
    return process.returncode, [json.loads(line) for line in out.splitlines()], out + err


def packed(*parts):
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, content in parts:
            archive.writestr(name, content)
    return data.getvalue()


def test_a_home_full_of_traps(area):
    home = area / "anna"
    good = f"server birch07\nuser: anna\npassword: {VALUE}\n".encode()

    def put(name, data):
        name = os.path.join(os.fsencode(home), name if isinstance(name, bytes) else name.encode())
        with open(name, "wb") as file:
            file.write(data)

    put("good.txt", good)
    os.utime(home / "good.txt", (1, 1))
    os.mkfifo(home / "passwords.txt")
    here = os.getcwd()
    os.chdir(home)
    with socket.socket(socket.AF_UNIX) as sock:
        sock.bind("sock")
    os.chdir(here)
    outside = area.parent / "outside.txt"
    outside.write_bytes(good)
    os.symlink(outside, home / "salary.txt")
    os.symlink(home, home / "loop")
    os.symlink("/", home / "rootdir")
    os.link(home / "good.txt", home / "second.txt")
    with open(home / "salary_all.txt", "wb") as file:
        file.truncate(1 << 40)
    bomb = packed(("passwords.txt", b"\0" * (200 << 20)))
    put("bomb.zip", bomb)
    put("passwords.xlsx", bomb)
    put("nested.zip", packed(*((f"{n}.zip", bomb) for n in range(20))))
    put("bomb.log.gz", gzip.compress(b"password " * (8 << 20)))
    entities = '<?xml version="1.0"?><!DOCTYPE l [<!ENTITY a "ha">' + "".join(f'<!ENTITY {chr(98 + i)} "{("&" + chr(97 + i) + ";") * 10}">' for i in range(9)) + "]><w><p>&j;</p></w>"
    put("salary letter.docx", packed(("word/document.xml", entities)))
    put("damaged.pdf", b"%PDF-1.7\n1 0 obj<</Type/Pages/Kids[1 0 R]/Count 99999999>>endobj\ntrailer<</Root 1 0 R>>\n%%EOF")
    names = [b"new\nline.txt", b"esc\x1b[2J.txt", b"bad\xff\xfeutf.txt", b"=HYPERLINK(1).txt", b"<script>alert(1)<", f"pw is {VALUE}.txt".encode()]
    for name in names:
        put(name, good)
    for word in ("password ", "a://b:", "password=", "1 ", "send ", "mysql -p", "curl -u ", "_-"):
        put(f"slow {re.sub('[^a-z1]', '', word)}.txt", b"password iban employee " + word.encode() * (1000000 // len(word)))
    deep = os.open(home, os.O_RDONLY)
    for _ in range(300):
        os.mkdir("deep_deep_deep", dir_fd=deep)
        below = os.open("deep_deep_deep", os.O_RDONLY, dir_fd=deep)
        os.close(deep)
        deep = below
    os.close(deep)
    (home / ".snapshot").mkdir()
    (home / ".snapshot" / "good.txt").write_bytes(good)

    def times():
        return {name: (home / os.fsdecode(name)).lstat()[7:9] for name in [b"good.txt", *names]}

    before = times()
    code, found, everything = run(area)
    assert code == 0 and found[-1]["type"] == "end"
    places = [row["place"] for row in found if row["type"] == "found" and row["sure"] != "look"]
    assert len({p for p in places if p in ("anna/good.txt", "anna/second.txt")}) == 1
    assert len(places) >= 1 + len(names) and not any("salary" in p or ".snapshot" in p or "loop" in p or "rootdir" in p for p in places)
    assert VALUE.encode() not in everything and b"\x1b" not in everything
    assert before == times()  # not even the time of the last access changed
    assert found[-1]["left_out"]["second name of the same file"] == 1


def test_it_goes_on_when_a_worker_dies(area):
    for number in range(400):
        (area / "anna" / f"{number}.txt").write_text(f"user: anna\npassword: {VALUE}\n" + "x " * 30000)
    process = start(area)
    children, killed = Path(f"/proc/{process.pid}/task/{process.pid}/children"), 0
    while process.poll() is None and killed < 3:
        time.sleep(0.15)
        for child in children.read_text().split()[:1]:
            os.kill(int(child), signal.SIGKILL)
            killed += 1
    assert killed
    out, err = process.communicate(timeout=100)
    end = json.loads(out.splitlines()[-1])
    assert process.returncode == 0 and end["type"] == "end" and end["rows"] + end["left_out"].get("a worker ended over it", 0) >= 400


def test_it_stops_when_nobody_listens(area):
    for number in range(3000):
        (area / "anna" / f"{number}.txt").write_text("password " * 200)
    (area.parent / "set.json").write_text(json.dumps({"areas": [str(area)], "files_second": 100, "own_files": True}))
    process = start(area)
    process.stdout.readline()
    process.stdout.close()
    began = time.monotonic()
    assert process.wait(timeout=30) == 74 and time.monotonic() - began < 15


@pytest.mark.parametrize("given, word", [
    ({"areas": ["/srv"]}, "not one of the areas"),
    ({"areas": []}, "`areas` is needed"),
    ({"areas": ["x"], "command": "id"}, "known are"),
    (None, "no valid JSON"),
])
def test_it_refuses(area, given, word):
    (area.parent / "set.json").write_text(json.dumps(given) if given else "{")
    code, found, everything = run(area)
    assert code == 78 and not found and word in everything.decode()


def test_settings_that_others_can_change_are_refused(area):
    os.chmod(area.parent / "set.json", 0o666)
    code, _, everything = run(area)
    assert code == 78 and b"can be changed by others" in everything


def test_an_area_behind_a_link_is_refused(area):
    link = area.parent / "link"
    link.symlink_to("/etc")
    (area.parent / "set.json").write_text(json.dumps({"areas": [str(link)]}))
    process = subprocess.run([sys.executable, str(LOOK), str(link), "--settings", str(area.parent / "set.json")], capture_output=True)
    assert process.returncode == 78 and b"or a link" in process.stderr


def test_a_check_looks_at_nothing(area):
    code, found, _ = run(area, "--check")
    assert code == 0 and [row["type"] for row in found] == ["ready"]


def test_who_can_read_it(area):
    for name, mode in (("all.txt", 0o644), ("group.txt", 0o640), ("own.txt", 0o600)):
        (area / "anna" / name).write_text(FOUND[0][1])
        os.chmod(area / "anna" / name, mode)
    _, found, _ = run(area)
    reach = {row["place"]: row["readable_by"] for row in found if row["type"] == "found"}
    assert reach["anna/all.txt"] == "everyone" and reach["anna/group.txt"].startswith("the group ")
