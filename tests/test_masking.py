"""A password in the text of a command stays on the server: not in a name, a finding, a fact, the report, the result or the log."""

from __future__ import annotations

import time

import pytest
import real
from test_command import _prepare, usvaf  # noqa: F401 - a fixture
from test_linux import HEALTHY, bench, rule

from usvaf.masking import everywhere, masked

P = "Hunter2-Secret"
SECRETS = [
    f"/usr/bin/sshpass -p {P} ssh backup@nas1", f"/usr/bin/sshpass -p{P} ssh nas1", f"sshpass -p '{P} two' ssh nas1", f"/usr/bin/tool --password={P} x", f"tool --password {P} x", f'tool --db-password="{P} b" x', f"tool -passwd {P}", f"tool --token {P}",
    f"tool --api-key={P}", f"/usr/bin/mysqldump -u root -p{P} shop", f"mysql -uroot -p'{P}' shop", f"PGPASSWORD={P} pg_dump shop", f"MYSQL_PWD={P} mysql", f"PASS={P} /opt/job.sh", f"env DB_SECRET='{P}' /opt/job.sh", f"AWS_SECRET_ACCESS_KEY={P} aws s3 ls",
    f"/usr/bin/curl -u admin:{P} https://a.example/x", f"curl -sSu admin:{P} https://a.example", f"curl --user admin:{P} x", f"curl -H 'Authorization: Bearer {P}' https://a.example", f'curl -H "Authorization: Basic {P}==" x', f"curl -H 'X-Vault-Token: {P}' x",
    f"rsync https://mara:{P}@a.example/x /srv", f"mongodump mongodb://root:{P}@db.example/shop", f"git clone https://{P}{P}@git.example/x", f"scp-tool mara:{P}@nas1", f"/usr/bin/ldapsearch -x -D cn=admin -w {P} -b dc=example", f"smbclient //nas1/x -U mara%{P}",
    f"mount -t cifs -o username=mara,password={P} //nas1/x /mnt", f"redis-cli -a {P} info", f"ipmitool -H bmc1 -U admin -P {P} sensor", f"openssl enc -k x -pass pass:{P}", f"echo {P} | sudo -S reboot", f"echo root:{P} | chpasswd", f"sqlplus system/{P}@shop",
    f"htpasswd -b /etc/x mara {P}", f"docker login -u mara -p {P} registry.example", f"snmpwalk -v3 -u mara -A {P} -X {P} sw1", f"tool --password=\\ {P}", f'{{"user": "mara", "password": "{P}"}}', f"zip -P {P} a.zip b", f"tool --config x.json --secret-key={P}; mysql -p{P}"]
HARMLESS = ["/usr/bin/systemctl restart nginx", "/usr/bin/passwd mara", "/usr/bin/passwd -S -a", "NOPASSWD: /usr/bin/uptime", "tool --password-file=/etc/tool/secret", "tool --password-file /etc/x", "/usr/bin/sshpass -p * ssh nas1", "PermitEmptyPasswords no", "password_encryption = md5",
            "mysql -p shop", "mkdir -p /srv/projects", "ssh -p 2222 mara@nas1", "scp a mara@nas1:/srv/x", "/usr/bin/tar -cpf /a.tar /srv", "requirePassword=no", "nas1:/srv/projects", "https://a.example:8443/x", "uid=mara,ou=people,dc=corp,dc=example",
            "SHA256:9irVWpOXfjrDE3QL5P3gbld/LLaXeZU1C0/cG9o/GuE", "ssh-ed25519@openssh.com,aes256-gcm@openssh.com", "a second token is needed", "lp -p 2 && cp -p a b"]


@pytest.mark.parametrize("text", SECRETS)
def test_a_password_is_hidden(text):
    out = masked(text)
    assert P not in out and "hidden" in out and out.split()[0].split("=")[0] == text.split()[0].split("=")[0]


@pytest.mark.parametrize("text", HARMLESS)
def test_other_text_stays(text):
    assert masked(text) == text


def test_no_text_takes_long():
    start = time.monotonic()
    for text in ("--password=" + "\\\\" * 50_000, "a-" * 50_000 + "password", "echo " * 20_000, "sshpass -p " * 10_000, "'\"" * 50_000 + "password=", "://" + "a:" * 50_000, "mysql ; " * 10_000, "A_" * 50_000):
        masked(text)
    assert time.monotonic() - start < 5


def test_facts_and_opinions_leave_the_judge_without_it():
    text = str(bench(sudoers=rule(f"/usr/bin/sshpass -p {P} ssh nas1")).judge())
    assert P not in text and "sshpass -p hidden ssh nas1" in text
    assert everywhere({"a": [f"PASS={P}", 1, None]}) == {"a": ["PASS=hidden", 1, None]}


def test_no_file_of_a_whole_scan_holds_it(usvaf, tmp_path):  # noqa: F811
    """A real sshd with the answers of a server whose sudo rule holds a password."""
    folder = tmp_path / "server"
    folder.mkdir()
    (folder / "sudoers.json").write_text(rule(f"/usr/bin/sshpass -p {P} ssh nas1"))
    (folder / "name").write_text(HEALTHY["name"])
    script = folder / "answers"
    script.write_text(f'#!/bin/sh\ncase "$SSH_ORIGINAL_COMMAND" in *cvtsudoers*) cat {folder}/sudoers.json ;; *"uname -n"*) cat {folder}/name ;; *"ip -j"*) echo "[]" ;; *) exit 1 ;; esac\n')
    script.chmod(0o755)
    with real.sshd(folder, f"ForceCommand {script}") as (port, _, _), real.open_store():
        _prepare(usvaf, port, folder / "user")
        usvaf("doctor", "--trust-first")
        said = usvaf("scan", "box", "--only", "linux")[1]
        said += "".join(usvaf(*words)[1] for words in (("report", "--json"), ("report",), ("admin", "log")))
    files = [path.read_bytes() for path in usvaf.home.rglob("*") if path.is_file() and path.stat().st_size]
    assert "sshpass" in said or any(b"sshpass" in one for one in files)
    assert P not in said and not any(P.encode() in one for one in files)
