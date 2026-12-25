"""The script with which the administrator of a file server allows the look through home directories, and takes it away again."""

from __future__ import annotations

import json
import re

from .. import access
from ..util import UsvafError
from .homes import AREA, LOOK, THERE, adapter, fingerprint

GATE, SETTINGS, GROUP = "/usr/local/sbin/usvaf-homes", "/etc/usvaf-homes.json", re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}")


def write(key: str, area: str, leave_out: list[str], groups: list[str], hours: int, account: str = "usvaf-look", source: str = "") -> str:
    key = " ".join(key.split()[:2])
    if not access.KEY.fullmatch(key):
        raise UsvafError("key", "this is no public SSH key. Give the file that ends with .pub")
    if not access.ACCOUNT.fullmatch(account) or account == "root":
        raise UsvafError("account", "an account name has small letters, digits, _ and -")
    if source and not re.fullmatch(r"[0-9a-fA-F.:/,]+", source):
        raise UsvafError("address", "write the address from which it is started, for example 192.0.2.5")
    if not AREA.fullmatch(area) or ".." in area:
        raise UsvafError("area", "name one folder that holds the homes of many people, for example /home")
    if any(not GROUP.fullmatch(group) for group in groups):
        raise UsvafError("group", "a group name has letters, digits, _ . and -")
    if any(not name.isprintable() or "/" in name or not name for name in leave_out):
        raise UsvafError("leave_out", "`--leave-out` takes the name of a folder directly below the area")
    if not 1 <= hours <= 24:
        raise UsvafError("hours", "one run takes 1 to 24 hours")
    settings = json.dumps({"areas": [area], "leave_out": leave_out, "seconds": hours * 3600}, indent=1)
    limits = "restrict," + (f'from="{source}",' if source else "")
    return f"""#!/bin/sh
# Lets one key look for loose passwords and pay data in {area}. Read it, then run it as root on the server: sh THIS_FILE
# Take all of it away again with: sh THIS_FILE remove
#
# What it makes:
#   {THERE}    the reader, one Python file that you can read below. It opens files for reading only and
#                              prints where something lies and what kind it is, never what it is.
#   {SETTINGS}   the areas it may look at, the folders it leaves out, and how long it may run
#   {GATE}   the only program that the key can start: the reader, and a checksum of it
#   the account "{account}"     an ordinary one without a password and without sudo. It sees what every colleague sees.
# Each start stands in the log of this server (journalctl -t usvaf-homes).
set -eu
[ "$(id -u)" = 0 ] || {{ echo "run this as root" >&2; exit 1; }}
umask 022
if [ "${{1-}}" = remove ]; then
    rm -f {GATE} {THERE} {SETTINGS}
    if id {account} >/dev/null 2>&1; then rm -rf /var/lib/{account}/.ssh; userdel {account}; rmdir /var/lib/{account} 2>/dev/null || true; fi
    echo "The reader, its settings and its account are gone."
    exit 0
fi
[ -x /usr/bin/python3 ] || {{ echo "this server has no /usr/bin/python3" >&2; exit 1; }}
/usr/bin/python3 -c 'import sys; sys.exit(sys.version_info < (3, 6))' || {{ echo "Python 3.6 or newer is needed" >&2; exit 1; }}
[ -d {area} ] && [ ! -L {area} ] || {{ echo "{area} is not a folder on this server" >&2; exit 1; }}
if getent passwd | cut -d: -f6 | grep -qx {area}; then echo "{area} is the home of one person. Name the folder above it" >&2; exit 1; fi

cat > {THERE}.new <<'END_OF_READER'
{LOOK.read_text(encoding="utf-8")}END_OF_READER
[ "$(sha256sum < {THERE}.new | cut -d' ' -f1)" = {fingerprint()} ] || {{ echo "this script was changed on its way" >&2; rm -f {THERE}.new; exit 1; }}
chown 0:0 {THERE}.new; chmod 0755 {THERE}.new; mv {THERE}.new {THERE}

cat > {SETTINGS}.new <<'END_OF_SETTINGS'
{settings}
END_OF_SETTINGS

cat > {GATE}.new <<'END_OF_GATE'
{access.helper([adapter()])}END_OF_GATE
chown 0:0 {GATE}.new; chmod 0755 {GATE}.new; mv {GATE}.new {GATE}

id {account} >/dev/null 2>&1 || useradd --system --home-dir /var/lib/{account} --shell /bin/sh --comment "looks for loose passwords" {account}
usermod --password '*' {account}      # no password works, a key does
chown "0:$(id -g {account})" {SETTINGS}.new; chmod 0640 {SETTINGS}.new; mv {SETTINGS}.new {SETTINGS}
{"".join(f"usermod --append --groups {group} {account}" + chr(10) for group in groups)}mkdir -p /var/lib/{account}/.ssh
cat > /var/lib/{account}/.ssh/authorized_keys <<'END_OF_KEY'
{limits}command="{GATE}" {key} usvaf
END_OF_KEY
chown -R 0:0 /var/lib/{account}; chmod 0755 /var/lib/{account} /var/lib/{account}/.ssh; chmod 0644 /var/lib/{account}/.ssh/authorized_keys
if command -v restorecon >/dev/null 2>&1; then restorecon -R /var/lib/{account} {GATE} {THERE} {SETTINGS} || true; fi
echo "Ready. The account sees what these groups see: $(id -nG {account})"
command -v pdftotext >/dev/null 2>&1 || echo "Without the package poppler-utils, PDF files stay unread."
"""
