"""The smallest account for a scan, written from the questions themselves.

For servers with a shell this is one script that its administrator reads and runs. It makes an account whose key can do nothing but ask
the questions of the chosen products, word for word. Both this script and our own gateway hold that list, so neither has to trust the other.
"""

from __future__ import annotations

import re
import shlex
from collections.abc import Iterable

from .manifest import Adapter, Question
from .transports.ssh import BY_THE_ADMINISTRATOR, PREFIX
from .util import UsvafError

HELPER, ACCOUNT = "/usr/local/sbin/usvaf-read", re.compile(r"[a-z_][a-z0-9_-]{0,30}")
KEY = re.compile(r"(ssh-ed25519|ecdsa-sha2-nistp(256|384|521)|ssh-rsa|sk-ssh-ed25519@openssh\.com) [A-Za-z0-9+/]+={0,3}")


def helper(adapters: Iterable[Adapter]) -> str:
    """The script that stands between the key and the server. It needs nothing but a plain shell."""
    questions = [question for adapter in adapters for question in adapter.questions.values() if question.over == "ssh" and not question.bill]
    lists = {}
    for root in (False, True):
        cases = dict.fromkeys(_case(question) for question in questions if question.root == root)
        lists[root] = "\n".join(cases)
    return f"""#!/bin/sh
# Written by usvaf. The only program that the key of the scan account can start: it runs the questions below and refuses all others.
# Every question reads. None changes anything. Lines in ask_as_root go through sudo, which allows this account this one file and nothing else.
LC_ALL=C; PATH=/usr/sbin:/usr/bin:/sbin:/bin; export LC_ALL PATH
unset IFS ENV BASH_ENV CDPATH
set -f

no() {{ echo "not in the list of questions" >&2; exit {BY_THE_ADMINISTRATOR}; }}

# fits VALUE LONGEST FIRST REST: only these letters, and never a way up
fits() {{
    [ -n "$1" ] && [ "${{#1}}" -le "$2" ] || return 1
    case $1 in *..*) return 1 ;; esac
    first=${{1%"${{1#?}}"}}; rest=${{1#?}}
    eval "case \\$first in [$3]) ;; *) return 1 ;; esac"
    eval "case \\$rest in *[!$4]*) return 1 ;; esac"
}}

# Each question stands alone. A line that does not fit one of them may still be another one.
ask() {{
{lists[False]}
    no
}}

ask_as_root() {{
{lists[True]}
    no
}}

if [ "$(id -u)" = 0 ]; then
    line=$1; ask_as_root
fi
line=${{SSH_ORIGINAL_COMMAND-}}
case $line in {shlex.quote(PREFIX)}*) line=${{line#{shlex.quote(PREFIX)}}} ;; *) no ;; esac
case $line in
    'sudo -n '*) exec sudo -n {HELPER} "${{line#sudo -n }}" ;;
    *) ask ;;
esac
"""


def _case(question: Question) -> str:
    """One branch: the whole line, or its fixed beginning and end around one checked value."""
    if not question.names:
        return f"    case $line in {shlex.quote(question.line)}) exec {question.line} ;; esac"
    before, after = question.texts
    value = question.values[question.names[0]]
    words = shlex.split(before + "\0" + after)
    command = " ".join(_word(word) if "\0" in word else shlex.quote(word) for word in words)
    return (f"    case $line in {shlex.quote(before)}*{shlex.quote(after) if after else ''})\n        value=${{line#{shlex.quote(before)}}}" + (f"; value=${{value%{shlex.quote(after)}}}" if after else "")
            + f"\n        if fits \"$value\" {value.most} '{_letters(value.first)}' '{_letters(value.chars)}'; then exec {command}; fi ;;\n    esac")


def _word(word: str) -> str:
    before, after = word.split("\0")
    return (shlex.quote(before) if before else "") + '"$value"' + (shlex.quote(after) if after else "")


def _letters(chars: str) -> str:
    """The manifest only allows letters that mean nothing to a shell. This is looked at again, because the text goes through `eval`."""
    if not re.fullmatch(r"[A-Za-z0-9_./:@=+,-]+", chars):
        raise UsvafError("letters", "a value allows letters that cannot be checked in a shell")
    return chars


def install(adapters: list[Adapter], key: str, account: str = "usvaf", source: str = "") -> str:
    """The whole script for the administrator: account, helper, one line for sudo, one line for the key."""
    key = " ".join(key.split()[:2])
    if not KEY.fullmatch(key):
        raise UsvafError("key", "this is no public SSH key. Give the file that ends with .pub")
    if not ACCOUNT.fullmatch(account) or account == "root":
        raise UsvafError("account", "an account name has small letters, digits, _ and -")
    if source and not re.fullmatch(r"[0-9a-fA-F.:/,]+", source):
        raise UsvafError("address", "write the address from which the scans come, for example 192.0.2.5")
    text = helper(adapters)
    limits = "restrict," + (f'from="{source}",' if source else "")
    return f"""#!/bin/sh
# Makes the account "{account}" for read-only security scans. Read it, then run it as root on the server: sh THIS_FILE
# Take all of it away again with: sh THIS_FILE remove
# It allows the questions of: {", ".join(adapter.title for adapter in adapters)}
set -eu
[ "$(id -u)" = 0 ] || {{ echo "run this as root" >&2; exit 1; }}
umask 022
if [ "${{1-}}" = remove ]; then
    rm -f /etc/sudoers.d/usvaf-read {HELPER}
    if id {account} >/dev/null 2>&1; then rm -rf /var/lib/{account}/.ssh; userdel {account}; rmdir /var/lib/{account} 2>/dev/null || true; fi
    echo "The account and its rights are gone."
    exit 0
fi

cat > {HELPER}.new <<'END_OF_HELPER'
{text}END_OF_HELPER
chown 0:0 {HELPER}.new; chmod 0755 {HELPER}.new; mv {HELPER}.new {HELPER}

id {account} >/dev/null 2>&1 || useradd --system --home-dir /var/lib/{account} --shell /bin/sh --comment "read-only security scans" {account}
usermod --password '*' {account}      # no password works, a key does
mkdir -p /var/lib/{account}/.ssh
cat > /var/lib/{account}/.ssh/authorized_keys <<'END_OF_KEY'
{limits}command="{HELPER}" {key} usvaf
END_OF_KEY
# the account can read its key, and cannot change it
chown -R 0:0 /var/lib/{account}; chmod 0755 /var/lib/{account} /var/lib/{account}/.ssh; chmod 0644 /var/lib/{account}/.ssh/authorized_keys
if command -v restorecon >/dev/null 2>&1; then restorecon -R /var/lib/{account} {HELPER} || true; fi

cat > /etc/sudoers.d/.usvaf-read.new <<'END_OF_SUDO'
Defaults:{account} !requiretty
{account} ALL=(root) NOPASSWD: {HELPER}
END_OF_SUDO
chmod 0440 /etc/sudoers.d/.usvaf-read.new
visudo -c -q -f /etc/sudoers.d/.usvaf-read.new
mv /etc/sudoers.d/.usvaf-read.new /etc/sudoers.d/usvaf-read
echo "Ready. The key can ask $(grep -c 'exec ' {HELPER}) questions and do nothing else."
"""


def others(adapters: Iterable[Adapter]) -> list[tuple[str, str]]:
    """What the script cannot do, in the words of the manifest: accounts in products without a shell, and roles inside a database."""
    return [(adapter.title, adapter.account.strip()) for adapter in adapters if adapter.over not in ("service", "tool", "places", "passwords") and adapter.account]


