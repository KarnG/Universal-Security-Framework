"""Hides what looks like a password in the text of a command. Such text comes from sudo rules, cron lines, services and lists of processes.

There is one place where it is used for everything that a check or a fact says: the judge, before its answer leaves the process
(`judging.py`). It hides too much rather than too little, and it can not know a secret that looks like an ordinary word.
"""

from __future__ import annotations

import re
from typing import Any

HIDDEN = "hidden"
VALUE = r"""(?:\\.|"(?:[^"\\]|\\.)*"|'[^']*'|[^\s"'\\]|["'\\])+"""
WORD = r"(?:pass(?:word|wd|phrase|code|wort)?|pwd|secret|token|api[-_]?key|access[-_]?key|private[-_]?key|secret[-_]?key|credentials?)"
# These say how something is set, and hide nothing. A `*` or `<...>` stands for any value.
PLAIN = re.compile(r"""["']?(yes|no|true|false|on|off|none|null|nil|never|always|required|optional|enabled|disabled|default|prompt|ask|hidden|\d|\*+|\.\.\.|<[^>]*>|\$\{?\w+\}?|)["']?[,;)]?""", re.I)

_URL = re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://)(?:([^/\s:@\"']*):[^/\s\"']*@|[^/\s:@\"']{20,}@)")
_AT = re.compile(r"(?<![\w./:@-])([\w.\\-]{1,80}(?:/[\w.\\-]{1,80})?):([^\s/:@\"']+)@(?=[\w\[])")                                      # user:password@computer
_HEADER = re.compile(r"(?i)\b((?:proxy-)?authorization|x-[a-z-]*(?:token|key|secret)|private-token|(?:set-)?cookie)(\s*[:=]\s*)((?:basic|bearer|token|digest|negotiate|apikey)\s+)?([^\"'\r\n]+)")
_OPTION = re.compile(rf"(?i)(?<![\w-])(--?(?:[a-z0-9]+[-_])*{WORD}|-pw|--?pass(?:in|out)|--?[a-z]*(?:password|passwd))(\s*=\s*|\s+)({VALUE})")
_SETTING = re.compile(rf"""(?<![A-Za-z0-9])((?:[\w.-]{{0,60}}[_.-])?{WORD}|[A-Z0-9_]{{0,60}}(?:PASS|PASSWORD|PASSWD|PWD|SECRET|TOKEN)|\w{{0,60}}(?:[Pp]assword|[Pp]asswd))(["']?\s*[=]\s*|["']\s*:\s*)({VALUE})""", re.I)
_KINDS = re.compile(r"(?<![\w-])((?:pass|/p|/pass|/password):)([^\s\"']+)")                                                        # openssl pass:X, xfreerdp /p:X
_PIPED = re.compile(r"(?i)\b(echo|printf)\s+([^|;&]+?)(\s*\|\s*(?:\S*/)?(?:sudo|chpasswd|passwd|su|cryptsetup|kinit|openssl|gpg|docker|smbpasswd)\b)")
_SHAPES = re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{20,}|github_pat_\w{20,}|glpat-[\w-]{16,}|xox[abprs]-[\w-]{10,}|hvs\.[\w-]{20,}|sk-[\w-]{20,}|eyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]*)|\$(?:1|2[aby]|5|6|7|y|gy)\$[./A-Za-z0-9$=,-]{12,}")
# Short options that carry a password, by program. {V} is the value. Some programs take it only without a blank.
_SHORT = [(re.compile(rf"(?<![\w-])(?:{names})(?:\.exe)?(?=\s)", re.I), re.compile(option.replace("{V}", f"({VALUE})"))) for names, option in (
    (r"sshpass", r"(?<=\s)(-\w*p\s*){V}"), (r"(?:mysql|mariadb)[\w-]*|mytop|innobackupex|xtrabackup", r"(?<=\s)(-p){V}"),
    (r"curl|wget|http|https|xh", r"(?<=\s)(-\w*[uUa]\s*|--(?:proxy-)?user[= ]\s*|--auth[= ]\s*)([^\s:]+:\S+)"), (r"ldap\w+|ldbsearch", r"(?<=\s)(-w\s*){V}"),
    (r"smbclient|rpcclient|net|smbget|smbmap|smbcacls|nmblookup|winexe|wmic|mount\.cifs", r"(?<=\s)(-U\s*[^\s%]+%|--user[= ][^\s%]+%|-p\s+){V}"), (r"redis-cli|valkey-cli", r"(?<=\s)(-a\s+){V}"),
    (r"mongo\w*", r"(?<=\s)(-p\s*){V}"), (r"ipmitool", r"(?<=\s)(-[PK]\s*){V}"), (r"7z[ar]?|unzip|zip|rar|unrar", r"(?<=\s)(-(?:p|hp|P)\s*){V}"), (r"snmp\w+", r"(?<=\s)(-[cAX]\s*){V}"),
    (r"sqlcmd|bcp|osql|isql|tsql|mosquitto_\w+|dbaccess|evil-winrm|psexec|net\s+use", r"(?<=\s)(-[Pp]\s*){V}"), (r"docker|podman|nerdctl|buildah|skopeo|helm|az", r"(?<=\slogin\s)(.*?\s-p\s*){V}"),
    (r"sqlplus|rman|expdp|impdp|exp|imp", r"(\s[\w$#]+/)([^\s@/]+)"), (r"htpasswd", r"(\s-\w*b\w*\s+\S+\s+\S+\s+){V}"), (r"vncviewer|x11vnc", r"(?<=\s)(-passwd\s+){V}"), (r"pscp|plink|psftp", r"(?<=\s)(-pw\s+){V}"))]
_HINT = re.compile(r"(?i)pass|pwd|secret|token|key|cred|authorization|cookie|/p:|-[a-z]*[puwaxck]|@|ey[Jj]|gh[pousr]_|xox|hvs|sqlplus|rman|expdp|impdp|exp |imp |htpasswd|\$\w+\$")


MOST = 4000          # of one text. A finding shows a few hundred signs of it, and what is not looked at does not go out


def _keep(value: str) -> bool:
    return bool(PLAIN.fullmatch(value))


def _last(found: re.Match) -> str:
    """Everything before the value stays, the value goes."""
    value = found[found.lastindex]
    if _keep(value):
        return found[0]
    return found[0][:found.start(found.lastindex) - found.start()] + HIDDEN


def _option(found: re.Match) -> str:
    return found[0] if found[2].isspace() and found[3].startswith("-") else _last(found)


def _short(text: str) -> str:
    """The options of a program count until the next command."""
    for program, option in _SHORT:
        out, at = "", 0
        while hit := program.search(text, at):
            end = next((cut.start() for cut in re.finditer(r"\s[;&|]+\s|;", text[hit.end():])), len(text) - hit.end()) + hit.end()
            out += text[at:hit.end()] + option.sub(_last, text[hit.end():end])
            at = end
        text = out + text[at:]
    return text


def masked(text: str) -> str:
    """The same text without the values that look like passwords."""
    text = text if len(text) <= MOST else text[:MOST] + "..."
    if not _HINT.search(text):
        return text
    text = _PIPED.sub(lambda m: f"{m[1]} {HIDDEN}{m[3]}", text)
    text = _HEADER.sub(lambda m: m[0] if _keep(m[4].strip()) else f"{m[1]}{m[2]}{m[3] or ''}{HIDDEN}", text)
    text = _URL.sub(lambda m: f"{m[1]}{m[2]}:{HIDDEN}@" if m[2] is not None else f"{m[1]}{HIDDEN}@", text)
    text = _AT.sub(lambda m: f"{m[1]}:{HIDDEN}@", text)
    text = _KINDS.sub(_last, _SHAPES.sub(HIDDEN, _short(text)))
    return _SETTING.sub(_last, _OPTION.sub(_option, text))


def everywhere(value: Any) -> Any:
    """The same for a whole row: every text in it, at every depth."""
    if isinstance(value, str):
        return masked(value)
    if isinstance(value, dict):
        return {key: everywhere(one) for key, one in value.items()}
    return [everywhere(one) for one in value] if isinstance(value, (list, tuple)) else value
