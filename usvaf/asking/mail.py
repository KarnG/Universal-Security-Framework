"""Mail: SMTP, IMAP and POP3. Whether passwords can travel in clear text. No mail is sent, and no relay is tried."""

from __future__ import annotations

import re

from .line import Cut, Line, NotThis, Unusable
from .registry import extra, question

_READABLE = {"PLAIN", "LOGIN"}  # ways to sign in that hand over the password itself


@question("smtp", greeting=rb"(220|554)[ -][^\n]{0,500}(SMTP|[Mm]ail|Postfix|Exim|Exchange)")
def smtp(line: Line) -> dict:
    """The greeting and the abilities that EHLO brings."""
    line.open()
    code, greeting = _smtp_reply(line)
    if code != 220:
        raise Unusable("the server does not want to talk with this address")
    line.send(b"EHLO usvaf.invalid\r\n")
    code, abilities = _smtp_reply(line)
    if code != 250:
        raise NotThis("not the language of SMTP")
    ways = {way for row in abilities if row.upper().startswith("AUTH") for way in re.split(r"[ =]", row.upper())[1:]}
    facts = _mail_facts(line, " ".join(greeting), any(row.upper() == "STARTTLS" for row in abilities), sorted(ways - {""}))
    with extra():
        line.send(b"QUIT\r\n")
    return facts


def _mail_facts(line: Line, banner: str, starttls: bool, ways: list[str], clear: bool | None = None) -> dict:
    """`password_in_clear_text`: the server takes a password on this connection, and nothing protects the connection."""
    clear = bool(_READABLE & set(ways)) if clear is None else clear
    return {"banner": banner, "starttls": starttls, "sign_in_with": ways, "password_in_clear_text": clear and not line.tls}


def _smtp_reply(line: Line) -> tuple[int, list[str]]:
    rows = []
    for _ in range(100):
        text = line.until(b"\n", 4096).decode("utf-8", "replace").rstrip()
        if not re.match(r"\d{3}([ -]|$)", text):
            raise NotThis("not the language of SMTP")
        rows.append(text[4:])
        if text[3:4] != "-":
            return int(text[:3]), rows
    raise Cut("a reply without an end")


@question("imap", greeting=rb"\* (OK|PREAUTH|BYE) ")
def imap(line: Line) -> dict:
    """CAPABILITY, which every client may ask before the sign-in."""
    line.open()
    greeting = line.until(b"\n", 4096)
    if greeting.startswith(b"* PREAUTH"):
        return {"answers_without_login": "a mailbox", "banner": greeting.decode("utf-8", "replace")}
    if not greeting.startswith(b"* OK"):
        raise NotThis("not the language of IMAP")
    line.send(b"a1 CAPABILITY\r\n")
    abilities: set[str] = set()
    for _ in range(100):
        text = line.until(b"\n", 8192).decode("utf-8", "replace").upper()
        if text.startswith("* CAPABILITY"):
            abilities = set(text.split()[2:])
        if text.startswith("A1 "):
            break
    if not abilities:
        raise Unusable("the server does not name its abilities")
    ways = sorted(ability.removeprefix("AUTH=") for ability in abilities if ability.startswith("AUTH="))
    facts = _mail_facts(line, greeting[5:].decode("utf-8", "replace"), "STARTTLS" in abilities, ways, "LOGINDISABLED" not in abilities)
    with extra():
        line.send(b"a2 LOGOUT\r\n")
    return facts


@question("pop3", greeting=rb"\+OK")
def pop3(line: Line) -> dict:
    """CAPA, which every client may ask before the sign-in (RFC 2449)."""
    line.open()
    greeting = line.until(b"\n", 4096)
    if not greeting.startswith(b"+OK"):
        raise NotThis("not the language of POP3")
    line.send(b"CAPA\r\n")
    if not line.until(b"\n", 4096).startswith(b"+OK"):
        raise Unusable("the server does not name its abilities")
    rows = [row.split() for row in line.until(b".\r\n").decode("utf-8", "replace").upper().split("\r\n")]
    abilities = {row[0]: row[1:] for row in rows if row}
    ways = sorted(abilities.get("SASL", []))
    clear = "USER" in abilities or bool(_READABLE & set(ways))
    facts = _mail_facts(line, greeting[4:].decode("utf-8", "replace"), "STLS" in abilities, ways, clear)
    with extra():
        line.send(b"QUIT\r\n")
    return facts
