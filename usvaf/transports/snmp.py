"""SNMP version 3 with sign-in and encryption, reading only. A question is one numeric tree: `1.3.6.1.2.1.1`."""

from __future__ import annotations

import re
import subprocess
import tempfile
from pathlib import Path

from ..manifest import Question
from . import MOST_BYTES, NotReached, SignInFailed, Way, answer

WORD = re.compile(r"[\x21\x23-\x5b\x5d-\x7e]+")  # printable, without a quote and without a backslash


class Snmp:
    def __init__(self, way: Way):
        if way.jump:
            raise NotReached("no_way", "SNMP does not go through a jump host")
        self.way, credential = way, way.credential or {}
        if credential.get("kind") != "snmpv3" or not all(WORD.fullmatch(str(credential.get(k, ""))) for k in ("user", "auth_password", "privacy_password")):
            raise SignInFailed("wrong_kind", "SNMP needs a credential of the kind snmpv3, in plain letters, digits and signs")
        self._settings = "\n".join(("defVersion 3", "defSecurityLevel authPriv", f'defSecurityName "{credential["user"]}"', f"defAuthType {_known(credential.get('auth_type'), 'SHA-256')}",
                                    f"defPrivType {_known(credential.get('privacy_type'), 'AES')}", f'defAuthPassphrase "{credential["auth_password"]}"', f'defPrivPassphrase "{credential["privacy_password"]}"', ""))

    def ask(self, question: Question, line: str) -> dict:
        if not re.fullmatch(r"\d+(\.\d+)+", line):
            return answer("failed", why="an SNMP question is a row of numbers")
        host = f"udp6:[{self.way.address}]:{self.way.port}" if ":" in self.way.address else f"udp:{self.way.address}:{self.way.port}"
        with tempfile.TemporaryDirectory(prefix="usvaf-") as folder:
            conf = Path(folder, "snmp.conf")
            conf.touch(mode=0o600)
            conf.write_text(self._settings)  # a file keeps the passwords out of the list of processes
            try:
                done = subprocess.run(["snmpbulkwalk", "-On", "-Oe", "-OU", "-OQ", "-t", "3", "-r", "1", host, line], capture_output=True, timeout=self.way.seconds, check=False,
                                      env={"PATH": "/usr/bin:/bin", "SNMPCONFPATH": folder, "SNMP_PERSISTENT_DIR": folder, "MIBS": "", "HOME": folder})
            except FileNotFoundError:
                raise NotReached("no_program", "snmpbulkwalk is missing. Install the package snmp (Debian, Ubuntu) or net-snmp-utils (Red Hat)") from None
            except subprocess.TimeoutExpired:
                return answer("failed", why=f"no end after {self.way.seconds:.0f} seconds")
        if done.returncode:
            if re.search(rb"Authentication failure|Unknown user|Decryption|authorizationError", done.stderr):
                raise SignInFailed("sign_in_refused", f"{self.way.host} did not accept the SNMP user")
            raise NotReached("not_reached", f"{self.way.host}: no answer over SNMP")
        return answer("ok", done.stdout[:MOST_BYTES].decode("utf-8", "replace"), cut=len(done.stdout) > MOST_BYTES)

    def close(self) -> None:
        pass


def _known(given: str | None, usual: str) -> str:
    return given if given in ("SHA", "SHA-224", "SHA-256", "SHA-384", "SHA-512", "AES", "AES-192", "AES-256") else usual
