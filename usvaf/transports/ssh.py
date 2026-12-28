"""Commands over OpenSSH. One signed-in connection for each target, a fixed host key, no forwarding to us, no terminal."""

from __future__ import annotations

import os
import re
import shutil
import socket
import subprocess
import tempfile
import time
from pathlib import Path

from ..manifest import Question
from ..util import UsvafError, plain
from . import MOST_BYTES, NotReached, SignInFailed, Way, answer, at_most

# The same words in every shell, csh included. sbin is where sshd and exportfs live, and not every account has it in its path.
PREFIX = "env LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin "
ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C.UTF-8"}
NOT_THERE = (126, 127)
SCRIPT_GONE = re.compile(r"usvaf-read: (not found|command not found|inaccessible|No such file)")      # and not `usvaf-read: 35: exec: rpm: not found`
BY_THE_ADMINISTRATOR = 77  # what the script of `usvaf admin access` answers to a question that it does not know


def _in_memory(text: str) -> int:
    """A key that exists in memory only. It is gone when this process ends, however it ends."""
    handle = os.memfd_create("key", os.MFD_CLOEXEC)
    os.fchmod(handle, 0o600)
    os.write(handle, text.strip().encode() + b"\n")
    return handle


class Ssh:
    def __init__(self, way: Way):
        self.way, credential = way, way.credential
        if not credential or credential["kind"] != "key":
            raise SignInFailed("wrong_kind", "SSH signs in with a key")
        if not way.pin:
            raise SignInFailed("no_pin", f"the host key of {way.host} is not known yet. Compare and store it with: usvaf doctor")
        self.folder = Path(tempfile.mkdtemp(prefix="usvaf-", dir=os.environ.get("XDG_RUNTIME_DIR") or None))
        self.link = str(self.folder / "link")
        hosts = self.folder / "hosts"
        hosts.write_text(f"target {way.pin}\n")
        key = _in_memory(credential["private_key"])
        self._through: list[str] = []
        options = {
            "BatchMode": "yes", "IdentitiesOnly": "yes", "StrictHostKeyChecking": "yes", "UserKnownHostsFile": hosts, "GlobalKnownHostsFile": "/dev/null", "HostKeyAlias": "target",
            "HostKeyAlgorithms": _algorithms(way.pin), "PreferredAuthentications": "publickey", "ForwardAgent": "no", "PermitLocalCommand": "no", "UpdateHostKeys": "no",
            "ConnectTimeout": int(min(way.seconds, 15)), "ServerAliveInterval": 10, "ServerAliveCountMax": 3, "LogLevel": "ERROR", "ControlPersist": "no",
        }
        if through := way.options.get("_jump_link"):
            options["ProxyCommand"] = f"ssh -F none -S {through} -W [%h]:%p jump"
        argv = ["ssh", "-F", "none", "-M", "-S", self.link, "-N", "-T", "-i", f"/proc/{os.getpid()}/fd/{key}", "-p", str(way.port), "-l", credential["user"]]
        argv += [part for name, value in options.items() for part in ("-o", f"{name}={value}")]
        self._errors = open(self.folder / "errors", "w+b")  # noqa: SIM115 - closed in close()
        try:
            self._master = subprocess.Popen([*argv, "--", way.address], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=self._errors, env={**ENV, "HOME": str(self.folder)})
            self._wait_for_sign_in()
        except BaseException:
            self.close()
            raise
        finally:
            os.close(key)

    def _wait_for_sign_in(self) -> None:
        end = time.monotonic() + min(self.way.seconds, 30)
        while not os.path.exists(self.link):
            if self._master.poll() is not None:
                raise self._why()
            if time.monotonic() > end:
                raise NotReached("not_reached", f"{self.way.host} did not finish the sign-in in time")
            time.sleep(0.02)

    def _why(self) -> UsvafError:
        if self._errors.closed:
            return NotReached("ended", f"the connection to {self.way.host} was ended from here")
        self._errors.seek(0)
        said = self._errors.read(4000).decode("utf-8", "replace")
        host = self.way.host
        if "HOST IDENTIFICATION HAS CHANGED" in said or "Host key verification failed" in said or "no matching host key" in said:
            return SignInFailed("other_key", f"{host} shows another host key than the stored one. Either it was installed anew, or somebody stands in between. Nothing was sent")
        if "Permission denied" in said or "Too many authentication" in said:
            return SignInFailed("sign_in_refused", f"{host} did not accept the key of {self.way.credential['user']}")
        return NotReached("not_reached", f"{host}: {plain(said.strip().splitlines()[-1] if said.strip() else 'the connection ended', 160)}")

    def ask(self, question: Question, line: str) -> dict:
        command = PREFIX + ("sudo -n " if question.root and self.way.root else "") + line
        with tempfile.TemporaryFile() as errors:
            process = subprocess.Popen(["ssh", "-F", "none", "-S", self.link, "-T", "-o", "BatchMode=yes", "-o", "LogLevel=ERROR", "target", "--", command],
                                       stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=errors, env={**ENV, "HOME": str(self.folder)})
            with at_most(self.way.seconds, process.kill) as late:
                raw = process.stdout.read(MOST_BYTES + 1)
                if len(raw) > MOST_BYTES:
                    process.kill()
                code = process.wait()
            process.stdout.close()
            errors.seek(0)
            said = errors.read(2000).decode("utf-8", "replace").strip()
        text = raw[:MOST_BYTES].decode("utf-8", "replace")
        if late():
            return answer("failed", why=f"no end after {self.way.seconds:.0f} seconds")
        if len(raw) > MOST_BYTES:
            return answer("ok", text, cut=True)
        if code == 0:
            return answer("ok", text)
        if code == 255 and self._master.poll() is not None:
            raise self._why()
        if said.startswith("sudo:") or code == BY_THE_ADMINISTRATOR:
            return answer("refused", code=code, why="the account may not do this with sudo" if said.startswith("sudo:") else "the administrator does not allow this question")
        if code in NOT_THERE and SCRIPT_GONE.search(said):
            return answer("refused", code=code, why="the script of the scan account is not on the server any more. Make it again with: usvaf admin access")
        if code in NOT_THERE:
            return answer("absent", code=code, why=f"{line.split()[0]} is not there")
        return answer("ended", text, code=code, why=f"it ended with {code}" + (f": {plain(said.splitlines()[0], 700)}" if said else ""))

    def tunnel(self, address: str, port: int) -> socket.socket:
        """One connection through this computer, for a target behind it."""
        ours, theirs = socket.socketpair()
        with theirs:
            process = subprocess.Popen(["ssh", "-F", "none", "-S", self.link, "-W", f"[{address}]:{port}", "jump"], stdin=theirs, stdout=theirs, stderr=subprocess.DEVNULL, env={**ENV, "HOME": str(self.folder)})
        self._through.append(process)
        return ours

    def close(self) -> None:
        for process in (*self._through, *([self._master] if hasattr(self, "_master") else [])):
            process.terminate()
            try:
                process.wait(3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        self._errors.close()
        shutil.rmtree(self.folder, ignore_errors=True)


def _algorithms(pin: str) -> str:
    """Only the kind of key that was stored: a stand-in must not be able to offer another kind."""
    kind = pin.split()[0]
    return "rsa-sha2-512,rsa-sha2-256" if kind == "ssh-rsa" else kind


def host_key(address: str, port: int, through: str = "", seconds: float = 10) -> str:
    """The host key that a server shows. The sign-in method `none` always fails, so nobody is signed in and no password is tried."""
    with tempfile.TemporaryDirectory(prefix="usvaf-") as folder:
        hosts = Path(folder, "hosts")
        options = {"BatchMode": "yes", "StrictHostKeyChecking": "accept-new", "UserKnownHostsFile": hosts, "GlobalKnownHostsFile": "/dev/null", "HostKeyAlias": "target", "HashKnownHosts": "no",
                   "PreferredAuthentications": "none", "IdentityFile": "none", "UpdateHostKeys": "no", "ConnectTimeout": int(seconds), "LogLevel": "ERROR"}
        if through:
            options["ProxyCommand"] = f"ssh -F none -S {through} -W [%h]:%p jump"
        argv = ["ssh", "-F", "none", "-T", "-p", str(port), "-l", "nobody", *(part for name, value in options.items() for part in ("-o", f"{name}={value}")), "--", address, "true"]
        try:
            subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, timeout=seconds + 5, env={**ENV, "HOME": folder}, check=False)
            return " ".join(hosts.read_text().split()[1:3])
        except (OSError, subprocess.TimeoutExpired):
            raise NotReached("not_reached", f"no SSH server answered at {address} port {port}. Check the address and the port, and that a firewall lets this computer in") from None
