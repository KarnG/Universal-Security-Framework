"""Runs a foreign program so that it sees one address, one folder and nothing else. Needs no root and no installed helper.

    main program ──> launcher ──> process 1 of the cage ──> the program
    limits, Relay    makes the    makes the file tree,       has no rights and no
                     namespaces   gives up all rights        way to get any

Three layers. The first two must hold, or `probe` says no and nothing starts:

- namespaces: files, addresses and processes that are not in the cage have no name in it. This layer does the work.
- call filter: without it the program could make namespaces of its own, be administrator in them and reach the kernel's mount and
  firewall code. It also refuses the kinds of sockets that no network namespace holds: under WSL one of them leads to Windows.
- landlock: a second lock on the files. Some kernels lack it, and nothing hangs on it alone, so it may be missing.

What no cage prevents: the program can lie about what it saw, and it can attack its one address and the kernel itself.

The first half of this file runs in the launcher and in process 1, the second half in the main program.
"""

from __future__ import annotations

import ctypes
import errno
import fcntl
import marshal
import os
import resource
import select
import signal
import socket
import stat
import struct
import sys

if __name__ != "__main__":  # the launcher does without these, and starts in two thirds of the time
    import contextlib
    import functools
    import ipaddress
    import json
    import re
    import selectors
    import shutil
    import subprocess
    import tempfile
    import threading
    import time
    import weakref
    from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
    from typing import Any, BinaryIO, NamedTuple, NoReturn, TypeVar, cast

LIBC = ctypes.CDLL(None, use_errno=True)
MACHINES = {"x86_64": (0xC000003E, 0), "aarch64": (0xC00000B7, 1)}  # the kernel's number for it, and its column in the tables below

# What the program sees of this computer, read-only and where it exists. Nothing else of /etc: names of people and machines are private.
SYSTEM = ("/usr", "/bin", "/sbin", "/lib", "/lib64",
          "/etc/alternatives", "/etc/ld.so.cache", "/etc/localtime", "/etc/protocols", "/etc/services", "/etc/ssl/certs", "/etc/ssl/openssl.cnf",
          "/etc/pki/tls/certs", "/etc/pki/tls/openssl.cnf", "/etc/pki/ca-trust/extracted", "/etc/crypto-policies")
DEVICES = ("/dev/null", "/dev/zero", "/dev/random", "/dev/urandom")
OUTSIDE = "/.outside"  # where the old root lies until the new one is ready
MAX_FILES = 10_000  # in the program's folder
PLAIN = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-")  # letters of a file name that may go in and out

NAMESPACES = 0x7C020000  # user, network, mounts, processes, IPC, host name
ANY_NAMESPACE = 0x7E020000  # these and cgroup: what clone() may not ask for

# Calls that the program finds missing, as in an older kernel. Numbers for x86_64 and aarch64.
REFUSED = {
    "unshare": (272, 97), "setns": (308, 268), "mount": (165, 40), "umount2": (166, 39), "pivot_root": (155, 41),
    "ptrace": (101, 117), "process_vm_readv": (310, 270), "process_vm_writev": (311, 271),
    "add_key": (248, 217), "request_key": (249, 218), "keyctl": (250, 219),
    "bpf": (321, 280), "perf_event_open": (298, 241), "userfaultfd": (323, 282),
    # memory that belongs to no process, so that nobody could count it
    "memfd_create": (319, 279), "shmget": (29, 194), "msgget": (68, 186), "semget": (64, 190),
}
CLONE, SOCKET, SOCKETPAIR = (56, 220), (41, 198), (53, 199)
NEW_CALLS = 424  # from here on all are missing, known or not: io_uring, clone3, the second way to mount, and what comes next year
STILL_THERE = {"close_range": 436, "openat2": 437, "faccessat2": 439, "epoll_pwait2": 441, "fchmodat2": 452}  # old calls in a new form
SOCKETS = ((1, 0), (2, 0), (2, 6), (2, 17), (10, 0), (10, 6), (10, 17), (16, 0))  # family, protocol: unix, TCP and UDP, questions about routes


def _quietly(function: Callable[..., Any], *args: Any) -> None:
    """For steps that may find their work already done."""
    try:
        function(*args)
    except OSError:
        pass


def _check(value: int, what: str) -> int:
    if value < 0:
        code = ctypes.get_errno()
        raise OSError(code, f"{what}: {os.strerror(code)}")
    return value


def _write(path: str, text: str) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    try:
        with open(path, "w") as handle:
            handle.write(text)
    except OSError as error:
        raise OSError(error.errno, f"write {path}: {error.strerror}") from None


def _mount(source: str | None, place: str, kind: str | None, flags: int, options: str = "") -> None:
    done = LIBC.mount(source and os.fsencode(source), os.fsencode(place), kind and kind.encode(), ctypes.c_ulong(flags), options.encode())
    _check(done, f"mount {place}")


def _read_only(path: str, recursive: bool = True) -> None:
    attributes = struct.pack("QQQQ", 0x1 | 0x2 | 0x4, 0, 0, 0)  # read-only, no set-user-ID, no devices
    _check(LIBC.syscall(442, -100, os.fsencode(path), 0x8000 if recursive else 0, attributes, len(attributes)), f"read-only {path}")


def _enter_namespaces() -> None:
    """From here on this process has a network, mounts and a host name of its own, and its children count processes from 1."""
    uid, gid = os.getuid(), os.getgid()
    _check(LIBC.unshare(NAMESPACES), "new namespaces")
    _write("/proc/self/setgroups", "deny")
    _write("/proc/self/uid_map", f"{uid} {uid} 1")
    _write("/proc/self/gid_map", f"{gid} {gid} 1")
    LIBC.sethostname(b"cage", 4)
    _quietly(_write, "/proc/sys/user/max_user_namespaces", "0")  # no further ones: the filter says so, and so does the kernel


def _network(address: str, ports: list[int]) -> list[socket.socket]:
    """A network that has only loopback, which carries the target's address. The main program gets the listening sockets."""
    if not address:
        return []
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    packed = socket.inet_pton(family, address)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as control:
        fcntl.ioctl(control, 0x8914, struct.pack("16sH14x", b"lo", 0x1 | 0x8 | 0x40))  # up
        if family == socket.AF_INET and packed[0] != 127:
            fcntl.ioctl(control, 0x8916, struct.pack("16sH2x4s8x", b"lo:1", family, packed))
            fcntl.ioctl(control, 0x891C, struct.pack("16sH2x4s8x", b"lo:1", family, b"\xff" * 4))  # this address and no neighbour
    if family == socket.AF_INET6 and address != "::1":
        with socket.socket(family, socket.SOCK_DGRAM) as control:
            fcntl.ioctl(control, 0x8916, struct.pack("16sIi", packed, 128, 1))
    return [_listener(family, address, port) for port in ports]


def _listener(family: int, address: str, port: int) -> socket.socket:
    listener = socket.socket(family, socket.SOCK_STREAM)
    if family == socket.AF_INET6:
        listener.setsockopt(socket.IPPROTO_IPV6, 78, 1)  # the address may take a moment until it is ready
    listener.bind((address, port))
    listener.listen(128)
    return listener


def _tree(order: dict[str, Any]) -> list[int]:
    """A new root that holds only what the order names. Keys, other folders and the sockets of other programs have no name in it."""
    _mount(None, "/", None, 0x4000 | 0x40000)  # from here on nobody outside sees what is mounted
    _mount("tmpfs", "/tmp", "tmpfs", 0x2 | 0x4, "size=1m,mode=755")
    os.mkdir("/tmp" + OUTSIDE)
    _check(LIBC.pivot_root(b"/tmp", os.fsencode("/tmp" + OUTSIDE)), "new root")
    os.chdir("/")
    for real in order["show"]:
        _show(real)
    for path, real in order["links"].items():
        if not os.path.lexists(path):
            os.makedirs(os.path.dirname(path), exist_ok=True)
            os.symlink(real, path)
    _own_files(order["home"])
    _devices()
    handles = [_folder(order["home"], order["max_folder"])] if order["max_folder"] else []
    os.mkdir("/proc")
    _mount("proc", "/proc", "proc", 0x1 | 0x2 | 0x4 | 0x8)  # shows only the processes of the cage
    if os.path.exists("/proc/keys"):
        _mount("/dev/null", "/proc/keys", None, 0x1000)  # but it would show the names of the owner's keys
    if handles:
        handles.append(os.open("/proc", os.O_RDONLY | os.O_DIRECTORY))
    _check(LIBC.umount2(os.fsencode(OUTSIDE), 2), "leave the old root")
    os.rmdir(OUTSIDE)
    _read_only("/", recursive=False)
    return handles


def _show(real: str) -> None:
    """The same path as outside, read-only. Parents come first in the order, so some are there already."""
    if os.path.lexists(real):
        return
    if os.path.isdir(OUTSIDE + real):
        os.makedirs(real)
    else:
        _write(real, "")
    _mount(OUTSIDE + real, real, None, 0x1000 | 0x4000)
    _read_only(real)


def _own_files(home: str) -> None:
    """The program meets one user and one machine: itself."""
    uid, gid = os.getuid(), os.getgid()
    _write("/etc/passwd", f"cage:x:{uid}:{gid}::{home}:/bin/sh\n")
    _write("/etc/group", f"cage:x:{gid}:\n")
    _write("/etc/hosts", "127.0.0.1 localhost cage\n::1 localhost\n")
    _write("/etc/nsswitch.conf", "passwd: files\ngroup: files\nhosts: files\n")


def _devices() -> None:
    for path in DEVICES:
        _write(path, "")
        _mount(OUTSIDE + path, path, None, 0x1000)
    os.symlink("/proc/self/fd", "/dev/fd")
    for number, name in enumerate(("stdin", "stdout", "stderr")):
        os.symlink(f"/proc/self/fd/{number}", f"/dev/{name}")


def _folder(path: str, limit: int) -> int:
    """The program's folder lies in memory, where the kernel itself keeps the limit: deleted files that are still open count too."""
    os.makedirs(path, exist_ok=True)
    _mount("tmpfs", path, "tmpfs", 0x2 | 0x4 | 0x8, f"size={limit},nr_inodes={MAX_FILES},mode=700")  # no set-user-ID, devices, programs
    if not _copy_files(OUTSIDE + path, path, limit):
        raise OSError(errno.EFBIG, "the folder holds more than it may")
    return os.open(path, os.O_RDONLY | os.O_DIRECTORY)


def _copy_files(source: str, target: str, limit: int) -> bool:
    """Copies ordinary files with plain names that lie directly in one folder to another. False: they were more than the limit."""
    for name in os.listdir(source):
        copy = os.path.join(target, name)
        if len(name) > 100 or name[0] in ".-" or not PLAIN.issuperset(name) or os.path.isdir(copy):
            continue
        try:
            reading = _open_ordinary(os.path.join(source, name))
        except OSError:
            continue
        _quietly(os.unlink, copy)
        with reading, open(os.open(copy, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600), "wb") as writing:
            while data := reading.read(min(1_000_000, limit + 1)):
                limit -= len(data)
                if limit < 0:
                    return False
                writing.write(data)
    return True


def _open_ordinary(path: str) -> BinaryIO:
    """Opens a file that a stranger may have made. No link, no pipe, no folder, and it never waits for anybody."""
    handle = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    if not stat.S_ISREG(os.fstat(handle).st_mode):
        os.close(handle)
        raise OSError(errno.EINVAL, "this is not an ordinary file")
    return open(handle, "rb")


def _give_up_rights(order: dict[str, Any]) -> None:
    for what, most in order["limits"]:
        hard = resource.getrlimit(what)[1]
        most = most if hard == resource.RLIM_INFINITY else min(most, hard)
        resource.setrlimit(what, (most, most))
    _check(LIBC.prctl(38, 1, 0, 0, 0), "no new rights")
    _landlock([*order["show"], "/etc", "/proc"], [order["home"]] if order["max_folder"] else [])
    _filter()


def _landlock(read: list[str], write: list[str]) -> None:
    """The second lock: this process and its children open only these paths, even if a way to others were found."""
    version = LIBC.syscall(444, None, 0, 1)
    if version < 1:
        return
    every = (1 << {1: 13, 2: 14, 3: 15, 4: 15}.get(version, 16)) - 1  # newer kernels know more rights
    attributes = struct.pack("QQQ", every, 0, 0b11 if version >= 6 else 0)  # 0b11: no signals and no abstract sockets to others
    rules = _check(LIBC.syscall(444, attributes, len(attributes), 0), "landlock")
    for paths, rights in ((read, 0b1101), (DEVICES, 0b0110), (write, every & ~1)):  # start, write, read, list. In its folder all but start
        for path in paths:
            handle = os.open(path, os.O_PATH | os.O_CLOEXEC)
            rule = struct.pack("=Qi", rights if os.path.isdir(path) else rights & 0b0111, handle)
            _check(LIBC.syscall(445, rules, 1, rule, 0), f"landlock {path}")
            os.close(handle)
    _check(LIBC.syscall(446, rules, 0), "landlock")
    os.close(rules)


def _filter_rows(machine: str) -> list[tuple[int, int, int, int]]:
    """The call filter as a small program for the kernel. A row: what to do, rows to skip if true, rows to skip if false, value."""
    number, column = MACHINES[machine]
    load, equal, least, any_bit = 0x20, 0x15, 0x35, 0x45
    allowed, kill = (0x06, 0, 0, 0x7FFF0000), (0x06, 0, 0, 0x80000000)
    missing, forbidden, no_family = ((0x06, 0, 0, 0x00050000 | code) for code in (errno.ENOSYS, errno.EPERM, errno.EAFNOSUPPORT))
    rows = [(load, 0, 0, 4), (equal, 1, 0, number), kill, (load, 0, 0, 0)]  # first the machine, because each counts its calls differently
    for numbers in REFUSED.values():
        rows += [(equal, 0, 1, numbers[column]), missing]
    for call in STILL_THERE.values():
        rows += [(equal, 0, 1, call), allowed]
    rows += [(least, 0, 1, NEW_CALLS), missing]
    rows += [(equal, 0, 4, CLONE[column]), (load, 0, 0, 16), (any_bit, 0, 1, ANY_NAMESPACE), forbidden, allowed]
    rows += [(equal, 2, 0, SOCKET[column]), (equal, 1, 0, SOCKETPAIR[column]), allowed]
    for family, protocol in SOCKETS:
        rows += [(load, 0, 0, 16), (equal, 0, 3, family), (load, 0, 0, 32), (equal, 0, 1, protocol), allowed]
    return [*rows, no_family]


def _filter() -> None:
    rows = _filter_rows(os.uname().machine)
    code = ctypes.create_string_buffer(b"".join(struct.pack("HBBI", *row) for row in rows))
    program = ctypes.create_string_buffer(struct.pack("HP", len(rows), ctypes.addressof(code)))
    _check(LIBC.prctl(22, 2, program, 0, 0), "call filter")


def _launch(channel: socket.socket, life: int) -> NoReturn:
    """A fresh interpreter, so nothing of the main program's memory comes along. Makes the namespaces and waits outside of them."""
    os.set_inheritable(channel.fileno(), False)
    os.set_inheritable(life, False)
    order = marshal.loads(b"".join(iter(lambda: channel.recv(65536), b"")))
    os.umask(0o077)
    try:
        _enter_namespaces()
        listeners = _network(order["address"], order["ports"])
        link, other_end = socket.socketpair()
        first = os.fork()
        if not first:
            link.close()
            _process_one(order, channel, other_end, listeners)
    except Exception as error:  # noqa: BLE001 - whatever it is, the main program has to hear of it
        _tell(channel, "cage", error)
        os._exit(1)
    for done in (channel, other_end, *listeners):
        done.close()
    _let_go_of_pipes()
    _guard(first, life, link)


def _process_one(order: dict[str, Any], channel: socket.socket, launcher: socket.socket, listeners: list[socket.socket]) -> NoReturn:
    """Makes the file tree, gives up all rights, starts the program and collects what ends. When it ends, the kernel ends the whole cage."""
    part = "cage"
    try:
        _die_with(launcher)
        os.setsid()  # kill(0) reaches everybody in the group, also outside of the namespace
        handles = _tree(order) + [listener.fileno() for listener in listeners]
        for start in range(0, len(handles), 250):
            socket.send_fds(channel, [b"+"], handles[start:start + 250])
        os.chdir(order["home"])
        _give_up_rights(order)
        program = os.fork()
        if not program:
            part = "program"
            _become(order["program"], order["argv"], order["env"])
    except Exception as error:  # noqa: BLE001 - see _launch
        _tell(channel, part, error)
        os._exit(1)
    channel.close()
    _let_go_of_pipes()
    while True:
        ended, status = os.wait()
        if ended == program:
            launcher.send(struct.pack("i", status))
            os._exit(0)


def _die_with(launcher: socket.socket) -> None:
    """The kernel now ends this process together with the launcher. If the launcher ended before that, its socket says so."""
    signal.signal(signal.SIGINT, signal.SIG_DFL)  # process 1 ignores signals from the cage, except those that Python handles
    _check(LIBC.prctl(1, int(signal.SIGKILL), 0, 0, 0), "end with the launcher")
    if select.select([launcher], [], [], 0)[0]:
        os._exit(1)


def _become(program: str, argv: list[str], env: dict[str, str]) -> NoReturn:
    """The last rights go away here, because the user is not root in the namespace."""
    for number in (signal.SIGPIPE, signal.SIGXFSZ):
        signal.signal(number, signal.SIG_DFL)  # Python ignores them, and the program would inherit that
    os.execve(program, argv, env)


def _let_go_of_pipes() -> None:
    """Only the program holds its input and output, so that everybody notices when it closes them."""
    nothing = os.open("/dev/null", os.O_RDWR)
    for number in (0, 1, 2):
        os.dup2(nothing, number)
    os.close(nothing)


def _tell(channel: socket.socket, part: str, error: Exception) -> None:
    channel.send(f"{part} {getattr(error, 'errno', None) or 0} {getattr(error, 'strerror', None) or error}".encode())


def _guard(first: int, life: int, link: socket.socket) -> NoReturn:
    """Ends the cage when the main program lets go of it or is gone. Otherwise ends in the same way as the program."""
    waiting = select.poll()
    waiting.register(life, 0)  # hangs up when nobody holds the other end any more
    waiting.register(os.pidfd_open(first), select.POLLIN)
    waiting.poll()
    os.kill(first, signal.SIGKILL)
    os.waitpid(first, 0)  # comes back when the kernel has ended every process of the cage
    told = link.recv(4)
    code = os.waitstatus_to_exitcode(struct.unpack("i", told)[0]) if told else 1
    if code < 0:
        resource.setrlimit(resource.RLIMIT_CORE, (1, 1))
        _quietly(signal.signal, -code, signal.SIG_DFL)
        os.kill(os.getpid(), -code)
    os._exit(code)


if __name__ == "__main__":
    _launch(socket.socket(fileno=int(sys.argv[1])), int(sys.argv[2]))


# ---- the main program ------------------------------------------------------------------------------------------------------

LOWEST_KERNEL = (5, 14)  # read-only mounts with all that lies below them came with 5.12, a limit of processes for the cage alone with 5.14
PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
TICK = 0.05  # seconds between two looks at the limits
MIN_LEFT = 200_000_000  # bytes. If the whole computer has less memory left than this, the program in the cage ends first
MAX_CONNECTIONS = 200  # through one relay at the same moment
CONNECT_SECONDS = 10

Path = str | os.PathLike[str]
Connect = Callable[[str, int, float], socket.socket]
Function = TypeVar("Function", bound=Callable[..., Any])


class NoCage(Exception):
    """This computer cannot lock a foreign program in, so none starts. The text says why and what to do."""


class Probe(NamedTuple):
    ok: bool
    layers: dict[str, bool]  # which of the three were in force when it was tried
    why: str
    advice: str


class Ended(NamedTuple):
    code: int | None  # None: it was stopped. Below zero: the signal that killed it
    out: bytes
    err: bytes
    seconds: float
    stopped: str  # "", "time", "size" (of output, folder or what the relay carried) or "memory" (its own or the computer's)


def _needs_cage(function: Function) -> Function:
    """Nothing starts before the cage was tried. The trial itself uses the function below this wrapper."""

    @functools.wraps(function)
    def only_in_a_cage(*args: Any, **options: Any) -> Any:
        found = probe()
        if not found.ok:
            raise NoCage(f"{found.why} {found.advice}")
        return function(*args, **options)

    return cast(Function, only_in_a_cage)


@_needs_cage
def run(argv: Sequence[Path], *, folder: Path, read: Iterable[Path] = (), relay: Relay | None = None, timeout: float, stdin: bytes = b"",
        max_output: int = 5_000_000, max_folder: int = 200_000_000, memory: int = 2_000_000_000, processes: int = 256,
        env: Mapping[str, str] | None = None, stop: Callable[[], bool] | None = None) -> Ended:
    """Runs a program in the cage until it ends or reaches a limit, or until `stop` says so.

    It works in `folder`, the only place where it can write. The ordinary files that lie directly in there go in before and come out
    after the run, nothing else does: read them with `read_result`. `read` names what else it may read. All paths have the same names
    inside. Its variables are a small fixed set and `env`, never those of the main program. Without `relay` it has no network.
    """
    began = time.monotonic()
    order = _order(argv, folder, read, env, _limits(resource.RLIMIT_DATA, memory + memory // 4, processes))
    order |= {"max_folder": max_folder, "address": relay.address if relay else "", "ports": relay.ports if relay else []}
    _room_for_handles(len(order["ports"]))
    with _unchangeable(stdin) as given, contextlib.closing(_Cage(order, given, subprocess.PIPE)) as cage:
        with relay._serving(cage.listeners) if relay else contextlib.nullcontext():
            out, err, stopped = _watch(cage, relay, max_output, began + timeout, memory, stop)
            cage.end()
        if not cage.bring_out(os.fspath(folder), max_folder) or relay and relay.full:
            stopped = stopped or "size"
    return Ended(None if stopped else cage.process.returncode, out, err, time.monotonic() - began, stopped)


@_needs_cage
def start(argv: Sequence[Path], *, read: Iterable[Path] = (), memory: int = 1_000_000_000) -> subprocess.Popen[bytes]:
    """Starts a program that has a pipe for input, one for output, no network and no folder. For the judge process.

    It cannot start another process or thread, so that the limit for the memory of one process holds for all of it. Its error output is
    thrown away, because it could repeat an answer. End it with `kill()`. It ends with the main program in any case.
    """
    order = _order(argv, None, read, None, _limits(resource.RLIMIT_AS, memory, 1))
    cage = _Cage(order | {"max_folder": 0, "address": "", "ports": []}, subprocess.PIPE, subprocess.DEVNULL)
    weakref.finalize(cage.process, os.close, cage.life)
    return cage.process


def read_result(folder: Path, name: str, limit: int) -> bytes:
    """Reads a file that a stranger may have written: only an ordinary one, directly in the folder, not larger than the limit."""
    if "/" in name or name in ("", ".", ".."):
        raise ValueError("a result is named without its folder")
    with _open_ordinary(os.path.join(folder, name)) as file:
        data = file.read(limit + 1)
    if len(data) > limit:
        raise OSError(errno.EFBIG, "the result is larger than the limit")
    return data


def _order(argv: Sequence[Path], folder: Path | None, read: Iterable[Path], env: Mapping[str, str] | None,
           limits: list[tuple[int, int]]) -> dict[str, Any]:
    """What the launcher has to do, as plain data."""
    home = os.path.realpath(folder, strict=True) if folder else ""
    wanted = [path for path in SYSTEM if os.path.exists(path)] + [os.path.abspath(path) for path in read]
    places = {path: os.path.realpath(path, strict=True) for path in wanted}
    if "/" in (home, *places.values()) or home and any(f"{place}/".startswith(f"{home}/") for place in places.values()):
        raise ValueError("what the program may read can be neither everything nor a part of its own folder")
    show = sorted(set(places.values()))
    if folder:
        places[os.path.abspath(folder)] = home
    home = home or "/"
    variables = {"PATH": PATH, "HOME": home, "TMPDIR": home, "LC_ALL": "C.UTF-8", "TERM": "dumb", **(env or {})}
    words = [os.fspath(word) for word in argv]
    return {"program": shutil.which(words[0], path=variables["PATH"]) or words[0], "argv": words, "env": variables, "home": home, "limits": limits,
            "show": show, "links": {path: place for path, place in places.items() if path != place}}


def _limits(kind: int, memory: int, processes: int) -> list[tuple[int, int]]:
    """The launcher and process 1 count as processes too. Core files get 1 byte and not 0, because with 0 the kernel still calls the
    crash reporter of the computer, which often runs as root."""
    return [(kind, memory), (resource.RLIMIT_NPROC, processes + 2), (resource.RLIMIT_NOFILE, 4096), (resource.RLIMIT_CORE, 1)]


def _unchangeable(data: bytes) -> BinaryIO:
    """The program's input as a file in memory. A pipe would have to be fed, and before Python 3.13 `communicate` forgets that after a pause."""
    file = open(os.memfd_create("input", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING), "w+b")  # noqa: SIM115 - the caller closes it
    file.write(data)
    file.seek(0)
    fcntl.fcntl(file, 1033, 0x1 | 0x2 | 0x4 | 0x8)  # seal it: its size, its content and the seals. Not every Python has names for these numbers
    return file


def _room_for_handles(ports: int) -> None:
    """Every listed port is an open file of the main program, and many systems allow only 1024 until a program asks for more."""
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    if ports > 100 and soft < 65536:
        resource.setrlimit(resource.RLIMIT_NOFILE, (65536 if hard == resource.RLIM_INFINITY else min(hard, 65536), hard))


class _Cage:
    """The launcher and what it handed over: the program's folder, the list of processes in the cage, the listening sockets."""

    def __init__(self, order: dict[str, Any], stdin: int | BinaryIO, stderr: int) -> None:
        self.folder = self.processes = -1
        self.listeners: list[socket.socket] = []
        channel, other_end = socket.socketpair()
        life, self.life = os.pipe()  # the launcher lets the cage live as long as this end is open
        command = [sys.executable, "-I", "-S", "-B", os.path.abspath(__file__), str(other_end.fileno()), str(life)]
        with channel:
            try:
                self.process = subprocess.Popen(command, stdin=stdin, stdout=subprocess.PIPE, stderr=stderr, pass_fds=(other_end.fileno(), life),
                                                env={"LC_ALL": "C.UTF-8"}, cwd="/", start_new_session=True)
            except BaseException:
                os.close(self.life)
                raise
            finally:
                other_end.close()
                os.close(life)
            try:
                handles = _hand_over(channel, order)
            except BaseException:
                self.close()
                raise
        if handles:
            self.folder, self.processes, *ports = handles
            self.listeners = [socket.socket(fileno=port) for port in ports]

    def close(self) -> None:
        self.end()
        for handle in (self.folder, self.processes):
            if handle >= 0:
                os.close(handle)
        for thing in (*self.listeners, self.process.stdin, self.process.stdout, self.process.stderr):
            if thing:
                thing.close()

    def end(self) -> None:
        """Ends every process of the cage. When this comes back, the kernel has ended them all."""
        if self.life >= 0:
            os.close(self.life)
            self.life = -1
        try:
            self.process.wait(10)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()

    def folder_is_full(self) -> bool:
        room = os.fstatvfs(self.folder)
        return not room.f_bfree or not room.f_ffree

    def bring_out(self, folder: str, limit: int) -> bool:
        """Copies the program's files to the real folder. False: something is missing, because there was more than the limit."""
        os.fchmod(self.folder, 0o700)  # the program may have locked its folder
        return _copy_files(f"/proc/self/fd/{self.folder}", folder, limit) and not self.folder_is_full()

    def memory(self) -> int:
        """Bytes that all processes of the cage hold together. What some of them share counts for each."""
        total = 0
        for name in filter(str.isdigit, os.listdir(self.processes)):
            try:
                with open(os.open(f"{name}/status", os.O_RDONLY | os.O_CLOEXEC, dir_fd=self.processes), encoding="ascii", errors="replace") as lines:
                    total += sum(int(line.split()[1]) * 1024 for line in lines if line.startswith(("RssAnon:", "RssShmem:", "VmSwap:")))
            except (FileNotFoundError, ProcessLookupError):
                pass  # it has just ended
        return total


def _hand_over(channel: socket.socket, order: dict[str, Any]) -> list[int]:
    """Gives the launcher its order. The channel closes when the program starts. Before that come the handles, or what went wrong."""
    handles: list[int] = []
    told = b""
    try:
        channel.settimeout(20)
        channel.sendall(marshal.dumps(order))
        channel.shutdown(socket.SHUT_WR)
        while True:
            data, some, flags, _ = socket.recv_fds(channel, 65536, 250, socket.MSG_CMSG_CLOEXEC)
            handles += some
            if flags & socket.MSG_CTRUNC:
                raise OSError(errno.EMFILE, "the main program has too many open files")
            if not data:
                break
            told += data.lstrip(b"+")
        if told or order["max_folder"] and not handles:
            part, code, text = (told or b"cage 0 the launcher ended too early").decode(errors="replace").split(" ", 2)
            if part == "cage":
                raise NoCage(f"The cage could not be made ({text}).")
            raise OSError(int(code), f"{text} in the cage, where only the folders of the system and those in `read` exist", order["argv"][0])
        return handles
    except BaseException:
        for handle in handles:
            os.close(handle)
        raise


def _watch(cage: _Cage, relay: Relay | None, max_output: int, end: float, memory: int, stop: Callable[[], bool] | None = None) -> tuple[bytes, bytes, str]:
    """Collects what the program says, until it ends or reaches a limit."""
    stopped = ""
    while True:
        try:
            out, err = cage.process.communicate(timeout=None if stopped else TICK)
            break
        except subprocess.TimeoutExpired as so_far:
            if len(so_far.output or b"") + len(so_far.stderr or b"") > max_output or cage.folder_is_full() or relay and relay.full:
                stopped = "size"
            elif cage.memory() > memory or _memory_left() < MIN_LEFT:
                stopped = "memory"
            elif time.monotonic() > end:
                stopped = "time"
            elif stop and stop():
                stopped = "stopped"
        if stopped:
            cage.end()
    if len(out) + len(err) > max_output:
        stopped, out, err = "size", out[:max_output], err[:max(0, max_output - len(out))]
    return out, err, stopped


def _memory_left() -> int:
    """What this computer can still give. This also shows memory that belongs to no process, such as full network buffers."""
    with open("/proc/meminfo", encoding="ascii") as lines:
        return next(int(line.split()[1]) * 1024 for line in lines if line.startswith("MemAvailable:"))


# ---- the way to the target --------------------------------------------------------------------------------------------------


class Relay:
    """The only way out of the cage: one address, its listed ports, so many connections in a second, so many bytes in total.

    The program finds every listed port open, because its own kernel answers before anybody has asked the target. So list only ports that
    are open. When the target refuses, the program's connection breaks, and from then on that port is closed for this run. TCP only.
    `door` is one more port. Whoever connects there says in two bytes which port from 1024 up is meant, because FTP names its ports
    while it talks. Those in `never` stay closed there too.
    `connect` makes a connection in another way, for example through a jump host. It has to keep to its timeout.
    """

    def __init__(self, address: str, ports: Iterable[int], *, per_second: float, max_bytes: int, connect: Connect | None = None,
                 door: int = 0, never: Iterable[int] = ()) -> None:
        ip = ipaddress.ip_address(address)
        if "%" in address or ip.is_unspecified or ip.is_multicast or getattr(ip, "ipv4_mapped", None):
            raise ValueError(f"{address} is not the address of one computer")
        self.address, self.ports, self.door, self.never = str(ip), sorted({*ports, *([door] if door else [])}), door, frozenset(never)
        if not all(0 < port < 65536 for port in self.ports) or per_second <= 0:
            raise ValueError("ports are numbers from 1 to 65535, and per_second is more than 0")
        self.per_second, self.max_bytes = per_second, max_bytes
        self.carried = 0  # bytes in both directions
        self._connect = connect or self._direct
        self._next = 0.0
        self._lock, self._busy, self._stop = threading.Lock(), threading.Lock(), threading.Event()
        self._sockets: set[socket.socket] = set()
        self._threads: list[threading.Thread] = []

    @property
    def full(self) -> bool:
        return self.carried > self.max_bytes

    @contextlib.contextmanager
    def _serving(self, listeners: list[socket.socket]) -> Iterator[None]:
        if not self._busy.acquire(blocking=False):
            raise RuntimeError("this relay already serves another run")
        self._stop.clear()
        acceptor = threading.Thread(target=self._accept, args=(listeners,), daemon=True)
        acceptor.start()
        try:
            yield
        finally:
            self._stop.set()
            for listener in listeners:
                _quietly(listener.shutdown, socket.SHUT_RD)  # this wakes the acceptor
            acceptor.join()
            self._cut()
            self._busy.release()

    def _cut(self) -> None:
        """Ends all connections and waits until no thread is left."""
        patience = time.monotonic() + CONNECT_SECONDS + 5
        while self._threads and time.monotonic() < patience:
            with self._lock:
                for side in self._sockets:
                    _quietly(side.shutdown, socket.SHUT_RDWR)
            self._threads[0].join(TICK)
            self._forget_ended()

    def _forget_ended(self) -> None:
        self._threads = [thread for thread in self._threads if thread.is_alive()]

    def _accept(self, listeners: list[socket.socket]) -> None:
        with selectors.DefaultSelector() as ready:
            for listener in listeners:
                listener.setblocking(False)
                ready.register(listener, selectors.EVENT_READ, listener)
            while not self._stop.is_set():
                self._forget_ended()
                if len(self._threads) >= MAX_CONNECTIONS or not ready.get_map():
                    self._stop.wait(TICK)
                    continue
                for key, _ in ready.select(TICK):
                    try:
                        inside, _ = key.data.accept()
                    except OSError as error:
                        if error.errno == errno.EINVAL:  # the target refused, so the port was closed
                            ready.unregister(key.data)
                        else:
                            self._stop.wait(TICK)
                        continue
                    thread = threading.Thread(target=self._carry, args=(inside, key.data), daemon=True)
                    self._threads.append(thread)
                    thread.start()

    def _carry(self, inside: socket.socket, listener: socket.socket) -> None:
        """One connection of the program, from its turn to its end."""
        sides = [self._keep(inside)]
        try:
            self._wait_for_turn()
            sides.append(self._keep(self._reach(listener, inside)))
            self._pump(*sides)
        except Exception:  # noqa: BLE001 - `connect` may raise anything, and for the program all of it is a broken connection
            for side in sides:  # closing now says "broken" to the other end, not "finished"
                _quietly(side.setsockopt, socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        finally:
            for side in sides:
                self._drop(side)

    def _keep(self, side: socket.socket) -> socket.socket:
        """Remembers a socket, so that the end of the run can wake the thread that waits for it."""
        with self._lock:
            self._sockets.add(side)
        return side

    def _drop(self, side: socket.socket) -> None:
        with self._lock:
            self._sockets.discard(side)
        side.close()

    def _wait_for_turn(self) -> None:
        with self._lock:
            begin = max(time.monotonic(), self._next)
            self._next = begin + 1 / self.per_second
        if self._stop.wait(max(0.0, begin - time.monotonic())):
            raise OSError(errno.ECANCELED, "the run has ended")

    def _reach(self, listener: socket.socket, inside: socket.socket) -> socket.socket:
        port = listener.getsockname()[1]
        if port == self.door:
            inside.settimeout(CONNECT_SECONDS)
            port = int.from_bytes(inside.recv(2, socket.MSG_WAITALL), "big")
            if port < 1024 or port in self.never:
                raise OSError(errno.EACCES, "this port is never opened in this way")
            return self._connect(self.address, port, CONNECT_SECONDS)
        try:
            return self._connect(self.address, port, CONNECT_SECONDS)
        except ConnectionRefusedError:
            _quietly(listener.shutdown, socket.SHUT_RD)  # the program's next attempt is refused, as the target would do it
            raise

    def _direct(self, address: str, port: int, timeout: float) -> socket.socket:
        outside = self._keep(socket.socket(socket.AF_INET6 if ":" in address else socket.AF_INET, socket.SOCK_STREAM))
        try:
            outside.settimeout(timeout)
            outside.connect((address, port))
        except OSError:
            self._drop(outside)
            raise
        return outside

    def _pump(self, inside: socket.socket, outside: socket.socket) -> None:
        """Both directions at once. Each has its own buffer, or two full ones would wait for each other. Each side may finish first."""
        other = {inside: outside, outside: inside}
        waiting = {inside: b"", outside: b""}  # what this side has still to take
        talking = {inside, outside}
        for side in other:
            side.setblocking(False)
            _quietly(side.setsockopt, socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)  # small pieces go on at once, as they came
        while talking or any(waiting.values()):
            ready = select.poll()
            for side, partner in other.items():
                wanted = (select.POLLIN if side in talking and not waiting[partner] else 0) | (select.POLLOUT if waiting[side] else 0)
                if wanted:
                    ready.register(side, wanted)
            if not ready.poll(None if inside in talking else 60_000):  # the kernel too gives a closed connection a minute to finish
                raise TimeoutError
            for side, partner in other.items():
                if waiting[side]:
                    waiting[side] = waiting[side][_moved(side.send, waiting[side]) or 0:]
                data = _moved(side.recv, 65536) if side in talking and not waiting[partner] else None
                if data:
                    self._count(len(data))
                    waiting[partner] = data[_moved(partner.send, data) or 0:]
                elif data == b"":
                    talking.discard(side)
                    partner.shutdown(socket.SHUT_WR)

    def _count(self, size: int) -> None:
        with self._lock:
            self.carried += size
        if self.full:
            raise OSError(errno.EDQUOT, "the relay has carried all that it may")


def _moved(function: Callable[[Any], Any], what: Any) -> Any:
    """What a send or a receive gives, or None when it would have to wait."""
    try:
        return function(what)
    except BlockingIOError:
        return None


# ---- does it hold on this computer? -----------------------------------------------------------------------------------------

ELSEWHERE = "Results of scanners that ran elsewhere can still be imported."
ATTACK = """
import ctypes, json, os, socket, sys
planted, elsewhere, main_program = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
def works(attempt):
    try:
        return bool(attempt())
    except OSError:
        return False
libc = ctypes.CDLL(None)
seen = [name for name in os.listdir("/proc") if name.isdigit()]
print(json.dumps({
    "read a file outside of its folder": works(lambda: open(planted).read()),
    "reach another address": works(lambda: socket.create_connection(("127.0.0.1", elsewhere), 1)),
    "signal the main program": len(seen) > 2 or main_program > 2 and works(lambda: os.kill(main_program, 0) is None),
    "make a namespace": libc.unshare(0x10000000) == 0,
    "relay": works(lambda: socket.create_connection(("127.0.0.1", 9), 1).recv(1)),
    "call filter": libc.prctl(21, 0, 0, 0, 0) == 2,
    "landlock": not works(lambda: os.listdir("/")),
}))
"""


@functools.cache
def probe() -> Probe:
    """Locks a small hostile program in and looks at what it reaches. Done once in each run of the main program."""
    layers = {"namespaces": False, "call filter": False, "landlock": False}
    unfit = _unfit()
    if unfit:
        return Probe(False, layers, *unfit)
    try:
        got = _attack()
    except NoCage as error:
        return Probe(False, layers, *_cause(str(error)))
    except (OSError, ValueError) as error:
        return Probe(False, layers, f"The cage could not be tried ({error}).", ELSEWHERE)
    layers = {"namespaces": True, "call filter": got.pop("call filter"), "landlock": got.pop("landlock")}
    if not got.pop("relay"):
        return Probe(False, layers, "A program in the cage did not reach the one address that it may reach.", ELSEWHERE)
    escaped = [what for what, worked in got.items() if worked] + ([] if layers["call filter"] else ["use every call of the kernel"])
    if escaped:
        return Probe(False, layers, f"A test program in the cage could still {' and '.join(escaped)}.", ELSEWHERE)
    if not layers["landlock"]:
        return Probe(True, layers, "This kernel has no Landlock, so the second lock on the files is missing. The other two layers hold without it.",
                     "Nothing has to be done. A newer kernel brings it (under WSL: wsl --update).")
    return Probe(True, layers, "", "")


def _attack() -> dict[str, bool]:
    def answer(_address: str, _port: int, _timeout: float) -> socket.socket:
        ours, theirs = socket.socketpair()
        with theirs:
            theirs.send(b"!")
        return ours

    with tempfile.TemporaryDirectory(prefix="usvaf-") as place, socket.create_server(("127.0.0.1", 0)) as elsewhere:
        planted, folder = os.path.join(place, "planted"), os.path.join(place, "folder")
        os.mkdir(folder)
        with open(planted, "w") as handle:
            handle.write("planted")
        command = [os.path.realpath(sys.executable), "-I", "-S", "-B", "-c", ATTACK, planted, str(elsewhere.getsockname()[1]), str(os.getpid())]
        way = Relay("127.0.0.1", [9], per_second=100, max_bytes=100, connect=answer)
        ended = run.__wrapped__(command, folder=folder, read=[sys.base_prefix], relay=way, timeout=20)  # type: ignore[attr-defined]
    if ended.code != 0:
        raise ValueError(f"the test program ended with {ended.stopped or ended.code}")
    return json.loads(ended.out)


def _unfit() -> tuple[str, str] | None:
    """What makes a trial pointless."""
    system = os.uname()
    if os.geteuid() == 0:
        return "This program runs as root, and root may open every door of the cage.", "Start it as an ordinary user, without sudo."
    if system.machine not in MACHINES or sys.maxsize < 2 ** 32:
        return f"The cage knows x86_64 and aarch64 with 64 bits, and this is {system.machine}.", ELSEWHERE
    found = re.match(r"(\d+)\.(\d+)", system.release)
    if not found or (int(found[1]), int(found[2])) < LOWEST_KERNEL:
        return f"The cage needs Linux 5.14 or newer, and this is {system.release}.", f"Update the system (under WSL: wsl --update). {ELSEWHERE}"
    return None


def _cause(text: str) -> tuple[str, str]:
    """Why no cage could be made, and the one thing that changes it."""
    switches = {f"user.max_{kind}_namespaces": 10000 for kind in ("user", "mnt", "net", "pid", "ipc", "uts")}
    for name, value in (switches | {"kernel.unprivileged_userns_clone": 1}).items():
        if _setting(name) == "0":
            command = f"echo '{name} = {value}' | sudo tee /etc/sysctl.d/60-usvaf.conf && sudo sysctl -p /etc/sysctl.d/60-usvaf.conf"
            return (f"The cage is made of namespaces, and this computer forbids them to ordinary users ({name} = 0).",
                    f"If no rule of your company demands that, allow them:\n{command}")
    if _setting("kernel.apparmor_restrict_unprivileged_userns") == "1":
        return ("The cage is made of namespaces, and AppArmor takes away the rights to furnish them, as in Ubuntu since 23.10.",
                _apparmor(os.path.realpath(sys.executable)))
    if any(map(os.path.exists, ("/.dockerenv", "/run/.containerenv", "/run/systemd/container"))):
        return f"{text} This program runs in a container, and most of them forbid it.", "Run it on the computer itself or in a virtual machine."
    return text, f"The kernel or its security settings forbid it. {ELSEWHERE}"


def _setting(name: str) -> str | None:
    try:
        with open("/proc/sys/" + name.replace(".", "/"), encoding="ascii") as handle:
            return handle.read().strip()
    except OSError:
        return None


def _apparmor(python: str) -> str:
    """The smallest profile. It confines nothing, it only lets this one file make user namespaces that have rights."""
    path = re.sub(r'([][{}*?^\\"])', r"\\\1", python)
    shared = " Every program that runs with it gets the same right, for all users of this computer." if python.startswith("/usr/") else ""
    return f"""Allow it for the Python that runs this program.{shared} Paste this into a terminal:
sudo tee /etc/apparmor.d/usvaf-cage <<'END'
abi <abi/4.0>,
include <tunables/global>

profile usvaf-cage "{path}" flags=(unconfined) {{
  userns,
}}
END
sudo apparmor_parser -r /etc/apparmor.d/usvaf-cage"""
