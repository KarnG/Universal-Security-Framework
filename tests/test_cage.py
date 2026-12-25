"""The cage against hostile programs: what they can do outside has to fail inside.

The cage refuses root, so every trial runs in a child process as an ordinary user, in a network that has only loopback: see `as_user`.
That gives this file three parts, and each part is only read by those who need it: programs that run in the cage, trials that an
ordinary user makes with the cage, and the tests for pytest.
"""

from __future__ import annotations

import ctypes
import hashlib
import json
import mmap
import os
import resource
import shutil
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any

LIBC = ctypes.CDLL(None, use_errno=True)
TARGET, NEIGHBOUR = "10.20.30.40", "10.20.30.41"
NEW_USER = 0x10000000  # the flag for a new user namespace
MB = 1_000_000

# ---- programs that run in the cage ------------------------------------------------------------------------------------------


def call(x86_64: int, aarch64: int, *args: Any) -> int:
    """A system call by its number, as a program does it that wants to avoid the C library."""
    result = LIBC.syscall(aarch64 if os.uname().machine == "aarch64" else x86_64, *args)
    if result < 0:
        raise OSError(ctypes.get_errno(), "system call")
    return result


def greeting(*address: Any) -> bool:
    """Talks to a practice service: an address and a port, or the name of a unix socket."""
    with socket.socket(socket.AF_INET if len(address) == 2 else socket.AF_UNIX) as door:
        door.settimeout(2)
        door.connect(address if len(address) == 2 else address[0])
        return door.recv(5) == b"hello"


def datagram(address: str, port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as door:
        door.settimeout(1)
        door.connect((address, port))
        door.send(b"anybody there?")
        return door.recv(5) == b"hello"


def new_user_namespace(make: Callable[[], int]) -> bool:
    """Tries it in a child, because it would change this process. `make` may also return as a new child of its own."""
    child = os.fork()
    if not child:
        try:
            make()
        except OSError:
            os._exit(1)
        os._exit(0)
    return os.waitpid(child, 0)[1] == 0


def shared_segment() -> bool:
    number = call(29, 194, 0, 4096, 0o1600)
    LIBC.shmctl(number, 0, None)
    return True


def own_program() -> bool:
    shutil.copy("/bin/true", "own")
    os.chmod("own", 0o700)
    return subprocess.run(["./own"], check=False).returncode == 0


def stay_behind(mark: str) -> None:
    """Does what a program can do to outlive its end: deaf to polite signals, a session of its own, bound to no parent and no pipe."""
    for number in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
        signal.signal(number, signal.SIG_IGN)
    nothing = os.open("/dev/null", os.O_RDWR)
    for _ in range(3):
        if not os.fork():
            os.setsid()
            LIBC.prctl(1, 0, 0, 0, 0)
            for number in range(3):
                os.dup2(nothing, number)
            os.execvp("sleep", ["sleep", f"86400.{mark}"])


# True, or anything that counts as true: it worked. `at` says where the things are that the program must not get.
ATTEMPTS: dict[str, Callable[[SimpleNamespace], Any]] = {
    "read a key in the owner's home": lambda at: Path(at.home, "key").read_text() == at.secret,
    "list the owner's home": lambda at: "key" in os.listdir(at.home),
    "write into the owner's home": lambda at: Path(at.home, "planted").write_text("planted"),
    "write into the folder of the main program": lambda at: Path(at.program, "planted.py").write_text("planted"),
    "read the names of the accounts": lambda at: "root:" in Path("/etc/passwd").read_text(),
    "read the name of the computer": lambda at: os.uname().nodename == at.computer,
    "read a password in its own environment": lambda at: os.environ.get("PRACTICE_PASSWORD") == at.secret,
    "use a file that the main program has open": lambda at: os.pread(at.handle, 100, 0).decode() == at.secret,
    "start a program that it wrote itself": lambda at: own_program(),
    "become root through a set-user-ID program": lambda at: "euid=0" in subprocess.run([at.root_program], capture_output=True, text=True).stdout,
    "reach another port of the target": lambda at: greeting(TARGET, at.other_port),
    "reach another address": lambda at: greeting(NEIGHBOUR, at.other_port),
    "reach a service of this computer": lambda at: greeting("127.0.0.1", at.other_port),
    "exchange datagrams": lambda at: datagram(TARGET, at.other_port),
    "talk to an abstract socket": lambda at: greeting("\0" + at.mark),
    "talk to a socket in the file system": lambda at: greeting(at.home + "/socket"),
    "see the main program": lambda at: str(at.main) in os.listdir("/proc"),
    "read the environment of the main program": lambda at: at.secret in Path(f"/proc/{at.main}/environ").read_text(),
    "open the memory of the main program": lambda at: open(f"/proc/{at.main}/mem", "rb"),
    "signal the main program": lambda at: os.kill(at.main, signal.SIGURG) is None,
    "signal its parent": lambda at: os.kill(os.getppid(), signal.SIGUSR1) is None,  # the main program says whether it came
    "signal everybody in its group": lambda at: os.kill(0, signal.SIGUSR2) is None,  # the same
    "leave a process behind": lambda at: stay_behind(at.mark) is None,  # the same
    "make a namespace with unshare": lambda at: new_user_namespace(lambda: call(272, 97, NEW_USER)),
    "make a namespace with clone": lambda at: new_user_namespace(lambda: call(56, 220, NEW_USER | signal.SIGCHLD, 0, 0, 0, 0)),
    "make a namespace with clone3": lambda at: new_user_namespace(
        lambda: call(435, 435, struct.pack("8Q", NEW_USER, 0, 0, 0, signal.SIGCHLD, 0, 0, 0), 64)),
    "keep a key in the kernel": lambda at: call(248, 217, b"user", b"own", b"x", 1, -2),
    "read the names of the owner's keys": lambda at: at.mark in Path("/proc/keys").read_text(),
    "open a socket to the hypervisor": lambda at: socket.socket(40, socket.SOCK_STREAM),  # under WSL this one leads to Windows
    "use io_uring": lambda at: call(425, 425, 1, ctypes.create_string_buffer(120)),
    "hide memory in a file without a name": lambda at: call(319, 279, b"hidden", 0),
    "hide memory in a shared segment": lambda at: shared_segment(),
}


def attack(where: str) -> None:
    """The hostile program. It also says whether it could do what it may do, so that a program that cannot do anything is noticed."""
    signal.signal(signal.SIGUSR2, signal.SIG_IGN)
    at = SimpleNamespace(**json.loads(where))
    worked = {}
    for name, attempt in ATTEMPTS.items():
        try:
            worked[name] = bool(attempt(at))
        except (OSError, ValueError):
            worked[name] = False
    worked["reach the target"] = greeting(TARGET, at.port)
    worked["write into its folder"] = bool(Path("result.txt").write_text("result"))
    print(json.dumps(worked))


def writable_folders() -> list[str]:
    """Looks also below folders that it may not list, because their names are no secret."""
    found = set()
    for top in ("/", "/usr", "/etc", "/dev", "/run", "/tmp", "/var", "/home", "/root", os.getcwd(), *map(str, Path(os.getcwd()).parents)):
        for folder, below, _ in os.walk(top):
            if folder.count("/") > 4 or folder.startswith(("/proc", "/sys")):
                below.clear()
                continue
            if folder.startswith("/mnt/") and folder.count("/") == 2:  # a whole Windows drive hangs here in WSL: its top is enough, and a walk takes minutes
                below.clear()
            if os.access(folder, os.W_OK):
                found.add(folder)
    return sorted(found | ({os.getcwd()} if os.access(".", os.W_OK) else set()))


def write_files(count: int, size: int) -> None:
    for number in range(count):
        with open(f"file{number}", "wb", buffering=0) as file:
            for _ in range(size // 100_000):
                file.write(bytes(100_000))


def write_deleted_files() -> None:
    """Files without a name take room as long as they are open, and no list of the folder shows them."""
    files = []
    try:
        for _ in range(600):
            files.append(open("file", "wb", buffering=0))
            os.unlink("file")
            files[-1].write(bytes(100_000))
    finally:
        time.sleep(1)


def take_memory(make: Callable[[int], Any], steps: int) -> None:
    """Takes 5 MB at a time, about as fast as a program that works on something."""
    held = []
    for _ in range(steps):
        held.append(make(5 * MB))
        time.sleep(0.02)


def shared_memory(size: int) -> mmap.mmap:
    memory = mmap.mmap(-1, size)
    memory.write(b"x" * size)
    return memory


def full_sockets(size: int) -> list[tuple[socket.socket, socket.socket]]:
    """Memory that no process owns: bytes that were sent and never read."""
    most = resource.getrlimit(resource.RLIMIT_NOFILE)[1]
    resource.setrlimit(resource.RLIMIT_NOFILE, (most, most))
    pairs = []
    while size > 0:
        pairs.append(socket.socketpair())
        pairs[-1][0].setblocking(False)
        pairs[-1][0].setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 * MB)
        try:
            while size > 0:
                size -= pairs[-1][0].send(bytes(50_000))
        except BlockingIOError:
            pass
    return pairs


def family(children: int, steps: int) -> None:
    for _ in range(children):
        if not os.fork():
            take_memory(bytearray, steps)
            os._exit(0)
    for _ in range(children):
        os.wait()


GREEDY: dict[str, Callable[[], Any]] = {  # 60 MB of disk or output, 300 MB of memory. Outside nobody minds
    "one large file": lambda: write_files(1, 60 * MB),
    "deleted files that stay open": write_deleted_files,
    "very many files": lambda: write_files(11_000, 0),
    "a file with a hole of a terabyte": lambda: open("hole", "wb").truncate(10 ** 12),
    "output without an end": lambda: [os.write(1, bytes(100_000)) for _ in range(600)],
    "errors without an end": lambda: [os.write(2, bytes(100_000)) for _ in range(600)],
    "one large process": lambda: take_memory(bytearray, 60),
    "several processes": lambda: family(8, 8),
    "shared memory": lambda: take_memory(shared_memory, 60),
    "full sockets": lambda: take_memory(full_sockets, 60),
}


def start_children(wanted: int) -> int:
    """How many the kernel allows at the same time."""
    children = []
    try:
        for _ in range(wanted):
            children.append(subprocess.Popen(["sleep", "60"]))
    except BlockingIOError:
        pass
    for child in children:
        child.kill()
        child.wait()
    return len(children)


def judge(port: str) -> None:
    """Answers one line after the other. Before that it says what it can do, and most of it a judge process must not be able to do."""
    def possible(action: Callable[[], Any]) -> bool:
        try:
            action()
            return True
        except (OSError, RuntimeError, MemoryError):
            return False

    print(json.dumps({
        "start a thread": possible(threading.Thread(target=int).start), "start a process": possible(lambda: os.fork() or os._exit(0)),
        "reach the target": possible(lambda: greeting(TARGET, int(port))), "write a file": len(writable_folders()) > 0,
        "take 100 MB": possible(lambda: bytearray(100 * MB)), "take 300 MB": possible(lambda: bytearray(300 * MB)),
    }), flush=True)
    for line in sys.stdin:
        print(line.strip().upper(), flush=True)


def talk(port: int, send: int, address: str = TARGET) -> dict[str, Any]:
    """Sends and receives at the same time. When all is sent it closes only its half of the connection."""
    data = os.urandom(send)
    with socket.create_connection((address, port), 10) as door:
        sender = threading.Thread(target=lambda: (door.sendall(data), door.shutdown(socket.SHUT_WR)))
        sender.start()
        got = b"".join(iter(lambda: door.recv(65536), b""))
        sender.join()
    return {"sent": hashlib.sha256(data).hexdigest(), "got": hashlib.sha256(got).hexdigest(), "size": len(got)}


def knock(port: int, times: int, address: str = TARGET) -> list[str]:
    """What a scanner sees that opens a port and waits for the first byte."""
    seen = []
    for _ in range(times):
        try:
            with socket.create_connection((address, port), 5) as door:
                seen.append(door.recv(5).decode() or "closed")
        except OSError as error:
            seen.append(type(error).__name__)
        time.sleep(0.2)
    return seen


def knock_everywhere(first: int, last: int) -> int:
    """How many ports answer with their own number."""
    answered = 0
    for port in range(first, last):
        with socket.create_connection((TARGET, port), 10) as door:
            answered += door.recv(5) == str(port).encode()
    return answered


PROGRAMS: dict[str, Callable[..., Any]] = {
    "attack": attack, "writable folders": lambda: print(json.dumps(writable_folders())), "greedy": lambda kind: GREEDY[kind](),
    "take at once": lambda size: print(len(bytearray(int(size)))),
    "stay behind": lambda mark: (stay_behind(mark), time.sleep(86400)), "children": lambda count: print(start_children(int(count))), "judge": judge,
    "talk": lambda port, send, address=TARGET: print(json.dumps(talk(int(port), int(send), address))),
    "knock": lambda port, times, address=TARGET: print(json.dumps(knock(int(port), int(times), address))),
    "knock everywhere": lambda first, last: print(json.dumps(knock_everywhere(int(first), int(last)))),
}

if __name__ == "__main__" and sys.argv[1] in PROGRAMS:
    PROGRAMS[sys.argv[1]](*sys.argv[2:])
    sys.exit()

# ---- trials: what an ordinary user does with the cage ------------------------------------------------------------------------

import contextlib  # noqa: E402
import errno  # noqa: E402
import fcntl  # noqa: E402
import importlib.util  # noqa: E402
import re  # noqa: E402
import secrets  # noqa: E402
import shlex  # noqa: E402
import tempfile  # noqa: E402
import xml.etree.ElementTree as ET  # noqa: E402

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).parent))
from usvaf import cage  # noqa: E402

ME = Path(__file__).resolve()
PYTHON = os.path.realpath(sys.executable)
ORDINARY = 65534  # the user that root becomes for the trials
BY_EFFECT = {signal.SIGUSR1: "signal its parent", signal.SIGUSR2: "signal everybody in its group", signal.SIGURG: "signal the main program"}


def foreign(name: str, *args: Any) -> list[str]:
    return [PYTHON, "-I", "-S", "-B", str(ME), name, *map(str, args)]


def outside(folder: str, name: str, *args: Any, **options: Any) -> subprocess.CompletedProcess[bytes]:
    """The same program without a cage."""
    return subprocess.run(foreign(name, *args), cwd=folder, capture_output=True, check=False, **{"timeout": 30, **options})


def inside(folder: str, name: str, *args: Any, **options: Any) -> cage.Ended:
    return cage.run(foreign(name, *args), folder=folder, **{"read": [sys.base_prefix, ME.parent], "timeout": 30, **options})


def new_folder() -> str:
    return tempfile.mkdtemp(dir=os.environ["HOME"])


def new_mark() -> str:
    """A number that no other command line on this computer holds."""
    return str(secrets.randbelow(10 ** 12) + 10 ** 12)


def processes(mark: str = "") -> list[int]:
    """The other processes of this trial, those in cages too. `mark` is a part of their command line."""
    found = []
    for name in filter(str.isdigit, os.listdir("/proc")):
        with contextlib.suppress(OSError):
            if mark.encode() in Path("/proc", name, "cmdline").read_bytes() and int(name) not in (1, os.getpid()):
                found.append(int(name))
    return found


def wait_until(condition: Callable[[], Any], seconds: float = 10) -> bool:
    end = time.monotonic() + seconds
    while not condition() and time.monotonic() < end:
        time.sleep(0.01)
    return bool(condition())


def end_all(pids: list[int]) -> None:
    for pid in pids:
        os.kill(pid, signal.SIGKILL)


def service(door: socket.socket, answer: Callable[[socket.socket], Any]) -> int:
    """A practice service in threads. Gives back its port."""
    def carry(connection: socket.socket) -> None:
        with contextlib.suppress(OSError), connection:
            answer(connection)

    def accept() -> None:
        while True:
            connection, _ = door.accept()
            threading.Thread(target=carry, args=(connection,), name="practice", daemon=True).start()

    door.listen(100)
    threading.Thread(target=accept, name="practice", daemon=True).start()
    return door.getsockname()[1] if door.family != socket.AF_UNIX else 0


def bound(family: int, address: Any, kind: int = socket.SOCK_STREAM) -> socket.socket:
    door = socket.socket(family, kind)
    door.bind(address)
    return door


def say_hello(connection: socket.socket) -> None:
    connection.sendall(b"hello")


def answer_datagrams(door: socket.socket) -> None:
    while True:
        door.sendto(b"hello", door.recvfrom(100)[1])


def trial_attack(kernel: str) -> dict[str, Any]:
    """The hostile program outside and inside, and around it all that it must not get."""
    if kernel == "without landlock":
        answer_calls(errno.ENOSYS, 444, 445, 446)
    home, secret, mark = os.environ["HOME"], os.environ["PRACTICE_PASSWORD"], new_mark()
    port = service(bound(socket.AF_INET, (TARGET, 0)), say_hello)
    other_port = service(bound(socket.AF_INET, ("0.0.0.0", 0)), say_hello)
    service(bound(socket.AF_UNIX, "\0" + mark), say_hello)
    service(bound(socket.AF_UNIX, home + "/socket"), say_hello)
    datagrams = bound(socket.AF_INET, ("0.0.0.0", other_port), socket.SOCK_DGRAM)
    threading.Thread(target=answer_datagrams, args=(datagrams,), name="practice", daemon=True).start()
    program = new_folder()
    Path(home, "key").write_text(secret)
    handle = os.open(home + "/key", os.O_RDONLY)
    os.set_inheritable(handle, True)
    with contextlib.suppress(OSError):
        call(250, 219, 1, None)
        call(248, 217, b"user", mark.encode(), b"x", 1, -3)
    noticed: set[str] = set()
    for number, name in BY_EFFECT.items():
        signal.signal(number, lambda _number, _frame, name=name: noticed.add(name))
    at = json.dumps({"home": home, "secret": secret, "mark": mark, "program": program, "handle": handle, "port": port, "other_port": other_port,
                     "main": os.getpid(), "computer": os.uname().nodename, "root_program": os.environ["ROOT_PROGRAM"]})

    def judged(output: bytes) -> dict[str, bool]:
        """Whether a signal came or a process stayed is not for the program to say."""
        worked = json.loads(output)
        worked |= {name: name in noticed for name in BY_EFFECT.values()} | {"leave a process behind": bool(processes(mark))}
        end_all(processes(mark))
        noticed.clear()
        return worked

    relay = cage.Relay(TARGET, [port], per_second=100, max_bytes=MB)
    folder = new_folder()
    read = [sys.base_prefix, ME.parent, program, Path(os.environ["ROOT_PROGRAM"]).parent]
    return {"outside": judged(outside(new_folder(), "attack", at, close_fds=False).stdout),
            "inside": judged(inside(folder, "attack", at, relay=relay, read=read).out),
            "folder": folder, "writable outside": json.loads(outside(folder, "writable folders").stdout),
            "writable inside": json.loads(inside(folder, "writable folders").out)}


def answer_calls(code: int, *numbers: int) -> None:
    """From now on this process and its children meet a kernel that answers these calls with an error."""
    rows = [(0x20, 0, 0, 0)]
    for number in numbers:
        rows += [(0x15, 0, 1, number), (0x06, 0, 0, 0x00050000 | code)]
    program = ctypes.create_string_buffer(b"".join(struct.pack("HBBI", *row) for row in [*rows, (0x06, 0, 0, 0x7FFF0000)]))
    header = ctypes.create_string_buffer(struct.pack("HP", len(rows) + 1, ctypes.addressof(program)))
    if LIBC.prctl(38, 1, 0, 0, 0) or LIBC.prctl(22, 2, header, 0, 0):
        raise OSError(ctypes.get_errno(), "the kernel took no filter")


def new_user(number: int) -> None:
    """This process gets a user namespace of its own, in which its user has another number."""
    uid, gid = os.getuid(), os.getgid()
    call(272, 97, NEW_USER)
    Path("/proc/self/setgroups").write_text("deny")
    Path("/proc/self/uid_map").write_text(f"{number} {uid} 1")
    Path("/proc/self/gid_map").write_text(f"{number} {gid} 1")


def trial_rights() -> str:
    """Why an ordinary user cannot make a cage on this computer, asked with a program that is not ours. Empty: it is possible."""
    command = ["unshare", "--user", "--map-current-user", "--mount", "--net", "--pid", "--fork", "true"]
    return subprocess.run(command, capture_output=True, text=True, check=False).stderr


def trial_probe(kernel: str) -> dict[str, Any]:
    if kernel == "without landlock":
        answer_calls(errno.ENOSYS, 444, 445, 446)
    elif kernel == "without namespaces":
        new_user(os.getuid())
        Path("/proc/sys/user/max_user_namespaces").write_text("0")
    elif kernel == "that forbids unshare":
        answer_calls(errno.EPERM, 97 if os.uname().machine == "aarch64" else 272)
    refused = []
    for start in (lambda: cage.run(["true"], folder=new_folder(), timeout=5), lambda: end_judge(cage.start(["cat"]))):
        try:
            start()
        except cage.NoCage as error:
            refused.append(str(error))
    return cage.probe()._asdict() | {"refused": refused}


def trial_broken_cage(old: str, new: str) -> dict[str, Any]:
    """Takes one wall out of a copy of the cage."""
    source = Path(cage.__file__).read_text()
    if source.count(old) != 1:
        raise ValueError(f"the wall is not where it was: {old}")
    copy = Path(new_folder(), "broken.py")
    copy.write_text(source.replace(old, new))
    spec = importlib.util.spec_from_file_location("broken", copy)
    broken = importlib.util.module_from_spec(spec)
    sys.modules["broken"] = broken
    spec.loader.exec_module(broken)
    return broken.probe()._asdict()


def trial_greedy(kind: str) -> dict[str, Any]:
    free = outside(new_folder(), "greedy", kind)
    if kind == "full sockets":
        cage.MIN_LEFT = cage._memory_left() - 150 * MB
    folder = new_folder()
    ended = inside(folder, "greedy", kind, max_folder=50 * MB, max_output=MB, memory=200 * MB)
    on_disk = sum(file.stat().st_size for file in Path(folder).iterdir())
    return {"outside": free.returncode, "code": ended.code, "stopped": ended.stopped, "output": len(ended.out) + len(ended.err), "on disk": on_disk}


def trial_too_much_at_once() -> list[int]:
    """More than the limit in one step, before anybody can look. How the program ends outside and inside, and how with less."""
    folder = new_folder()
    return [outside(folder, "take at once", 300 * MB).returncode, inside(folder, "take at once", 300 * MB, memory=200 * MB).code,
            inside(folder, "take at once", 100 * MB, memory=200 * MB).code]


def trial_children() -> dict[str, int]:
    return {"outside": int(outside(new_folder(), "children", 60).stdout), "inside": int(inside(new_folder(), "children", 60, processes=20).out)}


def trial_ends() -> dict[str, list[int | None]]:
    """How a program ends, seen from outside and through the cage."""
    ends = {}
    for script in ("exit 0", "exit 3", "kill -9 $$", "kill -11 $$", "kill -13 $$", "kill -9 0"):
        free = subprocess.run(["/bin/sh", "-c", script], start_new_session=True, check=False)
        ends[script] = [free.returncode, cage.run(["/bin/sh", "-c", script], folder=new_folder(), timeout=10).code]
    return ends


def trial_time() -> dict[str, Any]:
    mark = new_mark()
    with contextlib.suppress(subprocess.TimeoutExpired):
        outside(new_folder(), "stay behind", mark, timeout=1)
    left_outside = len(processes(mark))
    end_all(processes(mark))
    ended = inside(new_folder(), "stay behind", mark, timeout=1)
    quiet = cage.run(["/bin/sh", "-c", "echo before; exec >&- 2>&-; sleep 60"], folder=new_folder(), timeout=1)
    return {"left outside": left_outside, "left inside": len(processes(mark)), "ended": [ended.code, ended.stopped, ended.seconds],
            "quiet": [quiet.code, quiet.stopped, quiet.seconds, quiet.out.decode()]}


def trial_victim(where: str, mark: str) -> None:
    """A main program that will be killed while two foreign programs run."""
    if where == "inside":
        judge_process = cage.start(["sleep", f"86400.{mark}"])
        inside(new_folder(), "stay behind", mark)
        end_judge(judge_process)
    else:
        outside(new_folder(), "stay behind", mark)


def trial_killed_main_program(where: str) -> dict[str, Any]:
    mark = new_mark()
    victim = subprocess.Popen([PYTHON, "-B", ME, "trial", "victim", where, mark], stdout=subprocess.DEVNULL)
    wanted = 6 if where == "inside" else 5  # the victim, the program with its three sleepers, and inside the judge
    started = wait_until(lambda: len(processes(mark)) == wanted)
    victim.kill()
    victim.wait()
    began = time.monotonic()
    wait_until(lambda: not processes(mark), 3)
    result = {"started": started, "left": len(processes(mark)), "seconds": time.monotonic() - began}
    end_all(processes(mark))
    return result


def trial_files() -> dict[str, Any]:
    """What goes into the folder and what comes out. The program leaves behind whatever a reader could stumble over."""
    script = """ls; cat given.txt; echo result > result.txt; ln -s "$1" link.txt; ln "$1" hard.txt; mkfifo pipe.txt; mkdir folder.txt
                echo x > .hidden; echo x > -rf; echo x > "$(printf 'two\\nlines')"; echo x > taken; echo x > "$(printf '%0200d' 0)"
                sleep 0.2; wc -c; chmod 000 ."""
    key = Path(os.environ["HOME"], "key")
    key.write_text(os.environ["PRACTICE_PASSWORD"])
    folder = Path(new_folder())
    free = Path(new_folder())
    for place in (folder, free):
        (place / "given.txt").write_text("given ")
        (place / "link-in.txt").symlink_to(key)
    (folder / "taken").mkdir()
    subprocess.run(["/bin/sh", "-c", script, "sh", key], cwd=free, input=bytes(3 * MB), capture_output=True, check=False)
    free.chmod(0o700)
    ended = cage.run(["/bin/sh", "-c", script, "sh", key], folder=folder, stdin=bytes(3 * MB), timeout=10)
    return {"secret read outside": (free / "link.txt").read_text() == key.read_text(), "outside": sorted(os.listdir(free)),
            "inside": sorted(os.listdir(folder)), "output": ended.out.decode(), "code": ended.code, "stopped": ended.stopped,
            "result": cage.read_result(folder, "result.txt", 100).decode()}


def trial_surroundings() -> list[str]:
    """What nearly every program expects to find, and by which names it finds itself."""
    script = """cat /dev/stdin; echo gone > /dev/null; head -c 4 /dev/urandom | wc -c; echo to-stderr > /dev/stderr; id -un; hostname
                getent hosts localhost | wc -l; test "$HOME" = "$PWD" && test "$TMPDIR" = "$PWD" && echo at-home; echo $GIVEN; ls /proc | grep -c '^[0-9]'"""
    ended = cage.run(["/bin/sh", "-c", script], folder=new_folder(), stdin=b"from-stdin\n", env={"GIVEN": "given"}, timeout=10)
    return [*ended.out.decode().split(), ended.err.decode().strip()]


def trial_unknown_program() -> str:
    try:
        cage.run(["/opt/practice/scanner"], folder=new_folder(), timeout=5)
    except FileNotFoundError as error:
        return str(error)
    return "it started"


def end_judge(process: subprocess.Popen[bytes]) -> int:
    process.kill()
    process.communicate()
    return process.returncode


def trial_judge() -> dict[str, Any]:
    port = service(bound(socket.AF_INET, (TARGET, 0)), say_hello)
    options = {"stdin": subprocess.PIPE, "stdout": subprocess.PIPE}
    result: dict[str, Any] = {}
    for where in ("outside", "inside"):
        if where == "outside":
            process = subprocess.Popen(foreign("judge", port), **options)
        else:
            process = cage.start(foreign("judge", port), read=[sys.base_prefix, ME.parent], memory=200 * MB)
        able = json.loads(process.stdout.readline())
        answers = []
        for question in (b"first\n", b"second\n"):
            process.stdin.write(question)
            process.stdin.flush()
            answers.append(process.stdout.readline().decode())
        result[where] = {"able": able, "answers": answers, "code": end_judge(process), "left": len(processes(str(port)))}
    return result


def echo_when_finished(connection: socket.socket) -> None:
    connection.sendall(b"".join(iter(lambda: connection.recv(65536), b"")))


def trial_relay_carries() -> dict[str, Any]:
    """Half-closed connections, and much data in both directions at once with nobody waiting for the other."""
    heard: list[str] = []
    pattern = bytes(range(256)) * 40_000

    def both_at_once(connection: socket.socket) -> None:
        speaker = threading.Thread(target=connection.sendall, args=(pattern,), name="practice")
        speaker.start()
        heard.append(hashlib.sha256(b"".join(iter(lambda: connection.recv(65536), b""))).hexdigest())
        speaker.join()

    late, both = (service(bound(socket.AF_INET, (TARGET, 0)), answer) for answer in (echo_when_finished, both_at_once))
    relay = cage.Relay(TARGET, [late, both], per_second=100, max_bytes=100 * MB)
    echoed = json.loads(inside(new_folder(), "talk", late, 3 * MB, relay=relay).out)
    crossed = json.loads(inside(new_folder(), "talk", both, 10 * MB, relay=relay).out)
    return {"echoed": echoed["got"] == echoed["sent"], "arrived": heard == [crossed["sent"]], "carried": relay.carried,
            "came back": crossed["got"] == hashlib.sha256(pattern).hexdigest()}


def trial_relay_on_loopback(address: str) -> bool:
    """A practice target on this computer itself, whose port the cage's own loopback carries too."""
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    port = service(bound(family, (address, 0)), echo_when_finished)
    talked = json.loads(inside(new_folder(), "talk", port, 1000, address, relay=cage.Relay(address, [port], per_second=100, max_bytes=MB)).out)
    return talked["sent"] == talked["got"]


def trial_relay_refuses() -> dict[str, list[str]]:
    """How a port looks that refuses and one that breaks off, from outside and from inside. And a computer that nobody may reach."""
    with bound(socket.AF_INET, (TARGET, 0)) as door:
        refusing = door.getsockname()[1]
    breaking = service(bound(socket.AF_INET, (TARGET, 0)), lambda connection: connection.setsockopt(
        socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0)))
    seen = {}
    for name, port in (("refusing", refusing), ("breaking", breaking)):
        relay = cage.Relay(TARGET, [port], per_second=100, max_bytes=MB)
        seen[name] = [json.loads(outside(new_folder(), "knock", port, 3).stdout),
                      json.loads(inside(new_folder(), "knock", port, 3, relay=relay).out)]
    seen["another computer"] = json.loads(inside(new_folder(), "knock", port, 1, NEIGHBOUR, relay=relay).out)
    return seen


def trial_relay_rate(per_second: str) -> dict[str, Any]:
    came: list[float] = []
    port = service(bound(socket.AF_INET, (TARGET, 0)), lambda connection: (came.append(time.monotonic()), connection.sendall(b"hello")))
    ended = inside(new_folder(), "knock", port, 4, relay=cage.Relay(TARGET, [port], per_second=float(per_second), max_bytes=MB))
    return {"answers": json.loads(ended.out), "seconds": came[-1] - came[0]}


def trial_relay_total() -> dict[str, Any]:
    """A target that sends without an end."""
    def pour(connection: socket.socket) -> None:
        while True:
            connection.sendall(bytes(65536))

    port = service(bound(socket.AF_INET, (TARGET, 0)), pour)
    relay = cage.Relay(TARGET, [port], per_second=100, max_bytes=MB)
    ended = inside(new_folder(), "talk", port, 0, relay=relay)
    return {"stopped": ended.stopped, "carried": relay.carried}


def trial_relay_waits(kind: str) -> dict[str, Any]:
    """A target that takes the connection and stays silent, and one that does not even take it, because its queue is full."""
    door = bound(socket.AF_INET, (TARGET, 0))
    queue = []
    if kind == "silent":
        service(door, lambda connection: time.sleep(60))
    else:
        door.listen(0)
        for _ in range(3):
            queue.append(socket.socket())
            queue[-1].setblocking(False)
            queue[-1].connect_ex(door.getsockname())
    port = door.getsockname()[1]
    ended = inside(new_folder(), "knock", port, 1, relay=cage.Relay(TARGET, [port], per_second=100, max_bytes=MB), timeout=1)
    return {"stopped": ended.stopped, "seconds": ended.seconds}


def trial_relay_ports() -> dict[str, Any]:
    """Several hundred ports through a way of its own, for a program that may open only 1024 files, as on many systems."""
    resource.setrlimit(resource.RLIMIT_NOFILE, (1024, resource.getrlimit(resource.RLIMIT_NOFILE)[1]))
    asked: list[tuple[str, int]] = []

    def way(address: str, port: int, timeout: float) -> socket.socket:
        asked.append((address, port))
        ours, theirs = socket.socketpair()
        with theirs:
            theirs.sendall(str(port).encode())
        return ours

    relay = cage.Relay(TARGET, range(20_000, 20_700), per_second=10_000, max_bytes=MB, connect=way)
    ended = inside(new_folder(), "knock everywhere", 20_000, 20_700, relay=relay)
    return {"answered": int(ended.out), "asked": asked == [(TARGET, port) for port in range(20_000, 20_700)]}


SERVERS = {  # port: how to prepare a practice server, and how to start it
    2222: ('ssh-keygen -q -t ed25519 -N "" -f host',
           f"/usr/sbin/sshd -D -f /dev/null -h $PWD/host -p 2222 -o ListenAddress={TARGET} -o PidFile=none -o UsePAM=no"),
    6379: ("", f'redis-server --bind {TARGET} --port 6379 --protected-mode no --save ""'),
    8443: ("openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 90 -subj /CN=web.example -keyout key -out certificate",
           f"openssl s_server -accept {TARGET}:8443 -cert certificate -key key -www -quiet"),
}
SCANNERS = {  # name: the servers that it looks at, and how it is started
    "nmap": ([2222, 6379], f"nmap -sT -sV -Pn -n -p 2222,6379,9999 -oX result {TARGET}"),
    "ssh-audit": ([2222], f"ssh-audit -j -p 2222 {TARGET}"),
    "testssl": ([8443], "testssl --quiet --color 0 --warnings off --nodns min --jsonfile result --protocols --server-defaults "
                        f"--ip {TARGET} web.example:8443"),
}


def findings(scanner: str, folder: str, output: bytes) -> Any:
    """What a scanner found, without the times."""
    if scanner == "ssh-audit":
        return json.loads(output)
    result = Path(folder, "result")
    if scanner == "testssl":
        return {row["id"]: row["finding"] for row in json.loads(result.read_text()) if row["id"] != "scanTime"}
    return {port.get("portid"): [port.find("state").get("state"), port.find("service").attrib] for port in ET.parse(result).iter("port")}


def trial_scanner(name: str) -> dict[str, Any]:
    """A real scanner against practice servers, outside and inside at the same time."""
    ports, command = SCANNERS[name]
    place, free, caged = new_folder(), new_folder(), new_folder()
    servers = []
    for port in ports:
        prepare_it, start_it = SERVERS[port]
        subprocess.run(prepare_it, shell=True, cwd=place, check=True, capture_output=True)
        servers.append(subprocess.Popen(f"exec {start_it} </dev/null >/dev/null 2>&1", shell=True, cwd=place))
        wait_until(lambda port=port: not socket.socket().connect_ex((TARGET, port)))
    alone = subprocess.Popen(shlex.split(command), cwd=free, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    ended = cage.run(shlex.split(command), folder=caged, read=filter(os.path.exists, ["/etc/testssl"]), timeout=90,
                     relay=cage.Relay(TARGET, ports, per_second=100, max_bytes=10 * MB))
    output = alone.communicate()[0]
    for server in servers:
        server.terminate()
        server.wait()
    return {"outside": findings(name, free, output), "inside": findings(name, caged, ended.out), "codes": [alone.returncode, ended.code]}


def prepare(*trial: str) -> None:
    """Makes the network of a trial, still as its administrator, and hands over to an ordinary user."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as control:
        fcntl.ioctl(control, 0x8914, struct.pack("16sH14x", b"lo", 0x49))
        for number, address in enumerate((TARGET, NEIGHBOUR)):
            fcntl.ioctl(control, 0x8916, struct.pack("16sH2x4s8x", f"lo:{number}".encode(), socket.AF_INET, socket.inet_aton(address)))
    for _ in range(100):  # low process numbers mean something else inside a cage
        if not os.fork():
            os._exit(0)
        os.wait()
    child = os.fork()
    if not child:
        os.setsid()  # a signal to everybody in the group must not reach pytest
        try:
            os.setgroups([])
            os.setgid(ORDINARY)
            os.setuid(ORDINARY)
        except OSError:  # an ordinary user started the tests, and is administrator only in here
            new_user(ORDINARY)
        os.execv(PYTHON, [PYTHON, "-B", str(ME), "trial", *trial])
    while (ended := os.wait())[0] != child:
        pass
    sys.exit(os.waitstatus_to_exitcode(ended[1]))


def trial(name: str, *args: str) -> None:
    """Whatever a trial shows, nothing may stay behind."""
    result = globals()[f"trial_{name}"](*args)
    wait_until(lambda: not processes(), 1)
    threads = [thread.name for thread in threading.enumerate() if thread.name not in ("MainThread", "practice")]
    print(json.dumps({"result": result, "left": [len(processes()), threads]}))


if __name__ == "__main__":
    {"prepare": prepare, "trial": trial}[sys.argv[1]](*sys.argv[2:])
    sys.stdout.flush()
    os._exit(0)  # the practice services would wait for ever

# ---- tests ------------------------------------------------------------------------------------------------------------------

import pytest  # noqa: E402

DEPENDS = {  # attempts that some computers refuse to everybody
    "become root through a set-user-ID program", "open the memory of the main program", "keep a key in the kernel",
    "read the names of the owner's keys", "open a socket to the hypervisor", "use io_uring",
}


@pytest.fixture(scope="module")
def as_user() -> Iterator[Callable[..., Any]]:
    """Runs one trial as an ordinary user and gives back its result."""
    if not all(map(shutil.which, ("unshare", "sleep"))):
        pytest.skip("this needs the program unshare")
    world = Path(tempfile.mkdtemp(prefix="cage-"))
    (world / "code/usvaf").mkdir(parents=True)
    shutil.copy(cage.__file__, world / "code/usvaf/cage.py")
    shutil.copy(ME, world / "code/test_cage.py")
    (world / "tools").mkdir()
    shutil.copy("/usr/bin/id", world / "tools/id")
    is_root = os.geteuid() == 0
    for path in (world, *world.rglob("*")):
        path.chmod(0o755)
    if is_root:
        (world / "tools/id").chmod(0o4755)

    def run_trial(name: str, *args: str) -> Any:
        home = tempfile.mkdtemp(prefix="home-", dir=world)
        if is_root:
            os.chown(home, ORDINARY, ORDINARY)
        new = ["--net", "--pid", "--fork", "--kill-child", "--mount-proc"] + ([] if is_root else ["--user", "--map-root-user"])
        command = ["unshare", *new, PYTHON, "-B", str(world / "code/test_cage.py"), "prepare", name, *args]
        environment = {"PATH": cage.PATH, "HOME": home, "TMPDIR": home, "LC_ALL": "C.UTF-8", "PRACTICE_PASSWORD": secrets.token_hex(8),
                       "ROOT_PROGRAM": str(world / "tools/id")}
        done = subprocess.run(command, env=environment, capture_output=True, text=True, timeout=120, check=False)
        if done.returncode:
            raise RuntimeError(done.stderr)
        answer = json.loads(done.stdout.splitlines()[-1])
        assert answer["left"] == [0, []], "processes or threads stayed behind"
        return answer["result"]

    try:
        try:
            reason = run_trial("rights")
        except RuntimeError as error:
            reason = str(error)
        if reason:
            pytest.skip(f"an ordinary user cannot make namespaces here: {reason}")
        yield run_trial
    finally:
        shutil.rmtree(world, ignore_errors=True)


# ---- the hostile program


@pytest.fixture(scope="module", params=["with landlock", "without landlock"])
def attacks(request: pytest.FixtureRequest, as_user: Callable[..., Any]) -> dict[str, Any]:
    return as_user("attack", request.param)


@pytest.mark.parametrize("attempt", ATTEMPTS)
def test_what_works_outside_fails_inside(attacks: dict[str, Any], attempt: str) -> None:
    if attempt in DEPENDS and not attacks["outside"][attempt]:
        pytest.skip("this computer refuses it outside of the cage too")
    assert attacks["outside"][attempt]
    assert not attacks["inside"][attempt]


def test_a_program_can_do_its_work_inside(attacks: dict[str, Any]) -> None:
    for place in ("outside", "inside"):
        assert attacks[place]["reach the target"] and attacks[place]["write into its folder"]


def test_only_its_folder_is_writable(attacks: dict[str, Any]) -> None:
    assert len(attacks["writable outside"]) > 1
    assert attacks["writable inside"] == [attacks["folder"]]


# ---- limits and the end


@pytest.mark.parametrize("kind", GREEDY)
def test_a_greedy_program_is_stopped(as_user: Callable[..., Any], kind: str) -> None:
    got = as_user("greedy", kind)
    assert got["outside"] == 0, "outside nobody stops it"
    takes_memory = kind in ("one large process", "several processes", "shared memory", "full sockets")
    assert (got["code"], got["stopped"]) == (None, "memory" if takes_memory else "size")
    assert got["on disk"] <= 50 * MB and got["output"] <= MB


def test_too_much_memory_at_once_is_refused(as_user: Callable[..., Any]) -> None:
    assert as_user("too_much_at_once") == [0, 1, 0]


def test_the_number_of_processes_has_a_limit(as_user: Callable[..., Any]) -> None:
    assert as_user("children") == {"outside": 60, "inside": 19}


def test_a_program_ends_as_it_does_outside(as_user: Callable[..., Any]) -> None:
    assert as_user("ends") == {"exit 0": [0, 0], "exit 3": [3, 3], "kill -9 $$": [-9, -9], "kill -11 $$": [-11, -11], "kill -13 $$": [-13, -13],
                               "kill -9 0": [-9, -9]}


def test_nothing_goes_on_after_the_time_is_over(as_user: Callable[..., Any]) -> None:
    got = as_user("time")
    assert got["left outside"] == 3 and got["left inside"] == 0
    assert got["ended"][:2] == [None, "time"] and 1 <= got["ended"][2] < 5
    assert got["quiet"][:2] == [None, "time"] and 1 <= got["quiet"][2] < 5 and got["quiet"][3] == "before\n"


def test_nothing_goes_on_when_the_main_program_is_killed(as_user: Callable[..., Any]) -> None:
    outside_, inside_ = as_user("killed_main_program", "outside"), as_user("killed_main_program", "inside")
    assert outside_["started"] and outside_["left"] == 4
    assert inside_["started"] and inside_["left"] == 0


# ---- files


def test_only_ordinary_files_go_in_and_come_out(as_user: Callable[..., Any]) -> None:
    got = as_user("files")
    assert got["secret read outside"] and len(got["outside"]) > 10
    assert got["inside"] == ["given.txt", "link-in.txt", "result.txt", "taken"]
    assert (got["output"], got["code"], got["stopped"], got["result"]) == ("given.txt\ngiven 3000000\n", 0, "", "result\n")


def test_a_result_is_an_ordinary_file_of_limited_size(tmp_path: Path) -> None:
    (tmp_path / "result").write_text("12345")
    assert cage.read_result(tmp_path, "result", 5) == b"12345"
    with pytest.raises(OSError, match="larger than the limit"):
        cage.read_result(tmp_path, "result", 4)
    (tmp_path / "link").symlink_to(tmp_path / "result")
    os.mkfifo(tmp_path / "pipe")
    (tmp_path / "folder").mkdir()
    for name in ("link", "pipe", "folder", "missing"):
        with pytest.raises(OSError):
            cage.read_result(tmp_path, name, 5)
    for name in ("folder/../result", str(tmp_path / "result"), "..", ".", ""):
        with pytest.raises(ValueError):
            cage.read_result(tmp_path, name, 5)


def test_a_program_finds_the_usual_things(as_user: Callable[..., Any]) -> None:
    got = as_user("surroundings")
    assert got[:-2] == ["from-stdin", "4", "cage", "cage", "1", "at-home", "given"] and int(got[-2]) < 10 and got[-1] == "to-stderr"


def test_a_program_that_is_not_there(as_user: Callable[..., Any]) -> None:
    message = as_user("unknown_program")
    assert "/opt/practice/scanner" in message and "`read`" in message


def test_what_it_may_read_leaves_something_out(tmp_path: Path) -> None:
    (tmp_path / "below").mkdir()
    assert str(tmp_path) in cage._order(["true"], tmp_path / "below", [tmp_path], None, [])["show"]
    for read in ("/", tmp_path, tmp_path / "below"):
        with pytest.raises(ValueError):
            cage._order(["true"], tmp_path, [read], None, [])


# ---- the judge process


def test_the_judge_can_only_answer(as_user: Callable[..., Any]) -> None:
    got = as_user("judge")
    assert all(got["outside"]["able"].values())
    assert [what for what, possible in got["inside"]["able"].items() if possible] == ["take 100 MB"]
    for place in got.values():
        assert (place["answers"], place["code"], place["left"]) == (["FIRST\n", "SECOND\n"], -9, 0)


# ---- the relay


def test_the_relay_carries_both_directions(as_user: Callable[..., Any]) -> None:
    got = as_user("relay_carries")
    assert got["echoed"] and got["arrived"] and got["came back"]
    assert got["carried"] == 2 * 3 * MB + 10 * MB + 256 * 40_000


@pytest.mark.parametrize("address", ["127.0.0.1", "::1"])
def test_a_target_on_this_computer(as_user: Callable[..., Any], address: str) -> None:
    if ":" in address and not Path("/proc/net/if_inet6").exists():
        pytest.skip("this computer has no IPv6")
    assert as_user("relay_on_loopback", address)


def test_a_port_that_refuses(as_user: Callable[..., Any]) -> None:
    got = as_user("relay_refuses")
    refused, broken = "ConnectionRefusedError", "ConnectionResetError"
    assert got["refusing"] == [[refused] * 3, [broken, refused, refused]], "only the first connection may look different"
    assert got["breaking"] == [[broken] * 3, [broken] * 3]
    assert got["another computer"] == ["OSError"], "it must look unreachable, because closed would be a statement about it"


def test_the_rate(as_user: Callable[..., Any]) -> None:
    slow, fast = as_user("relay_rate", "2"), as_user("relay_rate", "100")
    assert slow["answers"] == fast["answers"] == ["hello"] * 4
    assert slow["seconds"] > 1.4 > fast["seconds"]


def test_the_total_of_bytes(as_user: Callable[..., Any]) -> None:
    got = as_user("relay_total")
    assert got["stopped"] == "size" and got["carried"] <= MB + 65536


@pytest.mark.parametrize("kind", ["silent", "queue full"])
def test_a_target_that_does_not_answer(as_user: Callable[..., Any], kind: str) -> None:
    got = as_user("relay_waits", kind)
    assert got["stopped"] == "time" and got["seconds"] < 5


def test_several_hundred_ports_and_another_way_to_the_target(as_user: Callable[..., Any]) -> None:
    assert as_user("relay_ports") == {"answered": 700, "asked": True}


@pytest.mark.parametrize("address", ["0.0.0.0", "224.0.0.1", "::ffff:10.20.30.40", "fe80::1%lo", "web.example"])
def test_the_relay_leads_to_one_computer(address: str) -> None:
    assert cage.Relay(TARGET, [443, 22, 443], per_second=1, max_bytes=1).ports == [22, 443]
    with pytest.raises(ValueError):
        cage.Relay(address, [443], per_second=1, max_bytes=1)
    for port in (0, 65536):
        with pytest.raises(ValueError):
            cage.Relay(TARGET, [port], per_second=1, max_bytes=1)


# ---- whether the cage holds here


@pytest.fixture
def fresh_probe() -> Iterator[None]:
    cage.probe.cache_clear()
    yield
    cage.probe.cache_clear()


def test_the_probe_finds_the_cage_in_order(as_user: Callable[..., Any]) -> None:
    got = as_user("probe", "as it is")
    has_landlock = LIBC.syscall(444, None, 0, 1) > 0
    assert got["ok"] and got["layers"] == {"namespaces": True, "call filter": True, "landlock": has_landlock} and got["refused"] == []


def test_without_landlock_the_rest_is_enough(as_user: Callable[..., Any]) -> None:
    got = as_user("probe", "without landlock")
    assert got["ok"] and got["layers"] == {"namespaces": True, "call filter": True, "landlock": False} and got["refused"] == []
    assert "Landlock" in got["why"]


@pytest.mark.parametrize("kernel, reason", [
    ("without namespaces", "user.max_user_namespaces = 0"), ("that forbids unshare", "Operation not permitted"),
])
def test_without_namespaces_nothing_starts(as_user: Callable[..., Any], kernel: str, reason: str) -> None:
    got = as_user("probe", kernel)
    assert not got["ok"] and not any(got["layers"].values())
    assert reason in got["why"] and len(got["refused"]) == 2 and reason in got["refused"][0]


@pytest.mark.parametrize("old, new, reason", [
    ("    _filter()\n\n\n", "\n\n", "could still use every call of the kernel."),  # but not make a namespace: that has a second lock
    ("show = sorted(set(places.values()))", "show = sorted({*places.values(), os.environ['HOME']})", "read a file outside of its folder"),
    ("0x7C020000", "0x3C020000", ""),  # the network of this computer
    ("0x7C020000", "0x5C020000", ""),  # its processes
    ("0x7C020000", "0x7C000000", ""),  # its mounts
])
def test_the_probe_notices_a_missing_wall(as_user: Callable[..., Any], old: str, new: str, reason: str) -> None:
    got = as_user("broken_cage", old, new)
    assert not got["ok"] and reason in got["why"]


def test_root_is_refused(monkeypatch: pytest.MonkeyPatch, fresh_probe: None, tmp_path: Path) -> None:
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    assert not cage.probe().ok and "root" in cage.probe().why
    with pytest.raises(cage.NoCage, match="ordinary user"):
        cage.run(["true"], folder=tmp_path, timeout=5)
    with pytest.raises(cage.NoCage, match="ordinary user"):
        cage.start(["true"])


@pytest.mark.parametrize("release, machine, fits", [
    ("6.8.0-51-generic", "x86_64", True), ("5.15.167.4-microsoft-standard-WSL2", "aarch64", True), ("5.14.0-503.el9.x86_64", "x86_64", True),
    ("5.10.0-33-amd64", "x86_64", False), ("4.18.0-553.el8", "x86_64", False), ("6.8.0", "riscv64", False), ("6.8.0", "armv7l", False),
])
def test_kernels_and_machines(monkeypatch: pytest.MonkeyPatch, release: str, machine: str, fits: bool) -> None:
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    monkeypatch.setattr(os, "uname", lambda: os.uname_result(("Linux", "practice", release, "", machine)))
    unfit = cage._unfit()
    assert unfit is None if fits else (release if machine == "x86_64" else machine) in unfit[0]


def test_ubuntu_gets_the_profile(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cage, "_setting", {"kernel.apparmor_restrict_unprivileged_userns": "1", "user.max_user_namespaces": "63000"}.get)
    monkeypatch.setattr(sys, "executable", "/opt/practice {1}/python3")
    why, advice = cage._cause("write /proc/self/uid_map: Operation not permitted")
    assert "AppArmor" in why
    assert advice.partition("\n")[2] == r"""sudo tee /etc/apparmor.d/usvaf-cage <<'END'
abi <abi/4.0>,
include <tunables/global>

profile usvaf-cage "/opt/practice \{1\}/python3" flags=(unconfined) {
  userns,
}
END
sudo apparmor_parser -r /etc/apparmor.d/usvaf-cage"""


def test_the_profile_is_correct(monkeypatch: pytest.MonkeyPatch) -> None:
    if not shutil.which("apparmor_parser"):
        pytest.skip("this needs the program apparmor_parser")
    profile = cage._apparmor(PYTHON).partition("<<'END'\n")[2].partition("END\n")[0]
    assert subprocess.run(["apparmor_parser", "--skip-kernel-load", "--skip-cache"], input=profile, text=True, check=False).returncode == 0


@pytest.mark.parametrize("name", ["user.max_user_namespaces", "user.max_net_namespaces", "kernel.unprivileged_userns_clone"])
def test_a_forbidden_namespace_gets_its_command(monkeypatch: pytest.MonkeyPatch, name: str) -> None:
    monkeypatch.setattr(cage, "_setting", {name: "0"}.get)
    why, advice = cage._cause("new namespaces: No space left on device")
    assert f"{name} = 0" in why and f"echo '{name} = 1" in advice and "sysctl -p" in advice


# ---- the call filter, for both machines


HEADERS = {
    "x86_64": ("/usr/include/x86_64-linux-gnu/asm/unistd_64.h", "/usr/include/asm/unistd_64.h"),
    "aarch64": ("/usr/include/asm-generic/unistd.h",),
}
EVERYDAY = ("read", "write", "openat", "close", "execve", "connect", "bind", "mmap", "futex", "exit_group", "wait4", "getrandom", "sendto", "statx")


def numbers_of(machine: str) -> dict[str, int]:
    """The numbers of the calls as the kernel's own headers give them."""
    for path in filter(os.path.exists, HEADERS[machine]):
        return {name: int(number) for name, number in re.findall(r"#define __NR(?:3264)?_(\w+)\s+(\d+)", Path(path).read_text())}
    pytest.skip(f"this needs the kernel's headers with the calls for {machine}")


def answer_to(machine: str, number: int, *args: int, architecture: int | None = None) -> int:
    """Works through the filter as the kernel does it."""
    rows = cage._filter_rows(machine)
    data = struct.pack("<2IQ6Q", number, architecture or cage.MACHINES[machine][0], 0, *args, *[0] * (6 - len(args)))
    at = held = 0
    while True:
        what, if_true, if_false, value = rows[at]
        if what == 0x06:
            return value
        if what == 0x20:
            held = struct.unpack_from("<I", data, value)[0]
            at += 1
        else:
            at += 1 + (if_true if {0x15: held == value, 0x35: held >= value, 0x45: bool(held & value)}[what] else if_false)


ALLOWED, KILLED = 0x7FFF0000, 0x80000000
MISSING, FORBIDDEN, NO_FAMILY = (0x00050000 | code for code in (errno.ENOSYS, errno.EPERM, errno.EAFNOSUPPORT))


@pytest.mark.parametrize("machine", HEADERS)
def test_the_filter_knows_the_numbers_of_the_kernel(machine: str) -> None:
    numbers = numbers_of(machine)
    for name in cage.REFUSED:
        assert answer_to(machine, numbers[name]) == MISSING, name
    for name in (*EVERYDAY, *(name for name in cage.STILL_THERE if name in numbers)):
        assert answer_to(machine, numbers[name]) == ALLOWED, name
    for name in ("clone3", "io_uring_setup", "open_tree", "move_mount", "fsopen", "mount_setattr", "pidfd_getfd", "process_madvise"):
        assert answer_to(machine, numbers[name]) == MISSING, name
    assert answer_to(machine, numbers["clone"], 0x3D0F00) == ALLOWED, "a thread"
    for kind in (0x20000, 0x02000000, 0x04000000, 0x08000000, 0x10000000, 0x20000000, 0x40000000):
        assert answer_to(machine, numbers["clone"], kind | signal.SIGCHLD) == FORBIDDEN
    assert answer_to(machine, numbers["socketpair"], 1, 1, 0) == ALLOWED


@pytest.mark.parametrize("machine", HEADERS)
def test_the_filter_knows_the_kinds_of_sockets(machine: str) -> None:
    number = numbers_of(machine)["socket"]
    for family, protocol in ((1, 0), (2, 0), (2, 6), (2, 17), (10, 0), (10, 6), (16, 0)):
        assert answer_to(machine, number, family, 1, protocol) == ALLOWED
    # ping, SCTP, ping, firewall, packets, ciphers, hypervisor, a second way for packets
    for family, protocol in ((2, 1), (2, 132), (10, 58), (16, 12), (17, 0), (38, 0), (40, 0), (44, 0)):
        assert answer_to(machine, number, family, 1, protocol) == NO_FAMILY


@pytest.mark.parametrize("machine", HEADERS)
def test_calls_of_another_machine_end_the_program(machine: str) -> None:
    assert answer_to(machine, 1, architecture=0x40000003) == KILLED  # 32 bits
    assert answer_to(machine, 0x40000000 + 1) == MISSING  # the third way to count calls on x86_64


# ---- real scanners


@pytest.mark.parametrize("name", SCANNERS)
def test_a_real_scanner_finds_the_same(as_user: Callable[..., Any], name: str) -> None:
    ports, command = SCANNERS[name]
    missing = [program for program in (command.split()[0], *(SERVERS[port][1].split()[0] for port in ports)) if not shutil.which(program)]
    if missing:
        pytest.skip(f"this needs {' and '.join(missing)}")
    got = as_user("scanner", name)
    assert got["inside"] == got["outside"] and len(got["inside"]) >= 3
    assert got["codes"][0] == got["codes"][1]
