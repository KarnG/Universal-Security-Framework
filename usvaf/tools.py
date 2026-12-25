"""Programs of other people: where they are, and how they come here."""

from __future__ import annotations

import hashlib
import io
import platform
import shutil
import sys
import tarfile
import urllib.request
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from .util import UsvafError, load_yaml

LARGEST, MOST_FILES, MOST_UNPACKED = 200_000_000, 5000, 1_000_000_000


@dataclass(frozen=True)
class Tool:
    """`command` starts it, and `read` is the folder that it needs. Without a command it is not here, and `why` says so."""

    name: str
    title: str
    version: str
    command: tuple[str, ...] = ()
    read: tuple[Path, ...] = ()
    why: str = ""
    env: tuple[tuple[str, str], ...] = ()
    six: str = ""           # an option that it needs for an IPv6 address


def _list() -> dict[str, dict]:
    return load_yaml(Path(__file__).with_name("tools.yaml"))


def find(name: str, home: Path) -> Tool:
    given = _list()[name]
    title = str(given["title"])
    if "system" in given:
        path = shutil.which(given["system"], path="/usr/bin:/bin:/usr/local/bin")
        return Tool(name, title, "of this computer", (path,), six=str(given.get("six", ""))) if path else Tool(name, title, "", why=f"{name} is not installed. Get it from your distribution: sudo apt install {name}, or dnf install {name}")
    if given.get("machine", platform.machine()) != platform.machine():
        return Tool(name, title, "", why=f"{name}: we have only looked at the program for {given['machine']}, and this computer is {platform.machine()}")
    place = _place(home, name, given)
    if not place.is_dir():
        return Tool(name, title, given["version"], why=f"{name} {given['version']} is not here yet. Get it with: usvaf admin tools --fetch")
    own = Path(sys.executable).resolve()
    first, *rest = given["run"]
    command = (str(own if first == "python" else place / first), *rest)
    outside = () if first != "python" or sys.base_prefix.startswith("/usr") else (Path(sys.base_prefix),)
    return Tool(name, title, given["version"], command, (place, *outside), env=(("PYTHONPATH", str(place / given["python_path"])),) if "python_path" in given else ())


def all_tools(home: Path) -> list[Tool]:
    return [find(name, home) for name in _list()]


def _place(home: Path, name: str, given: dict) -> Path:
    return home / "tools" / f"{name}-{given['version']}"


def fetch(name: str, home: Path) -> str:
    """Gets one tool, compares its checksum before it looks inside, and unpacks only ordinary files."""
    given = _list()[name]
    if "url" not in given:
        return find(name, home).why or f"{name} is installed"
    if given.get("machine", platform.machine()) != platform.machine():
        return find(name, home).why
    place = _place(home, name, given)
    if place.is_dir():
        return f"{name} {given['version']} is here"
    try:
        with urllib.request.urlopen(given["url"], timeout=60) as reply:  # noqa: S310 - the address stands in our own list
            data = reply.read(LARGEST + 1)
    except OSError as error:
        raise UsvafError("fetch", f"{name} could not be fetched ({type(error).__name__}). On a computer without internet, put {given['url']} into a file and use: usvaf admin tools --from FILE") from None
    unpack(name, data, home)
    return f"{name} {given['version']} is here now, with the right checksum"


def from_file(path: Path, home: Path) -> str:
    """For computers without internet. The checksum says which tool it is."""
    try:
        data = path.read_bytes()
    except OSError:
        raise UsvafError("fetch", f"{path} cannot be read") from None
    seen = hashlib.sha256(data).hexdigest()
    for name, given in _list().items():
        if given.get("sha256") == seen:
            unpack(name, data, home)
            return f"{name} {given['version']} is here now, with the right checksum"
    raise UsvafError("checksum", f"{path.name} is none of the files in our list")


def unpack(name: str, data: bytes, home: Path) -> None:
    given = _list()[name]
    if hashlib.sha256(data).hexdigest() != given["sha256"]:
        raise UsvafError("checksum", f"what came for {name} is not the file that we have looked at, so it was thrown away")
    place = _place(home, name, given)
    new = place.with_name(f".{place.name}.new")
    shutil.rmtree(new, ignore_errors=True)
    new.mkdir(parents=True, mode=0o700)
    total = 0
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        for number, member in enumerate(archive):
            parts = PurePosixPath(member.name).parts[0 if given.get("flat") else 1:]       # the folder around everything is named by us
            total += member.size
            if number > MOST_FILES or total > MOST_UNPACKED:
                raise UsvafError("fetch", f"the archive of {name} is larger than it should be")
            if not member.isfile() or not parts or ".." in parts or parts[0] == "/":
                continue
            path = new.joinpath(*parts)
            path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            path.write_bytes(archive.extractfile(member).read())
            path.chmod(0o700 if member.mode & 0o100 else 0o600)
    shutil.rmtree(place, ignore_errors=True)
    new.rename(place)
