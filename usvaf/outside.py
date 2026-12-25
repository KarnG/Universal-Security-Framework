"""A look at one address without a login: which ports are open, and what they give to a stranger.

The questions run in a process of their own in the cage, which sees this one address and only its open ports. It holds no credential.
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable
from pathlib import Path

from . import cage
from .asking.connect import scan
from .asking.line import Pace
from .asking.ports import CALM, STANDARD, UDP
from .config import Target
from .manifest import Adapter
from .util import UsvafError, plain

PER_SECOND, AT_ONCE, WAIT = 50, 16, 2.0
MOST_ANSWER = 20_000_000
MOST_CARRIED = 50_000_000
SECONDS = {"fast": 300, "standard": 600, "deep": 1800}
START = "import runpy, sys; sys.path.insert(0, sys.argv[2]); " + """
from importlib.util import module_from_spec, spec_from_file_location
spec = spec_from_file_location("usvaf", sys.argv[1] + "/__init__.py", submodule_search_locations=[sys.argv[1]])
sys.modules["usvaf"] = module_from_spec(spec)
spec.loader.exec_module(sys.modules["usvaf"])
runpy.run_module(sys.argv[3], run_name="__main__")"""


def ports_of(target: Target, depth: str) -> list[int]:
    """The usual ports, the ones that the owner named, and at the depth `deep` all others too."""
    own = [port for name, port in target.ports.items() if name != "snmp"]
    return sorted({*(range(1, 65536) if depth == "deep" else STANDARD), *own, *CALM})


def look(target: Target, address: str, depth: str, *, packets: bool = True, stop: Callable[[], bool] = lambda: False) -> dict:
    """`{ports, answers, locked}`. Raises when the address gives no sign of life. `stop` is asked before every connection and while the questions run."""
    if target.connect_only:
        rows = scan(address, sorted(CALM), Pace(PER_SECOND / 5, SECONDS[depth], stop), at_once=1, timeout=WAIT)
        return {"ports": rows, "answers": [], "locked": True}
    rows = scan(address, ports_of(target, depth), Pace(PER_SECOND * (4 if depth == "deep" else 1), SECONDS[depth], stop), at_once=AT_ONCE, timeout=WAIT)
    open_ports = [row["port"] for row in rows if row["state"] == "open"]
    if not any(row["state"] in ("open", "closed") for row in rows):
        raise UsvafError("silent", f"{target.name} ({address}) did not answer on any port. It may be switched off, or a firewall stands in between")
    order = {"address": address, "name": target.at, "ports": open_ports, "questions": None, "per_second": PER_SECOND, "seconds": SECONDS[depth]}
    locked = cage.probe().ok
    answers = _ask(order, locked, stop)["answers"] if open_ports else []
    if packets:  # the relay of the cage carries no packets, so these few questions run beside it, still without a credential
        answers += _ask({**order, "ports": [], "questions": sorted(UDP)}, False, stop)["answers"]
    return {"ports": rows, "answers": answers, "locked": locked}


def program(module: str) -> tuple[list[str], list[Path]]:
    """How to start a part of this program in the cage, and what it has to read for that."""
    import yaml

    code, packages = Path(__file__).resolve().parent, Path(yaml.__file__).resolve().parent.parent
    argv = [str(Path(sys.executable).resolve()), "-I", "-B", "-c", START, str(code), str(packages), module]
    return argv, [place for place in (code, packages, Path(sys.base_prefix)) if not str(place).startswith("/usr")]


def _ask(order: dict, locked: bool, stop: Callable[[], bool]) -> dict:
    argv, read_only = program("usvaf.asking")
    text = json.dumps(order).encode()
    if locked:
        relay = cage.Relay(order["address"], order["ports"], per_second=PER_SECOND, max_bytes=MOST_CARRIED)
        with tempfile.TemporaryDirectory(prefix="usvaf-") as folder:
            done = cage.run(argv, folder=Path(folder), read=read_only, relay=relay, timeout=order["seconds"] + 30, stdin=text, max_output=MOST_ANSWER, memory=1_000_000_000, stop=stop)
        code_, out, why = done.code, done.out, done.stopped
    else:
        code_, out, why = _without_lock(argv, text, order["seconds"] + 30, stop)
    try:
        reply = json.loads(out)
        if code_ != 0 or not all(isinstance(row, dict) and type(row["port"]) is int and isinstance(row["service"], str) for row in reply["answers"]):
            raise ValueError
        return reply
    except (ValueError, KeyError, TypeError, RecursionError):
        raise UsvafError("asker_failed", f"the questions to open ports came to no end ({why or 'odd answer'})") from None


def _without_lock(argv: list[str], text: bytes | None, seconds: float, stop: Callable[[], bool]) -> tuple[int, bytes, str]:
    end = time.monotonic() + seconds
    with subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, cwd="/", env={"PATH": "/usr/bin:/bin", "LC_ALL": "C.UTF-8"}) as process:
        while True:
            try:
                out = process.communicate(text, timeout=0.5)[0]
                return process.returncode, out, ""
            except subprocess.TimeoutExpired:
                text = None         # it has the order already, and a second one is an error
                if why := "stopped" if stop() else "time" if time.monotonic() > end else "":
                    process.kill()
                    return 1, b"", why


def raw_answers(adapter: Adapter, seen: dict) -> dict:
    """The rows of each service as the raw answer to the question of that name."""
    rows: dict[str, list] = {name: [] for name in adapter.questions}
    for row in seen["answers"]:
        if row["service"] in rows:
            rows[row["service"]].append(row)
    return {name: {"state": "ok", "code": 0, "bodies": [json.dumps(found)], "why": ""} for name, found in rows.items()}


def ports_for_tools(seen: dict) -> list[dict]:
    """One row for each open port, with a mark for each service that answered there. Ports of machines and licence servers are not among them."""
    out = []
    for row in seen["ports"]:
        if row["state"] == "open" and row["port"] not in CALM:
            here = {a["service"] for a in seen["answers"] if a["port"] == row["port"] and a["state"] == "answered" and a["service"] not in UDP}
            out.append({"port": row["port"], **{name: True for name in sorted(here)}, "unknown": not here - {"tls"}})
    return out


def summary(seen: dict) -> list[dict]:
    """What answered at which port, for the page about this computer."""
    said = {row["port"]: row for row in seen["answers"] if row["state"] == "answered"}
    out = []
    for row in seen["ports"]:
        if row["state"] == "open":
            found = said.get(row["port"], {})
            fields = found.get("fields") or {}
            what = " ".join(str(fields[key]) for key in ("product", "version") if isinstance(fields.get(key), str))
            out.append({"port": row["port"], "service": plain(found.get("service") or CALM.get(row["port"], "unknown"), 40), "says": plain(what, 120)})
    return out


def closed(seen: dict) -> list[list[int]]:
    """The ports that said no, as [first, last]. A port that said nothing is not among them: that can be a firewall."""
    out: list[list[int]] = []
    for port in sorted(row["port"] for row in seen["ports"] if row["state"] == "closed"):
        if out and out[-1][1] == port - 1:
            out[-1][1] = port
        else:
            out.append([port, port])
    return out
