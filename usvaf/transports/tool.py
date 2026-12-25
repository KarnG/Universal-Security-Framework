"""A program of somebody else as a source of answers. It runs in the cage, sees one port of one address, and holds no credential."""

from __future__ import annotations

import shlex
import tempfile
from pathlib import Path

from .. import cage, tools
from ..manifest import Question
from . import NotReached, Way, answer

RESULT = "result"           # the name of the file that every tool writes, in its own folder
ADDRESS = "ADDRESS"         # stands in the line for the address, which the approval gives and not an answer
MOST_CARRIED, MOST_RESULT, MEMORY = 100_000_000, 20_000_000, 1_000_000_000


class Tool:
    def __init__(self, way: Way):
        lock = cage.probe()
        if not lock.ok:
            raise NotReached("no_lock", f"programs of others are not started without the lock around them. {lock.why}")
        name = next(iter(way.adapter.questions.values())).line.split()[0]
        self.way, self.tool = way, tools.find(name, way.options["_home"])
        if not self.tool.command:
            raise NotReached("no_tool", self.tool.why)

    def ask(self, question: Question, line: str) -> dict:
        port = int(line[len(question.texts[0]):len(line) - len(question.texts[1])])
        if port not in self.way.options["_open"]:
            return answer("failed", why=f"port {port} was not open")
        words = [self._address(word) for word in shlex.split(line)[1:]]
        if ":" in self.way.address and self.tool.six:
            words.insert(0, self.tool.six)
        relay = cage.Relay(self.way.address, [port], per_second=self.way.adapter.calm.get("connections", 20), max_bytes=MOST_CARRIED)
        with tempfile.TemporaryDirectory(prefix="usvaf-") as folder:
            done = cage.run([*self.tool.command, *words], folder=Path(folder), read=self.tool.read, relay=relay, timeout=self.way.seconds, memory=MEMORY, env=dict(self.tool.env), stop=self.way.options.get("_stop"))
            try:
                text = cage.read_result(Path(folder), RESULT, MOST_RESULT) if (Path(folder) / RESULT).exists() else done.out
            except (OSError, ValueError):
                text = b""
        if done.stopped:
            return answer("failed", why=f"{self.tool.name} was stopped ({ {'time': 'it took too long', 'size': 'it wrote too much', 'memory': 'it took too much memory', 'stopped': 'everything was stopped'}.get(done.stopped, done.stopped)})")
        if not text.strip():
            return answer("failed", why=f"{self.tool.name} said nothing (it ended with {done.code})")
        return answer("ok", text.decode("utf-8", "replace"))

    def _address(self, word: str) -> str:
        if not word.startswith(ADDRESS):
            return word
        port = word.removeprefix(ADDRESS)
        return f"[{self.way.address}]{port}" if port and ":" in self.way.address else self.way.address + port

    def close(self) -> None:
        pass
