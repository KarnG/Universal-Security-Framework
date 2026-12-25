"""Small helpers shared by every module. No state lives here."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import re
import tempfile
from pathlib import Path
from typing import Any

import yaml

MOST_YAML = 5_000_000


class UsvafError(Exception):
    """Something the owner can do something about. The message holds no secret and no answer of a target."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code, self.message = code, message


class Denied(UsvafError):
    """A rule said no. Nothing was sent."""


def canonical(value: Any) -> bytes:
    """One byte string per value, used for every digest and signature."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8", "surrogatepass")


def digest(value: Any) -> str:
    return hashlib.sha256(value if isinstance(value, bytes) else canonical(value)).hexdigest()


def now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def iso(moment: dt.datetime | None = None) -> str:
    return (moment or now()).astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_time(text: Any) -> dt.datetime:
    """A date without a time means its first second, in UTC."""
    if not isinstance(text, (dt.datetime, dt.date)):
        text = dt.datetime.fromisoformat(str(text).replace("Z", "+00:00"))
    if not isinstance(text, dt.datetime):
        text = dt.datetime(text.year, text.month, text.day)
    return text if text.tzinfo else text.replace(tzinfo=dt.timezone.utc)


class _Strict(yaml.SafeLoader):
    """Refuses a key that stands twice, because the later line would silently win, and an alias, because a few
    of them can fill the memory. Dates stay text, so that a file has one digest however its dates are quoted.
    Only true and false are yes and no: in plain YAML the words on, off, yes and no would change under the owner's hands."""

    def compose_node(self, parent: Any, index: Any) -> Any:
        if self.check_event(yaml.events.AliasEvent):
            raise yaml.constructor.ConstructorError(None, None, "aliases (*name) are not allowed", self.peek_event().start_mark)
        return super().compose_node(parent, index)


def _mapping(loader: _Strict, node: yaml.MappingNode, deep: bool = False) -> dict:
    seen = set()
    for key_node, _ in node.value:
        key = loader.construct_object(key_node, deep=True)
        if key in seen:
            raise yaml.constructor.ConstructorError(None, None, f"{key!r} stands there twice", key_node.start_mark)
        seen.add(key)
    return yaml.SafeLoader.construct_mapping(loader, node, deep=True)


_Strict.yaml_implicit_resolvers = {
    first: [(tag, pattern) for tag, pattern in rules if tag not in ("tag:yaml.org,2002:timestamp", "tag:yaml.org,2002:bool")] for first, rules in yaml.SafeLoader.yaml_implicit_resolvers.items()}
_Strict.add_implicit_resolver("tag:yaml.org,2002:bool", re.compile(r"^(?:true|false)$"), list("tf"))
_Strict.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _mapping)


def parse_yaml(text: str, name: str) -> Any:
    if len(text) > MOST_YAML:
        raise UsvafError("file_too_large", f"{name} is larger than {MOST_YAML:,} characters")
    try:
        return yaml.load(text, Loader=_Strict)  # noqa: S506 - a SafeLoader
    except (yaml.YAMLError, RecursionError, ValueError, TypeError) as error:
        raise UsvafError("file_not_readable", f"{name}: {error or type(error).__name__}") from None


def load_yaml(path: Path) -> Any:
    try:
        return parse_yaml(Path(path).read_text(encoding="utf-8"), str(path))
    except (OSError, UnicodeDecodeError) as error:
        raise UsvafError("file_not_readable", f"{path}: {getattr(error, 'strerror', None) or type(error).__name__}") from None


def write_private(path: Path, data: bytes | str) -> None:
    """A whole new file or the old one, never half of it, and readable for its owner only."""
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    handle, name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        with os.fdopen(handle, "wb") as file:
            file.write(data.encode("utf-8", "replace") if isinstance(data, str) else data)
            file.flush()
            os.fsync(file.fileno())
        os.replace(name, path)
    except BaseException:
        os.unlink(name)
        raise


_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff\ud800-\udfff]")


def plain(text: Any, most: int = 300) -> str:
    """Foreign text for a screen or a report: one line, no control characters, no hidden direction marks."""
    flat = " ".join(_CONTROL.sub("?", str(text)[: most * 4]).split())
    return flat if len(flat) <= most else flat[: most - 3] + "..."
