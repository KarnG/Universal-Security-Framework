"""The guides may only name commands, files and products that exist, and their worked example has to work."""

from __future__ import annotations

import argparse
import re
import shlex
import sys
from pathlib import Path

import pytest

from usvaf import cases, cli
from usvaf.judging import functions_of
from usvaf.manifest import load
from usvaf.truth import Judged

ROOT = Path(__file__).resolve().parent.parent
GUIDES = sorted([ROOT / "README.md", *ROOT.glob("docs/*.md"), *ROOT.glob("sets/*/README.md")])
FENCE = re.compile(r"^```(\w*)\n(.*?)^```$", re.M | re.S)
BLOCK = re.compile(r"(?:^(?: {4}|\t).*\n)+", re.M)


def commands(text: str) -> list[tuple[str, bool]]:
    """Every `usvaf ...` with its words, and whether it stands in a block: there it has to be whole, in a sentence it may be cut short."""
    fenced = [body for kind, body in FENCE.findall(text) if kind in ("", "sh")]
    rest = FENCE.sub("", text)
    blocks = [*fenced, *BLOCK.findall(rest)]
    inline = re.findall(r"`(usvaf [^`]+)`", BLOCK.sub("", rest))
    lines = [line.strip() for block in blocks for line in block.replace("\\\n", " ").splitlines()]
    return [(one, True) for line in lines for one in _calls(line)] + [(line, False) for line in inline]


def _calls(line: str) -> list[str]:
    """The calls in one line of a shell: `usvaf` at its beginning, or after a pipe, a semicolon or a bracket."""
    words = shlex.shlex(line, posix=True, punctuation_chars=True)
    words.whitespace_split = True
    out: list[list[str]] = [[]]
    try:
        for word in words:
            if set(word) <= set("();|&") and word:
                out.append([])
            else:
                out[-1].append(word)
    except ValueError:      # a line of output, not of a shell
        return []
    return [shlex.join(call) for call in out if call and call[0] == "usvaf"]


def refused(line: str, whole: bool) -> str:
    """What the program's own parser says against this line, or nothing."""
    words = shlex.split(line, comments=True)[1:]
    for number, word in enumerate(words):
        if set(word) <= set("<>") or word in ("...", "-"):       # what follows belongs to the shell
            words = words[:number]
            break
    if words and whole and words[-1] == "3" and len(words) > 1 and "<" in line:       # 3< FILE
        words.pop()
    said = []

    def error(self: argparse.ArgumentParser, message: str) -> None:
        said.append(message)
        raise SystemExit(2)

    before, argparse.ArgumentParser.error = argparse.ArgumentParser.error, error
    try:
        cli._parser().parse_args(words)
    except SystemExit:
        pass
    finally:
        argparse.ArgumentParser.error = before
    return "" if not said or (not whole and "are required" in said[0]) else said[0]


def test_this_test_sees_a_wrong_command():
    assert refused("usvaf scan --hurry", True) and refused("usvaf admin approve", False) and refused("usvaf approve --may everything NAME", True)
    assert refused("usvaf admin access ubuntu", True) and not refused("usvaf admin access ubuntu", False)
    assert commands("```\nusvaf --passphrase-fd 3 scan 3< FILE | tail -1; echo x\n```\nand `usvaf report`") == [("usvaf --passphrase-fd 3 scan 3 '<' FILE", True), ("usvaf report", False)]
    assert not refused("usvaf --passphrase-fd 3 scan 3 '<' FILE", True)


@pytest.mark.parametrize("guide", GUIDES, ids=lambda p: p.name)
def test_every_command_exists(guide: Path):
    wrong = [f"{line}: {said}" for line, whole in commands(guide.read_text(encoding="utf-8")) if (said := refused(line, whole))]
    assert not wrong, "\n".join(wrong)


def anchors(path: Path) -> set[str]:
    """The names that GitHub gives to the headings."""
    titles = re.findall(r"^#+ (.+)$", FENCE.sub("", path.read_text(encoding="utf-8")), re.M)
    return {re.sub(r"[^\w -]", "", title.lower()).replace(" ", "-") for title in titles}


@pytest.mark.parametrize("guide", GUIDES, ids=lambda p: p.name)
def test_every_link_leads_somewhere(guide: Path):
    text, wrong = FENCE.sub("", guide.read_text(encoding="utf-8")), []
    for link in re.findall(r"\]\(([^)\s]+)\)", text):
        if not re.match(r"https?://", link):
            name, _, place = link.partition("#")
            path = (guide.parent / name).resolve() if name else guide
            if not path.exists() or (place and place not in anchors(path)):
                wrong.append(link)
    named = re.findall(r"`((?:usvaf|docs|checks|sets|scripts|tests|proving)/[\w./-]+\.(?:py|md|yaml|ps1|sh))`", text)
    wrong += [name for name in named if not (ROOT / name).exists() and "NAME" not in name and "PRODUCT" not in name and "apt_updates" not in name]
    assert not wrong, f"{guide.name} names what is not there: {', '.join(wrong)}"


@pytest.mark.parametrize("guide", GUIDES, ids=lambda p: p.name)
def test_plain_text(guide: Path):
    assert not re.search("[\u2013\u2014]", guide.read_text(encoding="utf-8")), "no long dashes"


def test_the_first_page_is_short():
    assert len((ROOT / "README.md").read_text(encoding="utf-8").split()) <= 700


def test_the_list_of_products_is_up_to_date():
    sys.path.insert(0, str(ROOT / "scripts"))
    import products

    assert (ROOT / "docs/products.md").read_text(encoding="utf-8") == products.page(), "run: python3 scripts/products.py > docs/products.md"


def test_the_worked_example_works(tmp_path: Path):
    """The three files stand in the guide as a reader copies them. They go through the same tests as every product."""
    text = (ROOT / "docs/new-product.md").read_text(encoding="utf-8")
    for kind, name in (("yaml", "adapter.yaml"), ("python", "checks.py"), ("yaml", "cases.yaml")):
        found = re.search(rf"`checks/apt_updates/{re.escape(name)}`:\n\n```{kind}\n(.*?)^```$", text, re.M | re.S)
        assert found, f"the guide has no {name}"
        (tmp_path / name).write_text(found[1], encoding="utf-8")
    adapter = load(tmp_path)
    functions = functions_of(adapter.source)
    tried, wrong = cases.problems(adapter, functions)
    assert not wrong and tried >= 9, "\n".join(wrong)
    for constant in (Judged(True, "x"), Judged(False, "x"), None):
        assert cases.problems(adapter, {**functions, "apt_own_updates": lambda row, see, constant=constant: constant})[1]


def test_every_message_in_the_guide_is_one_of_the_program():
    """Words in capitals and everything that changes from case to case are left out. What stays between them has to stand in the code."""
    code = " ".join(path.read_text(encoding="utf-8") for path in ROOT.glob("usvaf/**/*.py"))
    code = re.sub(r"\{[^{}]*\}", "\0", code.replace("`", "").replace("\\n", " "))
    text = (ROOT / "docs/troubleshooting.md").read_text(encoding="utf-8")
    messages = [message for row in re.findall(r"^\| (`.+?) \| ", text, re.M) for message in re.findall(r"`([^`]+)`", row)]
    assert len(messages) > 35
    parts = [(message, part.strip()) for message in messages for part in re.split(r"[A-Z]{2,}(?!\w)|\.\.\.|\d+|~/\.usvaf|deep|standard", message)]
    wrong = [f"{message}: {part}" for message, part in parts if len(part) > 5 and part not in code]
    assert not wrong, "\n".join(wrong)
