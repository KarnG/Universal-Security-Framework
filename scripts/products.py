"""Writes docs/products.md from checks/ and sets/, so that the page cannot promise more than the program has.

    python3 scripts/products.py > docs/products.md
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from usvaf.engine import about_set, adapters  # noqa: E402
from usvaf.manifest import Adapter  # noqa: E402
from usvaf.truth import REAL  # noqa: E402
from usvaf.config import SETS, all_sets  # noqa: E402

HOW = {"ssh": "SSH", "rest": "HTTPS", "ldap": "LDAP", "aws": "HTTPS (AWS)", "cloudstack": "HTTPS", "snmp": "SNMP", "service": "open ports, no login", "tool": "a program of others, on open ports",
       "places": "open places, no login", "passwords": "a sign-in with a published password", "file": "a file that you collect"}
WITHOUT = {"service", "tool", "places", "passwords"}
TOP = """# Products

This page is written by a program from `checks/` and `sets/`. Do not edit it. After a change there: `python3 scripts/products.py > docs/products.md`.

**Real** means: the answers came from the real product, in the release that is named, on practice systems of this project. Such a check can say "pass", except for programs of others: they only ever say "to confirm".
**Example** means: only an example from the maker's documents was used. Such a check says "to confirm" when it finds a fault, and "not proved" when it finds none.

`usvaf admin questions NAME` shows every line that is asked of a product.
"""


def cell(text: str) -> str:
    return " ".join(str(text).split()).replace("|", "\\|")


def grades(adapter: Adapter) -> tuple[int, int]:
    real = sum(check["tried"]["grade"] == REAL for check in adapter.checks.values())
    return real, len(adapter.checks) - real


def table(found: dict[str, Adapter]) -> str:
    out = ["| Product | Name | Asked by | Class of the target | Checks | Real | Example |", "|---|---|---|---|---|---|---|"]
    for adapter in sorted(found.values(), key=lambda a: a.title.lower()):
        real, example = grades(adapter)
        classes = "every target" if "any" in adapter.serves else ", ".join(f"`{name}`" for name in adapter.serves)
        out.append(f"| [{cell(adapter.title)}](#{adapter.name}) | `{adapter.name}` | {HOW[adapter.over]} | {classes} | {len(adapter.checks)} | {real} | {example} |")
    return "\n".join(out) + "\n"


def told(adapter: Adapter) -> str:
    """One product: account, what it was tried on, and what is said about its limits."""
    tried: dict[str, list[str]] = {}
    for check in adapter.checks.values():
        tried.setdefault(check["tried"]["grade"], []).append(cell(check["tried"]["on"]))
    account = "none" if adapter.over in WITHOUT else adapter.account.strip() or ("none: this program does not sign in there" if adapter.over == "file" else "not described yet")
    out = [f"### {adapter.name}", "", f"{cell(adapter.title)}.", "", f"- Account: {cell(account)}"]
    out += [f"- {'Real' if grade == REAL else 'Example'}: {'; '.join(dict.fromkeys(names))}" for grade, names in sorted(tried.items(), reverse=True)]
    out.append(f"- Limits and hints: {cell(adapter.manifest.get('notes', '')) or 'none are written down. That does not mean that there are none'}")
    return "\n".join(out) + "\n"


def page() -> str:
    own = adapters()
    checks = sum(len(adapter.checks) for adapter in own.values())
    out = [TOP, f"## Always on: {len(own)} products, {checks} checks\n", table(own)]
    sets = {name: adapters((SETS / name,)) for name in all_sets()}
    for name, found in sets.items():
        about = about_set(name)
        out += [f"## Set `{name}`: {cell(about['title'])}\n", f"{cell(about['says'])} Off until you switch it on: `usvaf admin sets --on {name}`.\n", table(found)]
    out.append("## Accounts and limits\n")
    out += [told(adapter) for found in (own, *sets.values()) for adapter in sorted(found.values(), key=lambda a: a.name)]
    return "\n".join(out)


if __name__ == "__main__":
    print(page(), end="")
