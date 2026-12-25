"""Every check of every product: the healthy example, the planted fault, and all that follows from "less may only mean less"."""

from __future__ import annotations

from pathlib import Path

import pytest

from usvaf import cases
from usvaf.judging import functions_of
from usvaf.manifest import load
from usvaf.truth import Judged

ROOT = Path(__file__).resolve().parent.parent
FOLDERS = sorted(p.parent for where in ("checks/*", "sets/*/*") for p in ROOT.glob(f"{where}/adapter.yaml"))


@pytest.mark.parametrize("folder", FOLDERS, ids=lambda p: p.name)
def test_derived_cases(folder: Path) -> None:
    adapter = load(folder)
    tried, wrong = cases.problems(adapter, functions_of(adapter.source))
    assert not wrong, "\n".join(wrong)
    assert tried >= 3 * len(adapter.checks)


@pytest.mark.parametrize("folder", FOLDERS, ids=lambda p: p.name)
def test_a_check_that_always_says_the_same_is_noticed(folder: Path) -> None:
    adapter = load(folder)
    real = functions_of(adapter.source)
    for check in adapter.checks:
        for constant in (Judged(True, "x"), Judged(False, "x"), None):
            broken = {**real, check.lower().replace("-", "_"): lambda row, see, constant=constant: constant}
            _, wrong = cases.problems(_only(adapter, check), broken)
            assert wrong, f"{check} could be replaced by {constant} and nobody would notice"


def _only(adapter, check):
    import dataclasses

    return dataclasses.replace(adapter, checks={check: adapter.checks[check]})
