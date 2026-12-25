"""The references to standards: every class has one, every number exists, and nothing sounds like a certificate."""

from __future__ import annotations

import re

import pytest
from test_compare import HOSTILE, PASSED, fault, part, result, target

from usvaf import engine
from usvaf.config import SETS, all_sets
from usvaf.report import page, standard_page, standards
from usvaf.util import load_yaml

MAPPING, NUMBERS = load_yaml(standards.HERE / "standards.yaml"), load_yaml(standards.HERE / "numbers.yaml")
FORM = {"pci": r"(?:1[0-2]|[1-9]|A[1-3])(?:\.\d{1,2}){2,4}", "nist": r"[A-Z]{2}-\d{1,2}", "iso": r"A\.[5-8]\.\d{1,2}", "cis": r"(?:1[0-8]|[1-9])\.\d{1,2}", "owasp": r"A(?:0[1-9]|10)"}
HOW_MANY = {"iso": {"A.5": 37, "A.6": 8, "A.7": 14, "A.8": 34}, "cis": dict(zip(map(str, range(1, 19)), (5, 7, 14, 12, 6, 8, 7, 12, 7, 7, 5, 8, 11, 9, 7, 14, 9, 5))), "owasp": {"A": 10}}
KNOWN = {(adapter.name, name): check["class"] for adapter in engine.adapters((engine.BUILT_IN, *(SETS / name for name in all_sets()))).values() for name, check in adapter.checks.items()}


def test_every_class_of_a_check_has_an_entry_and_no_other():
    classes = set(KNOWN.values())
    assert classes == set(MAPPING["classes"]), sorted(classes ^ set(MAPPING["classes"]))
    assert all(standards.references(cls) for cls in classes)


def test_every_topic_is_used_and_exists():
    assert {topic for topics in MAPPING["classes"].values() for topic in topics} == set(MAPPING["topics"])
    assert all(set(topic) <= {"says", *standards.NAMES} for topic in MAPPING["topics"].values())


@pytest.mark.parametrize("name", standards.NAMES)
def test_every_number_has_the_right_form_and_exists(name):
    valid = [number for group in NUMBERS[name]["groups"].values() for number in group["numbers"]]
    assert len(valid) == len(set(valid)) and all(isinstance(number, str) and re.fullmatch(FORM[name], number) for number in valid)
    assert all(number == group or number.startswith((group + ".", group + "-", "A")) for group, one in NUMBERS[name]["groups"].items() for number in one["numbers"])
    used = [number for topic in MAPPING["topics"].values() for number in topic.get(name, ())]
    assert used and set(used) <= set(valid) and set(NUMBERS[name].get("names", ())) <= set(valid) and set(used) <= set(NUMBERS[name]["names"])
    for group, count in HOW_MANY.get(name, {}).items():
        assert len(NUMBERS[name]["groups"][group]["numbers"]) == count


def test_the_words_are_no_promise():
    for name in standards.NAMES:
        found = standards.evidence(result(1), name, KNOWN)
        text = standard_page(found) + "\n".join(standards.words(found))
        assert "no certification" in text and "cannot see" in text and not re.search(r"\bcompliant\b|\bfulfil|is certified", text, re.I)


def test_the_table():
    ask = {"check": "LNX-SHADOW", "want": "closed", "why": ["refused"], "more": 0}
    one = result(1, fault(cls="sudo.everybody"), fault(thing="foreign", cls="import.x.1"), targets=(target("a", part(passed=[{**PASSED[0], "check": "LNX-SSH-EMPTY"}], not_proved=[ask])), target("b", assessed=False)))
    known = {("linux", "LNX-SUDO"): "sudo.everybody", ("linux", "LNX-SHADOW"): "files.password_hashes", ("linux", "LNX-SSH-EMPTY"): "ssh.empty_password", ("x", "Y"): "time.none"}
    found = standards.evidence(one, "pci", known)
    rows = {row["number"]: row for row in found["requirements"]}
    assert len(rows["7.2.2"]["fault"]) == 1 and len(rows["7.2.2"]["not_proved"]) == 1 and len(rows["8.3.1"]["good"]) == 1 and not any(rows["10.6.1"][kind] for kind in ("fault", "good", "not_proved"))
    assert found["findings_without_number"] == 1 and found["not_assessed"] == ["b"]
    unseen = {number for group in found["cannot_see"] for number in group["numbers"]}
    assert "12.10.1" in unseen and "5.2.1" in unseen and not unseen & set(rows) and len(unseen) + len(rows) == found["all"]


def test_a_finding_says_where_it_belongs():
    html = page(result(1, fault()))
    assert "Belongs to" in html and "PCI DSS v4.0.1: 7.2.2" in html and "never a certification" in html
    assert "<dt>Belongs to" not in page(result(1, fault(cls="import.x.1")))
    assert "<script" not in standard_page(standards.evidence(result(1, fault(thing=HOSTILE, says=HOSTILE)), "pci", KNOWN))
