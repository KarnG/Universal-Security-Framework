"""Credentials and the log."""

import json

import pytest

from usvaf import audit, vault
from usvaf.config import Target
from usvaf.signing import Signer
from usvaf.util import Denied, UsvafError
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

WORDS = "copper window eleven rivers"
ITEM = {"kind": "basic", "user": "reader", "password": "pl4nted-Secret", "for": ["store"], "until": "2099-01-01"}
STORE = Target("store", ("ontap",), "192.0.2.20", login="store-read")


@pytest.fixture(autouse=True)
def quick(monkeypatch):
    monkeypatch.setitem(vault.COST, "n", 2 ** 15)


@pytest.fixture
def box(tmp_path):
    made = vault.Vault.create(tmp_path / "vault", WORDS)
    made.put("store-read", ITEM)
    return made


def test_nothing_readable_lies_on_the_disk(box):
    raw = box.path.read_bytes()
    for word in (b"pl4nted", b"reader", b"store", WORDS.encode()):
        assert word not in raw
    assert box.path.stat().st_mode & 0o077 == 0


def test_it_opens_with_the_right_words_only(box):
    assert vault.Vault.open(box.path, WORDS).use(STORE, ["basic"])["password"] == "pl4nted-Secret"
    with pytest.raises(UsvafError, match="wrong"):
        vault.Vault.open(box.path, WORDS + " ")


@pytest.mark.parametrize("part", ["box", "nonce", "salt", "cost"])
def test_a_changed_file_does_not_open(box, part):
    given = json.loads(box.path.read_text())
    if part == "cost":
        given["head"]["cost"]["n"] = 4
    elif part == "salt":
        given["head"]["salt"] = "AAAAAAAAAAAAAAAAAAAAAA=="
    else:
        given[part] = ("B" if given[part][0] == "A" else "A") + given[part][1:]
    box.path.write_text(json.dumps(given))
    with pytest.raises(UsvafError):
        vault.Vault.open(box.path, WORDS)


def test_a_credential_goes_only_where_it_belongs(box):
    from dataclasses import replace

    with pytest.raises(Denied, match="not made for"):
        box.use(replace(STORE, name="web1"), ["basic"])
    with pytest.raises(Denied, match="takes"):
        box.use(STORE, ["key"])
    box.put("store-read", {**ITEM, "until": "2020-01-01"})
    with pytest.raises(Denied, match="ended"):
        box.use(STORE, ["basic"])


@pytest.mark.parametrize("change", [{"until": ""}, {"for": []}, {"password": ""}, {"kind": "magic"}, {"colour": "red"}])
def test_an_unclear_credential_is_not_taken(box, change):
    with pytest.raises(UsvafError):
        box.put("x", {**ITEM, **change})


def test_a_list_shows_no_secret(box):
    assert "pl4nted" not in json.dumps(box.names()) and vault.secrets_of(ITEM) == ["pl4nted-Secret"]


def test_short_words_are_refused(tmp_path):
    with pytest.raises(UsvafError, match="12"):
        vault.Vault.create(tmp_path / "v", "short")


def test_a_private_result_opens_for_the_owner_only(box, tmp_path):
    public = box.path.parent / "keys" / "seal.pub"
    closed = vault.seal(b"where it lies", public)
    assert b"where" not in closed and box.unseal(closed) == b"where it lies"
    assert vault.seal(b"where it lies", public) != closed
    with pytest.raises(UsvafError):
        box.unseal(closed[:-1] + bytes([closed[-1] ^ 1]))
    other = vault.Vault.create(tmp_path / "other" / "vault", WORDS)
    with pytest.raises(UsvafError):
        other.unseal(closed)


# ---- the log ----


@pytest.fixture
def log(tmp_path):
    made = audit.AuditLog(tmp_path / "log", Signer(Ed25519PrivateKey.generate()))
    for number in range(5):
        made.write("ask", question=f"q{number}")
    return made


def test_a_swapped_key_for_private_results_is_noticed(box, tmp_path):
    """Runs without the passphrase close their results with the open copy of the key, so a swap must be loud."""
    public = tmp_path / "keys" / "seal.pub"
    kept = public.read_bytes()
    vault.Vault.create(tmp_path / "other" / "vault", WORDS)
    public.write_bytes((tmp_path / "other" / "keys" / "seal.pub").read_bytes())
    with pytest.raises(UsvafError, match="does|not the one") as caught:
        vault.Vault.open(tmp_path / "vault", WORDS)
    assert caught.value.code == "seal_changed"
    public.unlink()
    assert vault.Vault.open(tmp_path / "vault", WORDS).seal_key() == kept.strip() == public.read_bytes().strip()


def test_an_honest_log_is_whole(log):
    report = audit.verify(log.path, log._signer.verifier(), [log.head()])
    assert report["ok"] and report["entries"] == 5


@pytest.mark.parametrize("change", [
    lambda rows: rows[:2] + rows[3:],
    lambda rows: [rows[1], rows[0], *rows[2:]],
    lambda rows: [rows[0].replace(b'"q0"', b'"q9"'), *rows[1:]],
    lambda rows: rows + [rows[-1]],
    lambda rows: rows[:3],
    lambda rows: [b"nonsense\n", *rows],
])
def test_a_changed_log_shows_it(log, change):
    head = log.head()
    log.path.write_bytes(b"".join(change(log.path.read_bytes().splitlines(keepends=True))))
    assert not audit.verify(log.path, log._signer.verifier(), [head])["ok"]


def test_nothing_happens_when_the_log_was_changed(log):
    with open(log.path, "ab") as file:
        file.write(b'{"event": "forged"}\n')
    with pytest.raises(UsvafError):
        log.write("ask")


def test_half_a_line_is_cut_off_and_said(log):
    log.close()
    with open(log.path, "ab") as file:
        file.write(b'{"event": "as')
    again = audit.AuditLog(log.path, log._signer)
    assert [row["event"] for row in again.tail(2)] == ["ask", "log.repaired"]


def test_two_programs_write_one_chain(log):
    other = audit.AuditLog(log.path, log._signer)
    for turn in range(4):
        (log if turn % 2 else other).write("ask")
    assert audit.verify(log.path, log._signer.verifier())["entries"] == 9
