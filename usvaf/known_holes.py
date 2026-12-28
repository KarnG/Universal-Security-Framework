"""Known holes in installed packages. The host only gives its package list; it is compared here, by Trivy in the cage without a network.

Two lists come from outside, both with `usvaf admin lists`: the database of Trivy, and the holes that attackers already use, kept
by the US agency CISA. Nothing about any host ever goes there.
"""

from __future__ import annotations

import csv
import datetime as dt
import hashlib
import io
import json
import re
import tarfile
import tempfile
import urllib.request
from pathlib import Path
from typing import Any

from . import cage, tools
from .util import UsvafError, iso, now, plain, write_private

REGISTRIES = (("mirror.gcr.io", "v2/token", "aquasec/trivy-db"), ("ghcr.io", "token", "aquasecurity/trivy-db"))     # the two that Trivy itself asks, in its order
ATTACKED = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"
COLUMNS = ("id", "package", "installed", "fixed", "severity", "status", "attacked")
BILL, RESULT, FORM = "bill.json", "result", "form.tpl"
FIELDS = ("id", "package", "installed", "fixed", "severity", "status", "names")
TEMPLATE = '{{range .}}{{range .Vulnerabilities}}{{.VulnerabilityID}}|{{.PkgName}}|{{.InstalledVersion}}|{{.FixedVersion}}|{{.Severity}}|{{.Status}}|{{if not (hasPrefix "CVE" .VulnerabilityID)}}{{join " " .References}}{{end}}{{"\\n"}}{{end}}{{end}}'
ARGUMENTS = ("sbom", "--skip-db-update", "--skip-java-db-update", "--skip-version-check", "--disable-telemetry", "--cache-backend", "memory", "--scanners", "vuln", "--output", RESULT)
MOST_ROWS, MOST_RESULT, MOST_DATABASE, MEMORY, SECONDS = 200_000, 60_000_000, 6_000_000_000, 2_500_000_000, 300


def folder(home: Path) -> Path:
    return home / "lists"


# ---- comparing ----


def compare(bill: dict, home: Path) -> dict:
    """The raw answer to a question that this computer answers itself.

    `bill` holds `parts`, the bill of materials, and `decoys`, the same with a few very old packages. When Trivy does not notice
    those, it does not know this system, and an empty list would mean nothing. `ended`: we know that its support is over.
    """
    lock, trivy, lists = cage.probe(), tools.find("trivy", home), folder(home)
    if not lock.ok:
        return _failed(f"programs of others are not started without the lock around them. {lock.why}")
    if not trivy.command:
        return _failed(trivy.why)
    if not (lists / "db" / "trivy.db").exists():
        return _failed("the list of known holes is not here yet. Get it with: usvaf admin lists")
    made = _made(lists)
    attacked, attacked_at = _attacked(lists)
    probe = _run(trivy, lists, bill["decoys"], ["--format", "json"])
    if isinstance(probe, str):
        return _failed(probe)
    try:
        said = json.loads(probe)
        noticed = any(part.get("Vulnerabilities") for part in said.get("Results") or [])
        ended = bill["ended"] or bool(said.get("Metadata", {}).get("OS", {}).get("EOSL", False))
    except (ValueError, AttributeError):
        return _failed("trivy wrote something odd")
    if not noticed:
        return _failed("trivy did not notice the very old packages that we added to its list as a trial, so it does not know this system")
    found = _run(trivy, lists, bill["parts"], ["--format", "template", "--template", f"@{FORM}"])
    if isinstance(found, str):
        return _failed(found)
    rows = [dict(zip(FIELDS, line.split("|"))) for line in found.decode("utf-8", "replace").splitlines() if line.count("|") == len(FIELDS) - 1]
    if len(rows) > MOST_ROWS:
        return _failed(f"more than {MOST_ROWS:,} known holes, which cannot be right")
    for row in rows:        # SUSE names its notices, and the holes stand in the links
        names = sorted({row["id"], *re.findall(r"CVE-\d{4}-\d{4,}", row.pop("names"))})
        used = [name for name in names if name in attacked]
        row["attacked"], row["attacked_as"] = (attacked[used[0]], used[0]) if used else ("", "")
    body = {"made": iso(made), "attacked_made": attacked_at, "ended": ended, "packages": len(bill["parts"]["components"]) - 1, "holes": rows}
    return {"state": "ok", "code": 0, "bodies": [json.dumps(body)], "why": ""}


def _failed(why: str) -> dict:
    return {"state": "failed", "code": None, "bodies": [], "why": why}


def _run(trivy: tools.Tool, lists: Path, bill: dict, more: list[str]) -> bytes | str:
    """What it wrote, or why there is nothing."""
    with tempfile.TemporaryDirectory(prefix="usvaf-") as name:
        place = Path(name)
        (place / BILL).write_text(json.dumps(bill), encoding="utf-8")
        (place / FORM).write_text(TEMPLATE, encoding="utf-8")
        done = cage.run([*trivy.command, *ARGUMENTS, "--cache-dir", str(lists), *more, BILL], folder=place, read=[*trivy.read, lists], timeout=SECONDS, memory=MEMORY, env=dict(trivy.env))
        if done.stopped or done.code:
            said = done.err.decode("utf-8", "replace").strip().splitlines()
            return f"trivy did not come to its end ({done.stopped or (said[-1][-200:] if said else done.code)})"
        try:
            return cage.read_result(place, RESULT, MOST_RESULT)
        except (OSError, ValueError):
            return "trivy wrote no result"


def _made(lists: Path) -> dt.datetime:
    text = json.loads((lists / "db" / "metadata.json").read_text(encoding="utf-8"))["UpdatedAt"]
    return dt.datetime.fromisoformat(text[:19]).replace(tzinfo=dt.timezone.utc)       # it writes billionths of a second, which Python 3.10 cannot read


def _attacked(lists: Path) -> tuple[dict[str, str], str]:
    try:
        data = json.loads((lists / "attacked.json").read_text(encoding="utf-8"))
        return data["holes"], data["made"]
    except (OSError, ValueError, KeyError):
        return {}, ""


def table(answer: dict) -> str:
    """All holes as a file for a spreadsheet, for those who need the whole list. A cell never begins like a formula."""
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow([*COLUMNS])
    for row in json.loads(answer["bodies"][0])["holes"]:
        cells = [plain(row[name], 300) for name in COLUMNS]
        writer.writerow([f"'{cell}" if cell[:1] in ("=", "+", "-", "@") else cell for cell in cells])
    return out.getvalue()


# ---- fetching ----


def ages(home: Path) -> list[tuple[str, dt.datetime | None]]:
    lists = folder(home)
    made = _made(lists) if (lists / "db" / "trivy.db").exists() else None
    attacked = _attacked(lists)[1]
    return [("known holes in packages", made), ("holes that attackers use", dt.datetime.fromisoformat(attacked[:19]).replace(tzinfo=dt.timezone.utc) if attacked else None)]


def refresh(home: Path) -> None:
    folder(home).mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        _refresh_attacked(folder(home))
        _refresh_database(folder(home))
    except OSError as error:
        raise UsvafError("fetch", f"the lists could not be fetched ({type(error).__name__}: {getattr(error, 'reason', error)}). The old ones stay") from None
    except (ValueError, KeyError, TypeError, IndexError, tarfile.TarError):
        raise UsvafError("fetch", "a list came in a form that we do not know. The old one stays") from None


def _get(url: str, headers: dict[str, str] | None = None) -> Any:
    return urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "usvaf", **(headers or {})}), timeout=60)  # noqa: S310 - our own fixed addresses


def _refresh_attacked(lists: Path) -> None:
    with _get(ATTACKED) as reply:
        data = json.loads(reply.read(50_000_000))
    holes = {row["cveID"]: row["dateAdded"] for row in data["vulnerabilities"]}
    if len(holes) < 1000:
        raise ValueError("too short")
    write_private(lists / "attacked.json", json.dumps({"made": data["dateReleased"], "holes": holes}))


def _refresh_database(lists: Path) -> None:
    error: Exception = ValueError("no source")
    for registry, tickets, name in REGISTRIES:
        try:
            _fetch_database(lists, registry, tickets, name)
        except OSError as failed:
            error = failed
        else:
            return
    raise error


def _fetch_database(lists: Path, registry: str, tickets: str, name: str) -> None:
    """As every client of a container registry: a ticket, the table of contents, then the one file by its checksum."""
    base = f"https://{registry}/v2/{name}"
    with _get(f"https://{registry}/{tickets}?scope=repository:{name}:pull&service={registry}") as reply:
        ticket = {"Authorization": f"Bearer {json.loads(reply.read(100_000))['token']}"}
    with _get(f"{base}/manifests/2", {**ticket, "Accept": "application/vnd.oci.image.manifest.v1+json"}) as reply:
        want = json.loads(reply.read(1_000_000))["layers"][0]["digest"]
    with tempfile.TemporaryDirectory(prefix=".new-", dir=lists) as new:
        packed, seen = Path(new) / "packed", hashlib.sha256()
        with _get(f"{base}/blobs/{want}", ticket) as reply, packed.open("wb") as out:
            while piece := reply.read(1 << 20):
                seen.update(piece)
                out.write(piece)
        if want != f"sha256:{seen.hexdigest()}":
            raise ValueError("wrong checksum")
        fresh = Path(new) / "db"
        fresh.mkdir(mode=0o700)
        with tarfile.open(packed, "r:gz") as archive:
            for member in archive:
                if member.isfile() and member.name in ("trivy.db", "metadata.json") and member.size < MOST_DATABASE:
                    source = archive.extractfile(member)
                    with (fresh / member.name).open("wb") as out:
                        while piece := source.read(1 << 20):
                            out.write(piece)
        if not all((fresh / each).exists() for each in ("trivy.db", "metadata.json")):
            raise ValueError("a part is missing")
        old = lists / "db"
        if old.exists():
            old.rename(Path(new) / "old")
        fresh.rename(old)


def old_lists(home: Path) -> str:
    """One line for people when a list is missing or old."""
    limit, missing, said = now() - dt.timedelta(days=3), [], []
    for (what, made), file in zip(ages(home), (folder(home) / "db" / "metadata.json", folder(home) / "attacked.json"), strict=True):
        if made is None or made <= limit:
            fetched = made and dt.datetime.fromtimestamp(file.stat().st_mtime, dt.timezone.utc)
            if fetched and fetched > limit:         # to fetch it again brings the same one
                said.append(f"The newest published list of {what} is of {made:%Y-%m-%d}, and it is here.")
            else:
                missing.append(what)
    if missing:
        said.insert(0, f"The list of {' and of '.join(missing)} is missing or older than three days: usvaf admin lists")
    return " ".join(said)
