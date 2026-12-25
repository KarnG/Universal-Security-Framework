"""Packages of Debian, Ubuntu, the Red Hat family and SUSE: the bill of materials for Trivy, and what its answer means."""

from __future__ import annotations

import datetime as dt
import json
import re
from urllib.parse import quote

from usvaf.readers import Odd
from usvaf.truth import Judged, NotProved

# ID in /etc/os-release: name in Trivy, name in its package addresses, a few packages that every release has
RED_HAT, SUSE = ("openssl-libs", "sudo", "glibc", "curl"), ("libopenssl1_1", "libopenssl3", "sudo", "glibc", "curl")
SYSTEMS = {"debian": ("debian", "debian"), "ubuntu": ("ubuntu", "ubuntu"), "rhel": ("redhat", "redhat"), "centos": ("centos", "centos"), "rocky": ("rocky", "rocky"), "almalinux": ("alma", "alma"),
           "ol": ("oracle", "oracle"), "amzn": ("amazon", "amazon"), "sles": ("sles", "suse"), "sled": ("sles", "suse"), "sles_sap": ("sles", "suse"), "opensuse-leap": ("opensuse-leap", "opensuse")}
KERNEL = re.compile(r"(linux(-signed)?(-.+)?|kernel(-rt|-default|-64k|-azure|-source|-syms|-uek|-longterm)?)")
SERIOUS = {"CRITICAL", "HIGH"}
NOT_THERE = {("gcc", "CVE-2020-11023")}       # jQuery in the manual of libstdc++, which attackers use in web pages and not in a compiler
# Extended support of Red Hat ends two years after a release, but Trivy only knows the end of a whole main release.
# https://access.redhat.com/articles/4038291 for 8.x and 9.0; 9.2 and 9.4 after the rule of two years
EXTENDED = {"8.1": "2021-11-30", "8.2": "2022-04-30", "8.4": "2023-05-31", "8.6": "2024-05-31", "8.8": "2025-05-31", "9.0": "2024-05-31", "9.2": "2025-05-31", "9.4": "2026-05-31"}
OLD_LIST, OLD_ATTACKED = dt.timedelta(days=3), dt.timedelta(days=21)      # CISA adds holes in most weeks, but not in every one


# ---- readers


def _cells(raw: str, count: int) -> list[list[str]]:
    rows = [["" if cell == "(none)" else cell for cell in line.split("|")] for line in raw.splitlines() if line.strip()]
    if not rows or any(len(row) != count for row in rows):
        raise Odd("a package list in a form that we do not know")
    return rows


def read_deb(raw: str) -> list[dict]:
    names = ("state", "name", "version", "arch", "source", "source_version")
    return [dict(zip(names, row)) for row in _cells(raw, 6) if row[0].startswith("ii")]


def read_rpm(raw: str) -> list[dict]:
    out = []
    for name, epoch, version, release, arch, source, installed in _cells(raw, 7):
        if name != "gpg-pubkey":
            parts = re.sub(r"\.(no)?src\.rpm$", "", source).rsplit("-", 2)
            out.append({"name": name, "epoch": "" if epoch == "0" else epoch, "version": f"{version}-{release}", "arch": arch, "source": parts if len(parts) == 3 else [name, version, release], "installed": installed})
    return out


def read_modules(raw: str) -> list[dict]:
    return [{"name": name, "version": f"{version}-{release}", "arch": arch, "module": module} for name, version, release, arch, module in _cells(raw, 5) if module]


def read_apt_policy(raw: str) -> list[dict]:
    """The `release` lines: `release v=24.04,o=Ubuntu,a=noble-security,n=noble,l=Ubuntu,c=main,b=amd64`."""
    out = []
    for line in raw.splitlines():
        if line.strip().startswith("release "):
            fields = dict(part.split("=", 1) for part in line.strip()[8:].split(",") if "=" in part)
            out.append({"archive": fields.get("a", ""), "label": fields.get("l", "")})
    if "Package files:" not in raw:
        raise Odd("not the answer of apt-cache")
    return out


def read_repos(raw: str) -> list[dict]:
    out: list[dict] = []
    for line in map(str.strip, raw.splitlines()):
        if line.startswith("[") and line.endswith("]"):
            out.append({"id": line[1:-1], "enabled": True})
        elif out and re.match(r"enabled\s*=", line):
            out[-1]["enabled"] = line.split("=", 1)[1].strip().lower() in ("1", "true", "yes", "on")
    return [row for row in out if row["id"] != "main"]


def read_holes(raw: str) -> list[dict]:
    data = json.loads(raw)
    return [{"whole": True, **{key: data[key] for key in ("made", "attacked_made", "ended", "packages")}}, *({"whole": False, **row} for row in data["holes"])]


# ---- the bill


def order(text: str) -> tuple:
    """A version as something that can be compared: numbers as numbers, and `~` before everything."""
    epoch, colon, rest = text.partition(":")
    parts = re.findall(r"~|\d+|[A-Za-z]+", rest if colon else text)
    return (int(epoch) if colon and epoch.isdigit() else 0, *((-1, 0, "") if part == "~" else (2, int(part), "") if part.isdigit() else (1, 0, part) for part in parts), (0, 0, ""))


def _runs(package: dict, running: str) -> bool:
    """Is this the package of the running kernel?"""
    name, version = package["name"], package["version"].rpartition(":")[2]
    if name in (f"linux-image-{running}", f"linux-image-unsigned-{running}"):
        return True                                                             # Debian, Ubuntu
    if re.fullmatch(r"kernel(-rt|-64k|-uek)?(-core)?", name):
        return running.partition("+")[0] in (f"{version}.{package['arch']}", version)     # the Red Hat family
    if name.startswith("kernel-") and running.endswith(name[6:]):
        base = running.removesuffix(name[6:])                                   # SUSE: 5.14.21-150500.55.39-default runs 5.14.21-150500.55.39.1
        return version == base or version.startswith(base + ".")
    return False


def _source(package: dict) -> str:
    return package["source"] if isinstance(package["source"], str) else package["source"][0]


def _part(system: str, space: str, release: str, package: dict, facts: dict[str, str], sets: list[str]) -> dict:
    """One package in the words that Trivy itself uses in such a bill."""
    kind, version, epoch = "deb" if system in ("debian", "ubuntu") else "rpm", package["version"], package.get("epoch", "")
    if kind == "deb":
        epoch, version = version.partition(":")[::2] if ":" in version else ("", version)
    address = f"pkg:{kind}/{space}/{quote(package['name'], safe='')}@{quote(version, safe='')}?arch={quote(package['arch'])}&distro={quote(system)}-{quote(release)}" + (f"&epoch={quote(epoch)}" if epoch else "")
    properties = [{"name": f"aquasecurity:trivy:{key}", "value": value} for key, value in {**facts, "PkgType": system}.items() if value]
    properties += [{"name": "aquasecurity:trivy:ContentSet", "value": one} for one in sets]
    return {"bom-ref": address, "type": "library", "name": package["name"], "version": f"{epoch}:{version}" if epoch else version, "purl": address, "properties": properties}


def _bill(system: str, release: str, parts: list[dict]) -> dict:
    host = {"bom-ref": "os", "type": "operating-system", "name": system, "version": release,
            "properties": [{"name": "aquasecurity:trivy:Class", "value": "os-pkgs"}, {"name": "aquasecurity:trivy:Type", "value": system}]}
    unique = {part["bom-ref"]: part for part in parts}
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "metadata": {"component": {"bom-ref": "host", "type": "container", "name": "host"}},
            "components": [host, *unique.values()], "dependencies": [{"ref": "host", "dependsOn": ["os"]}, {"ref": "os", "dependsOn": list(unique)}]}


def _facts_deb(package: dict, system: str) -> dict[str, str]:
    epoch, colon, rest = package["source_version"].partition(":")
    rest, epoch = (rest, epoch) if colon else (package["source_version"], "")
    version, dash, release = rest.rpartition("-")
    source = package["source"]
    if KERNEL.fullmatch(source):        # the signed kernel has a source of its own, under which nobody lists holes
        source = "linux" if system == "debian" else source.replace("linux-signed", "linux", 1)
    return {"SrcName": source, "SrcVersion": version if dash else rest, "SrcRelease": release if dash else "", "SrcEpoch": epoch}


def _system(see) -> tuple[str, str, str]:
    release = see.one("release")
    known, version = SYSTEMS.get(release["ID"]), release.maybe("VERSION_ID")
    if not known or not version:
        raise NotProved(f"nobody publishes a list of holes that we can use for {release['ID']} {version or 'without a release number'}")
    return (*known, version)


def _of_the_running_kernel(packages: list[dict], running: str) -> list[dict]:
    """A server keeps old kernels. Only the one that runs has holes that matter now, and only its main package stands for it."""
    return [package for package in packages if not KERNEL.fullmatch(_source(package)) or _runs(package, running)]


def bill_holes(see) -> dict:
    system, space, release = _system(see)
    running = see.one("kernel")["w0"]
    sets: list[str] = []
    ended = False
    if system in ("debian", "ubuntu"):
        packages = _of_the_running_kernel([dict(row._data) for row in see.all("deb")], running)
        parts = [_part(system, space, release, package, _facts_deb(package, system), []) for package in packages]
        decoys = [_part(system, space, release, {"name": name, "version": "0.0.1-1", "arch": "amd64"}, {"SrcName": name, "SrcVersion": "0.0.1", "SrcRelease": "1"}, []) for name in ("openssl", "sudo", "glibc", "curl")]
    else:
        packages = _of_the_running_kernel([dict(row._data) for row in see.all("rpm")], running)
        modules = {(row["name"], row["version"], row["arch"]): row["module"] for row in see.all("modules")}
        if system == "redhat":      # which lists hold for it depends on what the company has subscribed to, for example extended support
            names = [row["id"] for row in see.all("repos") if row["enabled"]]
            kinds = {kind[1] for name in names if (kind := re.search(r"-(eus|e4s|aus|tus)-", name))}
            ended = kinds == {"eus"} and see.one("target")["today"] > EXTENDED.get(release, "9999")
            sets = [f"{name}__{release.replace('.', '_DOT_')}" if re.search(r"-(eus|e4s|aus|tus)-", name) else name for name in names]      # so the maker names them in his lists
        parts = [_part(system, space, release, package, {"SrcName": package["source"][0], "SrcVersion": package["source"][1], "SrcRelease": package["source"][2], "SrcEpoch": package["epoch"],
                                                         "Modularitylabel": modules.get((package["name"], package["version"], package["arch"]), "")}, sets) for package in packages]
        decoys = [_part(system, space, release, {"name": name, "version": "0.0.1-1", "arch": "x86_64"}, {"SrcName": name, "SrcVersion": "0.0.1", "SrcRelease": "1"}, sets) for name in (SUSE if space in ("suse", "opensuse") else RED_HAT)]
    if not parts:
        raise NotProved("the server gave no package list")
    return {"parts": _bill(system, release, parts), "decoys": _bill(system, release, decoys), "ended": ended}


# ---- judges


def updates(row, see) -> list[dict]:
    """One row for each source package with holes, because one update repairs them together, and one row for the whole."""
    whole, sources, out = None, {package["name"]: _source({"source": package["source"]}) for name in ("deb", "rpm") for package in see.all(name)}, {}
    for hole in see.all("holes"):
        if hole["whole"]:
            whole = hole
            continue
        name = sources.get(hole["package"], hole["package"])
        name = re.sub(r"^linux-signed(-amd64|-arm64)?", "linux", name)
        used = hole["attacked"] and (name, hole["attacked_as"]) not in NOT_THERE
        shown = hole["attacked_as"] if used else hole["id"]
        one = out.setdefault(name, {"package": name, "whole": False, "installed": hole["installed"], "to": "", "attacked": [], "attacked_open": [], "serious": [], "other": []})
        if not hole["fixed"]:
            if used:
                one["attacked_open"].append(shown)
            continue
        one["to"] = max(one["to"], *hole["fixed"].split(", "), key=order)
        one["attacked" if used else "serious" if hole["severity"] in SERIOUS else "other"].append(shown)
    if whole is None:
        raise NotProved("the comparison with the list of holes is missing")
    return [{"package": f"{whole['packages']} packages", "whole": True, "made": whole["made"], "attacked_made": whole["attacked_made"], "ended": whole["ended"]}, *out.values()]


def _names(holes: list[str]) -> str:
    unique = sorted(set(holes), reverse=True)
    return ", ".join(unique[:4]) + (f" and {len(unique) - 4} more" if len(unique) > 4 else "")


def _whole(row, see, attacked: bool = False) -> Judged:
    """Nothing found is only worth something when the lists are fresh."""
    moment = dt.datetime.fromtimestamp(see.one("target")["now"], dt.timezone.utc)
    made = dt.datetime.fromisoformat(row["made"].replace("Z", "+00:00"))
    if row["ended"]:
        raise NotProved("the maker gives no more updates for this system, so nobody lists its newer holes")
    if moment - made > OLD_LIST:
        raise NotProved(f"the list of known holes is {(moment - made).days} days old. Get a new one with: usvaf admin lists")
    if attacked:
        if not row["attacked_made"]:
            raise NotProved("the list of holes that attackers use is not here. Get it with: usvaf admin lists")
        if moment - dt.datetime.fromisoformat(row["attacked_made"][:19] + "+00:00") > OLD_ATTACKED:
            raise NotProved("the list of holes that attackers use is older than three weeks. Get a new one with: usvaf admin lists")
    return Judged(True, f"{row['package']} compared with the list of {row['made'][:10]}")


def pkg_attacked(row, see) -> Judged | None:
    if row["whole"]:
        return _whole(row, see, attacked=True)
    if row["attacked"]:
        return Judged(False, f"{row['installed']}, repaired in {row['to']}: {_names(row['attacked'])}")
    return Judged(False, f"{row['installed']}, no update yet: {_names(row['attacked_open'])}") if row["attacked_open"] else None


def pkg_serious(row, see) -> Judged | None:
    if row["whole"]:
        return _whole(row, see)
    return Judged(False, f"{row['installed']}, repaired in {row['to']}: {_names(row['serious'])}") if row["serious"] and not row["attacked"] else None


def pkg_updates(row, see) -> Judged | None:
    if row["whole"]:
        return _whole(row, see)
    return Judged(False, f"{row['installed']}, repaired in {row['to']}: {_names(row['other'])}") if row["other"] and not row["serious"] and not row["attacked"] else None


def pkg_old_kernel(row, see) -> Judged:
    running = row["w0"]
    packages = [dict(package._data) for name in ("deb", "rpm") for package in see.all(name)]
    mine = [package for package in packages if _runs(package, running)]
    if not mine:
        raise NotProved(f"the running kernel {running} is none of the installed packages, so its holes are unknown")
    now = mine[0]
    if now["name"].startswith("linux-image-"):
        kind = re.escape(re.sub(r"^\d[\d.]*-(\d+-)?", "", running))      # generic, amd64, cloud-amd64
        same = [package for package in packages if re.fullmatch(rf"linux-image-(unsigned-)?\d[\d.]*-(\d+-|\d[^-]*-)?{kind}", package["name"])]
    else:
        same = [package for package in packages if package["name"] == now["name"]]
    newest = max(same, key=lambda package: order(package["version"]))
    if order(newest["version"]) > order(now["version"]):
        return Judged(False, f"runs {now['version']}, {newest['version']} is installed")
    return Judged(True, f"runs {now['version']}, the newest that is installed")


def pkg_no_source(row, see) -> Judged | None:
    if row["ID"] not in ("debian", "ubuntu"):
        return None
    found = sorted({entry["archive"] or entry["label"] for entry in see.all("policy") if entry["archive"].endswith("-security") or entry["label"] == "Debian-Security"})
    return Judged(bool(found), f"security sources: {', '.join(found) or 'none with a loaded list'}")


def pkg_no_repository(row, see) -> Judged | None:
    if row["ID"] in ("debian", "ubuntu"):
        return None
    found = [entry["id"] for entry in see.all("repos") if entry["enabled"]]
    return Judged(bool(found), f"switched on: {', '.join(found[:6]) or 'none'}")


def pkg_ended(row, see) -> Judged:
    whole = see.all("holes", whole=True)
    if not whole:
        raise NotProved("the comparison with the list of holes is missing")
    return Judged(not whole[0]["ended"], f"{row['ID']} {row['VERSION_ID']}: {'no more updates' if whole[0]['ended'] else 'still gets updates'}")
