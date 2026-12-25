"""What Nmap writes, as rows. Its output repeats words of the target, so nothing in here is more than a hint."""

from __future__ import annotations

import xml.etree.ElementTree as ET

from usvaf.readers import Odd
from usvaf.truth import Judged

BAD, GOOD = {"VULNERABLE", "LIKELY VULNERABLE", "VULNERABLE (Exploitable)"}, {"NOT VULNERABLE", "NOT VULNERABLE, BUT AFFECTED VERSION"}
SAME = {"ssl-heartbleed": "heartbleed", "ssl-ccs-injection": "CCS"}       # the names that testssl.sh uses, so that one hole is one finding


def read_nmap(raw: str) -> list[dict]:
    if "<!ENTITY" in raw:
        raise Odd("a file with entities, which Nmap never writes")
    try:
        root = ET.fromstring(raw)
    except ET.ParseError:
        raise Odd("no report of Nmap") from None
    ended = root.find("runstats/finished")
    if root.tag != "nmaprun" or ended is None or ended.get("exit") != "success":
        raise Odd("Nmap did not come to its end")
    out = []
    for host in root.iter("host"):
        if host.get("timedout") == "true":
            raise Odd("Nmap gave up after its time was over")
        for port in host.iter("port"):
            service = port.find("service")
            said = {key: service.get(key, "") for key in ("name", "product", "version", "extrainfo", "method")} if service is not None else {}
            scripts = [{"id": script.get("id", ""), "output": script.get("output", ""), "states": [elem.text or "" for elem in script.iter("elem") if elem.get("key") == "state"]} for script in port.iter("script")]
            out.append({"port": int(port.get("portid", "0")), "service": said, "scripts": scripts})
    return out


def _holes(row, see) -> list[dict]:
    return [{"port": row["port"], "id": SAME.get(script["id"], script["id"]), "state": state} for script in row["scripts"] for state in script["states"]]


holes_names = holes_smb = holes_tls = _holes


def fact_port(row, see) -> dict | None:
    said = row["service"]
    if not said or said["method"] != "probed":
        return None
    return {"port": row["port"], "service": said["name"], "says": " ".join(said[key] for key in ("product", "version", "extrainfo") if said[key])}


def nmp_smb_hole(row, see) -> Judged:
    if row["state"] not in BAD | GOOD:
        raise ValueError(row["state"])
    return Judged(row["state"] in GOOD, f"{row['id']}: {row['state']}")


nmp_tls_hole = nmp_smb_hole
