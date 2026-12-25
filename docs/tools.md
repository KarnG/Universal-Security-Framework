# Programs of others

Two ways, and no third one:

- **Run here, locked in.** Four programs. Each one runs in the cage (`usvaf/cage.py`) and gets one address and one open port, or no
  network at all. Where the cage does not work, none of them starts, and the report says so.
- **Only imported.** This program never starts them. Whoever uses them already brings the result file: `usvaf import FILE`.

What both have in common: a hit stands in the report under the name of its scanner and is "to confirm". "Found nothing" is never a pass.
The one exception is the comparison of package lists by Trivy: decoy packages with old holes prove each time that it knew the system.

Releases are those known on 2026-12-24. "Release" is the newest one of its maker, not a promise that every one of them was tried here.

## Run here

| Program | What for | Release | Licence | How it is started | What of it is not used, and why |
|---|---|---|---|---|---|
| [Nmap](https://nmap.org/changelog) | names services that our own questions did not know; five harmless scripts for SMB and TLS, three of them for old holes | 7.993. Not fetched: it comes from your distribution, which may be older. Releases up to 7.99 have a [fault](https://openwall.com/lists/oss-security/2026/07/29/4) with which a scanned computer can fill the memory; the cage has a limit for that | NPSL, which does not allow us to hand it on | one port at a time, connect only, without root | Finding hosts and ports: our own look does that. Everything that Nmap files under brute, dos, exploit, external or fuzzer. `smb-enum-shares`, which tries to write. UDP and the name of the system, which need root |
| [testssl.sh](https://github.com/testssl/testssl.sh) | known holes in TLS, on TLS ports and after STARTTLS for SMTP, LDAP and PostgreSQL. Only with `--depth deep` | 3.2.5, fetched by checksum | GPL-2.0 | `--vulnerable`, one port at a time | Protocols, ciphers and certificates: our own questions judge them. Its marks (A, B, C) |
| [ssh-audit](https://github.com/jtesta/ssh-audit) | keys and prime numbers that are too short, broken methods | 3.9.0, fetched by checksum | MIT | JSON, without the rate test | The tests `--dheat` and `--conn-rate-test`: they flood the server. Its opinion on curves of NIST |
| [Trivy](https://github.com/aquasecurity/trivy) | compares package lists of Linux systems with known holes | 0.77.0, fetched by checksum, for x86_64 | Apache-2.0 | no network, never on the server: it gets a list that the server printed | Its search for secrets, misconfiguration and in images: import that if you run it. Its own updates: a new release waits 14 days, because twice in 2026 a scanner itself was poisoned |

Get them with `usvaf admin tools --fetch`, or on a computer without internet with `--from FILE`. Nothing fetches a newer release by itself.

## Only imported

| Program | What for | Release | Licence | File | What is taken over | What is left out, and why |
|---|---|---|---|---|---|---|
| [OpenSCAP](https://github.com/OpenSCAP/openscap) with the rules of [ComplianceAsCode](https://github.com/ComplianceAsCode/content) | hardening of one Linux system, by the rules that auditors name | 1.4.6, rules 0.1.83 | LGPL-2.1, rules BSD-3-Clause | XCCDF or ARF | failed rules with their weight | Rules that could not be judged are only counted. It is not run here, because it has to be installed on the server and needs root there |
| [Nessus](https://docs.tenable.com/release-notes/Content/nessus/2026.htm) | known holes and settings, with and without a login | 10.12.7 (11.0.0 is an early one) | commercial | `.nessus` | findings of weight 1 to 4, open ports | The output of a plugin: it repeats what the system said, sometimes a password. Notes (weight 0) are only counted. The file does not name the release |
| [Prowler](https://github.com/prowler-cloud/prowler) | settings of cloud accounts | 5.55.0 | Apache-2.0 | OCSF (`json-ocsf`) | failed checks, one "computer" for each account | Silenced and manual checks are only counted |
| [Trivy](https://github.com/aquasecurity/trivy) | packages, images, configuration, secrets | 0.77.0 | Apache-2.0 | JSON, scheme 2 | holes for each package, faults, the place of a secret | The line with the secret |
| [Grype](https://github.com/anchore/grype) | packages and images | 0.124.0 | Apache-2.0 | JSON | holes for each package | Ignored hits are only counted |
| [Nmap](https://nmap.org/changelog) | open ports, scripts | 7.993 | NPSL | XML (`-oX`) | open ports, and scripts that say VULNERABLE or name holes | All other output of scripts: Nmap does not say whether it is a fault |
| [Lynis](https://github.com/CISOfy/lynis) | hardening of one Unix system | 3.1.7 | GPL-3.0 | `lynis-report.dat` | warnings as medium, suggestions as low, packages with holes | Its index of hardening: a number that says nothing about one fault. It is not run here, for the same reason as OpenSCAP |
| [kube-bench](https://github.com/aquasecurity/kube-bench) | settings of a Kubernetes node by the CIS guide | 0.17.0 | Apache-2.0 | JSON | failed tests, all as medium: it has no weights | Warnings are only counted. The file does not name the node, so say it with `--for` |
| [Kubescape](https://github.com/kubescape/kubescape) | settings of a Kubernetes cluster | 4.0.23 | Apache-2.0 | JSON, form v2 | each failed control for each thing in the cluster | Its scores for whole frameworks |
| [Nuclei](https://github.com/projectdiscovery/nuclei) | known holes in web programs | 3.11.1 | MIT | JSONL or JSON | hits from low on | Requests, answers and extracted values: they can hold secrets. It is not run here, because its usual selection makes accounts, tries logins and calls services outside |
| [PingCastle](https://github.com/netwrix/pingcastle) | Active Directory | 4.1.3 | Non-Profit OSL 3.0; read it before you use it for others | XML | the rules that it reports | Its scores, and the lists of people |
| [testssl.sh](https://github.com/testssl/testssl.sh) | TLS | 3.2.5 | GPL-2.0 | JSON, flat or pretty | everything from low on | Its marks |
| Any program that writes [SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html) | mostly code | 2.1.0 is the form | that of the program | SARIF | results that are no pass, with the place | The lines of code. Open and suppressed results are only counted |

## What an import does, and what it does not

- The file is read by a process in the cage: no network, no other files, at most 1 GB of memory and 3 minutes. Files over 100 MB or with
  more than 50,000 findings are refused. XML that defines entities or loads something is refused.
- A computer in the file is ours when its address or its whole name is that of one target. When the name fits and the address does not,
  or when two targets fit, nobody guesses: the computer is listed at the end of the report with its worst findings. So is every computer
  that is not on the list or was not part of the run. An import never makes this program contact anything.
- When our own check sees the same fault, it is one finding with two names under it, and ours decides how sure it is. This holds for the
  few faults where both look at exactly the same thing (in `usvaf/imports/formats.py`: `same`). Everything else stays a finding of its own.
- A result older than 30 days is marked as old. A file that does not say when it was made counts from the date of the file, which a copy
  can change. The report says so.
- A file that somebody forged looks like a real one: none of these forms is signed. Take files only from people whom you believe.
- Imported findings do not count for the question who can reach the important data.

## Asked for, and not in here

Greenbone, Qualys, Rapid7, CIS-CAT, BloodHound and Purple Knight have no reader. Some of them can write a form from the list above, and then that is read.
