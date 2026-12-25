# usvaf

A read-only security check for a company's infrastructure. Name the data that matters. The program shows what is weak,
what lies open, and who can reach that data although they should not, as far as it asked. What it could not check stands on top.

**State: under construction.** One way works from end to end: Linux servers over SSH, LDAP directories, and open ports without a login, with one
page at the end. Not for real use yet. What works and is tested:

| Part | What it does |
|---|---|
| `checks/linux/` | 14 checks over SSH: accounts, sudo, sshd, keys, exports, files that everybody may change. Tried on Ubuntu 24.04 |
| `checks/ldap/` | 9 checks of accounts, groups, groups of computers and sudo rules in a directory. Tried on OpenLDAP 2.6 |
| `checks/packages/` | known holes in installed packages of Ubuntu, Debian, the Red Hat family and SUSE: the server only prints its list, Trivy compares it here. Holes that attackers already use come first (list of the US agency CISA). `usvaf admin lists` gets today's lists |
| `checks/services/`, `usvaf/asking/` | 48 questions to open ports without a login, 58 checks |
| `checks/nmap/`, `checks/testssl/`, `checks/sshaudit/` | the three programs, locked in, on ports that our own look found open. Get them with `usvaf admin tools --fetch` and `apt install nmap` |
| `usvaf admin access` | writes the script that makes the smallest account on a server: its key can ask the listed questions and do nothing else |
| `usvaf import FILE`, `usvaf/imports/` | results of 13 other scanners come into the report, always to confirm and never as a pass: [docs/tools.md](docs/tools.md) |
| `sets/`, `usvaf admin sets` | optional products, off until you switch them on: licence servers (FlexNet, RLM), and shared engineering computers with Subversion, Git and Perforce |
| `usvaf find` | systems in an approved network that are not on your list |
| `usvaf homes`, `usvaf/leaks/` | passwords, keys, pay lists and appraisals that lie open in home directories. Off until the owner allows it; only the owner sees where: [docs/homes.md](docs/homes.md) |
| `checks/places`, `usvaf/leaks/places/` | goes into shares, folders, buckets and databases that need no password, reads a sample and says where passwords and private data lie. Off until the owner allows it: [docs/open-places.md](docs/open-places.md) |
| `usvaf/reach/` | who can reach your data, and which repairs close the ways |
| `usvaf/truth.py`, `judging.py`, `cases.py` | turn answers into fail, pass, not proved, does not apply. A missing answer never becomes a pass |
| `usvaf/cage.py` | runs a program that sees one address and one folder, or nothing |
| `usvaf/config.py`, `policy.py`, `vault.py`, `audit.py` | who allowed what, encrypted credentials, a signed log |
| `usvaf/gateway.py`, `transports/` | signs in over SSH, HTTPS, LDAP, SNMP and AWS, and sends only listed questions. SNMP and AWS were not tried on a real system yet |

## First steps

    sh install.sh
    usvaf admin lists
    usvaf target add build-a 192.0.2.10 --class ubuntu --login check --root
    usvaf approve build-a --reference TICKET-1
    usvaf admin access ubuntu --key-file ~/.ssh/usvaf.pub > make-account.sh     # read it, then run it on the server as root
    usvaf credential add check --kind key --for build-a --until 2027-06-30 --user usvaf --key-file ~/.ssh/usvaf
    usvaf data add projects --place build-a:/srv/projects --may group:project-a
    usvaf doctor
    usvaf scan --dry-run
    usvaf scan

Linux with Python 3.10 or newer, or WSL on Windows. How it is built: [docs/design.md](docs/design.md).

Only check systems whose owner has allowed it in writing. The program refuses everything without an approval.

## Tests

    pip install -r requirements-dev.txt
    python -m pytest

Run them as an ordinary user. As root the lock is refused and its tests are skipped. All names, addresses and secrets in
tests and practice targets are invented.
