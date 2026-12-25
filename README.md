# usvaf

A read-only security check for a company's infrastructure. Name the data that matters. The program shows what is weak,
what lies open, and who can reach that data although they should not, as far as it asked. What it could not check stands on top.

**State: under construction.** There is no command to start a scan yet. What works and is tested:

| Part | What it does |
|---|---|
| `usvaf/truth.py`, `judging.py`, `cases.py` | turn answers into fail, pass, not proved, does not apply. A missing answer never becomes a pass |
| `usvaf/cage.py` | runs a program that sees one address and one folder, or nothing |
| `usvaf/asking/`, `checks/services/` | 48 questions to open ports without a login, 58 checks |
| `usvaf/config.py`, `policy.py`, `vault.py`, `audit.py` | who allowed what, encrypted credentials, a signed log |
| `usvaf/gateway.py`, `transports/` | signs in over SSH, HTTPS, LDAP, SNMP and AWS, and sends only listed questions. SNMP and AWS were not tried on a real system yet |
| `usvaf/reach/` | who can reach the data. Compared with invented companies, not yet connected to a scan |

Linux with Python 3.10 or newer, or WSL on Windows. How it is built: [docs/design.md](docs/design.md).

Only check systems whose owner has allowed it in writing. The program refuses everything without an approval.

## Tests

    pip install -r requirements-dev.txt
    python -m pytest

Run them as an ordinary user. As root the lock is refused and its tests are skipped. All names, addresses and secrets in
tests and practice targets are invented.
