# Adding a product

A product is one folder with three files. This page builds a small one from nothing: does an Ubuntu or Debian server install its security updates by itself?
The files below are complete. `tests/test_guides.py` takes them out of this page and runs them, so they work. All rules of the format are in [design.md](design.md).

Work in a copy of the source folder, and install the tools for the tests first:

    python3 -m venv .venv
    .venv/bin/pip install -r requirements-dev.txt

## 1. Look at a real answer

Run the command on a practice server before you write anything. Here it is `apt-config dump`. It prints every setting of apt, some hundred lines, and these are the ones that matter:

```text
APT::Architecture "amd64";
APT::Periodic "";
APT::Periodic::Enable "1";
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
```

Two things decide how the check has to work:

- A setting that nobody made is not printed. The comments in `/usr/lib/apt/apt.systemd.daily` say what holds then: `Enable` counts as 1, `Unattended-Upgrade` as 0.
- `APT::Architecture` is always there. An answer without it is no whole answer.

## 2. What is asked, and what is judged

`checks/apt_updates/adapter.yaml`:

```yaml
adapter: apt_updates
title: Updates that Ubuntu and Debian install by themselves
for: [ubuntu, debian]
over: ssh
sign_in: [key]
pages: none
account: an ordinary account, nothing here needs more
notes: |
  The timers that start the updates (apt-daily.timer, apt-daily-upgrade.timer) are not read. Somebody can have switched them off.

ask:
  settings: {ask: apt-config dump, as: apt}

checks:
  APT-OWN-UPDATES:
    each: settings
    object: "APT::Periodic::Unattended-Upgrade"
    class: updates.not_by_itself
    weight: low
    says: security updates wait until somebody installs them
    want: APT::Periodic::Unattended-Upgrade is not 0, and APT::Periodic::Enable is not 0
    fix: Install unattended-upgrades and run dpkg-reconfigure -plow unattended-upgrades.
    breaks: A service can restart at a time that nobody chose.
    confirm: apt-config dump APT::Periodic
    may_miss: [settings.enable, settings.upgrade]
    tried: {on: apt 2.8.4 on Ubuntu 24.04, grade: real, date: 2026-12-25}
    broken_by: {settings: ['Unattended-Upgrade "1"', 'Unattended-Upgrade "0"']}
    also:
      - {what: a server where nobody ever set it, change: {settings: ["APT::Periodic::Unattended-Upgrade \"1\";\n", ""]}, want: fail}
      - {what: the main switch is off, change: {settings: ['Enable "1"', 'Enable "0"']}, want: fail}
```

- `ask` is the exact line. The program refuses to send any other, and refuses lines that could change something.
- `broken_by` plants one fault in the healthy example. The check has to notice it, in the tests and again at every start of a scan.
- `grade: real` is only for answers that you took from the real product yourself. With `grade: example` the check never says "pass".
- `breaks` is what an administrator wants to know before the repair.
- `class` is the kind of fault. A new one also needs a line in `usvaf/report/standards.yaml`, and a test reminds you.

## 3. How an answer becomes a verdict

`checks/apt_updates/checks.py`:

```python
import re

from usvaf.truth import Judged


def read_apt(raw: str) -> list[dict]:
    """One row for the whole answer. A line of another form means that this is not what apt-config prints, so nothing is judged."""
    settings = {}
    for line in raw.splitlines():
        found = re.fullmatch(r'(\S+) "(.*)";', line)
        if not found:
            raise ValueError("a line that apt-config does not print")
        settings[found[1]] = found[2]
    if not settings.get("APT::Architecture"):       # always there, so without it the answer is not whole
        raise ValueError("no line APT::Architecture")
    return [{"enable": settings.get("APT::Periodic::Enable"), "upgrade": settings.get("APT::Periodic::Unattended-Upgrade")}]


def apt_own_updates(row, see) -> Judged:
    """Not set means: no updates, and the main switch is on. So both may miss, and only here."""
    enable, upgrade = row.maybe("enable"), row.maybe("upgrade")
    return Judged((enable or "1") != "0" and (upgrade or "0") != "0", f"Enable {enable or 'not set'}, Unattended-Upgrade {upgrade or 'not set'}")
```

- `read_apt` belongs to `as: apt`. Many answers need no reader of their own: see `usvaf/readers.py`.
- The function of a check has the name of the check in small letters: `APT-OWN-UPDATES` is `apt_own_updates`. It sees one row and gives one opinion.
- `row["enable"]` would stop with "not proved" when the value is missing. That is the normal way. `row.maybe` is for a value whose absence has a meaning, and `may_miss` has to say so.

## 4. One healthy example

`checks/apt_updates/cases.yaml`:

```yaml
# The real answer of a practice server, shortened to a few lines
healthy:
  settings: |
    APT "";
    APT::Architecture "amd64";
    APT::Install-Recommends "1";
    APT::Periodic "";
    APT::Periodic::Enable "1";
    APT::Periodic::Update-Package-Lists "1";
    APT::Periodic::Unattended-Upgrade "1";
```

Take out names of people, computers and companies. Never put a real secret into a file here.

## 5. Test it

    .venv/bin/python -m pytest -q tests/test_cases.py -k apt_updates

```text
2 passed, 72 deselected in 0.04s
```

From the one example the program makes the other cases by itself: the planted fault, an empty answer, a refused one, one that was cut off, a page to sign in
instead of an answer, and each value left out. None of those may end in "pass". The second test replaces your function by one that always says the same and expects that this is noticed.

Try it: write `row["upgrade"]` instead of `row.maybe("upgrade")`, and run the test again. It says that the server where nobody ever set it gives "not proved" and not "fail".

## 6. Ask a real server

    sh install.sh
    usvaf admin questions apt_updates
    usvaf scan --only apt_updates build-a

The first scan says this, because the account on the server only answers the lines that it knows:

```text
NOT ASSESSED: 1 system. What follows is not the whole truth.
  build-a: the administrator does not allow this question
```

Write the script for the account again (`usvaf admin access`, see [start.md](start.md#4-an-account-for-the-scan)) and run it on the server. Then:

```text
1 thing to repair:
  low build-a: security updates wait until somebody installs them
```

At last, write the list of products again: `python3 scripts/products.py > docs/products.md`

## When it is more than a setting

- **It knows who gets in.** Give `facts`, such as who becomes root or what a server exports. They answer who can reach the important data, and matter more than a long list of checks.
  The tables are in `usvaf/reach/facts.yaml`, a small example is `checks/ldap/adapter.yaml`.
- **It asks once for each thing**, such as each account: `each`, and a `<name>` whose letters are limited under `values`. See `checks/linux/adapter.yaml`.
- **It speaks HTTPS**: `checks/flashblade/`. **Somebody hands you a file**: `checks/cisco_ios/`.
- **Only some companies need it**: put it into a set, see `sets/chipdesign/README.md`.

## What this cannot promise

The tests show that a missing answer never becomes a pass. They do not show that you read the maker's documents correctly, or that the next release prints the same.
