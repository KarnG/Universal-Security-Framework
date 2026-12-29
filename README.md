# usvaf

A read-only security check for a company's own servers, storage, directories and networks. You name the data that matters. The report says:

1. **Who can reach that data although they should not**, step by step, and which repair closes the way.
2. **What is weak and what lies open**, the worst first, with the repair and what the repair can break.
3. **What could not be checked.** That stands on top and never counts as fine.

**State: first complete version, not yet used in a real company.** Many checks were only tried on makers' examples: see [docs/products.md](docs/products.md).

## What it never does

- It changes nothing, tries no exploits and guesses no passwords ([one exception](docs/default-passwords.md), if approved). `usvaf admin questions` prints every line it may send.
- It asks nothing without an approval, and signs in nowhere before you compared the system's key.
- It tells nobody about your systems.
- It never says "secure". A pass means: at this moment, for this question, on this system.

Only check systems whose owner has allowed it in writing.

## Install

Linux, or Windows with WSL, and Python 3.10 or newer. As yourself, not as root:

    sudo apt install python3 python3-venv openssh-client nmap
    sh install.sh
    usvaf admin lists

## A first scan in ten minutes

Your own computer comes first. It needs an SSH server (`sudo apt install openssh-server`). 127.23.0.1 is the computer itself:
127.0.0.1 would also show services that nobody else can reach. Name a folder and group of your own. A look without login: [open places](docs/open-places.md).

    mkdir -p -m 700 ~/.ssh
    ssh-keygen -q -t ed25519 -N "" -f ~/.ssh/usvaf
    usvaf target add this-computer 127.23.0.1 --class ubuntu --login check --root
    usvaf approve this-computer --network 127.23.0.1 --by "Ana Example" --reference TICKET-1
    usvaf admin access ubuntu --key-file ~/.ssh/usvaf.pub > make-account.sh

Read `make-account.sh`, then run it: `sudo sh make-account.sh`. Its account can ask the listed questions and nothing else. Then choose a passphrase of 12 characters or more. Each scan asks for it:

    usvaf credential add check --kind key --for this-computer --until 2027-06-30 --user usvaf --key-file ~/.ssh/usvaf
    usvaf data add projects --title "the project files" --place this-computer:/srv/projects --may group:project-a
    usvaf doctor
    usvaf scan

`usvaf doctor` asks whether the server's key is the right one. If its lock does not work, it prints the repair.

## What comes out

From a practice server, shortened. The whole page lies in `~/.usvaf/results`.

```text
1 person who should not can reach the project files. Not counted: 2 locked accounts that could too, if somebody gives them a password or key. 3 of 14 kinds of ways were asked. ...
4 things to repair:
  high this-computer: root may sign in over SSH with a password, so it can be guessed from everywhere
  high this-computer: an account becomes root without typing a password, so its key or its open session is enough
  medium this-computer: security updates are not installed (7 times)
  medium this-computer: people sign in over SSH with a password alone, which can be guessed or caught (2 times)
1 check could not be decided. The report says why.
```

And the way of that one person, from the page:

```text
1 person: ben at this-computer, in 3 steps
  1. signs in on this-computer
  2. becomes root on this-computer through the rule "%support: (root) NOPASSWD: ALL"
  3. reads this-computer:/srv/projects as root
Repairs that close the ways, best first
  1. Take back or limit the sudo rule "%support: (root) NOPASSWD: ALL" on this-computer (0 people left after it)
```

## Guides

| | |
|---|---|
| [docs/start.md](docs/start.md) | from installing to a weekly run and its end. Read [before the first real use](docs/sign-off.md) |
| [docs/report.md](docs/report.md) | reading a report, comparing runs, SIEM, Prometheus, standards |
| [docs/products.md](docs/products.md) | every product: how it is asked, what it was tried on, which account it needs |
| [docs/troubleshooting.md](docs/troubleshooting.md) | what messages mean |
| [windows](docs/windows.md), [homes](docs/homes.md), [open-places](docs/open-places.md), [tools](docs/tools.md) | Windows, passwords in home directories, open places, other scanners |
| [docs/threat-model.md](docs/threat-model.md) | what could go wrong with this tool itself |
| [docs/design.md](docs/design.md), [docs/new-product.md](docs/new-product.md) | how it is built, and how to add a product |

## Tests

    pip install -r requirements-dev.txt
    python -m pytest

As an ordinary user. All names in tests and guides are invented.
