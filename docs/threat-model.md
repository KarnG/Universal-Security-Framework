# What could go wrong with this tool itself

usvaf holds keys to many systems, talks to systems that may be hostile, and writes down where a company is weak. That makes it a target.
For each border between "trusted" and "not trusted" this page says what an attacker would get, what the program does about it and in which file, and what remains.
It is written by the makers and was not checked by anybody outside.

What has to be trusted: the owner, the owner's account on this computer, the kernel, Python, and the libraries in `requirements.txt`.

## 1. The owner's folder and configuration

**An attacker gets:** whoever can write into `~/.usvaf` decides what is scanned, how, and which answer looks right. Whoever can read it knows every system and every weakness.

**What the program does:** `usvaf/config.py` refuses a folder that anybody else can open, and every unknown or odd word in a file, so a slip of the pen widens nothing.
Files are written whole and for the owner alone (`usvaf/util.py`). The program refuses root (`usvaf/cli.py`).

**What remains:** another program in your account can change these files, and nothing notices. Only approvals for home directories are signed.
An administrator of the computer can do the same.

## 2. Approvals

**An attacker gets:** scans of systems that nobody allowed, in your name.

**What the program does:** `usvaf/policy.py` looks before every question whether an approval allows this system, this kind of look, this depth and this address, at this moment.
A name has to lead into a network that the approval names. Addresses of cloud services inside a computer, such as 169.254.169.254, are never asked. There is no word for "all systems", a year is the longest.
The stop file wins over everything.

**What remains:** an approval is a note, not a proof. `--by` takes any name, and nobody is asked. Someone who holds your account can write one. The log shows it, if the log is kept elsewhere too.

**First passwords of makers.** With `default-passwords` in an approval the program tries published passwords (`usvaf/passwords/`). Misused, that could lock accounts or search for weak devices.
So the list is part of the program and holds published pairs only, the approval has to name the system, and the tries are counted from the signed log before each one: 2 for an account and 5 for a system in 24 hours,
2 for one account name in an hour everywhere. What remains: somebody who holds your account can move the log away, and the count with it, or change the program. A device that asks a directory for its accounts can lock
an account there after its own limit. The program sees that only when the owner says so, with the tag `central-login`. These passwords go to systems whose key nobody has compared, because they are public anyway.

## 3. The credentials store

**An attacker gets:** with the file and the passphrase, a read-only way into every system that is named in it.

**What the program does:** `usvaf/vault.py` encrypts the file with AES-256-GCM and a key made from the passphrase by scrypt. The passphrase has at least 12 characters and is never taken from a parameter or a variable.
Each credential names its systems and an end. It is only sent to a system that shows the stored key (`usvaf/gateway.py`, `usvaf/transports/ssh.py`, `usvaf/transports/rest.py`).

**What remains:** a copied file can be tried against word lists for as long as somebody likes, so the passphrase decides. During a run the opened credentials are in memory, readable for other programs of your account.
Weekly runs need the passphrase in a file. There is no support for hardware keys. `usvaf credential passphrase` changes it, but an older copy of the file still opens with the older passphrase.

## 4. The scan account on the systems

**An attacker gets:** with the SSH key of the account, the answers to the listed questions. These hold names of accounts, sudo rules, public keys and packages, but no hashes of passwords.

**What the program does:** `usvaf/access.py` writes a script for the server that answers the listed lines and refuses all others, also when the key is stolen and used without usvaf. `--from` ties the key to one address.
The account has no password and cannot change its own key. `usvaf/manifest.py` refuses questions that could change something, whoever wrote the adapter.

**What remains:** the script runs as root for some questions, and a fault in it would be a fault on every server. It is a plain shell script of about a hundred lines: read it. In products without a shell (storage,
hypervisors, clouds) the role in the product is the only border, and some makers offer no small one: see [products.md](products.md). A reading question can still cost a weak system some effort.

## 5. Hostile systems

**An attacker gets:** a taken-over server that answers with nonsense may try to take over this program, to steal the credential of another system, or to look healthy.

**What the program does:** answers are read by a process of its own without network, credentials and your files (`usvaf/judging.py`, `usvaf/cage.py`). Sizes and times are limited, no redirect is followed, and the link to a next page may only lead to
the same question. A value from an answer goes into the next question only when its letters are allowed (`usvaf/manifest.py`). Text from a system is cleaned before it reaches the screen or the page (`usvaf/util.py`).

**What remains:** it can lie. A server under foreign control can show perfect settings, and the report believes it. The connection itself, `ssh` and the TLS and LDAP libraries, is handled by the main program, so a fault
in those reaches it. Without the lock the reading process still runs, but it is no longer locked in. `usvaf doctor` and the report say so.

## 6. Programs of others

**An attacker gets:** a poisoned Nmap, testssl.sh, ssh-audit or Trivy, or one that is taken over by the system that it scans, runs in your account.

**What the program does:** three of the four are fetched with a fixed checksum (`usvaf/tools.py`, `usvaf/tools.yaml`), and nothing updates by itself. All run in the lock of `usvaf/cage.py`: one address and one port, or no network,
an empty folder, no credentials, limits for memory and time. At every start a small hostile program tests the lock. When the test fails, none of them starts. What they report is "to confirm", and their silence is no pass.

**What remains:** they can lie, and they can attack the one address that they may reach, or the kernel. The lock is made of functions of the Linux kernel, and a hole in the kernel opens it.
Nmap comes from your distribution, and only that vouches for it. The lists of known holes are fetched over TLS, without a checksum of ours.

## 7. Imported files

**An attacker gets:** a prepared result file could attack the reader, or put false findings into your report.

**What the program does:** a process in the lock reads it, without network and other files, up to 100 MB (`usvaf/imports/__init__.py`, `usvaf/imports/formats.py`). An import is always "to confirm", never a pass, and it never makes the program contact anything.

**What remains:** none of these files is signed, so a forged one looks real. Take them only from people whom you believe. The same holds for files that somebody collected on a Windows computer or a switch (`usvaf/evidence.py`):
these can say that all is well, and nobody can check it from here.

## 8. The report and the log

**An attacker gets:** with a report, a map of the weak places with instructions. With a changed log, a scan that nobody hears of.

**What the program does:** both are readable for the owner alone. The page has no scripts and loads nothing (`usvaf/report/page.py`). Secrets and the places of private data are not in it: those are sealed with the owner's key (`usvaf/leaks/homes.py`).
Each line of the log is signed and tied to the one before, and each report holds its end (`usvaf/audit.py`).

**What remains:** a report lies on the disk unencrypted, and it leaves the protection of your computer when you mail it. The key of the log lies beside the log. Whoever has your account can write a new log and new reports that fit.
A copy elsewhere is the only proof: see [report.md](report.md#the-log-and-what-tamper-evident-means).

## 9. Where the program itself comes from

**An attacker gets:** who changes the source, or a library, gets everything above at once.

**What the program does:** it needs few libraries: PyYAML, cryptography and ldap3, and botocore only for AWS. Your own account installs it (`install.sh`), so the installer needs no root. Products from other people are not loaded from anywhere: they have to lie in `checks/`.

**What remains:** much. `requirements.txt` names lowest releases without checksums, so pip takes the newest that it is offered. Releases of usvaf are not signed. The code of a check runs in the lock, but code outside `checks/` does not.
For a careful company: read the source, download the packages once, look at them, and install with `--offline` from that folder.

## 10. The computer that it runs on

**An attacker gets:** who takes over this laptop, or its administrator's account, waits for the next passphrase and has all the rest.

**What the program does:** little, because no program can defend itself against its own computer. It starts no service, opens no port and keeps no passphrase. The stop file works without a network.

**What remains:** all of it. Use a computer that is patched, has an encrypted disk, and is not used for reading mail. End approvals and credentials when a check is over. If the computer is lost: take the scan
account off every server (`sh make-account.sh remove`), withdraw the other credentials at their products, and treat every report on it as known to strangers.

## What an attacker inside the company still gets past

The report only knows what was asked. Somebody who uses a way that no question covers stays unseen: a guessed password (only published first passwords are tried, and only where you allow it), a fault in a program that no list names, a colleague's open session, a server that is not on the list.
Each report ends with this under "What this report does not know".
