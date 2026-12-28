# How the program is built

For people who change it. Users need `README.md` and [start.md](start.md). A first product of your own, step by step: [new-product.md](new-product.md).

## The way of one answer

```
approval + target ──> engine ──> gateway ──> target          the only process with credentials and a network
                                   │ raw answer
                                   v
                      judge process: reader -> rows -> tables -> one row judged      no network, no credentials
                                   │ judged rows, facts
                                   v
                      core: verdict, finding key ──> reach ──> report
```

1. A **question** is one line of text in `checks/NAME/adapter.yaml`: a command, a path with its query, an LDAP URL.
   The gateway refuses every line that does not match one of these questions word for word.
2. The **gateway** checks the approval, asks, and returns raw bytes with a state. It never looks into them.
3. The **judge process** turns bytes into rows, rows into tables, and lets a check look at one row at a time.
4. The **core** alone turns judged rows into a verdict.
5. Some tables are **facts**. `reach` joins the facts of all systems and answers who can reach the important data.

## Layout

| Path | What |
|---|---|
| `usvaf/truth.py` | strict rows, one judged row, the verdict, the key of a finding, closed list of problem classes |
| `usvaf/manifest.py` | loads and checks `adapter.yaml`: values, questions, tables, checks |
| `usvaf/masking.py` | hides passwords in the text of commands; the judge uses it on everything that it says |
| `usvaf/sudo.py` | what a command of a sudo rule is worth: root, every file, harmless, or a question |
| `usvaf/readers.py` | raw answer to rows: `text`, `lines`, `keys`, `table`, `json`, `ldif` ... |
| `usvaf/judging.py` | what runs in the judge process, and the side that talks to it |
| `usvaf/cases.py` | derives test cases from one healthy example, self-test at every start |
| `usvaf/cage.py` | runs a program with one address and one folder (or with nothing) |
| `usvaf/access.py` | the smallest account for a product, made from the questions |
| `usvaf/config.py`, `policy.py`, `vault.py` | the owner's files in `~/.usvaf`, who allowed what, encrypted credentials |
| `usvaf/gateway.py`, `usvaf/transports/` | the only code that signs in and asks |
| `usvaf/asking/` | own questions to open ports without a login |
| `usvaf/passwords/` | the first passwords that makers published: the list with its links, the limits, the few ways to sign in. The only code that tries a password |
| `usvaf/engine.py` | plan and run |
| `usvaf/tools.py`, `tools.yaml`, `transports/tool.py` | Nmap, testssl.sh, ssh-audit: fetched by checksum, started in the cage for one open port at a time. A hit is "to confirm", silence proves nothing |
| `usvaf/known_holes.py` | compares package lists with Trivy, in the cage without a network. Very old decoy packages prove that Trivy knows the system |
| `usvaf/finding.py` | systems that nobody listed, in networks whose approval says `find`: a connect to 12 ports, nothing sent |
| `usvaf/reach/` | who can reach the important data |
| `usvaf/leaks/` | what lies open, and what private data it is |
| `usvaf/report/` | findings, pages, comparison, accepted risks |
| `usvaf/imports/` | results of other scanners, read by a process in the cage. Always to confirm, never a pass |
| `checks/`, `sets/` | one folder per product; optional additions |
| `scripts/` | what an administrator runs where this program does not sign in: `windows-evidence.ps1` |
| `proving/` | practice targets with planted faults and harmless twins |

## Rows and verdicts (`truth.py`)

```python
row["a.b"]          # the value; raises NotProved when it is missing or null. There is no get() and no default
row.maybe("a.b")    # None when it is missing. The manifest must list the field under `may_miss`
Judged(good, seen)  # what a check returns for ONE row. None: this row is not of its concern
see.one(name, **match)   # exactly one row of another table or question; raises NotProved when it is not there
see.all(name, **match)   # all that match; raises NotProved when that list is not complete
see.some(name, **match)  # those that were seen, complete or not. A hit proves something, silence does not
```

Verdicts: `fail`, `pass`, `not proved`, `does not apply`. Rules, in this order:

1. one row judged bad: **fail** (`to confirm` when the check was only tried on a maker's example);
2. a row that could not be judged, a list that is not complete, a question without an answer: **not proved**;
3. no rows at all: what the manifest says under `empty`. `na` is "does not apply". `{pass_if: question}` passes when that
   question was answered. Nothing said: **not proved**;
4. every row good, tried on the real product: **pass**. Tried on an example only: **not proved**.

Key of a finding: `sha256(asset | class | object)`, first 12 hex digits. `object` names what the repair changes
(`svm1/default/3`, `tcp/6379`, a package). Two sources that see the same fault get the same key and become one finding.

Each `class` needs an entry in `usvaf/report/standards.yaml`: which kinds of faults it belongs to, and through them which requirements of standards. A test names the missing ones.
Two runs are compared by `usvaf/report/change.py`. A fault is repaired only when the newer run proves it, so an adapter must not call a list complete that is not.

## A product (`checks/NAME/adapter.yaml` and `checks.py`)

```yaml
adapter: linux
title: Linux
for: [rhel, sles, ubuntu, debian]   # classes of targets; every adapter that serves one of a target's classes runs
over: ssh                           # ssh, rest, ldap, aws, cloudstack, snmp, service, file. `tool`, `places` and `passwords` belong to one folder each
sign_in: [key]                      # kinds of credentials that work
pages: none                         # how a list ends must be said: {rows:, next:, count:} or none
values:                             # what may fill a <name>: letters, length, nothing else
  user: {of: name, first: a-z_, chars: a-z0-9_-, most: 32}
ask:
  accounts: {ask: getent passwd, as: passwd}
  sshd:     {ask: "sshd -T -C user=<user>,host=probe,addr=192.0.2.1", as: keys, root: true, each: accounts, where: login, most: 200}
tables:                             # rows made from rows: function NAME(row, see) in checks.py yields them
  root_login: {each: sshd}
facts:                              # the same, but the table is one of usvaf/reach/facts.yaml
  account: {each: accounts}        # function fact_account(row, see). A second source is `account.local:` with fact_account_local
checks:
  LNX-ROOT-PASSWORD:                # function lnx_root_password(row, see) returns Judged or None
    each: sshd                      # the table or question whose rows are judged, one by one
    from: []                        # what else the function looks up
    excused_by: []                  # those of `from` that are only read for a bad row, because they may show that it does no harm
    object: "root"                  # names the row; "{field}" is filled from it
    class: ssh.root_password
    weight: high
    says: root may sign in over SSH with a password
    want: PermitRootLogin no or prohibit-password
    fix: PermitRootLogin prohibit-password, or no; then reload sshd.
    breaks: Scripts that sign in as root with a password.
    confirm: sshd -T -C user=root,host=probe,addr=192.0.2.1
    tried: {on: OpenSSH 9.6, grade: real, date: 2026-12-25}
    broken_by: {sshd: ["permitrootlogin without-password", "permitrootlogin yes"]}
    never_pass: why                 # optional. The check can prove the fault only; without the fault it is not proved and asks the owner
    also:                           # further pairs, each differs from the healthy example in one place
      - {what: a match block, change: {sshd: ["...", "..."]}, want: fail}
```

`checks/NAME/cases.yaml` holds one healthy example: `healthy: {question: raw text}`, for a question with `each` a mapping
from value to raw text. `usvaf/cases.py` derives the rest and `tests/test_cases.py` runs them for every adapter.

Two row sources are built in: `target` (one row about the system) and `places` (the folders of important data on it, and every
folder above them). A `~` in `cases.yaml` stands for the product's own way to say "there is none". `none_if` names that way: a
number with which a command ends, or a text of its message. `opens` on a check of `services` says what a stranger gets through the
port (root, administration, commands, a desktop, data, files); a failed check then is a step for `reach` as well. `session` says how
a product opens and closes a session of its own over HTTPS: `send` is a header for the token, or `basic`, or the fields of a JSON body
(`as: form` for a form) in which `<user>` and `<password>` are filled in; `get` is the header that holds the mark of the session, or `body`,
or `body.FIELD`; `use` is the header for the later questions (`Authorization: Bearer`); `with` are fixed headers. `none_if: answer 503` also
takes an error of a server as "there is none", and such an answer does not count as trouble.

A product that holds several servers inside (storage VMs) asks once for each important folder that lies on one of them: `at` names the
field of the `each` rows that holds the names and addresses of the server, and the value `of: place` becomes the folder. In `cases.yaml`
these folders are `target: {elsewhere: [{server:, path:, address:}]}`.

`over: file` judges what somebody collected (`usvaf/evidence.py`): `ask: all` is the whole text of a file, such as the configuration of
a switch; any other `ask` is a key of `answers` in a collection that a script wrote. `sign_in: []`, `pages: none`. The target carries
`file:`. A file older than 30 days still shows faults, but no pass.

`ways` says which questions show a kind of way: `nfs: [volumes, policies]`. An empty list means that the product has no such way at all
(`sudo_keys: []`: nobody gets a shell there). A kind that is not named counts as not asked.

`pages: {rows:, count:, number: page}` is for a product that numbers its pages and says how many rows there are: the next one is asked
with `&page=2`, and an empty object where the list would stand means that there is none. With `skip: skip` in place of `number` the next question
says how many rows were seen already (`&skip=200`).

A set is a folder `sets/NAME` with `set.yaml` (`title`, `says`, `class`: a list) and products like those in `checks/`. It is loaded only when
`~/.usvaf/sets.yaml` names it (`usvaf admin sets --on NAME`). A product of a set cannot take the name of another one.

## Facts for `reach`

The tables and their fields are in `usvaf/reach/facts.yaml`. A row that could not be read completely carries
`gap: "why"`. Which of the fourteen kinds of ways were asked is a table too (`asked`), so silence shows itself.

- `account.password` (yes, no, unknown) says whether a password opens an account, and `ssh_rule.elsewhere` names ways to sign in that are written down in another place. "No" needs an answer to every one
  of these questions. A person whose accounts all say no, and who has no key, is not under "can reach": the walk is made once more as if somebody gave them a password, and the difference is `if_given`.
- `answers` in `data.yaml` settles a question that no system can answer. It holds the exact words of the question, true or false, who said it and when. It counts for 366 days.
- `usvaf/asking/sent.yaml` is the list of what the probes of open ports send. `usvaf admin questions` prints it, and the tests of the probes fail when one sends something that is not in there.
- One computer given as two targets: `reach` joins them when the host key, an address, or `same_as: [NAME]` in `targets.yaml` says so. A clue that could mean two computers becomes a question.
- Two networks of the owner with equal private addresses: give the targets of one of them `zone: NAME`. An address then means a computer of its own zone. Without `zone`, an address that two computers claim is a question and joins nothing.
- `access` holds the entries of a Windows access list, by SID and in stored order. A `volume` with `list_decides` is opened only by that list and the rights of the share.
- A bucket is a place too: `s3:/BUCKET` for AWS, `SERVER:/s3/BUCKET` for storage systems.
- `runs` with `by_anybody_there` says that whoever may run programs on this machine holds its rights elsewhere, such as the role of a machine at AWS.

## Processes

| Process | Has | Has not |
|---|---|---|
| gateway (main) | credentials, network, the audit key | foreign programs, parsers of long answers |
| judge | the program's own code, answers of one target | network, credentials, other files, other processes |
| asker (own questions) | one address | credentials |
| scanner | one address through a relay, one folder | credentials, other addresses, the owner's files |

`cage.probe()` tries the lock at every start. Without it no foreign program starts, and the report says so.

## House rules for code

Python 3.10 or newer, standard library plus PyYAML, cryptography, jsonschema, ldap3, botocore. Linux.
Short functions, plain names, type hints, one-line docstrings that say why. No option that nobody asked for.
Messages in plain English for an administrator: what happened, what to do. No secret and no answer text in a log.
Untrusted: every byte from a target, a scanner, an imported file. Untrusted text never becomes a path, a command, a format string
or HTML without the one function that makes it safe. A test shows the fault first, then its absence.
